#!/usr/bin/env python3
"""Unit tests for Cargo workspace boundary enforcement."""

from __future__ import annotations

import unittest

from check_boundaries import ALLOWED_DEPS, check_metadata


def make_metadata(edges: dict[str, list[dict[str, object]]]) -> dict[str, object]:
    packages = []
    member_ids = []
    for name in sorted(set(ALLOWED_DEPS) | set(edges)):
        pkg_id = f"path+file:///repo/{name}#{name}@0.1.0"
        member_ids.append(pkg_id)
        deps = [
            {
                "name": edge["name"],
                "kind": edge.get("kind"),
                "rename": edge.get("rename"),
            }
            for edge in edges.get(name, [])
        ]
        packages.append({"id": pkg_id, "name": name, "dependencies": deps})
    return {"workspace_members": member_ids, "packages": packages}


class CheckBoundariesTest(unittest.TestCase):
    def test_allowed_sdk_and_protocol_edges_pass(self) -> None:
        metadata = make_metadata(
            {
                "soma-trackers": [{"name": "synapse"}],
                "soma-client": [{"name": "synapse"}],
                "engram-client": [{"name": "synapse"}],
                "somad": [
                    {"name": "engram-client"},
                    {"name": "soma-trackers"},
                    {"name": "synapse"},
                ],
                "engram": [{"name": "synapse"}],
                "soma-desktop": [{"name": "soma-client"}, {"name": "synapse"}],
                "soma-tui": [{"name": "soma-client"}, {"name": "synapse"}],
            }
        )
        self.assertEqual(check_metadata(metadata), [])

    def test_soma_trackers_is_leaf_consumed_only_by_somad(self) -> None:
        metadata = make_metadata(
            {
                "soma-trackers": [
                    {"name": "somad"},
                    {"name": "engram"},
                    {"name": "soma-client"},
                ],
                "soma-desktop": [{"name": "soma-trackers"}],
                "soma-tui": [{"name": "soma-trackers"}],
                "engram": [{"name": "soma-trackers"}],
                "soma-client": [{"name": "soma-trackers"}],
                "heme": [{"name": "soma-trackers"}],
            }
        )
        violations = check_metadata(metadata)
        self.assertEqual(len(violations), 8)
        self.assertTrue(any("soma-trackers -> somad" in v for v in violations))
        self.assertTrue(any("soma-desktop -> soma-trackers" in v for v in violations))
        self.assertTrue(any("engram -> soma-trackers" in v for v in violations))

    def test_client_cannot_depend_on_somad_even_when_aliased(self) -> None:
        metadata = make_metadata(
            {
                "soma-desktop": [{"name": "somad", "rename": "daemon_internal"}],
                "soma-tui": [{"name": "somad"}],
            }
        )
        violations = check_metadata(metadata)
        self.assertEqual(len(violations), 2)
        self.assertIn("soma-desktop -> somad (aliased as daemon_internal)", violations[0])
        self.assertIn("soma-tui -> somad", violations[1])

    def test_somad_cannot_depend_on_engram_or_heme(self) -> None:
        metadata = make_metadata(
            {
                "somad": [
                    {"name": "engram"},
                    {"name": "heme", "kind": "build"},
                ]
            }
        )
        violations = check_metadata(metadata)
        self.assertEqual(len(violations), 2)
        self.assertIn("somad -> engram (normal dep)", violations[0])
        self.assertIn("somad -> heme (build dep)", violations[1])

    def test_heme_cannot_depend_on_somad(self) -> None:
        metadata = make_metadata({"heme": [{"name": "somad"}]})
        violations = check_metadata(metadata)
        self.assertEqual(len(violations), 1)
        self.assertIn("heme -> somad", violations[0])

    def test_unknown_workspace_crate_fails_closed(self) -> None:
        metadata = make_metadata({"new-crate": []})
        violations = check_metadata(metadata)
        self.assertEqual(len(violations), 1)
        self.assertIn("new-crate: missing from ALLOWED_DEPS", violations[0])

    def test_dev_dependency_on_forbidden_workspace_crate_fails(self) -> None:
        metadata = make_metadata({"soma-desktop": [{"name": "somad", "kind": "dev"}]})
        violations = check_metadata(metadata)
        self.assertEqual(len(violations), 1)
        self.assertIn("soma-desktop -> somad (dev dep)", violations[0])

    def test_external_crates_are_exempt(self) -> None:
        metadata = make_metadata({"soma-desktop": [{"name": "serde"}]})
        self.assertEqual(check_metadata(metadata), [])


if __name__ == "__main__":
    unittest.main()
