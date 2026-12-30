#!/usr/bin/env python3
"""Enforce Cargo workspace crate dependency boundaries declared in `.ael/system.k`."""

from __future__ import annotations

import json
import subprocess
import sys
from typing import Any

# Direct workspace dependencies allowed per crate (normal, build, and dev kinds).
# External (non-workspace) crates remain exempt. Mirrors `.ael/system.k`;
# any unlisted workspace member fails closed.
ALLOWED_DEPS: dict[str, frozenset[str]] = {
    "synapse": frozenset(),
    "soma-trackers": frozenset({"synapse"}),
    "soma-client": frozenset({"synapse"}),
    "engram-client": frozenset({"synapse"}),
    "somad": frozenset({"synapse", "engram-client", "soma-trackers"}),
    "engram": frozenset({"synapse"}),
    "heme": frozenset(),
    "soma-desktop": frozenset({"soma-client", "synapse"}),
    "soma-tui": frozenset({"soma-client", "synapse"}),
}


def check_metadata(metadata: dict[str, Any]) -> list[str]:
    """Return human-readable boundary violations found in `cargo metadata` JSON."""
    member_ids = set(metadata["workspace_members"])
    workspace_pkgs = [p for p in metadata["packages"] if p["id"] in member_ids]
    workspace_names = {p["name"] for p in workspace_pkgs}
    violations: list[str] = []

    for pkg in sorted(workspace_pkgs, key=lambda p: p["name"]):
        name = pkg["name"]
        if name not in ALLOWED_DEPS:
            violations.append(
                f"{name}: missing from ALLOWED_DEPS (update scripts/check_boundaries.py and .ael/system.k)"
            )
            continue

        allowed = ALLOWED_DEPS[name]
        for dep in pkg["dependencies"]:
            dep_name = dep["name"]
            if dep_name not in workspace_names:
                continue
            if dep_name not in allowed:
                kind = dep.get("kind") or "normal"
                alias = dep.get("rename")
                label = f"{dep_name} (aliased as {alias})" if alias else dep_name
                violations.append(
                    f"{name} -> {label} ({kind} dep) is forbidden; "
                    f"allowed workspace deps for {name}: {sorted(allowed) or ['none']}"
                )

    return violations


def load_metadata() -> dict[str, Any]:
    """Run `cargo metadata --format-version 1 --no-deps` and parse its JSON output."""
    result = subprocess.run(
        ["cargo", "metadata", "--format-version", "1", "--no-deps"],
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(result.stdout)


def main() -> int:
    metadata = load_metadata()
    violations = check_metadata(metadata)
    if violations:
        for violation in violations:
            print(f"boundary violation: {violation}", file=sys.stderr)
        return 1
    checked_count = len(metadata["workspace_members"])
    print(f"cargo boundaries ok ({checked_count} crates checked)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
