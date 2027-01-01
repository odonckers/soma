import tempfile
import unittest
from pathlib import Path

from check_docs import LIVING_SPECS, validate_repo


def _write(root: Path, rel: str, content: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


def _make_valid_repo(root: Path) -> None:
    _write(root, "README.md", "# Repo\n\nSee [ADRs](docs/adr/README.md).\n")
    _write(root, "DESIGN.md", "# Design\n")
    _write(root, ".ael/system.k", "# cites ADR-0001\n")
    _write(root, "docs/adr/TEMPLATE.md", "# Template\n")
    _write(
        root,
        "docs/adr/README.md",
        "# ADRs\n\n## Active ADRs\n\n- [ADR-0001](0001-initial.md)\n\n"
        "## Superseded / Deprecated ADRs\n\nNone.\n",
    )
    affects_block = "\n".join(f"  - {p}" for p in (".ael/system.k", *LIVING_SPECS))
    _write(
        root,
        "docs/adr/0001-initial.md",
        f"""---
id: ADR-0001
title: Initial Decision
status: accepted # proposed | accepted | deprecated | superseded
date: 2026-12-30
supersedes: []
superseded_by: null
affects:
{affects_block}
---

# ADR-0001: Initial Decision

## Status

Accepted.

## Context

Context text.

## Decision

Decision text.

## Consequences

Consequences text.
""",
    )
    for idx, rel in enumerate(LIVING_SPECS, start=1):
        _write(
            root,
            rel,
            f"""# Spec {idx}

| Field | Value |
| --- | --- |
| **Spec ID** | `SOMA-SPEC-{idx}` |
| **Version** | `1.0.0` |
| **Status** | Living Specification |
| **Governing ADRs** | [ADR-0001]({"../" * (rel.count("/") - 1)}adr/0001-initial.md) |
| **Normative References** | RFC 2119, RFC 8174 |

## Requirements Notation

MUST and MUST NOT follow RFC 2119.

## 1. Overview

Overview.

## 2. Conformance Matrix

Matrix.

## 3. Security Considerations

Security.
""",
        )


class CheckDocsTests(unittest.TestCase):
    def test_real_repo_passes(self) -> None:
        repo_root = Path(__file__).resolve().parent.parent
        self.assertEqual(validate_repo(repo_root), [])

    def test_fixture_happy_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_valid_repo(root)
            self.assertEqual(validate_repo(root), [])

    def test_terminology_spec_registered_in_living_specs(self) -> None:
        self.assertGreaterEqual(len(LIVING_SPECS), 7)
        self.assertIn("docs/architecture/terminology.md", LIVING_SPECS)
        self.assertIn("docs/architecture/profiles-spaces.md", LIVING_SPECS)

    def test_group_chat_pairing_spec_registered_in_living_specs(self) -> None:
        self.assertGreaterEqual(len(LIVING_SPECS), 7)
        self.assertIn("docs/architecture/group-chat-pairing.md", LIVING_SPECS)

    def test_observability_spec_is_required(self) -> None:
        rel = "docs/architecture/observability.md"
        self.assertIn(rel, LIVING_SPECS)
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_valid_repo(root)
            (root / rel).unlink()
            self.assertIn(f"{rel}: missing living specification", validate_repo(root))

    def test_missing_and_unknown_frontmatter_keys(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_valid_repo(root)
            _write(
                root,
                "docs/adr/0001-initial.md",
                """---
id: ADR-0001
title: Initial
status: accepted
date: 2026-12-30
extra_key: oops
---

# ADR-0001: Initial

## Status
Accepted.
## Context
C.
## Decision
D.
## Consequences
E.
""",
            )
            errs = "\n".join(validate_repo(root))
            self.assertIn("missing frontmatter keys", errs)
            self.assertIn("unknown frontmatter keys", errs)

    def test_sequence_gap_and_id_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_valid_repo(root)
            _write(
                root,
                "docs/adr/0003-gap.md",
                """---
id: ADR-0002
title: Gap
status: accepted
date: 2026-12-30
supersedes: []
superseded_by: null
affects:
  - README.md
---

# ADR-0003: Gap

## Status
Accepted.
## Context
C.
## Decision
D.
## Consequences
E.
""",
            )
            errs = "\n".join(validate_repo(root))
            self.assertIn("does not match filename", errs)
            self.assertIn("contiguous starting at 0001", errs)

    def test_bidirectional_supersession_and_banner(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_valid_repo(root)
            _write(
                root,
                "docs/adr/0001-initial.md",
                """---
id: ADR-0001
title: Initial
status: superseded
date: 2026-12-30
supersedes: []
superseded_by: ADR-0002
affects:
  - .ael/system.k
---

# ADR-0001: Initial

> [!WARNING]
> SUPERSEDED by ADR-0002 — Do not implement from this record.

## Status
Superseded.
## Context
C.
## Decision
D.
## Consequences
E.
""",
            )
            affects_next = "\n".join(f"  - {p}" for p in (".ael/system.k", *LIVING_SPECS))
            _write(
                root,
                "docs/adr/0002-next.md",
                f"""---
id: ADR-0002
title: Next
status: accepted
date: 2026-12-30
supersedes:
  - ADR-0001
superseded_by: null
affects:
{affects_next}
---

# ADR-0002: Next

## Status
Accepted.
## Context
C.
## Decision
D.
## Consequences
E.
""",
            )
            # Missing README move and spec update -> should fail cleanly
            errs = "\n".join(validate_repo(root))
            self.assertIn("superseded ADR-0001", errs)
            self.assertIn("cannot cite superseded 'ADR-0001'", errs)

            # Fix README, .ael, and living specs -> must pass
            _write(root, ".ael/system.k", "# cites ADR-0002\n")
            _write(
                root,
                "docs/adr/README.md",
                "# ADRs\n\n## Active ADRs\n\n- [ADR-0002](0002-next.md)\n\n"
                "## Superseded / Deprecated ADRs\n\n- [ADR-0001](0001-initial.md) (superseded by ADR-0002)\n",
            )
            for idx, rel in enumerate(LIVING_SPECS, start=1):
                p = root / rel
                p.write_text(
                    p.read_text(encoding="utf-8")
                    .replace("ADR-0001", "ADR-0002")
                    .replace("0001-initial.md", "0002-next.md"),
                    encoding="utf-8",
                )
            self.assertEqual(validate_repo(root), [])

    def test_one_way_supersession_and_stale_banner_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_valid_repo(root)
            _write(
                root,
                "docs/adr/0002-next.md",
                """---
id: ADR-0002
title: Next
status: accepted
date: 2026-12-30
supersedes:
  - ADR-0001
superseded_by: null
affects:
  - README.md
---

# ADR-0002: Next

> [!WARNING] SUPERSEDED by ADR-9999 — Do not implement from this record.

## Status
Accepted.
## Context
C.
## Decision
D.
## Consequences
E.
""",
            )
            errs = "\n".join(validate_repo(root))
            self.assertIn("must have status: superseded and superseded_by: ADR-0002", errs)
            self.assertIn("must not carry a SUPERSEDED warning banner", errs)

    def test_affects_traversal_and_nonexistent_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_valid_repo(root)
            p = root / "docs/adr/0001-initial.md"
            p.write_text(
                p.read_text(encoding="utf-8").replace(
                    "  - .ael/system.k\n",
                    "  - ../escape.md\n  - missing/file.md\n",
                ),
                encoding="utf-8",
            )
            errs = "\n".join(validate_repo(root))
            self.assertIn("invalid affects path '../escape.md'", errs)
            self.assertIn("affects path does not exist: 'missing/file.md'", errs)

    def test_broken_anchor_and_non_contiguous_spec_sections(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_valid_repo(root)
            p = root / "docs/protocol/synapse.md"
            p.write_text(
                p.read_text(encoding="utf-8").replace(
                    "## 3. Security Considerations",
                    "## 4. Security Considerations\n\nSee [bad](#does-not-exist).",
                ),
                encoding="utf-8",
            )
            errs = "\n".join(validate_repo(root))
            self.assertIn("must be contiguous", errs)
            self.assertIn("broken anchor '#does-not-exist'", errs)

    def test_template_proposed_and_hidden_superseded_banner(self) -> None:
        template = (Path(__file__).resolve().parent.parent / "docs/adr/TEMPLATE.md").read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_valid_repo(root)
            filled = (
                template.replace("ADR-NNNN", "ADR-0001")
                .replace("YYYY-MM-DD", "2026-12-30")
                .replace("  - docs/path/to/living-spec.md", "\n".join(f"  - {p}" for p in LIVING_SPECS))
            )
            _write(root, "docs/adr/0001-initial.md", filled)
            self.assertEqual(validate_repo(root), [])

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_valid_repo(root)
            _write(
                root,
                "docs/adr/0001-initial.md",
                """---
id: ADR-0001
title: Initial
status: superseded
date: 2026-12-30
supersedes: []
superseded_by: ADR-0002
affects:
  - .ael/system.k
---

# ADR-0001: Initial

<!--
> [!WARNING] SUPERSEDED by ADR-0002 — Do not implement from this record.
-->

## Status
Superseded.
## Context
C.
## Decision
D.
## Consequences
E.
""",
            )
            affects_next = "\n".join(f"  - {p}" for p in (".ael/system.k", *LIVING_SPECS))
            _write(
                root,
                "docs/adr/0002-next.md",
                f"""---
id: ADR-0002
title: Next
status: accepted
date: 2026-12-30
supersedes: [ADR-0001]
superseded_by: null
affects:
{affects_next}
---

# ADR-0002: Next

## Status
Accepted.
## Context
C.
## Decision
D.
## Consequences
E.
""",
            )
            _write(root, ".ael/system.k", "# cites ADR-0002\n")
            _write(
                root,
                "docs/adr/README.md",
                "# ADRs\n\n## Active ADRs\n\n- [ADR-0002](0002-next.md)\n\n"
                "## Superseded / Deprecated ADRs\n\n- [ADR-0001](0001-initial.md) (superseded by ADR-0002)\n",
            )
            for rel in LIVING_SPECS:
                p = root / rel
                p.write_text(
                    p.read_text(encoding="utf-8")
                    .replace("ADR-0001", "ADR-0002")
                    .replace("0001-initial.md", "0002-next.md"),
                    encoding="utf-8",
                )
            errs = "\n".join(validate_repo(root))
            self.assertIn("must carry top-of-body banner", errs)

    def test_governing_link_destination_and_index_link_normalization(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_valid_repo(root)
            _write(
                root,
                "docs/adr/0002-next.md",
                (root / "docs/adr/0001-initial.md").read_text(encoding="utf-8")
                .replace("ADR-0001", "ADR-0002")
                .replace("supersedes: []", "supersedes: [ADR-0001]"),
            )
            p1 = root / "docs/adr/0001-initial.md"
            p1.write_text(
                p1.read_text(encoding="utf-8")
                .replace("status: accepted", "status: superseded")
                .replace("superseded_by: null", "superseded_by: ADR-0002")
                .replace(
                    "## Status",
                    "> [!WARNING] SUPERSEDED by ADR-0002 — Do not implement from this record.\n\n## Status",
                ),
                encoding="utf-8",
            )
            _write(root, ".ael/system.k", "# cites ADR-0002\n")
            _write(
                root,
                "docs/adr/README.md",
                "# ADRs\n\n## Active ADRs\n\n- [ADR-0001](./0001-initial.md)\n- [ADR-0002](0002-next.md)\n\n"
                "## Superseded / Deprecated ADRs\n\n- [ADR-0001](0001-initial.md) (superseded by ADR-0002)\n",
            )
            for rel in LIVING_SPECS:
                p = root / rel
                text = p.read_text(encoding="utf-8").replace("ADR-0001", "ADR-0002")
                if rel != LIVING_SPECS[0]:
                    text = text.replace("0001-initial.md", "0002-next.md")
                p.write_text(text, encoding="utf-8")
            errs = "\n".join(validate_repo(root))
            self.assertIn("resolves to 'docs/adr/0001-initial.md', expected 'docs/adr/0002-next.md'", errs)
            self.assertIn("superseded ADR-0001 must not appear under '## Active ADRs'", errs)

    def test_readme_plain_text_not_counted_as_link(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_valid_repo(root)
            _write(
                root,
                "docs/adr/README.md",
                "# ADRs\n\n## Active ADRs\n\n- ADR-0001 (0001-initial.md)\n\n"
                "## Superseded / Deprecated ADRs\n\nNone.\n",
            )
            errs = "\n".join(validate_repo(root))
            self.assertIn("must be linked once under '## Active ADRs' (found 0)", errs)

    def test_malformed_yaml_null_list_and_list_status(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_valid_repo(root)
            p = root / "docs/adr/0001-initial.md"
            p.write_text(
                p.read_text(encoding="utf-8")
                .replace("title: Initial Decision", "title: Storage: XDG")
                .replace("supersedes: []", "supersedes:")
                .replace("status: accepted", "status: [accepted]"),
                encoding="utf-8",
            )
            errs = "\n".join(validate_repo(root))
            self.assertIn("mapping values are not allowed", errs)
            self.assertIn("supersedes must be a list", errs)
            self.assertIn("invalid status", errs)

    def test_broken_reference_link_definition(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_valid_repo(root)
            _write(
                root,
                "README.md",
                "# Repo\n\nSee [ADRs](docs/adr/README.md) and [Broken][ref].\n\n[ref]: DESIGN.md#missing\n",
            )
            errs = "\n".join(validate_repo(root))
            self.assertIn("broken anchor '#missing'", errs)

    def test_reference_links_checked_in_governing_adrs_and_index(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_valid_repo(root)
            _write(
                root,
                "docs/adr/0002-next.md",
                (root / "docs/adr/0001-initial.md").read_text(encoding="utf-8")
                .replace("ADR-0001", "ADR-0002")
                .replace("supersedes: []", "supersedes: [ADR-0001]"),
            )
            p1 = root / "docs/adr/0001-initial.md"
            p1.write_text(
                p1.read_text(encoding="utf-8")
                .replace("status: accepted", "status: superseded")
                .replace("superseded_by: null", "superseded_by: ADR-0002")
                .replace(
                    "## Status",
                    "> [!WARNING] SUPERSEDED by ADR-0002 — Do not implement from this record.\n\n## Status",
                ),
                encoding="utf-8",
            )
            _write(root, ".ael/system.k", "# cites ADR-0002\n")
            _write(
                root,
                "docs/adr/README.md",
                "# ADRs\n\n## Active ADRs\n\n- [ADR-0001][old]\n- [ADR-0002](0002-next.md)\n\n"
                "## Superseded / Deprecated ADRs\n\n- [ADR-0001](0001-initial.md) (superseded by ADR-0002)\n\n"
                "[old]: 0001-initial.md\n",
            )
            for rel in LIVING_SPECS:
                p = root / rel
                text = p.read_text(encoding="utf-8")
                if rel == LIVING_SPECS[0]:
                    text = text.replace(
                        "[ADR-0001](../adr/0001-initial.md)",
                        "[ADR-0002][decision]",
                    ) + "\n[decision]: ../adr/0001-initial.md\n"
                else:
                    text = text.replace("ADR-0001", "ADR-0002").replace("0001-initial.md", "0002-next.md")
                p.write_text(text, encoding="utf-8")
            errs = "\n".join(validate_repo(root))
            self.assertIn("resolves to 'docs/adr/0001-initial.md', expected 'docs/adr/0002-next.md'", errs)
            self.assertIn("superseded ADR-0001 must not appear under '## Active ADRs'", errs)

    def test_duplicate_header_field_and_blank_destination(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_valid_repo(root)
            p = root / LIVING_SPECS[0]
            p.write_text(
                p.read_text(encoding="utf-8").replace(
                    "| **Governing ADRs** | [ADR-0001](../adr/0001-initial.md) |",
                    "| **Governing ADRs** | [ADR-0001]( ) |\n| **Governing ADRs** | [ADR-0001](../adr/0001-initial.md) |",
                ),
                encoding="utf-8",
            )
            errs = "\n".join(validate_repo(root))
            self.assertIn("duplicate OpenID header field 'Governing ADRs'", errs)
            self.assertIn("empty destination", errs)

    def test_code_spans_do_not_satisfy_index_or_root_links(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_valid_repo(root)
            _write(root, "README.md", "# Repo\n\nSee `docs/adr/README.md`.\n")
            _write(
                root,
                "docs/adr/README.md",
                "# ADRs\n\n## Active ADRs\n\n- `[ADR-0001](0001-initial.md)`\n\n"
                "## Superseded / Deprecated ADRs\n\nNone.\n",
            )
            errs = "\n".join(validate_repo(root))
            self.assertIn("must contain a rendered link to docs/adr/README.md", errs)
            self.assertIn("must be linked once under '## Active ADRs' (found 0)", errs)

    def test_yaml_syntax_errors_missing_space_indent_unterminated_quote(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            _make_valid_repo(root)
            p = root / "docs/adr/0001-initial.md"
            p.write_text(
                p.read_text(encoding="utf-8")
                .replace("title: Initial Decision", 'title: "Initial Decision')
                .replace("status: accepted", "  status:accepted"),
                encoding="utf-8",
            )
            errs = "\n".join(validate_repo(root))
            self.assertIn("unterminated quoted YAML scalar", errs)
            self.assertIn("unexpected indentation", errs)

    def test_code_formatted_labels_shortcut_duplicate_and_missing_refs(self) -> None:
        def setup_superseded(root: Path) -> None:
            _make_valid_repo(root)
            _write(
                root,
                "docs/adr/0002-next.md",
                (root / "docs/adr/0001-initial.md").read_text(encoding="utf-8")
                .replace("ADR-0001", "ADR-0002")
                .replace("supersedes: []", "supersedes: [ADR-0001]"),
            )
            p1 = root / "docs/adr/0001-initial.md"
            p1.write_text(
                p1.read_text(encoding="utf-8")
                .replace("status: accepted", "status: superseded")
                .replace("superseded_by: null", "superseded_by: ADR-0002")
                .replace(
                    "## Status",
                    "> [!WARNING] SUPERSEDED by ADR-0002 — Do not implement from this record.\n\n## Status",
                ),
                encoding="utf-8",
            )
            _write(root, ".ael/system.k", "# cites ADR-0002\n")
            _write(
                root,
                "docs/adr/README.md",
                "# ADRs\n\n## Active ADRs\n\n- [`ADR-0002`](0002-next.md)\n\n"
                "## Superseded / Deprecated ADRs\n\n- [ADR-0001](0001-initial.md) (superseded by ADR-0002)\n",
            )
            for rel in LIVING_SPECS:
                p = root / rel
                p.write_text(
                    p.read_text(encoding="utf-8")
                    .replace("[ADR-0001](../adr/0001-initial.md)", "[`ADR-0002`](../adr/0002-next.md)"),
                    encoding="utf-8",
                )

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            setup_superseded(root)
            self.assertEqual(validate_repo(root), [])

            # Code-formatted label pointing to retired ADR must fail
            p = root / LIVING_SPECS[0]
            p.write_text(p.read_text(encoding="utf-8").replace("0002-next.md", "0001-initial.md", 1), encoding="utf-8")
            errs = "\n".join(validate_repo(root))
            self.assertIn("resolves to 'docs/adr/0001-initial.md', expected 'docs/adr/0002-next.md'", errs)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            setup_superseded(root)
            p = root / LIVING_SPECS[0]
            # Shortcut ref, duplicate def (first retired), and missing ref
            text = p.read_text(encoding="utf-8").replace(
                "[`ADR-0002`](../adr/0002-next.md)",
                "[ADR-0002]",
            ) + "\n[ADR-0002]: ../adr/0001-initial.md\n[ADR-0002]: ../adr/0002-next.md\n"
            p.write_text(text, encoding="utf-8")
            errs = "\n".join(validate_repo(root))
            self.assertIn("duplicate reference link definition", errs)
            self.assertIn("resolves to 'docs/adr/0001-initial.md', expected 'docs/adr/0002-next.md'", errs)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            setup_superseded(root)
            p = root / LIVING_SPECS[0]
            p.write_text(
                p.read_text(encoding="utf-8").replace(
                    "[`ADR-0002`](../adr/0002-next.md)",
                    "`[ADR-0002](../adr/0002-next.md)`",
                ),
                encoding="utf-8",
            )
            errs = "\n".join(validate_repo(root))
            self.assertIn("missing active ADR-0002 in Governing ADRs", errs)

    def test_governing_adrs_rejects_unlinked_title_and_fragment_entries(self) -> None:
        def setup_superseded(root: Path) -> None:
            _make_valid_repo(root)
            _write(
                root,
                "docs/adr/0002-next.md",
                (root / "docs/adr/0001-initial.md").read_text(encoding="utf-8")
                .replace("ADR-0001", "ADR-0002")
                .replace("supersedes: []", "supersedes: [ADR-0001]"),
            )
            p1 = root / "docs/adr/0001-initial.md"
            p1.write_text(
                p1.read_text(encoding="utf-8")
                .replace("status: accepted", "status: superseded")
                .replace("superseded_by: null", "superseded_by: ADR-0002")
                .replace(
                    "## Status",
                    "> [!WARNING] SUPERSEDED by ADR-0002 — Do not implement from this record.\n\n## Status",
                ),
                encoding="utf-8",
            )
            _write(root, ".ael/system.k", "# cites ADR-0002\n")
            _write(
                root,
                "docs/adr/README.md",
                "# ADRs\n\n## Active ADRs\n\n- [ADR-0002](0002-next.md)\n\n"
                "## Superseded / Deprecated ADRs\n\n- [ADR-0001](0001-initial.md) (superseded by ADR-0002)\n",
            )
            for rel in LIVING_SPECS:
                p = root / rel
                p.write_text(
                    p.read_text(encoding="utf-8")
                    .replace("ADR-0001", "ADR-0002")
                    .replace("0001-initial.md", "0002-next.md"),
                    encoding="utf-8",
                )

        for replacement, expected in [
            ("ADR-0001, [ADR-0002](../adr/0002-next.md)", "must be a single rendered ADR link"),
            ("ADR-9999, [ADR-0002](../adr/0002-next.md)", "must be a single rendered ADR link"),
            ("[Initial Decision](../adr/0001-initial.md), [ADR-0002](../adr/0002-next.md)", "must be a single rendered ADR link"),
            ("[ADR-0002](#1-overview)", "must point to an ADR file, not a local fragment"),
            ("[ADR-0002](../adr/0002-next.md) and ADR-0001", "must be a single rendered ADR link"),
            ("[ADR-0001] [ADR-0002](../adr/0002-next.md)", "must be a single rendered ADR link"),
            ("[ADR-0002](../adr/0002-next.md ADR-0001)", "invalid whitespace in destination"),
        ]:
            with tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                setup_superseded(root)
                p = root / LIVING_SPECS[0]
                p.write_text(
                    p.read_text(encoding="utf-8").replace("[ADR-0002](../adr/0002-next.md)", replacement, 1),
                    encoding="utf-8",
                )
                errs = "\n".join(validate_repo(root))
                self.assertIn(expected, errs)


if __name__ == "__main__":
    unittest.main()
