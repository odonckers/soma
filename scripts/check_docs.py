#!/usr/bin/env python3
"""Validate Soma ADRs, supersession links, living specs, and Markdown anchors.

Pure Python 3 standard library implementation so CI needs no extra packages.
"""

from __future__ import annotations

import datetime as dt
import re
import sys
from pathlib import Path
from typing import Any

ADR_DIR = "docs/adr"
ADR_README = "docs/adr/README.md"
ADR_TEMPLATE = "docs/adr/TEMPLATE.md"
AEL_MODEL = ".ael/system.k"

LIVING_SPECS = (
    "docs/protocol/synapse.md",
    "docs/architecture/authorization.md",
    "docs/architecture/onboarding-discovery.md",
    "docs/design/soma-clients.md",
)

REQUIRED_FRONTMATTER_KEYS = (
    "id",
    "title",
    "status",
    "date",
    "supersedes",
    "superseded_by",
    "affects",
)
VALID_STATUSES = {"proposed", "accepted", "deprecated", "superseded"}
ACTIVE_STATUSES = {"proposed", "accepted"}
INACTIVE_STATUSES = {"deprecated", "superseded"}

ADR_FILENAME_RE = re.compile(r"^(?P<num>\d{4})-(?P<slug>[a-z0-9]+(?:-[a-z0-9]+)*)\.md$")
ADR_ID_RE = re.compile(r"^ADR-\d{4}$")
FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
LINK_RE = re.compile(r"!?\[[^\]]*\]\(([^)]+)\)")
HTML_ANCHOR_RE = re.compile(r'<a\s+(?:id|name)="([^"]+)"\s*></a>')
NUMBERED_H2_RE = re.compile(r"^##\s+(\d+)\.\s+(.+?)\s*$")
ANY_H2_RE = re.compile(r"^##\s+(.+?)\s*$")


def _strip_yaml_comment(value: str) -> str:
    """Strip an unquoted `# ...` YAML comment."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(value):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_double:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double:
            if idx == 0 or value[idx - 1].isspace():
                return value[:idx].rstrip()
    return value.rstrip()


def _unquote(value: str) -> str:
    if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
        return value[1:-1]
    return value


def _parse_scalar(raw: str) -> Any:
    val = _strip_yaml_comment(raw).strip()
    if val in ("null", "~", ""):
        return None
    if val == "[]":
        return []
    if val.startswith("[") and val.endswith("]"):
        inner = val[1:-1].strip()
        if not inner:
            return []
        return [_unquote(part.strip()) for part in inner.split(",") if part.strip()]
    return _unquote(val)


def parse_frontmatter(text: str, rel_path: str) -> tuple[dict[str, Any] | None, str, list[str]]:
    errors: list[str] = []
    if not text.startswith("---\n"):
        return None, text, [f"{rel_path}: missing opening YAML frontmatter delimiter '---'"]
    lines = text.splitlines()
    end_idx = None
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            end_idx = i
            break
    if end_idx is None:
        return None, text, [f"{rel_path}: missing closing YAML frontmatter delimiter '---'"]

    data: dict[str, Any] = {}
    current_list_key: str | None = None
    for line_no, raw_line in enumerate(lines[1:end_idx], start=2):
        stripped = _strip_yaml_comment(raw_line).strip()
        if not stripped:
            continue
        if stripped.startswith("- "):
            if current_list_key is None:
                errors.append(f"{rel_path}:{line_no}: unexpected YAML list item without key")
                continue
            item = _unquote(stripped[2:].strip())
            if not isinstance(data[current_list_key], list):
                errors.append(f"{rel_path}:{line_no}: key '{current_list_key}' is not a list")
                continue
            data[current_list_key].append(item)
            continue

        if ":" not in stripped:
            errors.append(f"{rel_path}:{line_no}: invalid YAML frontmatter line '{raw_line}'")
            current_list_key = None
            continue

        key, raw_val = stripped.split(":", 1)
        key = key.strip()
        if key in data:
            errors.append(f"{rel_path}:{line_no}: duplicate frontmatter key '{key}'")
            continue

        val_str = raw_val.strip()
        if val_str == "":
            data[key] = []
            current_list_key = key
        else:
            parsed = _parse_scalar(val_str)
            data[key] = parsed
            current_list_key = key if isinstance(parsed, list) and val_str == "[]" else None

    body = "\n".join(lines[end_idx + 1 :])
    return data, body, errors


def _iter_non_fenced_lines(text: str) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    fence_char: str | None = None
    fence_len = 0
    for idx, line in enumerate(text.splitlines(), start=1):
        m = FENCE_RE.match(line)
        if m:
            marker = m.group(1)
            if fence_char is None:
                fence_char = marker[0]
                fence_len = len(marker)
                continue
            if marker[0] == fence_char and len(marker) >= fence_len and line.strip() == marker:
                fence_char = None
                fence_len = 0
                continue
        if fence_char is None:
            out.append((idx, line))
    return out


def slugify_heading(heading: str) -> str:
    """Approximate GitHub-Flavored Markdown heading slugification."""
    # Remove inline links [text](url) -> text
    s = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", heading)
    # Remove inline code backticks and HTML tags
    s = s.replace("`", "")
    s = re.sub(r"<[^>]+>", "", s)
    s = s.strip().lower()
    # Keep unicode word chars, spaces, and hyphens; drop punctuation
    s = re.sub(r"[^\w\s-]", "", s)
    s = re.sub(r" ", "-", s)
    return s


def collect_anchors(text: str) -> set[str]:
    anchors: set[str] = set()
    counts: dict[str, int] = {}
    for _, line in _iter_non_fenced_lines(text):
        for m in HTML_ANCHOR_RE.finditer(line):
            anchors.add(m.group(1))
        m_head = re.match(r"^#{1,6}\s+(.+?)\s*$", line)
        if m_head:
            slug = slugify_heading(m_head.group(1))
            if slug in counts:
                counts[slug] += 1
                anchors.add(f"{slug}-{counts[slug]}")
            else:
                counts[slug] = 0
                anchors.add(slug)
    return anchors


def _is_normalized_rel_path(path_str: str) -> bool:
    if not path_str or path_str.startswith("/") or path_str.startswith("./") or path_str.endswith("/"):
        return False
    parts = path_str.split("/")
    if any(p in ("", ".", "..") for p in parts):
        return False
    return True


def _has_superseded_banner(text_before_status: str, target_id: str) -> bool:
    expected = f"SUPERSEDED by {target_id} — Do not implement from this record."
    lines = [ln.strip() for ln in text_before_status.splitlines()]
    for i, line in enumerate(lines):
        if line.startswith("> [!WARNING]") and expected in line:
            return True
        if line == "> [!WARNING]" and i + 1 < len(lines):
            if lines[i + 1].startswith(">") and expected in lines[i + 1]:
                return True
    return False


def _validate_adrs(root: Path, errors: list[str]) -> dict[str, dict[str, Any]]:
    adr_dir = root / ADR_DIR
    if not adr_dir.is_dir():
        errors.append(f"{ADR_DIR}: directory does not exist")
        return {}

    if not (root / ADR_README).is_file():
        errors.append(f"{ADR_README}: missing ADR index")
    if not (root / ADR_TEMPLATE).is_file():
        errors.append(f"{ADR_TEMPLATE}: missing ADR template")

    adrs: dict[str, dict[str, Any]] = {}
    seen_nums: list[int] = []

    for entry in sorted(adr_dir.iterdir(), key=lambda p: p.name):
        if entry.name in ("README.md", "TEMPLATE.md"):
            continue
        rel = entry.relative_to(root).as_posix()
        if not entry.is_file():
            errors.append(f"{rel}: unexpected non-file entry inside {ADR_DIR}/")
            continue
        m = ADR_FILENAME_RE.match(entry.name)
        if not m:
            errors.append(f"{rel}: ADR filename must match NNNN-slug.md")
            continue

        num = int(m.group("num"))
        expected_id = f"ADR-{m.group('num')}"
        seen_nums.append(num)

        text = entry.read_text(encoding="utf-8")
        fm, body, fm_errors = parse_frontmatter(text, rel)
        errors.extend(fm_errors)
        if fm is None:
            continue

        keys = set(fm.keys())
        req_keys = set(REQUIRED_FRONTMATTER_KEYS)
        missing = sorted(req_keys - keys)
        unknown = sorted(keys - req_keys)
        if missing:
            errors.append(f"{rel}: missing frontmatter keys: {', '.join(missing)}")
        if unknown:
            errors.append(f"{rel}: unknown frontmatter keys: {', '.join(unknown)}")

        adr_id = fm.get("id")
        if adr_id != expected_id:
            errors.append(f"{rel}: frontmatter id '{adr_id}' does not match filename '{expected_id}'")

        title = fm.get("title")
        if not isinstance(title, str) or not title.strip():
            errors.append(f"{rel}: frontmatter title must be a non-empty string")

        status = fm.get("status")
        if status not in VALID_STATUSES:
            errors.append(f"{rel}: invalid status '{status}' (expected one of {sorted(VALID_STATUSES)})")

        raw_date = fm.get("date")
        if not isinstance(raw_date, str):
            errors.append(f"{rel}: frontmatter date must be an ISO YYYY-MM-DD string")
        else:
            try:
                dt.date.fromisoformat(raw_date)
            except ValueError:
                errors.append(f"{rel}: invalid ISO date '{raw_date}'")

        supersedes = fm.get("supersedes")
        if not isinstance(supersedes, list) or not all(isinstance(x, str) and ADR_ID_RE.match(x) for x in supersedes):
            errors.append(f"{rel}: supersedes must be a list of ADR-NNNN IDs")
            supersedes = []

        superseded_by = fm.get("superseded_by")
        if superseded_by is not None and (not isinstance(superseded_by, str) or not ADR_ID_RE.match(superseded_by)):
            errors.append(f"{rel}: superseded_by must be null or an ADR-NNNN ID")
            superseded_by = None

        affects = fm.get("affects")
        if not isinstance(affects, list) or not affects:
            errors.append(f"{rel}: affects must be a non-empty list of repo-relative paths")
            affects = []
        else:
            seen_affects: set[str] = set()
            for p in affects:
                if not isinstance(p, str) or not _is_normalized_rel_path(p):
                    errors.append(f"{rel}: invalid affects path '{p}' (must be normalized repo-relative)")
                    continue
                if p in seen_affects:
                    errors.append(f"{rel}: duplicate affects path '{p}'")
                    continue
                seen_affects.add(p)
                if not (root / p).exists():
                    errors.append(f"{rel}: affects path does not exist: '{p}'")

        # Check Cognitect body heading order outside code fences
        non_fenced = _iter_non_fenced_lines(body)
        h1_idx = None
        h2_positions: dict[str, int] = {}
        for pos, (_, line) in enumerate(non_fenced):
            if h1_idx is None and line.startswith(f"# {expected_id}:"):
                h1_idx = pos
            hm = ANY_H2_RE.match(line)
            if hm and hm.group(1) in ("Status", "Context", "Decision", "Consequences"):
                h2_positions.setdefault(hm.group(1), pos)

        if h1_idx is None:
            errors.append(f"{rel}: missing '# {expected_id}: ...' title heading")
        required_h2 = ("Status", "Context", "Decision", "Consequences")
        missing_h2 = [h for h in required_h2 if h not in h2_positions]
        if missing_h2:
            errors.append(f"{rel}: missing required Cognitect section(s): {', '.join(missing_h2)}")
        else:
            ordered = [h2_positions[h] for h in required_h2]
            if ordered != sorted(ordered):
                errors.append(f"{rel}: Cognitect sections must appear in order: Status, Context, Decision, Consequences")

        status_pos = h2_positions.get("Status", len(non_fenced))
        before_status = "\n".join(line for _, line in non_fenced[:status_pos])

        if status == "superseded":
            if not superseded_by:
                errors.append(f"{rel}: status 'superseded' requires superseded_by: ADR-XXXX")
            elif not _has_superseded_banner(before_status, superseded_by):
                errors.append(
                    f"{rel}: superseded ADR must carry top-of-body banner "
                    f"'[!WARNING] SUPERSEDED by {superseded_by} — Do not implement from this record.' before '## Status'"
                )
        else:
            if superseded_by is not None:
                errors.append(f"{rel}: non-superseded ADR (status '{status}') must have superseded_by: null")
            if any(re.match(r"^\s*>.*SUPERSEDED by ADR-\w+", line) for _, line in non_fenced):
                errors.append(f"{rel}: non-superseded ADR (status '{status}') must not carry a SUPERSEDED warning banner")

        adrs[expected_id] = {
            "id": expected_id,
            "file": entry.name,
            "path": rel,
            "status": status,
            "supersedes": supersedes,
            "superseded_by": superseded_by,
            "affects": affects,
            "text": text,
        }

    if not seen_nums:
        errors.append(f"{ADR_DIR}: no ADR files found")
    else:
        expected_seq = list(range(1, len(seen_nums) + 1))
        if sorted(seen_nums) != expected_seq:
            errors.append(f"{ADR_DIR}: ADR numbers must be contiguous starting at 0001; found {sorted(seen_nums)}")

    # Bidirectional supersession & cycle checks
    for adr_id, adr in adrs.items():
        if adr_id in adr["supersedes"]:
            errors.append(f"{adr['path']}: ADR cannot supersede itself")
        if adr["superseded_by"] == adr_id:
            errors.append(f"{adr['path']}: ADR cannot be superseded_by itself")

        for old_id in adr["supersedes"]:
            if old_id not in adrs:
                errors.append(f"{adr['path']}: supersedes unknown ADR '{old_id}'")
                continue
            old = adrs[old_id]
            if old["status"] != "superseded" or old["superseded_by"] != adr_id:
                errors.append(
                    f"{adr['path']}: supersedes '{old_id}', so '{old_id}' must have "
                    f"status: superseded and superseded_by: {adr_id}"
                )

        if adr["superseded_by"] is not None:
            repl_id = adr["superseded_by"]
            if repl_id not in adrs:
                errors.append(f"{adr['path']}: superseded_by unknown ADR '{repl_id}'")
            elif adr_id not in adrs[repl_id]["supersedes"]:
                errors.append(
                    f"{adr['path']}: superseded_by '{repl_id}', so '{repl_id}' must list "
                    f"'{adr_id}' in supersedes"
                )

    # Detect cycles in supersedes graph
    visiting: set[str] = set()
    visited: set[str] = set()

    def dfs(node: str) -> None:
        if node in visiting:
            errors.append(f"{ADR_DIR}: supersession cycle detected involving {node}")
            return
        if node in visited:
            return
        visiting.add(node)
        for nxt in adrs[node]["supersedes"]:
            if nxt in adrs:
                dfs(nxt)
        visiting.remove(node)
        visited.add(node)

    for adr_id in adrs:
        dfs(adr_id)

    return adrs


def _validate_adr_readme(root: Path, adrs: dict[str, dict[str, Any]], errors: list[str]) -> None:
    readme_path = root / ADR_README
    if not readme_path.is_file():
        return
    text = readme_path.read_text(encoding="utf-8")
    sections: dict[str, list[str]] = {}
    current: str | None = None
    for _, line in _iter_non_fenced_lines(text):
        hm = ANY_H2_RE.match(line)
        if hm:
            current = hm.group(1)
            sections.setdefault(current, [])
        elif current is not None:
            sections[current].append(line)

    if "Active ADRs" not in sections:
        errors.append(f"{ADR_README}: missing '## Active ADRs' section")
        return
    if "Superseded / Deprecated ADRs" not in sections:
        errors.append(f"{ADR_README}: missing '## Superseded / Deprecated ADRs' section")
        return

    active_text = "\n".join(sections["Active ADRs"])
    inactive_text = "\n".join(sections["Superseded / Deprecated ADRs"])

    for adr_id, adr in sorted(adrs.items()):
        needle = f"({adr['file']})"
        active_count = active_text.count(needle)
        inactive_count = inactive_text.count(needle)
        if adr["status"] in ACTIVE_STATUSES:
            if active_count != 1:
                errors.append(f"{ADR_README}: active {adr_id} must appear once under '## Active ADRs' (found {active_count})")
            if inactive_count != 0:
                errors.append(f"{ADR_README}: active {adr_id} must not appear under '## Superseded / Deprecated ADRs'")
        elif adr["status"] in INACTIVE_STATUSES:
            if inactive_count != 1:
                errors.append(
                    f"{ADR_README}: {adr['status']} {adr_id} must appear once under "
                    f"'## Superseded / Deprecated ADRs' (found {inactive_count})"
                )
            if active_count != 0:
                errors.append(f"{ADR_README}: {adr['status']} {adr_id} must not appear under '## Active ADRs'")
            if adr["status"] == "superseded" and adr["superseded_by"]:
                if adr["superseded_by"] not in inactive_text:
                    errors.append(
                        f"{ADR_README}: superseded {adr_id} must cite replacement '{adr['superseded_by']}' "
                        f"under '## Superseded / Deprecated ADRs'"
                    )


def _validate_root_readme_and_ael(root: Path, adrs: dict[str, dict[str, Any]], errors: list[str]) -> None:
    root_readme = root / "README.md"
    if not root_readme.is_file():
        errors.append("README.md: missing root README.md")
    else:
        readme_text = root_readme.read_text(encoding="utf-8")
        if ADR_README not in readme_text:
            errors.append(f"README.md: must link to {ADR_README}")

    ael_path = root / AEL_MODEL
    if not ael_path.is_file():
        errors.append(f"{AEL_MODEL}: missing AEL system model")
        return
    ael_text = ael_path.read_text(encoding="utf-8")
    for adr_id, adr in sorted(adrs.items()):
        if adr["status"] in ACTIVE_STATUSES and AEL_MODEL in adr["affects"]:
            if not re.search(rf"\b{re.escape(adr_id)}\b", ael_text):
                errors.append(f"{AEL_MODEL}: must cite active {adr_id} because it is listed in {adr['path']} affects")


def _parse_spec_metadata(lines_before_h2: list[tuple[int, str]]) -> dict[str, str]:
    meta: dict[str, str] = {}
    for _, line in lines_before_h2:
        m = re.match(r"^\|\s*\*\*([^*]+)\*\*\s*\|\s*(.+?)\s*\|$", line.strip())
        if m:
            meta[m.group(1).strip()] = m.group(2).strip()
    return meta


def _validate_living_specs(root: Path, adrs: dict[str, dict[str, Any]], errors: list[str]) -> None:
    seen_spec_ids: set[str] = set()
    for rel in LIVING_SPECS:
        spec_path = root / rel
        if not spec_path.is_file():
            errors.append(f"{rel}: missing living specification")
            continue

        text = spec_path.read_text(encoding="utf-8")
        non_fenced = _iter_non_fenced_lines(text)
        first_h2_pos = next((i for i, (_, ln) in enumerate(non_fenced) if ANY_H2_RE.match(ln)), len(non_fenced))
        meta = _parse_spec_metadata(non_fenced[:first_h2_pos])

        for field in ("Spec ID", "Version", "Status", "Governing ADRs", "Normative References"):
            if not meta.get(field):
                errors.append(f"{rel}: missing or empty OpenID header field '{field}'")

        spec_id = meta.get("Spec ID", "").strip("` ")
        if spec_id:
            if spec_id in seen_spec_ids:
                errors.append(f"{rel}: duplicate Spec ID '{spec_id}'")
            seen_spec_ids.add(spec_id)

        governing_ids = sorted(set(re.findall(r"ADR-\d{4}", meta.get("Governing ADRs", ""))))
        for gid in governing_ids:
            if gid not in adrs:
                errors.append(f"{rel}: Governing ADRs references unknown '{gid}'")
            elif adrs[gid]["status"] not in ACTIVE_STATUSES:
                errors.append(
                    f"{rel}: Governing ADRs cannot cite {adrs[gid]['status']} '{gid}'"
                )

        # Bidirectional symmetry: adr.id in spec.governing_adrs <=> (active and rel in adr.affects)
        for adr_id, adr in sorted(adrs.items()):
            should_govern = adr["status"] in ACTIVE_STATUSES and rel in adr["affects"]
            does_govern = adr_id in governing_ids
            if should_govern and not does_govern:
                errors.append(f"{rel}: missing active {adr_id} in Governing ADRs (listed in {adr['path']} affects)")
            if does_govern and not should_govern and adr_id in adrs and adrs[adr_id]["status"] in ACTIVE_STATUSES:
                errors.append(f"{rel}: cites {adr_id} in Governing ADRs, but {adr['path']} affects does not list {rel}")

        # Check Requirements Notation before ## 1.
        req_pos = None
        req_text_lines: list[str] = []
        first_num_pos = None
        numbered_h2s: list[tuple[int, str]] = []
        for i, (_, ln) in enumerate(non_fenced):
            hm = ANY_H2_RE.match(ln)
            if hm and hm.group(1) == "Requirements Notation":
                req_pos = i
                continue
            nm = NUMBERED_H2_RE.match(ln)
            if nm:
                if first_num_pos is None:
                    first_num_pos = i
                numbered_h2s.append((int(nm.group(1)), nm.group(2)))
            elif req_pos is not None and first_num_pos is None:
                req_text_lines.append(ln)

        if req_pos is None or (first_num_pos is not None and req_pos > first_num_pos):
            errors.append(f"{rel}: missing '## Requirements Notation' section before '## 1.'")
        elif "RFC 2119" not in "\n".join(req_text_lines):
            errors.append(f"{rel}: '## Requirements Notation' must cite RFC 2119")

        if not numbered_h2s:
            errors.append(f"{rel}: missing numbered '## 1.' .. '## N.' sections")
        else:
            nums = [n for n, _ in numbered_h2s]
            expected = list(range(1, len(nums) + 1))
            if nums != expected:
                errors.append(f"{rel}: numbered H2 sections must be contiguous 1..{len(nums)}; found {nums}")

            titles = [t for _, t in numbered_h2s]
            if not any("Security Considerations" in t for t in titles):
                errors.append(f"{rel}: missing numbered H2 section containing 'Security Considerations'")
            if not any(("Conformance" in t or "Verification" in t) for t in titles):
                errors.append(f"{rel}: missing numbered H2 section containing 'Conformance' or 'Verification'")


def _validate_links(root: Path, errors: list[str]) -> None:
    files_to_check: list[Path] = []
    for rel in ("README.md", "DESIGN.md", *LIVING_SPECS):
        p = root / rel
        if p.is_file():
            files_to_check.append(p)
    adr_dir = root / ADR_DIR
    if adr_dir.is_dir():
        files_to_check.extend(sorted(adr_dir.glob("*.md")))

    anchor_cache: dict[Path, set[str]] = {}

    def get_anchors(path: Path) -> set[str]:
        if path not in anchor_cache:
            anchor_cache[path] = collect_anchors(path.read_text(encoding="utf-8"))
        return anchor_cache[path]

    for src in files_to_check:
        rel_src = src.relative_to(root).as_posix()
        text = src.read_text(encoding="utf-8")
        for line_no, line in _iter_non_fenced_lines(text):
            for m in LINK_RE.finditer(line):
                raw_target = m.group(1).strip()
                if not raw_target or raw_target.startswith(("http://", "https://", "mailto:", "tel:")):
                    continue
                if raw_target.startswith("<") and raw_target.endswith(">"):
                    raw_target = raw_target[1:-1]
                target = raw_target.split()[0]
                if "#" in target:
                    path_part, frag = target.split("#", 1)
                else:
                    path_part, frag = target, ""

                if path_part == "":
                    dest = src
                else:
                    dest = (src.parent / path_part).resolve()
                    try:
                        dest.relative_to(root.resolve())
                    except ValueError:
                        errors.append(f"{rel_src}:{line_no}: link escapes repository root: '{target}'")
                        continue
                    if not dest.exists():
                        errors.append(f"{rel_src}:{line_no}: broken relative link: '{target}'")
                        continue

                if frag and dest.is_file() and dest.suffix == ".md":
                    anchors = get_anchors(dest)
                    if frag not in anchors:
                        errors.append(f"{rel_src}:{line_no}: broken anchor '#{frag}' in link '{target}'")


def validate_repo(root: Path) -> list[str]:
    """Validate all ADRs, living specifications, `.ael/system.k` citations, and links."""
    errors: list[str] = []
    adrs = _validate_adrs(root, errors)
    _validate_adr_readme(root, adrs, errors)
    _validate_root_readme_and_ael(root, adrs, errors)
    _validate_living_specs(root, adrs, errors)
    _validate_links(root, errors)
    return errors


def main() -> int:
    root = Path(__file__).resolve().parent.parent
    errors = validate_repo(root)
    if errors:
        for err in errors:
            print(f"check_docs: {err}", file=sys.stderr)
        print(f"docs check failed ({len(errors)} error(s))", file=sys.stderr)
        return 1
    adr_count = len([p for p in (root / ADR_DIR).glob("*.md") if p.name not in ("README.md", "TEMPLATE.md")])
    print(f"docs check ok ({adr_count} ADRs, {len(LIVING_SPECS)} living specs)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
