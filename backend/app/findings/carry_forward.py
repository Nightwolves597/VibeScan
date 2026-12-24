"""Carry triage across rescans of one project and record which findings are no longer present.

Matching is tiered and pure (`match_previous`, contract R41): exact fingerprint or merge alias,
then the fingerprint base (a lone duplicate appearing or disappearing), then rule + matched text
across a different file (renames). M4 reuses `match_previous` for AI carry-forward.
"""

import json
from collections import defaultdict
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.db.models import CODE_KIND, Finding, Scan
from app.findings.coverage import PARTIAL_REASON_CODES, ScannerOutcome
from app.findings.fingerprint import base_key, content_key, item_from_row, row_fingerprints
from app.findings.statuses import CARRY_STATUSES, OPEN_STATUSES

AI_TOOL = "ai"
ANALYZER_TOOL = "analyzer"
META_CATEGORY = "meta"


@dataclass(frozen=True)
class AnalyzerRecheck:
    """What the new scan's analyzer proved (R50): per-category outcome, detectors, parsed files."""

    status_by_category: Mapping[str, ScannerOutcome]
    detectors_ran: frozenset[str]
    rechecked: frozenset[str]


@dataclass(frozen=True)
class CarryResult:
    previous_scan_id: str | None
    carried: int
    resolved: int
    # Matches per tier (every matched pair, whatever its status); diagnostics, not identity.
    matched_exact: int = field(default=0, compare=False)
    matched_base: int = field(default=0, compare=False)
    matched_content: int = field(default=0, compare=False)


def _evidence(row) -> dict:
    try:
        evidence = json.loads(row.evidence_json) if isinstance(row.evidence_json, str) else None
    except ValueError:
        return {}
    return evidence if isinstance(evidence, dict) else {}


def _aliases(row) -> list[str]:
    """Fingerprints this row absorbed when findings of other tools merged into it."""
    merged = _evidence(row).get("merged")
    if not isinstance(merged, list):
        return []
    return [
        m["fingerprint"]
        for m in merged
        if isinstance(m, dict) and isinstance(m.get("fingerprint"), str)
    ]


def _lone_pairs(old_groups: dict, new_groups: dict) -> list[tuple[int, int]]:
    """(old id, new id) for every key held by exactly one old and one new row."""
    return [
        (olds[0], new_groups[key][0])
        for key, olds in old_groups.items()
        if len(olds) == 1 and len(new_groups.get(key, ())) == 1
    ]


def match_previous_counted(
    previous_rows: Sequence, new_rows: Sequence
) -> tuple[dict[int, int], dict[str, int]]:
    """`{new id: old id}` plus how many pairs each tier matched; each row is used at most once."""
    counts = {"exact": 0, "base": 0, "content": 0}
    matched: dict[int, int] = {}
    if not previous_rows or not new_rows:
        return matched, counts
    old_rows = sorted(previous_rows, key=lambda r: r.id)
    new_sorted = sorted(new_rows, key=lambda r: r.id)
    old_fp = row_fingerprints(old_rows)
    new_fp = row_fingerprints(new_sorted)
    used_old: set[int] = set()

    # Tier 1: a new key set {fp} + merged aliases meets an old key set.
    by_key: dict[str, list] = defaultdict(list)
    for row in new_sorted:
        for key in dict.fromkeys([new_fp[row.id], *_aliases(row)]):
            by_key[key].append(row)
    for old in old_rows:
        for key in dict.fromkeys([old_fp[old.id], *_aliases(old)]):
            hit = next((r for r in by_key.get(key, ()) if r.id not in matched), None)
            if hit is not None:
                matched[hit.id] = old.id
                used_old.add(old.id)
                counts["exact"] += 1
                break

    # Tier 2: among the rest, a base key held by exactly one old and one new row.
    old_left = [r for r in old_rows if r.id not in used_old]
    new_left = [r for r in new_sorted if r.id not in matched]
    old_groups: dict[str, list[int]] = defaultdict(list)
    new_groups: dict[str, list[int]] = defaultdict(list)
    for r in old_left:
        old_groups[base_key(old_fp[r.id])].append(r.id)
    for r in new_left:
        new_groups[base_key(new_fp[r.id])].append(r.id)
    for old_id, new_id in _lone_pairs(old_groups, new_groups):
        matched[new_id] = old_id
        used_old.add(old_id)
        counts["base"] += 1

    # Tier 3: among the rest, the same rule and matched text in exactly one other file.
    old_left = [r for r in old_rows if r.id not in used_old]
    new_left = [r for r in new_sorted if r.id not in matched]
    old_files = {r.id: r.file for r in old_left}
    new_files = {r.id: r.file for r in new_left}
    old_groups, new_groups = defaultdict(list), defaultdict(list)
    for r in old_left:
        if (key := content_key(item_from_row(r))) is not None:
            old_groups[key].append(r.id)
    for r in new_left:
        if (key := content_key(item_from_row(r))) is not None:
            new_groups[key].append(r.id)
    for old_id, new_id in _lone_pairs(old_groups, new_groups):
        if old_files[old_id] != new_files[new_id]:
            matched[new_id] = old_id
            counts["content"] += 1
    return matched, counts


def match_previous(previous_rows: Sequence, new_rows: Sequence) -> dict[int, int]:
    """Pure `{new finding id: old finding id}` over rows of any `source_tool` (contract R41)."""
    return match_previous_counted(previous_rows, new_rows)[0]


def _qualifies(outcome: ScannerOutcome | None) -> bool:
    """`ran`, or `partial` with a reason that still proves the category (R50)."""
    if outcome is None:
        return False
    return outcome.status == "ran" or (
        outcome.status == "partial" and outcome.skip_code in PARTIAL_REASON_CODES
    )


def _analyzer_looked(row, analyzer: AnalyzerRecheck) -> bool:
    """The analyzer's category outcome qualifies and it parsed the row's file."""
    return (
        _qualifies(analyzer.status_by_category.get(row.category))
        and row.file is not None
        and row.file in analyzer.rechecked
    )


def _rechecked(
    row,
    scanners: Mapping[str, Collection[str] | None],
    analyzer: AnalyzerRecheck | None = None,
) -> bool:
    """R44/R50: a tool that reported this row ran in the new scan and looked at the row's file."""
    if row.source_tool == ANALYZER_TOOL:
        if analyzer is None:
            return True
        return row.rule_id in analyzer.detectors_ran and _analyzer_looked(row, analyzer)
    named = {row.source_tool}
    tools = _evidence(row).get("tools")
    if isinstance(tools, list):
        named.update(t for t in tools if isinstance(t, str))
    for tool in named:
        if tool not in scanners:
            continue
        files = scanners[tool]
        if files is None or row.file is None or row.file in files:
            return True
    return analyzer is not None and ANALYZER_TOOL in named and _analyzer_looked(row, analyzer)


def _category_covered(
    category: str, coverage: Mapping[str, str], reasons: Mapping[str, str] | None
) -> bool:
    """R50 (a'): the category ran, or was partial for a reason in PARTIAL_REASON_CODES."""
    if category == META_CATEGORY:
        return False
    state = coverage.get(category)
    if state == "ran":
        return True
    return (
        state == "partial" and reasons is not None and reasons.get(category) in PARTIAL_REASON_CODES
    )


def carry_forward(
    s: Session,
    scan_id: str,
    now: datetime,
    coverage: dict[str, str],
    *,
    scanners: Mapping[str, Collection[str] | None],
    reasons: Mapping[str, str] | None = None,
    analyzer: AnalyzerRecheck | None = None,
) -> CarryResult:
    """Copy triage from the project's previous done scan onto matching findings of `scan_id`.

    Previous open/confirmed findings with no match in this scan get `resolved_at = now`, but only
    in categories the new scan actually ran, or ran `partial` for a reason in
    `PARTIAL_REASON_CODES` when `reasons` (category -> coverage reason) is given (R50 a'); only
    when a tool that reported the finding ran and scanned its file (R44); never `meta` rows and
    never AI suggestions (R33). `scanners` maps each tool whose status was `ran` to the relative
    paths it scanned (None: not known). Analyzer rows need only their category when `analyzer`
    is None; otherwise the analyzer's outcome for the category must qualify, the row's rule must
    be in `detectors_ran` and its file in `rechecked` (R50 b'/c'); an `analyzer` entry in a
    merged row's `evidence.tools` rechecks it the same way, without the rule check. `fixed` is
    never copied. Writes are attribute changes; the caller commits.
    """
    scan = s.get(Scan, scan_id)
    if scan is None or scan.project_id is None or scan.kind != CODE_KIND:
        return CarryResult(None, 0, 0)  # non-code scans carry their own triage (R64, R65)
    previous_id = s.scalars(
        select(Scan.id)
        .where(
            Scan.project_id == scan.project_id,
            Scan.status == "done",
            Scan.kind == CODE_KIND,
            Scan.id != scan_id,
        )
        .order_by(Scan.finished_at.desc().nulls_last(), Scan.created_at.desc(), Scan.id.desc())
        .limit(1)
    ).first()
    if previous_id is None:
        return CarryResult(None, 0, 0)

    new_rows = list(s.scalars(select(Finding).where(Finding.scan_id == scan_id)))
    old_rows = list(s.scalars(select(Finding).where(Finding.scan_id == previous_id)))
    mapping, counts = match_previous_counted(old_rows, new_rows)
    old_by_id = {row.id: row for row in old_rows}

    carried = 0
    for row in new_rows:
        old = old_by_id.get(mapping.get(row.id, -1))
        if old is not None and old.status in CARRY_STATUSES:
            row.status = old.status
            row.status_changed_at = old.status_changed_at
            carried += 1

    matched_old = set(mapping.values())
    resolved = 0
    for old in old_rows:
        if (
            old.status in OPEN_STATUSES
            and old.resolved_at is None
            and old.id not in matched_old
            and old.source_tool != AI_TOOL
            and _category_covered(old.category, coverage, reasons)
            and _rechecked(old, scanners, analyzer)
        ):
            old.resolved_at = now
            resolved += 1
    return CarryResult(
        previous_id,
        carried,
        resolved,
        counts.get("exact", 0),
        counts.get("base", 0),
        counts.get("content", 0),
    )
