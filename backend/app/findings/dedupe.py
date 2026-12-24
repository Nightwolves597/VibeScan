"""Exact duplicate removal and cross-tool merging of finding drafts."""

from collections import defaultdict
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from app.findings.schema import FindingDraft
from app.findings.scoring import SEVERITY_ORDER

TOOL_ORDER = ("bandit", "semgrep", "analyzer", "ai")
ANALYZER_TOOL = "analyzer"
CONFIDENCE_ORDER = ("low", "medium", "high")
MERGE_CHECK_EVERY = 20_000  # pairwise comparisons between cancel checks (about 10 ms)


@dataclass(frozen=True)
class ExistingRow:
    """A stored finding, loaded by ``store.persist_drafts`` so new drafts can merge into it."""

    id: int
    source_tool: str
    rule_id: str
    file: str | None
    category: str
    line_start: int | None
    line_end: int | None
    severity: str
    severity_static: str | None
    confidence: str
    cwe: str | None
    title: str
    evidence: dict
    fingerprint: str


@dataclass(frozen=True)
class MergeGroup:
    primary: FindingDraft | ExistingRow
    members: list[FindingDraft]


@dataclass(frozen=True)
class MergePlan:
    groups: list[MergeGroup]


@dataclass(frozen=True)
class Combined:
    severity: str
    severity_static: str
    confidence: str
    cwe: str | None
    evidence: dict


def dedupe_exact(drafts: list[FindingDraft]) -> list[FindingDraft]:
    """Drop drafts repeating (tool, rule, file, line_start, line_end); the first one wins."""
    seen: set[tuple] = set()
    out: list[FindingDraft] = []
    for d in drafts:
        key = (d.source_tool, d.rule_id, d.file, d.line_start, d.line_end)
        if key in seen:
            continue
        seen.add(key)
        out.append(d)
    return out


def _span(x: FindingDraft | ExistingRow) -> tuple[int, int] | None:
    if x.line_start is None:
        return None
    return x.line_start, x.line_end if x.line_end is not None else x.line_start


def same_issue(a: FindingDraft | ExistingRow, b: FindingDraft | ExistingRow) -> bool:
    """Spec 6.4: same file and category, then overlap (two tools) or same start (one tool).

    M3 §8.1: when the tools differ and either is the analyzer, the spans must start on the same
    line (an analyzer route span would otherwise swallow every scanner hit inside the handler).
    """
    if a.file is None or a.file != b.file:
        return False
    if a.category != b.category or a.category == "meta":
        return False
    span_a, span_b = _span(a), _span(b)
    if span_a is None or span_b is None:
        return False
    if a.source_tool != b.source_tool:
        if ANALYZER_TOOL in (a.source_tool, b.source_tool):
            return span_a[0] == span_b[0]
        return span_a[0] <= span_b[1] and span_b[0] <= span_a[1]
    return a.rule_id != b.rule_id and span_a[0] == span_b[0]


def _tool_index(tool: str) -> int:
    return TOOL_ORDER.index(tool) if tool in TOOL_ORDER else len(TOOL_ORDER)


def _draft_key(d: FindingDraft) -> tuple:
    return (_tool_index(d.source_tool), d.rule_id, d.line_start or 0, d.line_end or 0)


def _existing_key(r: ExistingRow) -> tuple:
    return (_tool_index(r.source_tool), r.rule_id, r.line_start or 0, r.id)


def merge_drafts(
    existing: Sequence[ExistingRow],
    incoming: Sequence[FindingDraft],
    *,
    check: Callable[[], None] | None = None,
) -> MergePlan:
    """Group stored rows and new drafts into issues (transitive), with stable primaries.

    Only nodes of one (file, category) can match (`same_issue`), so pairs are compared within
    those buckets. `check` (the cancel check) runs every MERGE_CHECK_EVERY comparisons.
    """
    nodes: list[FindingDraft | ExistingRow] = [*existing, *incoming]
    parent = list(range(len(nodes)))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    buckets: dict[tuple[str, str], list[int]] = defaultdict(list)
    for i, node in enumerate(nodes):
        if node.file is not None and node.category != "meta":
            buckets[(node.file, str(node.category))].append(i)
    compared = 0
    for idxs in buckets.values():
        for a, i in enumerate(idxs):
            if check is not None and compared >= MERGE_CHECK_EVERY:
                check()
                compared = 0
            compared += len(idxs) - a - 1
            for j in idxs[a + 1 :]:
                if same_issue(nodes[i], nodes[j]):
                    parent[find(j)] = find(i)

    clusters: dict[int, list[int]] = {}
    for i in range(len(nodes)):
        clusters.setdefault(find(i), []).append(i)

    n_existing = len(existing)
    with_existing: list[MergeGroup] = []
    new_only: list[tuple[int, MergeGroup]] = []
    for idxs in clusters.values():
        old = [existing[i] for i in idxs if i < n_existing]
        new = [incoming[i - n_existing] for i in idxs if i >= n_existing]
        if old:
            if new:
                with_existing.append(MergeGroup(min(old, key=_existing_key), new))
            continue
        primary = min(new, key=_draft_key)
        members = [x for x in new if x is not primary]
        new_only.append((min(idxs), MergeGroup(primary, members)))
    with_existing.sort(key=lambda g: g.primary.id)  # type: ignore[union-attr]
    new_only.sort(key=lambda t: t[0])
    return MergePlan(groups=[*with_existing, *(g for _, g in new_only)])


def _max_by(values: Sequence[str], order: Sequence[str], *, high_first: bool) -> str:
    def rank(v: str) -> int:
        return order.index(v) if v in order else (len(order) if high_first else -1)

    return min(values, key=rank) if high_first else max(values, key=rank)


def _route_ids(nodes: Sequence[FindingDraft | ExistingRow]) -> list[str] | None:
    """Sorted union of every node's `evidence.route_ids`, or None when none of them has any."""
    found = False
    ids: set[str] = set()
    for node in nodes:
        value = node.evidence.get("route_ids")
        if isinstance(value, list):
            found = True
            ids.update(v for v in value if isinstance(v, str))
    return sorted(ids) if found else None


def combine(
    primary: FindingDraft | ExistingRow,
    members: Sequence[FindingDraft],
    member_fps: Sequence[str],
) -> Combined:
    """Fold members into the primary: max severity/confidence, tool list, merged aliases.

    `route_ids` (analyzer evidence) becomes the sorted union over primary and members.
    """
    everyone = [primary, *members]
    severity = _max_by([x.severity for x in everyone], SEVERITY_ORDER, high_first=True)
    severity_static = _max_by(
        [x.severity_static or x.severity for x in everyone], SEVERITY_ORDER, high_first=True
    )
    confidence = _max_by([x.confidence for x in everyone], CONFIDENCE_ORDER, high_first=False)

    prior_tools = set(primary.evidence.get("tools") or [])
    prior_tools.add(primary.source_tool)
    tools = {*prior_tools, *(m.source_tool for m in members)}
    # A tool that only repeats what the stored row already counted adds no corroboration.
    if len(tools) >= 2 and len(tools) > len(prior_tools) and confidence != CONFIDENCE_ORDER[-1]:
        confidence = CONFIDENCE_ORDER[CONFIDENCE_ORDER.index(confidence) + 1]

    cwe = primary.cwe or next((m.cwe for m in members if m.cwe), None)
    merged = [
        *primary.evidence.get("merged", []),
        *(
            {
                "tool": m.source_tool,
                "rule_id": m.rule_id,
                "fingerprint": fp,
                "severity": m.severity,
                "title": m.title,
            }
            for m, fp in zip(members, member_fps, strict=True)
        ),
    ]
    evidence = {**primary.evidence, "tools": sorted(tools), "merged": merged}
    route_ids = _route_ids(everyone)
    if route_ids is not None:
        evidence["route_ids"] = route_ids
    return Combined(severity, severity_static, confidence, cwe, evidence)
