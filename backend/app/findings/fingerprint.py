"""Line-insensitive v2 finding fingerprints (spec 7.2).

A fingerprint is computed from the tool, the rule, the file and the whitespace-normalised matched
lines, so moving code up or down keeps it. It only needs the columns a stored finding row has, so
rows written by M1 (v1, 40 hex) can be recomputed without the workspace.
"""

import hashlib
import json
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass

from app.findings.schema import FindingDraft

FP_PREFIX = "2:"
NORM_MAX_CHARS = 2000
RADIUS = 10

_V1_RE = re.compile(r"[0-9a-f]{40}")
_SEP = "\x1f"


@dataclass(frozen=True)
class FpItem:
    source_tool: str
    rule_id: str
    file: str | None
    line_start: int | None
    line_end: int | None
    context: tuple[str, ...]
    snippet: str
    kind: str | None = None  # evidence.kind, analyzer meta rows only
    path: str | None = None  # evidence.path, analyzer meta rows only


def _meta(source_tool: str, evidence: object) -> tuple[str | None, str | None]:
    if source_tool != "analyzer" or not isinstance(evidence, dict):
        return None, None
    kind, path = evidence.get("kind"), evidence.get("path")
    return (kind if isinstance(kind, str) else None, path if isinstance(path, str) else None)


def item_from_draft(d: FindingDraft) -> FpItem:
    kind, path = _meta(d.source_tool, d.evidence)
    return FpItem(
        d.source_tool,
        d.rule_id,
        d.file,
        d.line_start,
        d.line_end,
        tuple(d.context),
        d.snippet,
        kind,
        path,
    )


def _loads(raw: object, want: type, default):
    try:
        value = json.loads(raw) if isinstance(raw, str | bytes) else None
    except ValueError:
        return default
    return value if isinstance(value, want) else default


def item_from_row(row) -> FpItem:
    """Build an item from a Finding ORM row (or any object with its columns)."""
    context = _loads(row.context_json, list, [])
    evidence = _loads(row.evidence_json, dict, {})
    kind, path = _meta(row.source_tool, evidence)
    return FpItem(
        row.source_tool,
        row.rule_id,
        row.file,
        row.line_start,
        row.line_end,
        tuple(str(line) for line in context),
        row.snippet or "",
        kind,
        path,
    )


def norm_lines(lines: Iterable[str]) -> str:
    cleaned = (" ".join(line.split()) for line in lines)
    return "\n".join(line for line in cleaned if line)[:NORM_MAX_CHARS]


def _window(item: FpItem) -> tuple[int, int] | None:
    """Context indexes (start, end exclusive) of the matched range, or None without context."""
    if not item.context or item.line_start is None:
        return None
    first = max(1, item.line_start - RADIUS)
    last = item.line_end if item.line_end is not None else item.line_start
    start = item.line_start - first
    end = max(start, last - first) + 1
    return start, min(end, len(item.context))


def matched_lines(item: FpItem) -> list[str]:
    window = _window(item)
    if window is None:
        return item.snippet.splitlines()
    start, end = window
    return list(item.context[start:end])


def _rule_key(item: FpItem) -> str:
    if item.source_tool == "analyzer":
        return f"{item.rule_id}|{item.kind or ''}|{item.path or ''}"
    return item.rule_id


def _base(item: FpItem) -> str:
    key = _SEP.join(
        ("v2", item.source_tool, _rule_key(item), item.file or "", norm_lines(matched_lines(item)))
    )
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]


def _neighbours(item: FpItem) -> str:
    """Hash of the nearest non-blank context lines just outside the matched range."""
    window = _window(item)
    prev = nxt = ""
    if window is not None:
        start, end = window
        for line in reversed(item.context[:start]):
            if line.strip():
                prev = line
                break
        for line in item.context[end:]:
            if line.strip():
                nxt = line
                break
    return hashlib.sha256(
        (norm_lines([prev]) + _SEP + norm_lines([nxt])).encode("utf-8")
    ).hexdigest()


def assign_fingerprints(items: Sequence[FpItem]) -> list[str]:
    """One fingerprint per item, in input order, unique across the given items."""
    bases = [_base(item) for item in items]
    groups: dict[str, list[int]] = {}
    for i, base in enumerate(bases):
        groups.setdefault(base, []).append(i)

    out = [FP_PREFIX + base for base in bases]
    for members in groups.values():
        if len(members) < 2:
            continue
        sub: dict[str, list[int]] = {}
        for i in members:
            suffix = "." + _neighbours(items[i])[:8]
            out[i] += suffix
            sub.setdefault(suffix, []).append(i)
        for tied in sub.values():
            if len(tied) < 2:
                continue
            tied.sort(key=lambda i: (items[i].line_start is None, items[i].line_start or 0))
            for k, i in enumerate(tied):
                if k:
                    out[i] += f".{k}"
    return out


def content_key(item: FpItem) -> str | None:
    """Path- and line-insensitive key for rename matching; None without a file or text."""
    if item.file is None:
        return None
    text = norm_lines(matched_lines(item))
    if not text:
        return None
    key = _SEP.join((item.source_tool, _rule_key(item), text))
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:32]


def is_v1(fp: str) -> bool:
    return _V1_RE.fullmatch(fp) is not None


def is_v2(fp: str) -> bool:
    return fp.startswith(FP_PREFIX)


def base_key(fp: str) -> str:
    return fp.split(".", 1)[0]


def row_fingerprints(rows: Sequence) -> dict[int, str]:
    """Row id -> v2 fingerprint: v2 as stored, v1 recomputed together, other strings as stored."""
    result: dict[int, str] = {}
    v1_rows = []
    for row in rows:
        if is_v1(row.fingerprint):
            v1_rows.append(row)
        else:
            result[row.id] = row.fingerprint
    if v1_rows:
        fps = assign_fingerprints([item_from_row(row) for row in v1_rows])
        result.update({row.id: fp for row, fp in zip(v1_rows, fps, strict=True)})
    return result
