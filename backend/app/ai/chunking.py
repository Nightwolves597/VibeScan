"""Work units for the AI run: eligibility, workspace reads, triage batches, review windows."""

from __future__ import annotations

import json
import math
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from app.ai.budget import for_model
from app.ai.prompts import CodeBlock
from app.db.models import Finding

TRIAGE_RADIUS = 15
STORED_RADIUS = 10
TRIAGE_CAP = 60
TRIAGE_CAP_HIGH = 40
TRIAGE_BATCH = {"qwen2.5-coder:7b": 4, "qwen2.5-coder:1.5b": 5}
REVIEW_WINDOW = 120
REVIEW_OVERLAP = 20
REVIEW_MARGIN = 5
TOKEN_LIMIT = {"qwen2.5-coder:7b": 1300, "qwen2.5-coder:1.5b": 2600}
REFS_PER_CALL = {"qwen2.5-coder:7b": 2, "qwen2.5-coder:1.5b": 3}
MARKER_WINDOWS_MAX = 4
REVIEW_CALLS_MAX = 12
MARKER_CATEGORIES = ("api_auth", "rate_limit", "mfa", "session")
CHARS_PER_TOKEN = 3.2
TOKEN_FUDGE = 1.15
MARKER_RADIUS = 60

ROUTE_MARKER = re.compile(
    r"@app\.(get|post|route)|router\.(get|post)|app\.(get|post|use)\(|urlpatterns"
)
AUTH_WORDS = re.compile(
    r"login|auth|session|cookie|jwt|token|otp|mfa|2fa|limit|throttle|password|reset",
    re.IGNORECASE,
)

_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_CONFIDENCE_RANK = {"high": 0, "medium": 1, "low": 2}


def estimate_tokens(text: str, chars_per_token: float = CHARS_PER_TOKEN) -> int:
    return math.ceil(len(text) / chars_per_token * TOKEN_FUDGE)


def eligible(rows: Sequence[Finding]) -> list[Finding]:
    keep = [
        f
        for f in rows
        if f.source_tool != "ai"
        and f.status in ("open", "confirmed")
        and f.severity in _SEVERITY_RANK
        and f.category != "meta"
        and f.file is not None
        and f.line_start is not None
    ]
    keep.sort(
        key=lambda f: (
            _SEVERITY_RANK[f.severity],
            _CONFIDENCE_RANK.get(f.confidence, 3),
            f.file or "",
            f.line_start or 0,
        )
    )
    return keep[:TRIAGE_CAP]


_LINE_BREAK = re.compile(r"\r\n|\r|\n")


def read_source(src: Path | None, rel_path: str) -> list[str] | None:
    if src is None:
        return None
    try:
        root = src.resolve()
        target = (src / rel_path).resolve()
        if root != target and root not in target.parents:
            return None
        if not target.is_file():
            return None
        text = target.read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        return None
    # Split on \r\n, \r and \n only: str.splitlines() also breaks on form feed,
    # VT, FS/GS/RS, U+0085, U+2028 and U+2029, which the scanners (and the stored
    # context) do not count, so every later line number would be off.
    lines = _LINE_BREAK.split(text)
    if lines and lines[-1] == "":
        lines.pop()
    return lines


@dataclass(frozen=True)
class TriageBatch:
    file: str
    finding_ids: tuple[int, ...]
    windows: Mapping[int, tuple[int, int]]
    refs: Mapping[int, int]
    blocks: tuple[CodeBlock, ...]
    priority: int


def _stored_lines(finding: Finding) -> list[str] | None:
    try:
        data = json.loads(finding.context_json or "[]")
    except (TypeError, ValueError):
        return None
    if not isinstance(data, list) or not data:
        return None
    return [str(x) for x in data]


def _window_for(
    finding: Finding, source: list[str] | None
) -> tuple[tuple[int, int], dict[int, str]] | None:
    ls = finding.line_start or 1
    le = max(ls, finding.line_end or ls)
    if source is not None:
        n = len(source)
        if ls > n:
            return None
        first, last = max(1, ls - TRIAGE_RADIUS), min(n, le + TRIAGE_RADIUS)
        return (first, last), {i: source[i - 1] for i in range(first, last + 1)}
    stored = _stored_lines(finding)
    if stored is None:
        return None
    first = max(1, ls - STORED_RADIUS)
    last = first + len(stored) - 1
    return (first, last), {first + i: text for i, text in enumerate(stored)}


def _merge_blocks(parts: Sequence[tuple[tuple[int, int], dict[int, str]]]) -> tuple[CodeBlock, ...]:
    merged: list[list] = []  # [first, last, {line: text}]
    for (first, last), text in sorted(parts, key=lambda p: p[0]):
        if merged and first <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], last)
            merged[-1][2].update(text)
        else:
            merged.append([first, last, dict(text)])
    return tuple(
        CodeBlock(first_line=first, lines=tuple(text[i] for i in range(first, last + 1)))
        for first, last, text in merged
    )


def triage_batches(
    findings: Sequence[Finding],
    source_for: Callable[[str], list[str] | None],
    *,
    model: str,
) -> list[TriageBatch]:
    size = for_model(TRIAGE_BATCH, model)
    per_file: dict[str, list[tuple[Finding, tuple[int, int], dict[int, str]]]] = {}
    sources: dict[str, list[str] | None] = {}
    for f in findings:
        if f.file is None or f.line_start is None:
            continue
        if f.file not in sources:
            sources[f.file] = source_for(f.file)
        found = _window_for(f, sources[f.file])
        if found is None:
            continue
        per_file.setdefault(f.file, []).append((f, found[0], found[1]))
    out: list[TriageBatch] = []
    for file, items in per_file.items():
        for start in range(0, len(items), size):
            chunk = items[start : start + size]
            refs = {i + 1: f.id for i, (f, _w, _t) in enumerate(chunk)}
            windows = {i + 1: w for i, (_f, w, _t) in enumerate(chunk)}
            priority = 1 if all(f.severity in ("critical", "high") for f, _w, _t in chunk) else 3
            out.append(
                TriageBatch(
                    file=file,
                    finding_ids=tuple(f.id for f, _w, _t in chunk),
                    windows=windows,
                    refs=refs,
                    blocks=_merge_blocks([(w, t) for _f, w, t in chunk]),
                    priority=priority,
                )
            )
    return out


@dataclass(frozen=True)
class ReviewUnit:
    file: str
    first_line: int
    last_line: int
    finding_ids: tuple[int, ...]
    extras: bool
    marker: bool = False


def cover_windows(
    ranges: Sequence[tuple[int, int]],
    n_lines: int,
    *,
    size: int = REVIEW_WINDOW,
    overlap: int = REVIEW_OVERLAP,
    margin: int = REVIEW_MARGIN,
) -> list[tuple[int, int]]:
    todo = sorted(ranges)
    windows: list[tuple[int, int]] = []
    i = 0
    while i < len(todo):
        a, _b = todo[i]
        start = max(1, a - margin)
        if windows:
            start = max(windows[-1][1] - overlap + 1, a - margin)
            if start > a:  # a range wider than the overlap: keep its first line in view
                start = max(1, a - margin)
        end = min(n_lines, start + size - 1)
        windows.append((start, end))
        i += 1
        while i < len(todo):
            a, b = todo[i]
            if a >= start and (b <= end - margin or end == n_lines):
                i += 1
            else:
                break
    return windows


def split_for_tokens(
    window: tuple[int, int],
    lines: Sequence[str],
    limit: int,
    chars_per_token: float = CHARS_PER_TOKEN,
) -> list[tuple[int, int]]:
    a, b = window
    text = "\n".join(lines[a - 1 : b])
    if a >= b or estimate_tokens(text, chars_per_token) <= limit:
        return [window]
    mid = (a + b) // 2
    return split_for_tokens((a, mid), lines, limit, chars_per_token) + split_for_tokens(
        (mid + 1, b), lines, limit, chars_per_token
    )


def review_units(
    by_file: Mapping[str, Sequence[Finding]],
    source_for: Callable[[str], list[str] | None],
    *,
    model: str,
    chars_per_token: float = CHARS_PER_TOKEN,
) -> list[ReviewUnit]:
    per_call = for_model(REFS_PER_CALL, model)
    limit = for_model(TOKEN_LIMIT, model)
    units: list[ReviewUnit] = []
    for file, rows in by_file.items():
        lines = source_for(file)
        if not lines:
            continue
        n = len(lines)
        usable = [f for f in rows if f.line_start is not None and 1 <= f.line_start <= n]
        if not usable:
            continue
        ranges = [
            (f.line_start, min(n, max(f.line_start, f.line_end or f.line_start))) for f in usable
        ]
        assigned: set[int] = set()
        for window in cover_windows(
            ranges,
            n,
            size=REVIEW_WINDOW,
            overlap=REVIEW_OVERLAP,
            margin=REVIEW_MARGIN,
        ):
            for part in split_for_tokens(window, lines, limit, chars_per_token):
                refs = sorted(
                    (
                        f
                        for f in usable
                        if f.id not in assigned and part[0] <= f.line_start <= part[1]
                    ),
                    key=lambda f: (_SEVERITY_RANK.get(f.severity, 4), f.line_start, f.id),
                )
                assigned.update(f.id for f in refs)
                for k in range(0, len(refs), per_call):
                    group = refs[k : k + per_call]
                    units.append(
                        ReviewUnit(
                            file=file,
                            first_line=part[0],
                            last_line=part[1],
                            finding_ids=tuple(f.id for f in group),
                            extras=k == 0,
                        )
                    )
    return units


def marker_units(
    sources: Mapping[str, list[str]], *, categories: Sequence[str] | None
) -> list[ReviewUnit]:
    if categories is not None and not set(categories) & set(MARKER_CATEGORIES):
        return []
    scored: list[tuple[int, str, int]] = []
    for path, lines in sources.items():
        n = len(lines)
        hits = [len(AUTH_WORDS.findall(text)) for text in lines]
        for idx, text in enumerate(lines):
            if not ROUTE_MARKER.search(text):
                continue
            lo, hi = max(0, idx - MARKER_RADIUS), min(n, idx + MARKER_RADIUS + 1)
            scored.append((sum(hits[lo:hi]), path, idx + 1))
    scored.sort(key=lambda s: (-s[0], s[1], s[2]))
    units: list[ReviewUnit] = []
    chosen: dict[str, list[tuple[int, int]]] = {}
    for _density, path, line in scored:
        if len(units) >= MARKER_WINDOWS_MAX:
            break
        n = len(sources[path])
        first = max(1, line - MARKER_RADIUS)
        last = min(n, first + REVIEW_WINDOW - 1)
        taken = chosen.setdefault(path, [])
        if any(first <= b and a <= last for a, b in taken):
            continue
        taken.append((first, last))
        units.append(
            ReviewUnit(
                file=path,
                first_line=first,
                last_line=last,
                finding_ids=(),
                extras=True,
                marker=True,
            )
        )
    return units
