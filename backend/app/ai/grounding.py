"""Grounding checks: the model may never invent a line, a file or a snippet."""

from __future__ import annotations

import re
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Literal

from app.ai.schemas import ReviewFinding, ReviewNote, TriageItem

FILE_TOKEN = re.compile(
    r"[\w./\\-]+\.(?:py|js|jsx|ts|tsx|php|rb|go|java|dart|html|yml|yaml|json|env|toml|cfg|ini)\b",
    re.IGNORECASE,
)
LINE_REF = re.compile(r"(?:(?i:\blines?)\s+|\bL\s?|:)(\d{1,6})(?:\s*(?:-|\u2013|to)\s*(\d{1,6}))?")
ECHO_PREFIX = re.compile(r"^\s*\d{1,5}\|\s?", re.MULTILINE)

_MIN_SNIPPET_CHARS = 12
_MAX_EXTRA_SPAN = 30
_SHIFTS = (1, -1, 2, -2, 3, -3)


def _norm_path(value: str, case_insensitive: bool) -> str:
    value = value.replace("\\", "/")
    while value.startswith("./"):
        value = value[2:]
    return value.casefold() if case_insensitive else value


def foreign_file(text: str, path: str, *, case_insensitive: bool = sys.platform == "win32") -> bool:
    full = _norm_path(path, case_insensitive)
    base = full.rsplit("/", 1)[-1]
    for token in FILE_TOKEN.findall(text):
        t = _norm_path(token, case_insensitive)
        if t != full and t != base:
            return True
    return False


def _inside(line: int, windows: Sequence[tuple[int, int]]) -> bool:
    return any(a <= line <= b for a, b in windows)


def lines_outside(text: str, windows: Sequence[tuple[int, int]]) -> bool:
    for match in LINE_REF.finditer(text):
        for group in match.groups():
            if group is not None and not _inside(int(group), windows):
                return True
    return False


def overlaps(a: tuple[int, int], b: tuple[int, int]) -> bool:
    return a[0] <= b[1] and b[0] <= a[1]


def ground_triage(
    item: TriageItem,
    *,
    window: tuple[int, int],
    windows: Sequence[tuple[int, int]],
    path: str,
    case_insensitive: bool = sys.platform == "win32",
) -> bool:
    if not window[0] <= item.evidence_line <= window[1]:
        return False
    for text in (item.reason, item.severity_reason):
        if lines_outside(text, windows):
            return False
        if foreign_file(text, path, case_insensitive=case_insensitive):
            return False
    return True


def ground_note(
    note: ReviewNote,
    *,
    window: tuple[int, int],
    path: str,
    case_insensitive: bool = sys.platform == "win32",
) -> bool:
    for text in (note.explanation, note.fix):
        if lines_outside(text, [window]):
            return False
        if foreign_file(text, path, case_insensitive=case_insensitive):
            return False
    return True


@dataclass(frozen=True)
class GroundedExtra:
    line_start: int
    line_end: int
    snippet: str
    grounding: Literal["grounded", "adjusted"]


def _collapse(text: str) -> str:
    return " ".join(text.split())


def ground_extra(
    extra: ReviewFinding, *, lines: Sequence[str], first_line: int
) -> GroundedExtra | None:
    snippet = _collapse(ECHO_PREFIX.sub("", extra.snippet))
    if len("".join(snippet.split())) < _MIN_SNIPPET_CHARS:
        return None
    ls, le = extra.line_start, extra.line_end
    if not 1 <= ls <= le <= ls + _MAX_EXTRA_SPAN:
        return None
    last_line = first_line + len(lines) - 1

    def span_text(a: int, b: int) -> str | None:
        if a < first_line or b > last_line:
            return None
        return _collapse(" ".join(lines[a - first_line : b - first_line + 1]))

    text = span_text(ls, le)
    if text is not None and snippet in text:
        return GroundedExtra(ls, le, snippet, "grounded")
    for shift in _SHIFTS:
        text = span_text(ls + shift, le + shift)
        if text is not None and snippet in text:
            return GroundedExtra(ls + shift, le + shift, snippet, "adjusted")
    return None
