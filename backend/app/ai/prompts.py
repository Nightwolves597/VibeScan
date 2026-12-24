"""Prompt rendering for the local model: templates, nonce delimiters, input shas, version pins.

Templates live in ``prompts/`` and are filled with ``str.format_map`` over values that have
already been cleaned, so scanned code can never add placeholders or escape its delimiters. Every
model call gets a fresh nonce; the code sits between ``<<<CODE {nonce}`` and ``>>>END {nonce}``.
"""

import hashlib
import json
import secrets
from collections.abc import Sequence
from dataclasses import dataclass
from functools import cache
from pathlib import Path

from app.ai.sanitize import clean_code_line
from app.findings.categories import CATEGORY_META, Category
from app.findings.normalize import LOW_CONFIDENCE_PATH

PROMPT_DIR = Path(__file__).parent / "prompts"
TEMPLATE_FILES = {
    "system": "system.md",
    "triage": "triage.md",
    "review": "review.md",
    "warmup": "calibration_chunk.py.txt",
}
VERSIONS_FILE = "VERSIONS.json"
PATH_ROLE_HINT = " (this file looks like a test or example)"

REVIEW_CLOSING = (
    "`notes` one per REF; `findings` only for clear issues not listed above; `[]` is valid."
)
REVIEW_CLOSING_NO_EXTRAS = "`notes` one per REF; `findings` must be []."


def _template_bytes(name: str) -> bytes:
    data = (PROMPT_DIR / TEMPLATE_FILES[name]).read_bytes()
    # A checkout with CRLF line endings must pin to the same sha as one with LF.
    return data.replace(b"\r\n", b"\n")


def template_sha(name: str) -> str:
    """sha256 (hex) of a template file's content, line endings normalised to LF."""
    return hashlib.sha256(_template_bytes(name)).hexdigest()


def _versions() -> dict:
    return json.loads((PROMPT_DIR / VERSIONS_FILE).read_text(encoding="utf-8"))


def prompt_version(name: str) -> str:
    """The pinned version label of a template, e.g. ``triage-v1``."""
    return _versions()[name]["version"]


def stale_templates() -> list[str]:
    """Templates whose content no longer matches the sha pinned in ``VERSIONS.json``."""
    pins = _versions()
    return [
        name
        for name in TEMPLATE_FILES
        if name not in pins or pins[name].get("sha256") != template_sha(name)
    ]


@cache
def _template(name: str) -> str:
    return _template_bytes(name).decode("utf-8")


def new_nonce() -> str:
    return secrets.token_hex(8)


@dataclass(frozen=True)
class CodeBlock:
    first_line: int
    lines: tuple[str, ...]


@dataclass(frozen=True)
class TriageRef:
    ref: int
    tool: str
    rule_id: str
    cwe: str | None
    severity: str
    message: str
    line_start: int
    line_end: int


@dataclass(frozen=True)
class ReviewRef:
    ref: int
    title: str
    rule_id: str
    cwe: str | None
    line_start: int
    line_end: int


@dataclass(frozen=True)
class Rendered:
    system: str
    user: str


def _one_line(text: str) -> str:
    flat = text.replace("\r\n", " ").replace("\r", " ").replace("\n", " ")
    return clean_code_line(flat).strip()


def _numbered_lines(block: CodeBlock) -> list[str]:
    return [
        f"{number:04d}| {clean_code_line(text)}"
        for number, text in enumerate(block.lines, start=block.first_line)
    ]


def numbered_block(block: CodeBlock, nonce: str) -> str:
    body = "\n".join(_numbered_lines(block))
    return f"<<<CODE {nonce}\n{body}\n>>>END {nonce}"


def _system(nonce: str) -> str:
    return _template("system").format_map({"nonce": nonce}).strip()


def _hints(hints: Sequence[str]) -> str:
    cleaned = [_one_line(h) for h in hints]
    return ", ".join(h for h in cleaned if h) or "none"


def _cwe(cwe: str | None) -> str:
    return _one_line(cwe) if cwe else "no CWE"


def render_triage(
    *,
    path: str,
    language: str | None,
    hints: Sequence[str],
    refs: Sequence[TriageRef],
    blocks: Sequence[CodeBlock],
    nonce: str,
) -> Rendered:
    ref_lines = [
        f"REF {r.ref}: {_one_line(r.tool)} rule {_one_line(r.rule_id)} ({_cwe(r.cwe)}) "
        f"severity {_one_line(r.severity)}: {_one_line(r.message)} "
        f"at lines {r.line_start}-{r.line_end}"
        for r in refs
    ]
    user = _template("triage").format_map(
        {
            "count": len(refs),
            "path": _one_line(path),
            "language": _one_line(language) if language else "unknown",
            "hints": _hints(hints),
            "path_role_hint": PATH_ROLE_HINT if LOW_CONFIDENCE_PATH.search(path) else "",
            "refs": "\n".join(ref_lines),
            "code": "\n".join(numbered_block(b, nonce) for b in blocks),
        }
    )
    return Rendered(system=_system(nonce), user=user.rstrip("\n"))


def _category_lines(categories: Sequence[str]) -> str:
    lines = []
    for name in categories:
        meta = CATEGORY_META[Category(name)]
        lines.append(f"- {name}: {meta['description']}")
    return "\n".join(lines)


def render_review(
    *,
    path: str,
    language: str | None,
    hints: Sequence[str],
    categories: Sequence[str],
    refs: Sequence[ReviewRef],
    already: Sequence[tuple[str, int, int]],
    block: CodeBlock,
    extras: bool,
    nonce: str,
) -> Rendered:
    ref_lines = [
        f"REF {r.ref}: {_one_line(r.title)} ({_one_line(r.rule_id)}, {_cwe(r.cwe)}) "
        f"at lines {r.line_start}-{r.line_end}"
        for r in refs
    ]
    already_text = "; ".join(f"{_one_line(rule)} lines {a}-{b}" for rule, a, b in already)
    user = _template("review").format_map(
        {
            "categories": _category_lines(categories),
            "path": _one_line(path),
            "first": block.first_line,
            "last": block.first_line + len(block.lines) - 1,
            "language": _one_line(language) if language else "unknown",
            "hints": _hints(hints),
            "refs": "\n".join(ref_lines),
            "already": already_text or "none",
            "code": numbered_block(block, nonce),
            "closing": REVIEW_CLOSING if extras else REVIEW_CLOSING_NO_EXTRAS,
        }
    )
    return Rendered(system=_system(nonce), user=user.rstrip("\n"))


CALIBRATION_REF = ReviewRef(1, "SQL built from strings", "B608", "CWE-89", 10, 11)


def calibration_lines() -> tuple[str, ...]:
    return tuple(_template("warmup").splitlines())


def render_warmup(nonce: str) -> Rendered:
    return render_review(
        path="calibration_chunk.py",
        language="python",
        hints=[],
        categories=["injection"],
        refs=[CALIBRATION_REF],
        already=[],
        block=CodeBlock(1, calibration_lines()),
        extras=True,
        nonce=nonce,
    )


def _input_sha(head: list[str], block: CodeBlock) -> str:
    text = "\n".join(head) + "\n" + "\n".join(_numbered_lines(block))
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def triage_input_sha(ref: TriageRef, path: str, block: CodeBlock) -> str:
    return _input_sha([ref.rule_id, ref.message, path, f"{ref.line_start}-{ref.line_end}"], block)


def review_input_sha(ref: ReviewRef, path: str, block: CodeBlock) -> str:
    return _input_sha([ref.rule_id, ref.title, path, f"{ref.line_start}-{ref.line_end}"], block)
