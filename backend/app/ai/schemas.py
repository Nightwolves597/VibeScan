"""Output shapes the local model must produce, their grammars, and the validation caps.

The committed JSON files in ``schemas/`` are the grammars handed to Ollama as ``format``; they
are generated from the pydantic models below (a test pins the equality). Free-text strings carry
``maxLength`` at their validation cap, and each call caps its arrays with ``maxItems``
(``triage_grammar`` / ``review_grammar``): llama.cpp's grammar honours both, so a small model
that loops on one sentence stops at the cap instead of running into ``num_predict`` (R47).
Everything the model returns goes through ``parse_triage`` / ``parse_review``: parsed,
validated, cleaned and capped.
"""

import copy
import json
import typing
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Literal

import regex
from pydantic import BaseModel, ConfigDict, ValidationError

from app.ai import sanitize

Verdict = Literal["likely_real", "likely_false_positive", "unsure"]
Confidence = Literal["low", "medium", "high"]
SeverityChange = Literal["keep", "lower_one"]
AiCategory = Literal[
    "injection",
    "xss_csrf_ssrf",
    "payload_svg",
    "jwt",
    "session",
    "rate_limit",
    "dos",
    "exposure",
    "protocols",
    "mfa",
    "api_auth",
    "email_auth",
]

MODEL_7B = "qwen2.5-coder:7b"
MODEL_SMALL = "qwen2.5-coder:1.5b"

REASON_MAX = 240
SEVERITY_REASON_MIN = 15
SEVERITY_REASON_MAX = 200
EXPLANATION_MAX = 360
FIX_MAX = 480
FIX_MAX_LINES = 12
TITLE_MAX = 100
EXTRAS_PER_CALL = {MODEL_7B: 1, MODEL_SMALL: 2}

CWE_PATTERN = r"^CWE-\d{1,4}$"
CWE_DEFAULTS = {
    "injection": "CWE-89",
    "xss_csrf_ssrf": "CWE-79",
    "payload_svg": "CWE-434",
    "jwt": "CWE-347",
    "session": "CWE-384",
    "rate_limit": "CWE-770",
    "dos": "CWE-400",
    "exposure": "CWE-200",
    "protocols": "CWE-319",
    "mfa": "CWE-308",
    "api_auth": "CWE-306",
    "email_auth": "CWE-290",
}
_CWE_RE = regex.compile(CWE_PATTERN)


@dataclass(frozen=True)
class Grammar:
    """Grammar-only metadata on a field (pydantic ignores it; validation keeps its own caps)."""

    max_length: int


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class TriageItem(_Strict):
    ref: int
    verdict: Verdict
    confidence: Confidence
    reason: Annotated[str, Grammar(REASON_MAX)]
    evidence_line: int
    severity_change: SeverityChange
    severity_reason: Annotated[str, Grammar(SEVERITY_REASON_MAX)]


class TriageOut(_Strict):
    items: list[TriageItem]


class ReviewNote(_Strict):
    ref: int
    explanation: Annotated[str, Grammar(EXPLANATION_MAX)]
    fix: Annotated[str, Grammar(FIX_MAX)]


class ReviewFinding(_Strict):
    line_start: int
    line_end: int
    snippet: str
    category: AiCategory
    severity: Literal["medium", "low"]
    cwe: str
    title: Annotated[str, Grammar(TITLE_MAX)]
    explanation: Annotated[str, Grammar(EXPLANATION_MAX)]
    fix: Annotated[str, Grammar(FIX_MAX)]


class ReviewOut(_Strict):
    notes: list[ReviewNote]
    findings: list[ReviewFinding]


class OutputInvalid(Exception):
    """The model's reply is unusable; ``outcome`` is the ``ai_calls.outcome`` to record."""

    def __init__(self, outcome: typing.Literal["invalid_json", "schema_error"], detail: str = ""):
        super().__init__(f"{outcome}: {detail}" if detail else outcome)
        self.outcome = outcome


# --- grammars -------------------------------------------------------------------------------


def _type_schema(annotation: object, metadata: Collection[object] = ()) -> dict:
    origin = typing.get_origin(annotation)
    if origin is Literal:
        return {"type": "string", "enum": list(typing.get_args(annotation))}
    if origin is list:
        (inner,) = typing.get_args(annotation)
        return {"type": "array", "items": _type_schema(inner)}
    if annotation is str:
        caps = [m.max_length for m in metadata if isinstance(m, Grammar)]
        return {"type": "string", "maxLength": caps[0]} if caps else {"type": "string"}
    if annotation is int:
        return {"type": "integer"}
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        return grammar_for(annotation)
    raise TypeError(f"unsupported grammar type: {annotation!r}")


def grammar_for(model: type[BaseModel]) -> dict:
    """The Ollama ``format`` schema for ``model`` (objects, arrays, enums, integers, strings)."""
    fields = model.model_fields
    return {
        "type": "object",
        "required": list(fields),
        "properties": {name: _type_schema(f.annotation, f.metadata) for name, f in fields.items()},
    }


GRAMMAR_DIR = Path(__file__).parent / "schemas"
ALLOWED_KEYWORDS = {"type", "properties", "required", "items", "enum", "maxLength", "maxItems"}


def _load_grammar(name: str) -> dict:
    return json.loads((GRAMMAR_DIR / f"{name}.json").read_text(encoding="utf-8"))


TRIAGE_GRAMMAR = _load_grammar("triage_out")
REVIEW_GRAMMAR = _load_grammar("review_out")


def triage_grammar(n: int) -> dict:
    """The triage ``format`` for a batch of ``n`` findings: at most ``n`` items."""
    grammar = copy.deepcopy(TRIAGE_GRAMMAR)
    grammar["properties"]["items"]["maxItems"] = n
    return grammar


def review_grammar(refs: int, extras: int) -> dict:
    """The review ``format``: at most ``refs`` notes and ``extras`` findings (0 forces ``[]``)."""
    grammar = copy.deepcopy(REVIEW_GRAMMAR)
    grammar["properties"]["notes"]["maxItems"] = refs
    grammar["properties"]["findings"]["maxItems"] = extras
    return grammar


def grammar_keywords(schema: object) -> set[str]:
    """Every schema keyword used anywhere in ``schema`` (property names are not keywords)."""
    if not isinstance(schema, dict):
        return set()
    found = set(schema)
    for sub in schema.get("properties", {}).values():
        found |= grammar_keywords(sub)
    found |= grammar_keywords(schema.get("items"))
    return found


# --- parsing --------------------------------------------------------------------------------


def _load(content: str) -> object:
    try:
        return json.loads(content)
    except ValueError as exc:
        raise OutputInvalid("invalid_json", str(exc)) from exc


def _validate[M: BaseModel](model: type[M], data: object) -> M:
    try:
        return model.model_validate(data)
    except ValidationError as exc:
        raise OutputInvalid("schema_error", str(exc)) from exc


def _check_refs(seen: list[int], refs: Collection[int]) -> None:
    if len(seen) > len(refs):
        raise OutputInvalid("schema_error", "more answers than findings asked about")
    if len(set(seen)) != len(seen):
        raise OutputInvalid("schema_error", "duplicate ref")
    allowed = set(refs)
    if any(ref not in allowed for ref in seen):
        raise OutputInvalid("schema_error", "unknown ref")


def _cap_fix(text: str) -> str:
    fix = sanitize.clean_text(text, FIX_MAX)
    lines = fix.split("\n")
    if len(lines) > FIX_MAX_LINES:
        fix = "\n".join(lines[:FIX_MAX_LINES]).rstrip() + "…"
    return fix


def parse_triage(content: str, *, refs: Collection[int]) -> TriageOut:
    """Validate and clean a triage reply; raise ``OutputInvalid`` when it is unusable."""
    return _triage(_load(content), refs)


def _triage(data: object, refs: Collection[int]) -> TriageOut:
    out = _validate(TriageOut, data)
    _check_refs([item.ref for item in out.items], refs)
    items: list[TriageItem] = []
    for item in out.items:
        reason = sanitize.clean_text(item.reason, REASON_MAX)
        if not reason:
            raise OutputInvalid("schema_error", "empty reason")
        severity_reason = sanitize.clean_text(item.severity_reason, SEVERITY_REASON_MAX)
        change = item.severity_change
        if change == "lower_one" and len(severity_reason) < SEVERITY_REASON_MIN:
            change, severity_reason = "keep", ""
        items.append(
            item.model_copy(
                update={
                    "reason": reason,
                    "severity_reason": severity_reason,
                    "severity_change": change,
                }
            )
        )
    return TriageOut(items=items)


def _clean_finding(finding: ReviewFinding) -> ReviewFinding:
    cwe = finding.cwe.strip()
    if not _CWE_RE.fullmatch(cwe):
        cwe = CWE_DEFAULTS[finding.category]
    title = " ".join(sanitize.clean_text(finding.title, TITLE_MAX).split())
    return finding.model_copy(
        update={
            "snippet": "\n".join(
                sanitize.clean_code_line(ln) for ln in finding.snippet.splitlines()
            ),
            "cwe": cwe,
            "title": sanitize.cap_text(title, TITLE_MAX),
            "explanation": sanitize.clean_text(finding.explanation, EXPLANATION_MAX),
            "fix": _cap_fix(finding.fix),
        }
    )


def parse_review(content: str, *, refs: Collection[int], extras_cap: int) -> ReviewOut:
    """Validate and clean a review reply; extra findings beyond ``extras_cap`` are dropped."""
    return _review(_load(content), refs, extras_cap)


def _review(data: object, refs: Collection[int], extras_cap: int) -> ReviewOut:
    out = _validate(ReviewOut, data)
    _check_refs([note.ref for note in out.notes], refs)
    notes = [
        note.model_copy(
            update={
                "explanation": sanitize.clean_text(note.explanation, EXPLANATION_MAX),
                "fix": _cap_fix(note.fix),
            }
        )
        for note in out.notes
    ]
    findings = [_clean_finding(f) for f in out.findings[: max(0, extras_cap)]]
    return ReviewOut(notes=notes, findings=findings)


# --- replies cut by num_predict -------------------------------------------------------------

_WS = " \t\n\r"


def _skip(text: str, i: int) -> int:
    while i < len(text) and text[i] in _WS:
        i += 1
    return i


def _array(text: str, i: int, decoder: json.JSONDecoder, into: list) -> int:
    """Read ``[elem, ...]`` at ``text[i]`` into ``into``; ValueError at the first torn element."""
    if not text.startswith("[", i):
        raise ValueError("no array")
    i += 1
    while True:
        i = _skip(text, i)
        if text.startswith("]", i):
            return i + 1
        element, i = decoder.raw_decode(text, i)
        into.append(element)
        i = _skip(text, i)
        if text.startswith(",", i):
            i += 1
        elif not text.startswith("]", i):
            raise ValueError("torn array")


def salvage(content: str, keys: Sequence[str]) -> dict | None:
    """The complete array elements of a reply cut short by ``num_predict`` (R47).

    Reads ``{"<key>": [elem, ...], ...}`` with the keys in grammar order and keeps every element
    that parsed whole; the first torn element ends the read and later keys stay ``[]``. None
    when no element is complete. The result is validated like any reply.
    """
    decoder = json.JSONDecoder()
    out: dict[str, list] = {key: [] for key in keys}
    i = _skip(content, 0)
    if not content.startswith("{", i):
        return None
    i += 1
    try:
        for index, key in enumerate(keys):
            i = _skip(content, i)
            if index and content.startswith(",", i):
                i = _skip(content, i + 1)
            name, i = decoder.raw_decode(content, i)
            i = _skip(content, i)
            if name != key or not content.startswith(":", i):
                break
            i = _array(content, _skip(content, i + 1), decoder, out[key])
    except ValueError:
        pass
    return out if any(out.values()) else None


def salvage_triage(content: str, *, refs: Collection[int]) -> TriageOut | None:
    """The complete items of a cut triage reply, validated; None when nothing is usable."""
    doc = salvage(content, ("items",))
    try:
        return None if doc is None else _triage(doc, refs)
    except OutputInvalid:
        return None


def salvage_review(content: str, *, refs: Collection[int], extras_cap: int) -> ReviewOut | None:
    """The complete notes (and findings) of a cut review reply; None when nothing is usable."""
    doc = salvage(content, ("notes", "findings"))
    try:
        return None if doc is None else _review(doc, refs, extras_cap)
    except OutputInvalid:
        return None
