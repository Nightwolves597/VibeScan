"""Parent side of the route analyzer (spec §7.1–§7.6): manifest, child launch, validation.

The child (``python -I -m app.analyzers <in> <out>``) is untrusted in the same way a scanner
is: its JSON is size-capped, validated against ``extra="forbid"`` models, and every finding is
checked against the rule registry and the inventory before it becomes a ``FindingDraft``.
Titles and remediation are rendered here from ``remediation.RULES``; text taken from the
upload reaches the database only through the documented slots, control characters stripped.

This is the only module under ``app/analyzers/`` that may import the backend's own layers.
"""

from __future__ import annotations

import builtins
import contextlib
import json
import posixpath
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field

from app.analyzers import limits
from app.analyzers.classify import RATE_CLASSES
from app.analyzers.detect import UNSUPPORTED
from app.analyzers.limits import MAX_ANALYZER_JSON_BYTES, is_candidate
from app.analyzers.model import (
    AUTH_STATES,
    BODY_KINDS,
    CLASSES,
    CSRF_STATES,
    FRAMEWORK_LABELS,
    FRAMEWORKS,
    LIMIT_STATES,
    METHODS,
    PATH_STATUSES,
    ROUTE_KINDS,
    SCOPES,
    Manifest,
    ManifestFile,
)
from app.analyzers.remediation import (
    RULES,
    render_remediation,
    render_title,
    route_label,
    rule_cwe,
)
from app.analyzers.textutil import strip_controls
from app.db.models import Scan
from app.findings.categories import (
    ANALYZER_CATEGORIES,
    CATEGORY_META,
    ROUTE_CATEGORIES,
    Category,
)
from app.findings.coverage import ScannerOutcome
from app.findings.normalize import _limit_note, read_contexts
from app.findings.schema import FindingDraft
from app.findings.store import persist_drafts
from app.jobs.cancel import CancelToken, ScanCancelled
from app.jobs.events import ProgressBand, ScanEvents
from app.jobs.procs import default_memory_cap, run_hardened, scanner_env, venv_python
from app.jobs.progress_plan import tick_fraction

TOOL = "analyzer"
PHASE = "analyzers"
MANIFEST_NAME = "analyzer-in.json"
OUTPUT_NAME = "analyzer-out.json"

SEVERITIES = ("critical", "high", "medium", "low", "info")
CONFIDENCES = ("high", "medium", "low")
_SEVERITY_RANK = {sev: n for n, sev in enumerate(SEVERITIES)}

# Caps on strings and lists that reach the database (spec §7.3, §7.6).
TITLE_MAX = 200
PATH_MAX = 256
DETAIL_STR_MAX = 300
LIST_MAX = 50
_KEY_MAX = 64
_DETAIL_DEPTH = 4
_ROUTE_REFS_MAX = 20
_HANDLER_MAX = 120
_MARKER_MAX = 80
_BODY_LIMIT_MAX = 32
_LABEL_MAX = 80
_APP_LIST_MAX = 10
_EVIDENCE_MAX = 6
_FINDING_RULES_MAX = 10
_UNSUPPORTED_MAX = 20
_EDGE_FILES_MAX = 20
_STDERR_TAIL = 500
_SNIPPET_MAX_LINES = 20
_CONTEXT_RADIUS = 10
_ERROR_MAX = 300

_UNSUPPORTED_ORDER = {key: n for n, (key, _label) in enumerate(UNSUPPORTED)}
_UNSUPPORTED_LABEL = dict(UNSUPPORTED)
# summary.routes.unsupported display order: §5.1 table order with Go net/http ahead of Spring,
# as the spec §9.2 / §14 golden lists them ("Sinatra, Go net/http, Spring, PHP").
_SUMMARY_UNSUPPORTED_KEYS = (
    "sinatra",
    "rails",
    "go_http",
    "spring",
    "php",
    "nestjs",
    "js_other",
    "py_other",
)
_SUMMARY_UNSUPPORTED = tuple(
    (key, _UNSUPPORTED_LABEL[key]) for key in _SUMMARY_UNSUPPORTED_KEYS if key in _UNSUPPORTED_LABEL
) + tuple(kv for kv in UNSUPPORTED if kv[0] not in _SUMMARY_UNSUPPORTED_KEYS)
_FILES_SKIPPED_KEYS = ("too_large_for_analysis", "minified", "max_files", "total_bytes")
# Methods a rate limit applies to (spec §6.1); GET only counts for one-time-code routes.
_LIMIT_METHODS = frozenset({"POST", "PUT", "PATCH", "*"})
_ROUTE_ID_PATTERN = r"^rt_[0-9a-f]{12}(\.[0-9]+)?$"
_ROUTE_ID = re.compile(_ROUTE_ID_PATTERN)
# The one thing taken from the child's stderr (final review minor 1): an exception line's type
# name. A traceback carries absolute venv paths and the exception's message, which can quote
# upload text, so neither reaches scanner_errors. Every quantifier is bounded and the input is
# the capped tail, so the scan is linear in at most _STDERR_TAIL characters.
_EXC_NAME_MAX = 64
_EXC_LINE = re.compile(
    rf"(?:[A-Za-z_][A-Za-z0-9_]{{0,{_EXC_NAME_MAX - 1}}}\.){{0,8}}"
    rf"([A-Za-z_][A-Za-z0-9_]{{0,{_EXC_NAME_MAX - 1}}}(?:Error|Exception|Interrupt|Exit))"
    r"(?::.*)?"
)
# Re-review minor B: a name read from stderr can itself be upload text shaped like an exception
# name (`AWS_SECRETError: …` on a message's last line), so only builtin exception names are
# reported as they are; any other type is the fixed fallback.
_BUILTIN_EXCEPTIONS = frozenset(
    name
    for name, value in vars(builtins).items()
    if isinstance(value, type) and issubclass(value, BaseException)
)
EXC_FALLBACK = "AnalyzerError"


def exception_name(name: str) -> str:
    """``name`` when it is a builtin exception's name, else ``EXC_FALLBACK``."""
    return name if name in _BUILTIN_EXCEPTIONS else EXC_FALLBACK


ProblemCode = Literal["missing", "oversize", "invalid"]

_Framework = Literal[FRAMEWORKS]  # type: ignore[valid-type]
_RouteKind = Literal[ROUTE_KINDS]  # type: ignore[valid-type]
_Method = Literal[METHODS]  # type: ignore[valid-type]
_PathStatus = Literal[PATH_STATUSES]  # type: ignore[valid-type]
_Scope = Literal[SCOPES]  # type: ignore[valid-type]
_Class = Literal[CLASSES]  # type: ignore[valid-type]
_BodyKind = Literal[BODY_KINDS]  # type: ignore[valid-type]


# --- The child's document (mirrors model.AnalyzerOutput.to_json()) -------------------------


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class ChildEvidence(_Strict):
    marker: str
    scope: _Scope
    strength: Literal["explicit", "heuristic"]
    file: str | None = None
    line: int | None = Field(default=None, ge=1)


class ChildState(_Strict):
    state: str  # validated per field in routes_doc (unknown values become "unknown")
    evidence: list[ChildEvidence] = []


class ChildFlags(_Strict):
    mutating: bool
    classes: list[_Class]
    login_handler: bool
    test_code: bool


class ChildRoute(_Strict):
    id: str = Field(pattern=_ROUTE_ID_PATTERN)
    app_id: str
    framework: _Framework
    kind: _RouteKind
    methods: list[_Method] = Field(min_length=1)
    path: str
    path_status: _PathStatus
    handler: str | None = None
    file: str
    line: int = Field(ge=1)
    handler_line: int | None = None
    auth: ChildState
    rate_limit: ChildState
    csrf: ChildState
    body: list[_BodyKind] = []
    body_limit: str | None = None
    flags: ChildFlags
    confidence: Literal["high", "medium", "low"]
    finding_rules: list[str] = []


class ChildApp(_Strict):
    id: str = Field(pattern=r"^ap_[0-9a-f]{8}$")
    framework: _Framework
    root: str
    entry_file: str
    entry_line: int = Field(ge=1)
    routes: int = Field(default=0, ge=0)
    guards: list[ChildEvidence] = []
    limiters: list[ChildEvidence] = []
    csrf_global: Literal["protected", "off", "unknown"] = "unknown"
    mfa_markers: list[str] = []
    idp: list[str] = []
    has_dockerfile: bool = False


class ChildUnsupported(_Strict):
    key: str
    label: str
    files: int = Field(ge=1)
    sample_file: str | None = None


class ChildEdge(_Strict):
    auth: bool = False
    limit: bool = False
    files: list[str] = []


class ChildFinding(_Strict):
    # Loose strings on purpose: one bad row is dropped by clean_findings, not the document.
    rule_id: str
    category: str
    severity: str
    confidence: str
    cwe: str | None = None
    file: str
    line_start: int
    line_end: int
    title: str = ""
    remediation_key: str = ""
    fw: str | None = None
    route_ids: list[str] = []
    slots: dict[str, str] = {}
    variant: str | None = None
    details: dict[str, Any] = {}


class ChildStats(_Strict):
    files_considered: int = 0
    files_parsed: int = 0
    parse_failed: int = 0
    files_skipped: dict[str, int] = {}
    regex_timeouts: int = 0
    frameworks: dict[str, int] = {}
    unsupported: dict[str, int] = {}
    routes_total: int = 0
    detectors: dict[str, int] = {}
    detectors_ran: list[str] = []
    rechecked: list[str] = []
    soft_deadline: bool = False
    app_module_file: str | None = None


class ChildOutput(_Strict):
    version: Literal[1]
    status: Literal["ran", "partial"]
    truncated: bool
    apps: list[ChildApp]
    routes: list[ChildRoute]
    unsupported: list[ChildUnsupported]
    edge: ChildEdge
    findings: list[ChildFinding]
    stats: ChildStats


@dataclass(frozen=True)
class Loaded:
    output: ChildOutput | None
    problem: ProblemCode | None  # None | "missing" | "oversize" | "invalid"
    size: int


@dataclass
class AnalyzerPhase:
    drafts: list[FindingDraft]
    diag: dict  # spec §7.4 keys, see _diag
    outcomes: dict[str, ScannerOutcome]  # one per ANALYZER_CATEGORIES member
    rechecked: set[str]  # files the child read and parsed fully (R50 b'/c')
    detectors_ran: set[str]  # rule ids whose detector ran to completion
    summary: dict  # summary.routes (spec §9.2); {} when no routes document was written
    errors: list[str]  # user-facing, "analyzer: ..." each
    merged: int = 0  # drafts folded into rows already stored (Bandit's, Semgrep's)


# --- Child launch and output ---------------------------------------------------------------


def analyzer_argv(manifest: Path, out: Path) -> list[str]:
    return [venv_python(), "-I", "-m", "app.analyzers", str(manifest), str(out)]


def write_manifest(ws, files: Iterable, selected: list[str] | None) -> Path:
    """``ws.scratch/analyzer-in.json`` for the readable inventory rows; the soft deadline is
    read from ``limits`` now, so a test can lower it."""
    manifest = Manifest(
        src=str(ws.src),
        files=[
            ManifestFile(
                rel=fi.rel_path,
                language=fi.language,
                size=fi.size_bytes,
                hints=list(fi.framework_hints or []),
            )
            for fi in files
            if not fi.skipped_reason
        ],
        selected=None if selected is None else list(selected),
        limits={"soft_deadline_s": limits.ANALYZER_SOFT_DEADLINE_S},
    )
    path = ws.scratch / MANIFEST_NAME
    path.write_text(json.dumps(manifest.to_json()), encoding="utf-8")
    return path


def _refuse_constant(name: str) -> object:
    raise ValueError(f"non-finite number {name} in analyzer output")


def load_output(path: Path) -> Loaded:
    """The child's document, or why it cannot be used (``missing``/``oversize``/``invalid``)."""
    cap = MAX_ANALYZER_JSON_BYTES
    try:
        if not path.is_file():
            return Loaded(None, "missing", 0)
        size = path.stat().st_size
        if size > cap:
            return Loaded(None, "oversize", size)
        with path.open("rb") as handle:
            raw = handle.read(cap + 1)
    except OSError:
        return Loaded(None, "missing", 0)
    if len(raw) > cap:  # grew after the stat
        return Loaded(None, "oversize", len(raw))
    try:
        data = json.loads(raw, parse_constant=_refuse_constant)
        output = ChildOutput.model_validate(data)
    except (ValueError, RecursionError):  # pydantic's ValidationError is a ValueError
        return Loaded(None, "invalid", len(raw))
    return Loaded(output, None, len(raw))


# --- Findings ------------------------------------------------------------------------------


def _clean_value(value: object, depth: int) -> object:
    if isinstance(value, str):
        return strip_controls(value, DETAIL_STR_MAX)
    if value is None or isinstance(value, bool | int | float):
        return value
    if depth >= _DETAIL_DEPTH:
        return None
    if isinstance(value, list):
        return [_clean_value(v, depth + 1) for v in value[:LIST_MAX]]
    if isinstance(value, dict):
        return {
            strip_controls(str(k), _KEY_MAX): _clean_value(v, depth + 1)
            for k, v in list(value.items())[:LIST_MAX]
        }
    return None


def _route_id_ok(rid: str) -> bool:
    return _ROUTE_ID.fullmatch(rid) is not None


def _relative_ok(rel: str) -> bool:
    if not rel or "\x00" in rel or "\\" in rel:
        return False
    if rel.startswith("/") or PureWindowsPath(rel).drive or PurePosixPath(rel).is_absolute():
        return False
    return ".." not in rel.split("/") and posixpath.normpath(rel) == rel


def clean_findings(
    out: ChildOutput, line_counts: Mapping[str, int]
) -> tuple[list[ChildFinding], int]:
    """Findings the parent can trust, with every string cut and control-stripped; and how many
    were dropped (unknown rule, wrong category, bad enum, unknown/unsafe file, bad lines)."""
    kept: list[ChildFinding] = []
    dropped = 0
    for f in out.findings:
        spec = RULES.get(f.rule_id)
        lines = line_counts.get(f.file) if _relative_ok(f.file) else None
        if (
            spec is None
            or f.category != spec.category
            or f.category != f.rule_id.split(".")[1]
            or f.severity not in SEVERITIES
            or f.confidence not in CONFIDENCES
            or lines is None
            or not 1 <= f.line_start <= f.line_end <= lines
        ):
            dropped += 1
            continue
        kept.append(
            f.model_copy(
                update={
                    "cwe": None if f.cwe is None else strip_controls(f.cwe, 32),
                    "title": strip_controls(f.title, TITLE_MAX),
                    "remediation_key": strip_controls(f.remediation_key, TITLE_MAX),
                    "fw": f.fw if f.fw in FRAMEWORKS else None,
                    "route_ids": [r for r in f.route_ids if _route_id_ok(r)][:LIST_MAX],
                    "slots": {
                        strip_controls(k, _KEY_MAX): strip_controls(v, PATH_MAX)
                        for k, v in list(f.slots.items())[:LIST_MAX]
                    },
                    "variant": None if f.variant is None else strip_controls(f.variant, _KEY_MAX),
                    "details": _clean_value(f.details, 0),
                }
            )
        )
    return kept, dropped


def _route_ref(route: Mapping) -> dict:
    return {
        "method": route_label(route["methods"], "")[:-1],
        "path": route["path"],
        "file": route["file"],
        "line": route["line"],
    }


def build_drafts(
    findings: Sequence[ChildFinding],
    src: Path,
    selected: list[str] | None,
    budget: int,
    *,
    routes: Mapping[str, Mapping] | None = None,
) -> tuple[list[FindingDraft], dict]:
    """FindingDrafts for cleaned findings: the targeted post-filter, then (in severity order)
    at most ``MAX_FINDINGS_PER_RULE`` per rule and ``min(MAX_ANALYZER_FINDINGS, budget)`` per
    scan, then one ``vibescan.meta.findings_limit.analyzer`` note for what the caps dropped.
    ``routes`` (route id -> routes_doc route) fills ``evidence.routes``."""
    dropped = {"capped": 0, "targeted": 0}
    survivors: list[ChildFinding] = []
    for f in findings:
        if selected is not None and f.category not in selected:
            dropped["targeted"] += 1
            continue
        survivors.append(f)
    survivors.sort(key=lambda f: _SEVERITY_RANK[f.severity])  # stable: ties keep child order

    per_rule_max = limits.MAX_FINDINGS_PER_RULE
    scan_max = max(0, min(limits.MAX_ANALYZER_FINDINGS, budget))
    per_rule: dict[str, int] = {}
    capped: dict[tuple[str, str], int] = {}
    keep: list[ChildFinding] = []
    for f in survivors:
        per_rule[f.rule_id] = per_rule.get(f.rule_id, 0) + 1
        if per_rule[f.rule_id] > per_rule_max or len(keep) >= scan_max:
            capped[(f.rule_id, f.file)] = capped.get((f.rule_id, f.file), 0) + 1
            continue
        keep.append(f)
    dropped["capped"] = sum(capped.values())

    ranges: dict[str, list[tuple[int, int]]] = {}
    for f in keep:
        ranges.setdefault(f.file, []).append((f.line_start, f.line_end))
    contexts = {
        rel: read_contexts(src, rel, file_ranges, radius=_CONTEXT_RADIUS)
        for rel, file_ranges in ranges.items()
    }
    cursor: dict[str, int] = {}
    by_id = routes or {}

    drafts: list[FindingDraft] = []
    for f in keep:
        pos = cursor.get(f.file, 0)
        cursor[f.file] = pos + 1
        context = contexts[f.file][pos]
        offset = f.line_start - max(1, f.line_start - _CONTEXT_RADIUS)
        span = min(f.line_end - f.line_start + 1, _SNIPPET_MAX_LINES)
        refs = [_route_ref(by_id[r]) for r in f.route_ids if r in by_id][:_ROUTE_REFS_MAX]
        drafts.append(
            FindingDraft(
                category=f.category,
                title=render_title(f.rule_id, f.slots, f.variant),
                severity=f.severity,
                confidence=f.confidence,
                cwe=rule_cwe(f.rule_id, f.variant),
                owasp=CATEGORY_META[Category(f.category)]["owasp"],
                file=f.file,
                line_start=f.line_start,
                line_end=f.line_end,
                snippet="\n".join(context[offset : offset + span]),
                context=context,
                evidence={
                    "tool": "vibescan-analyzer",
                    "detector": f.category,
                    "framework": f.fw,
                    "route_ids": list(f.route_ids),
                    "routes": refs,
                    "details": f.details,
                },
                remediation=render_remediation(f.rule_id, f.fw, f.variant),
                source_tool=TOOL,
                rule_id=f.rule_id,
                severity_static=f.severity,
            )
        )
    kept = len(drafts)
    if capped:
        drafts.append(_limit_note(capped, kept, tool=TOOL))
    return drafts, dropped


# --- Coverage and the routes document ------------------------------------------------------


def _framework_reason(out: ChildOutput) -> str | None:
    """Why the route inventory is incomplete: unsupported frameworks were seen, or no
    framework at all; None when every app found is one we analyse."""
    if out.unsupported:
        return "framework_unsupported"
    if not out.apps:
        return "no_framework_detected"
    return None


def category_outcomes(
    out: ChildOutput | None, *, applicable: bool, status: str
) -> dict[str, ScannerOutcome]:
    """One outcome per analyzer category (spec §7.5)."""
    outcomes: dict[str, ScannerOutcome] = {}
    reason = None if out is None else _framework_reason(out)
    for cat in sorted(ANALYZER_CATEGORIES):
        if not applicable:
            outcome = ScannerOutcome("skipped", "no_supported_files", False, True)
        elif out is None or status == "skipped":
            outcome = ScannerOutcome("skipped", "no_output", True, True)
        elif cat in ROUTE_CATEGORIES and reason is not None:
            outcome = ScannerOutcome("partial", reason, True, True)
        elif status == "partial":
            outcome = ScannerOutcome("partial", None, True, True)
        else:
            outcome = ScannerOutcome("ran", None, True, True)
        outcomes[str(cat)] = outcome
    return outcomes


def _opt(value: str | None, cap: int) -> str | None:
    return None if value is None else strip_controls(value, cap)


def _evidence_doc(items: Sequence[ChildEvidence]) -> list[dict]:
    out: list[dict] = []
    for e in items[:_EVIDENCE_MAX]:
        doc: dict = {
            "marker": strip_controls(e.marker, _MARKER_MAX),
            "scope": e.scope,
            "strength": e.strength,
        }
        if e.file is not None:
            doc["file"] = strip_controls(e.file, PATH_MAX)
        if e.line is not None:
            doc["line"] = e.line
        out.append(doc)
    return out


def _state_doc(state: ChildState, allowed: Sequence[str]) -> dict:
    value = state.state if state.state in allowed else "unknown"
    return {"state": value, "evidence": _evidence_doc(state.evidence)}


def _route_doc(r: ChildRoute) -> dict:
    return {
        "id": r.id,
        "app_id": strip_controls(r.app_id, _KEY_MAX),
        "framework": r.framework,
        "kind": r.kind,
        "methods": list(dict.fromkeys(r.methods)),
        "path": strip_controls(r.path, PATH_MAX),
        "path_status": r.path_status,
        "handler": _opt(r.handler, _HANDLER_MAX),
        "file": strip_controls(r.file, PATH_MAX),
        "line": r.line,
        "handler_line": r.handler_line,
        "auth": _state_doc(r.auth, AUTH_STATES),
        "rate_limit": _state_doc(r.rate_limit, LIMIT_STATES),
        "csrf": _state_doc(r.csrf, CSRF_STATES),
        "body": list(dict.fromkeys(r.body)),
        "body_limit": _opt(r.body_limit, _BODY_LIMIT_MAX),
        "flags": {
            "mutating": r.flags.mutating,
            "classes": list(dict.fromkeys(r.flags.classes)),
            "login_handler": r.flags.login_handler,
            "test_code": r.flags.test_code,
        },
        "confidence": r.confidence,
        "finding_rules": [rid for rid in r.finding_rules if rid in RULES][:_FINDING_RULES_MAX],
    }


def _app_doc(a: ChildApp) -> dict:
    return {
        "id": a.id,
        "framework": a.framework,
        "root": strip_controls(a.root, PATH_MAX),
        "entry_file": strip_controls(a.entry_file, PATH_MAX),
        "entry_line": a.entry_line,
        "routes": a.routes,
        "guards": _evidence_doc(a.guards),
        "limiters": _evidence_doc(a.limiters),
        "csrf_global": a.csrf_global,
        "mfa_markers": [strip_controls(m, _LABEL_MAX) for m in a.mfa_markers[:_APP_LIST_MAX]],
        "idp": [strip_controls(m, _LABEL_MAX) for m in a.idp[:_APP_LIST_MAX]],
        "has_dockerfile": a.has_dockerfile,
    }


def _unsupported_doc(items: Sequence[ChildUnsupported]) -> list[dict]:
    """Known keys only, labels from our own table; sorted by files descending, ties in table
    order."""
    rows = [u for u in items if u.key in _UNSUPPORTED_ORDER]
    rows.sort(key=lambda u: (-u.files, _UNSUPPORTED_ORDER[u.key]))
    out: list[dict] = []
    for u in rows[:_UNSUPPORTED_MAX]:
        doc: dict = {"key": u.key, "label": _UNSUPPORTED_LABEL[u.key], "files": u.files}
        if u.sample_file is not None:
            doc["sample_file"] = strip_controls(u.sample_file, PATH_MAX)
        out.append(doc)
    return out


def routes_doc(out: ChildOutput, reason: str | None, *, status: str | None = None) -> dict:
    """The ``scans.routes_json`` object (spec §7.6). ``status`` is the tool status (default:
    the child's); the document is ``partial`` when it is, or when ``reason`` is set."""
    tool = status or out.status
    return {
        "version": 1,
        "status": "partial" if tool == "partial" or reason else "ran",
        "reason": reason,
        "truncated": out.truncated,
        "apps": [_app_doc(a) for a in out.apps[: limits.MAX_APPS]],
        "routes": [_route_doc(r) for r in out.routes[: limits.MAX_ROUTES]],
        "unsupported": _unsupported_doc(out.unsupported),
        "edge": {
            "auth": out.edge.auth,
            "limit": out.edge.limit,
            "files": [strip_controls(f, PATH_MAX) for f in out.edge.files[:_EDGE_FILES_MAX]],
        },
    }


def _limit_applies(route: Mapping) -> bool:
    methods = set(route.get("methods") or [])
    classes = set((route.get("flags") or {}).get("classes") or [])
    return bool(methods & _LIMIT_METHODS) or ("GET" in methods and "otp" in classes)


def routes_summary(doc: Mapping) -> dict:
    """``summary.routes`` (spec §9.2) from a routes document."""
    routes = list(doc.get("routes") or [])
    by_framework: dict[str, int] = {}
    auth = {state: 0 for state in AUTH_STATES}
    unprotected_mutating = sensitive_unlimited = 0
    for r in routes:
        fw = r.get("framework")
        by_framework[fw] = by_framework.get(fw, 0) + 1
        state = (r.get("auth") or {}).get("state")
        auth[state if state in auth else "unknown"] += 1
        flags = r.get("flags") or {}
        if state == "none" and flags.get("mutating"):
            unprotected_mutating += 1
        limit_state = (r.get("rate_limit") or {}).get("state")
        classes = set(flags.get("classes") or [])
        if limit_state == "none" and classes & set(RATE_CLASSES) and _limit_applies(r):
            sensitive_unlimited += 1
    keys = {u.get("key") for u in doc.get("unsupported") or []}
    labels = {u.get("key"): u.get("label") for u in doc.get("unsupported") or []}
    unsupported = [label for key, label in _SUMMARY_UNSUPPORTED if key in keys]
    unsupported += [str(labels[k]) for k in sorted(keys - set(_UNSUPPORTED_ORDER), key=str)]
    return {
        "status": doc.get("status"),
        "reason": doc.get("reason"),
        "total": len(routes),
        "apps": len(doc.get("apps") or []),
        "by_framework": dict(sorted(by_framework.items(), key=lambda kv: str(kv[0]))),
        "auth": auth,
        "unprotected_mutating": unprotected_mutating,
        "sensitive_unlimited": sensitive_unlimited,
        "unsupported": unsupported,
        "truncated": bool(doc.get("truncated")),
    }


# --- The phase -----------------------------------------------------------------------------


def _diag(
    *,
    status: str,
    skip_code: str | None,
    errors: list[str],
    returncode: int | None = None,
    duration_s: float = 0.0,
    timed_out: bool = False,
    killed_for_memory: bool = False,
    stats: ChildStats | None = None,
    truncated: bool = False,
    results_kept: int = 0,
    dropped: dict | None = None,
) -> dict:
    st = stats or ChildStats()
    return {
        "status": status,
        "skip_code": skip_code,
        "returncode": returncode,
        "duration_s": duration_s,
        "timed_out": timed_out,
        "killed_for_memory": killed_for_memory,
        "truncated": truncated,
        "errors": errors,
        "files_considered": st.files_considered,
        "files_parsed": st.files_parsed,
        "parse_failed": st.parse_failed,
        "files_skipped": {k: int(st.files_skipped.get(k, 0)) for k in _FILES_SKIPPED_KEYS},
        "regex_timeouts": st.regex_timeouts,
        "frameworks": {k: v for k, v in sorted(st.frameworks.items()) if k in FRAMEWORKS},
        "unsupported": {k: v for k, v in st.unsupported.items() if k in _UNSUPPORTED_ORDER},
        "routes_total": st.routes_total,
        "detectors": {k: v for k, v in sorted(st.detectors.items()) if k in RULES},
        "results_kept": results_kept,
        "dropped": dropped or {"capped": 0, "targeted": 0, "invalid": 0},
    }


def skipped_phase(error: str) -> AnalyzerPhase:
    """The phase when it could not run at all (an exception in the parent): no findings, no
    routes document, every analyzer category ``skipped``/``no_output``."""
    errors = [error]
    return AnalyzerPhase(
        drafts=[],
        diag=_diag(status="skipped", skip_code="no_output", errors=errors),
        outcomes=category_outcomes(None, applicable=True, status="skipped"),
        rechecked=set(),
        detectors_ran=set(),
        summary={},
        errors=errors,
    )


def _exception_type(stderr: bytes) -> str | None:
    """The type name of the last exception line in the child's stderr tail (a builtin name, or
    ``EXC_FALLBACK``), or None when there is no such line."""
    tail = stderr[-_STDERR_TAIL:].decode("utf-8", errors="replace")
    for line in reversed(tail.splitlines()):
        m = _EXC_LINE.fullmatch(line)
        if m and len(m.group(1)) <= _EXC_NAME_MAX:
            return exception_name(m.group(1))
    return None


def _relativise(text: str, src: Path) -> str:
    for base in {str(src), str(src.resolve())}:
        text = text.replace(base, ".")
    return text


def _check(cancel: CancelToken) -> Callable[[], None]:
    def check() -> None:
        if cancel.is_set():
            raise ScanCancelled()

    return check


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" if n == 1 else f"{n} {word}s"


def _unsupported_line(doc: Mapping) -> str | None:
    items = {u["key"]: u["files"] for u in doc.get("unsupported") or []}
    parts: list[str] = []
    for key, label in UNSUPPORTED:
        if key in items:
            n = items[key]
            parts.append(f"{label} ({_plural(n, 'file')})" if not parts else f"{label} ({n})")
    if not parts:
        return None
    return "Some web frameworks aren't analysed yet: " + ", ".join(parts)


def _closing_line(summary: Mapping, kept: int) -> str:
    by_fw = summary.get("by_framework") or {}
    names = ", ".join(f"{FRAMEWORK_LABELS.get(fw, fw)} {n}" for fw, n in by_fw.items())
    return (
        f"Found {summary.get('total', 0)} route(s) in {summary.get('apps', 0)} app(s)"
        f" ({names or 'no supported framework'}); {kept} finding(s) from route and settings"
        " checks"
    )


def _write_routes_json(sf, scan_id: str, doc: dict | list) -> None:
    with sf() as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            return  # deleted meanwhile; the pipeline notices on its next write
        scan.routes_json = json.dumps(doc)
        s.commit()


def run_analyzer_phase(
    sf,
    events: ScanEvents,
    scan_id: str,
    ws,
    settings,
    cancel: CancelToken,
    files: Sequence,
    selected: list[str] | None,
    band: ProgressBand | None,
    *,
    est_s: float,
    budget: int,
) -> AnalyzerPhase:
    """Spec §7.1 steps 1–7: launch the child, validate its output, store findings and the
    routes document, announce them. Raises ScanCancelled when the user cancels."""
    lo = band.lo if band else None
    hi = band.hi if band else None
    events.log(PHASE, "Mapping routes and checking auth, rate limits and settings", pct=lo)
    readable = [fi for fi in files if not fi.skipped_reason]
    line_counts = {fi.rel_path: fi.line_count for fi in readable}
    applicable = any(is_candidate(fi.rel_path) for fi in readable)
    if not applicable:
        diag = _diag(status="skipped", skip_code="no_supported_files", errors=[])
        events.diagnostic(TOOL, diag)
        events.log(PHASE, "No files the route checks read; route analysis skipped", pct=hi)
        outcomes = category_outcomes(None, applicable=False, status="skipped")
        return AnalyzerPhase([], diag, outcomes, set(), set(), {}, [])

    manifest = write_manifest(ws, readable, selected)
    out_path = ws.scratch / OUTPUT_NAME
    out_path.unlink(missing_ok=True)
    on_tick = (lambda t: band.at(tick_fraction(t, est_s))) if band else None
    timeout_s = limits.ANALYZER_TIMEOUT_S
    proc = run_hardened(
        analyzer_argv(manifest, out_path),
        cwd=ws.scratch,
        timeout_s=timeout_s,
        env=scanner_env(ws.scratch, proxy=settings.child_proxy_for_tests),
        memory_cap_bytes=default_memory_cap(),
        cancel=cancel,
        on_tick=on_tick,
    )
    if proc.cancelled:
        raise ScanCancelled()

    loaded = load_output(out_path)
    out = loaded.output
    errors: list[str] = []
    if proc.timed_out:
        errors.append(f"analyzer: timed out after {timeout_s} s")
    if proc.killed_for_memory:
        errors.append("analyzer: stopped because it exceeded the memory limit")
    if loaded.problem == "oversize":
        errors.append(
            f"analyzer: output is {loaded.size / 1024**2:.0f} MiB, over the "
            f"{MAX_ANALYZER_JSON_BYTES // 1024**2} MiB limit; its results were not read"
        )
    elif loaded.problem == "invalid":
        errors.append("analyzer: output is not in the expected shape; its results were not read")
    elif out is None and not errors:
        exc = _exception_type(proc.stderr)
        detail = f", {exc}" if exc else ""
        errors.append(f"analyzer: produced no output (exit {proc.returncode}{detail})")

    if out is None:
        status, skip_code = "skipped", "no_output"
    elif out.status == "partial" or proc.timed_out or proc.killed_for_memory:
        status, skip_code = "partial", None
    else:
        status, skip_code = "ran", None
    if out is not None and out.stats.soft_deadline:
        errors.append(
            f"analyzer: route analysis stopped after {limits.ANALYZER_SOFT_DEADLINE_S} s;"
            " results so far were kept"
        )
    errors = [_relativise(e, ws.src)[:_ERROR_MAX] for e in errors]
    common = {
        "returncode": proc.returncode,
        "duration_s": round(proc.duration_s, 2),
        "timed_out": proc.timed_out,
        "killed_for_memory": proc.killed_for_memory,
    }
    outcomes = category_outcomes(out, applicable=True, status=status)

    if out is None:
        diag = _diag(status=status, skip_code=skip_code, errors=errors, **common)
        events.diagnostic(TOOL, diag)
        events.log(
            PHASE,
            "Route analysis produced no usable results; route checks were skipped",
            level="warn",
            pct=hi,
        )
        return AnalyzerPhase([], diag, outcomes, set(), set(), {}, errors)

    doc = routes_doc(out, _framework_reason(out), status=status)
    findings, invalid = clean_findings(out, line_counts)
    routes_by_id = {r["id"]: r for r in doc["routes"]}
    drafts, dropped = build_drafts(findings, ws.src, selected, budget, routes=routes_by_id)
    kept = sum(1 for d in drafts if d.category != str(Category.meta))
    summary = routes_summary(doc)
    diag = _diag(
        status=status,
        skip_code=skip_code,
        errors=errors,
        stats=out.stats,
        truncated=out.truncated,
        results_kept=kept,
        dropped={**dropped, "invalid": invalid},
        **common,
    )
    note = _unsupported_line(doc)
    closing = _closing_line(summary, kept)
    # Final review minor 2: everything that can fail runs before the findings are stored, so a
    # failure the pipeline reports as skipped/no_output never leaves analyzer rows behind. The
    # store is the last fallible write; when it fails (or is cancelled) the routes document
    # written just before it is reset, so coverage, findings and routes agree.
    _write_routes_json(sf, scan_id, doc)
    try:
        stored = persist_drafts(sf, scan_id, drafts, check=_check(cancel))
    except BaseException:
        with contextlib.suppress(Exception):
            _write_routes_json(sf, scan_id, [])
        raise
    events.findings(stored.inserted)
    events.diagnostic(TOOL, diag)

    if out.stats.soft_deadline:
        events.log(
            PHASE,
            f"Route analysis stopped after {limits.ANALYZER_SOFT_DEADLINE_S} s;"
            " results so far were kept",
            level="warn",
        )
    if out.stats.parse_failed:
        events.log(
            PHASE,
            f"Could not parse {out.stats.parse_failed} file(s) for route analysis",
            level="warn",
        )
    if note:
        events.log(PHASE, note)
    events.log(
        PHASE,
        closing,
        level="info" if status == "ran" else "warn",
        pct=hi,
    )
    known = set(line_counts)
    return AnalyzerPhase(
        drafts=drafts,
        diag=diag,
        outcomes=outcomes,
        rechecked={rel for rel in out.stats.rechecked if rel in known},
        detectors_ran={rid for rid in out.stats.detectors_ran if rid in RULES},
        summary=summary,
        errors=errors,
        merged=stored.merged,
    )
