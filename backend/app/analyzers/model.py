"""Analyzer records (spec §5.0), their ids and the child's JSON documents (spec §7.3, §7.6)."""

from __future__ import annotations

import hashlib
from collections.abc import Iterable
from dataclasses import dataclass, field

FRAMEWORKS = ("flask", "fastapi", "django", "express", "nextjs", "sveltekit", "nuxt")
FRAMEWORK_LABELS = {
    "flask": "Flask",
    "fastapi": "FastAPI",
    "django": "Django",
    "express": "Express",
    "nextjs": "Next.js",
    "sveltekit": "SvelteKit",
    "nuxt": "Nuxt",
}
ROUTE_KINDS = ("route", "websocket", "server_action", "form_action")
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "*")
PATH_STATUSES = ("resolved", "prefix_unknown", "unmounted", "pattern")
AUTH_STATES = ("explicit", "heuristic", "global", "edge", "none", "unknown")
LIMIT_STATES = ("route", "router", "global", "edge", "exempt", "none", "unknown")
CSRF_STATES = ("protected", "exempt", "off", "not_needed", "unknown")
SCOPES = ("route", "router", "app", "middleware", "body", "config", "edge")
CLASSES = (
    "login",
    "reset",
    "otp",
    "signup",
    "payment",
    "admin",
    "debug",
    "data",
    "public",
    "webhook",
)
BODY_KINDS = ("json", "form", "multipart", "raw", "query")
ROUTE_MARKERS = (
    "webhook_signature",
    "session_write",
    "session_rotated",
    "reads_password",
    "limiter_unapplied",
)
SITE_KINDS = (
    "debug",
    "bind_all",
    "cookie_config",
    "set_cookie",
    "session_lifetime",
    "cors",
    "allowed_hosts",
    "static",
    "limiter_import",
)
EVIDENCE_MAX = 6

# Schema caps (spec §7.6) applied when serialising, so one oversized value can never make the
# parent refuse the whole document.
_MARKER_MAX = 80
_HANDLER_MAX = 120
_BODY_LIMIT_MAX = 32
_FINDING_RULES_MAX = 10
_APP_LIST_MAX = 10


@dataclass(frozen=True)
class Evidence:
    marker: str
    scope: str
    strength: str
    file: str | None = None
    line: int | None = None

    def to_json(self) -> dict:
        doc: dict = {"marker": self.marker[:_MARKER_MAX], "scope": self.scope}
        doc["strength"] = self.strength
        if self.file is not None:
            doc["file"] = self.file
        if self.line is not None:
            doc["line"] = self.line
        return doc


def cap_evidence(items: Iterable[Evidence]) -> list[Evidence]:
    """The first ``EVIDENCE_MAX`` distinct items, in order."""
    out: list[Evidence] = []
    seen: set[Evidence] = set()
    for item in items:
        if item in seen:
            continue
        seen.add(item)
        out.append(item)
        if len(out) == EVIDENCE_MAX:
            break
    return out


def _evidence_json(items: Iterable[Evidence]) -> list[dict]:
    return [e.to_json() for e in cap_evidence(items)]


@dataclass
class State:
    state: str
    evidence: list[Evidence] = field(default_factory=list)

    def to_json(self) -> dict:
        return {"state": self.state, "evidence": _evidence_json(self.evidence)}


@dataclass
class Route:
    app_id: str
    framework: str
    kind: str
    methods: list[str]
    path: str
    path_status: str
    handler: str | None
    file: str
    line: int
    handler_line: int | None
    auth: State
    rate_limit: State
    csrf: State
    body: list[str]
    body_limit: str | None
    mutating: bool
    classes: list[str]
    login_handler: bool
    test_code: bool
    confidence: str
    finding_rules: list[str] = field(default_factory=list)
    id: str = ""
    # Route-specific handler facts for the detectors (ROUTE_MARKERS); never serialised.
    markers: set[str] = field(default_factory=set)

    def to_json(self) -> dict:
        return {
            "id": self.id,
            "app_id": self.app_id,
            "framework": self.framework,
            "kind": self.kind,
            "methods": list(self.methods),
            "path": self.path,
            "path_status": self.path_status,
            "handler": None if self.handler is None else self.handler[:_HANDLER_MAX],
            "file": self.file,
            "line": self.line,
            "handler_line": self.handler_line,
            "auth": self.auth.to_json(),
            "rate_limit": self.rate_limit.to_json(),
            "csrf": self.csrf.to_json(),
            "body": list(self.body),
            "body_limit": None if self.body_limit is None else self.body_limit[:_BODY_LIMIT_MAX],
            "flags": {
                "mutating": self.mutating,
                "classes": list(self.classes),
                "login_handler": self.login_handler,
                "test_code": self.test_code,
            },
            "confidence": self.confidence,
            "finding_rules": list(self.finding_rules[:_FINDING_RULES_MAX]),
        }


@dataclass
class App:
    id: str
    framework: str
    root: str
    entry_file: str
    entry_line: int
    routes: int = 0
    guards: list[Evidence] = field(default_factory=list)
    limiters: list[Evidence] = field(default_factory=list)
    csrf_global: str = "unknown"
    mfa_markers: list[str] = field(default_factory=list)
    idp: list[str] = field(default_factory=list)
    has_dockerfile: bool = False

    def to_json(self) -> dict:
        return {
            "id": self.id,
            "framework": self.framework,
            "root": self.root,
            "entry_file": self.entry_file,
            "entry_line": self.entry_line,
            "routes": self.routes,
            "guards": _evidence_json(self.guards),
            "limiters": _evidence_json(self.limiters),
            "csrf_global": self.csrf_global,
            "mfa_markers": list(self.mfa_markers[:_APP_LIST_MAX]),
            "idp": list(self.idp[:_APP_LIST_MAX]),
            "has_dockerfile": self.has_dockerfile,
        }


@dataclass(frozen=True)
class Site:
    """An app-level fact (debug flag, cookie setting, CORS, listen call, …) for detectors."""

    kind: str
    file: str
    line: int
    app_id: str | None
    framework: str | None
    data: dict


@dataclass(frozen=True)
class ConfigFlag:
    file: str
    line: int
    key: str
    value: object
    source: str  # json | env | yaml


@dataclass
class RawFinding:
    rule_id: str
    severity: str
    confidence: str
    file: str
    line_start: int
    line_end: int
    slots: dict[str, str]
    variant: str | None
    fw: str | None
    route_ids: list[str]
    details: dict

    @property
    def category(self) -> str:
        return self.rule_id.split(".")[1]

    def to_json(self) -> dict:
        key = self.rule_id if self.variant is None else f"{self.rule_id}:{self.variant}"
        return {
            "rule_id": self.rule_id,
            "category": self.category,
            "severity": self.severity,
            "confidence": self.confidence,
            "cwe": None,
            "file": self.file,
            "line_start": self.line_start,
            "line_end": self.line_end,
            "title": "",
            "remediation_key": key,
            "fw": self.fw,
            "route_ids": list(self.route_ids),
            "slots": dict(self.slots),
            "variant": self.variant,
            "details": self.details,
        }


@dataclass(frozen=True)
class ManifestFile:
    rel: str
    language: str | None
    size: int
    hints: list[str]


@dataclass(frozen=True)
class Manifest:
    """The parent's instructions to the child (``analyzer-in.json``)."""

    src: str
    files: list[ManifestFile]
    selected: list[str] | None
    limits: dict

    @classmethod
    def from_json(cls, data: dict) -> Manifest:
        if data.get("version") != 1:
            raise ValueError(f"unsupported manifest version: {data.get('version')!r}")
        files = [
            ManifestFile(
                rel=str(f["rel"]),
                language=f.get("language"),
                size=int(f["size"]),
                hints=list(f.get("hints") or []),
            )
            for f in data["files"]
        ]
        selected = data.get("selected")
        return cls(
            src=str(data["src"]),
            files=files,
            selected=None if selected is None else list(selected),
            limits=dict(data.get("limits") or {}),
        )

    def to_json(self) -> dict:
        return {
            "version": 1,
            "src": self.src,
            "files": [
                {"rel": f.rel, "language": f.language, "size": f.size, "hints": list(f.hints)}
                for f in self.files
            ],
            "selected": None if self.selected is None else list(self.selected),
            "limits": dict(self.limits),
        }


@dataclass
class AnalyzerOutput:
    status: str
    truncated: bool
    apps: list[App]
    routes: list[Route]
    unsupported: list[dict]
    edge: dict
    findings: list[RawFinding]
    stats: dict

    def to_json(self) -> dict:
        return {
            "version": 1,
            "status": self.status,
            "truncated": self.truncated,
            "apps": [a.to_json() for a in self.apps],
            "routes": [r.to_json() for r in self.routes],
            "unsupported": list(self.unsupported),
            "edge": self.edge,
            "findings": [f.to_json() for f in self.findings],
            "stats": self.stats,
        }


def _sha256(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def app_id_for(framework: str, root: str) -> str:
    return "ap_" + _sha256(f"{framework}|{root}")[:8]


def route_id_for(r: Route) -> str:
    """Line-insensitive: moving a route within its file keeps its id."""
    raw = "|".join(
        [r.framework, r.app_id, r.path, ",".join(sorted(r.methods)), r.file, r.handler or ""]
    )
    return "rt_" + _sha256(raw)[:12]


def assign_route_ids(routes: list[Route]) -> None:
    """Set every ``Route.id``; repeats of an id get ``.1``, ``.2`` … in list order."""
    seen: dict[str, int] = {}
    for r in routes:
        base = route_id_for(r)
        n = seen.get(base, 0)
        seen[base] = n + 1
        r.id = base if n == 0 else f"{base}.{n}"
