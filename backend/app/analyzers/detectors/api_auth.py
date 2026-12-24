"""api_auth detector (spec §6.3): unauthenticated admin, mutating and sensitive routes, the
per-app no-auth-layer collapse and unverified webhooks."""

from __future__ import annotations

from collections import Counter

from app.analyzers.classify import API_AUTH_EXEMPT
from app.analyzers.detectors import DetectorInput, route_confidence, route_finding, route_ref
from app.analyzers.limits import NO_AUTH_LAYER_MIN
from app.analyzers.model import FRAMEWORK_LABELS, App, RawFinding, Route

NO_AUTH_LAYER = "vibescan.api_auth.no_auth_layer"
ADMIN = "vibescan.api_auth.admin_route_unauthenticated"
MUTATING = "vibescan.api_auth.mutating_route_unauthenticated"
SENSITIVE = "vibescan.api_auth.sensitive_get_unauthenticated"
WEBHOOK = "vibescan.api_auth.webhook_unverified"
RULE_IDS = (NO_AUTH_LAYER, ADMIN, MUTATING, SENSITIVE, WEBHOOK)

FIRING_STATES = ("none", "edge")
PROTECTED_STATES = ("explicit", "heuristic", "global")
SENSITIVE_METHODS = ("GET", "*")
SENSITIVE_DATA_CLASSES = ("data", "debug")
EDGE_SUFFIX = "edge_auth"
UNPROTECTED_MAX = 50


def _would_fire(route: Route) -> str | None:
    """The precedence-first per-route rule (admin > mutating > sensitive), or ``None``."""
    if route.auth.state not in FIRING_STATES:
        return None
    if "admin" in route.classes:
        return ADMIN
    if route.mutating:
        if any(c in API_AUTH_EXEMPT for c in route.classes):
            return None
        return MUTATING
    if any(m in SENSITIVE_METHODS for m in route.methods) and any(
        c in SENSITIVE_DATA_CLASSES for c in route.classes
    ):
        return SENSITIVE
    return None


def _per_route(rule_id: str, route: Route, explicit_elsewhere: bool) -> RawFinding:
    slots: dict[str, str] = {}
    if rule_id == SENSITIVE:
        severity, confidence = "medium", "medium"
        slots["class"] = next(c for c in SENSITIVE_DATA_CLASSES if c in route.classes)
    else:
        severity, confidence = "high", "high" if explicit_elsewhere else "medium"
    if route.auth.state == "edge":
        confidence = "low"
        slots["suffix"] = EDGE_SUFFIX
    return route_finding(
        rule_id,
        route,
        severity=severity,
        confidence=route_confidence(confidence, route),
        slots=slots,
    )


def _webhook(route: Route) -> RawFinding | None:
    if (
        route.auth.state not in FIRING_STATES
        or "webhook" not in route.classes
        or not route.mutating
        or "webhook_signature" in route.markers
    ):
        return None
    slots: dict[str, str] = {}
    confidence = "medium"
    if route.auth.state == "edge":
        confidence = "low"
        slots["suffix"] = EDGE_SUFFIX
    return route_finding(
        WEBHOOK,
        route,
        severity="medium",
        confidence=route_confidence(confidence, route),
        slots=slots,
    )


def _no_auth_layer(app: App, routes: list[Route], unprotected: list[Route]) -> RawFinding:
    confidence = "medium" if any(r.auth.state == "unknown" for r in routes) else "high"
    slots = {
        "fw": FRAMEWORK_LABELS.get(app.framework, app.framework),
        "n": str(app.routes),
        "m": str(sum(1 for r in routes if r.mutating)),
    }
    if all(r.auth.state == "edge" for r in unprotected):
        confidence = "low"
        slots["suffix"] = EDGE_SUFFIX
    by_class = Counter(c for r in unprotected for c in r.classes)
    return RawFinding(
        rule_id=NO_AUTH_LAYER,
        severity="high",
        confidence=confidence,
        file=app.entry_file,
        line_start=app.entry_line,
        line_end=app.entry_line,
        slots=slots,
        variant=None,
        fw=app.framework,
        route_ids=[r.id for r in unprotected],
        details={
            "routes_total": app.routes,
            "unprotected": [route_ref(r) for r in unprotected[:UNPROTECTED_MAX]],
            "by_class": dict(sorted(by_class.items())),
        },
    )


def _run_app(app: App | None, routes: list[Route]) -> list[RawFinding]:
    explicit_elsewhere = any(r.auth.state == "explicit" for r in routes)
    would = [(r, rule) for r in routes if (rule := _would_fire(r)) is not None]
    collapse = (
        app is not None
        and len(would) >= NO_AUTH_LAYER_MIN
        and not any(r.auth.state in PROTECTED_STATES for r in routes)
    )
    out: list[RawFinding] = []
    if collapse:
        out.append(_no_auth_layer(app, routes, [r for r, _ in would]))
    else:
        out.extend(_per_route(rule, r, explicit_elsewhere) for r, rule in would)
    out.extend(f for r in routes if (f := _webhook(r)) is not None)
    return out


def run(inp: DetectorInput) -> list[RawFinding]:
    by_app: dict[str, list[Route]] = {}
    for r in inp.routes:
        by_app.setdefault(r.app_id, []).append(r)
    apps = {a.id: a for a in inp.apps}
    out: list[RawFinding] = []
    for app_id, routes in by_app.items():
        out.extend(_run_app(apps.get(app_id), routes))
    return out
