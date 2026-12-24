"""The rate_limit detector (spec §6.1): sensitive routes without their own limit, and config
flags that switch rate limiting off."""

from __future__ import annotations

from app.analyzers.classify import segment_tokens
from app.analyzers.configscan import truthy
from app.analyzers.detectors import (
    DetectorInput,
    file_confidence,
    route_confidence,
    route_finding,
    step_down,
)
from app.analyzers.model import App, ConfigFlag, RawFinding, Route

LOGIN_UNLIMITED = "vibescan.rate_limit.login_unlimited"
RESET_UNLIMITED = "vibescan.rate_limit.reset_unlimited"
OTP_UNLIMITED = "vibescan.rate_limit.otp_unlimited"
SIGNUP_UNLIMITED = "vibescan.rate_limit.signup_unlimited"
PAYMENT_UNLIMITED = "vibescan.rate_limit.payment_unlimited"
AUTH_GLOBAL_ONLY = "vibescan.rate_limit.auth_global_only"
DISABLED_BY_CONFIG = "vibescan.rate_limit.disabled_by_config"
RULE_IDS = (
    LOGIN_UNLIMITED,
    RESET_UNLIMITED,
    OTP_UNLIMITED,
    SIGNUP_UNLIMITED,
    PAYMENT_UNLIMITED,
    AUTH_GLOBAL_ONLY,
    DISABLED_BY_CONFIG,
)

# Precedence inside the category (spec §6.0): one finding per route, for its first class here.
CLASS_ORDER = ("otp", "login", "reset", "signup", "payment")
LIMITED_METHODS = frozenset({"POST", "PUT", "PATCH", "*"})
# class -> (rule, severity, base confidence) for the ``none`` state; login's is per route.
UNLIMITED = {
    "otp": (OTP_UNLIMITED, "high", "high"),
    "login": (LOGIN_UNLIMITED, "high", "medium"),
    "reset": (RESET_UNLIMITED, "high", "high"),
    "signup": (SIGNUP_UNLIMITED, "medium", "medium"),
    "payment": (PAYMENT_UNLIMITED, "medium", "medium"),
}
AUTH_CLASSES = frozenset({"login", "reset", "otp"})
EXACT_LOGIN_SEGMENTS = frozenset({"login", "signin", "token"})
FIRING_STATES = ("none", "global", "edge")

CONFIG_SWITCHES = (
    "rateLimit.enabled",
    "rate_limit.enabled",
    "RATE_LIMIT_ENABLED",
    "RATELIMIT_ENABLED",
)
CONFIG_ATTEMPTS = frozenset({"loginAttemptsPerMinute", "max_login_attempts"})


def _rate_class(route: Route) -> str | None:
    """The route's first class in ``CLASS_ORDER`` (``login_handler`` counts as ``login``) when
    its methods are ones a limit applies to (``GET`` only for ``otp``), else ``None``."""
    classes = set(route.classes)
    if route.login_handler:
        classes.add("login")
    if "webhook" in classes:
        classes.discard("payment")  # classify already drops it; webhooks are never payment
    cls = next((c for c in CLASS_ORDER if c in classes), None)
    if cls is None:
        return None
    if LIMITED_METHODS & set(route.methods):
        return cls
    if cls == "otp" and "GET" in route.methods:
        return cls
    return None


def _login_confidence(route: Route) -> str:
    if route.login_handler:
        return "high"
    segments = {seg[0] for seg in segment_tokens(route.path)}
    return "high" if segments & EXACT_LOGIN_SEGMENTS else "medium"


def _details(cls: str, route: Route, inp: DetectorInput, apps: dict[str, App]) -> dict:
    libs: list[str] = []
    for s in inp.sites:
        lib = s.data.get("lib")
        if s.kind == "limiter_import" and s.app_id == route.app_id and isinstance(lib, str):
            if lib not in libs:
                libs.append(lib)
    app = apps.get(route.app_id)
    limiter = app.limiters[0].to_json() if app is not None and app.limiters else None
    return {
        "class": cls,
        "limiter_libraries_seen": libs,
        "app_limiter": limiter,
        "edge": inp.edge.limit,
    }


def _route(route: Route, inp: DetectorInput, apps: dict[str, App]) -> RawFinding | None:
    state = route.rate_limit.state
    if state not in FIRING_STATES:
        return None
    cls = _rate_class(route)
    if cls is None:
        return None
    details = _details(cls, route, inp, apps)
    if state == "global":
        if cls not in AUTH_CLASSES:
            return None
        return route_finding(
            AUTH_GLOBAL_ONLY,
            route,
            severity="low",
            confidence=route_confidence("medium", route),
            details=details,
        )
    rule_id, severity, confidence = UNLIMITED[cls]
    slots: dict[str, str] = {}
    if state == "edge":
        severity, confidence = "medium", "low"
        slots["suffix"] = "edge_limit"
    else:
        if cls == "login":
            confidence = _login_confidence(route)
        confidence = route_confidence(confidence, route)
        if "limiter_unapplied" in route.markers:
            confidence = step_down(confidence)
            slots["suffix"] = "limiter_unapplied"
    return route_finding(
        rule_id, route, severity=severity, confidence=confidence, slots=slots, details=details
    )


def _is_zero(value: object) -> bool:
    if isinstance(value, bool):
        return False
    if isinstance(value, int | float):
        return value == 0
    return isinstance(value, str) and value.strip() == "0"


def _switches_off(flag: ConfigFlag) -> bool:
    key = flag.key
    if any(key == k or key.endswith("." + k) for k in CONFIG_SWITCHES):
        return truthy(flag.value) is False
    return key.rsplit(".", 1)[-1] in CONFIG_ATTEMPTS and _is_zero(flag.value)


def _config(flags: list[ConfigFlag]) -> list[RawFinding]:
    """One finding per file, at its first offending line; ``details.keys`` lists them all."""
    by_file: dict[str, list[ConfigFlag]] = {}
    for flag in flags:
        if _switches_off(flag):
            by_file.setdefault(flag.file, []).append(flag)
    out: list[RawFinding] = []
    for file in sorted(by_file):
        hits = sorted(by_file[file], key=lambda f: f.line)
        keys: list[str] = []
        for f in hits:
            if f.key not in keys:
                keys.append(f.key)
        out.append(
            RawFinding(
                rule_id=DISABLED_BY_CONFIG,
                severity="medium",
                confidence=file_confidence("medium", file),
                file=file,
                line_start=hits[0].line,
                line_end=hits[0].line,
                slots={"file": file},
                variant=None,
                fw=None,
                route_ids=[],
                details={"keys": keys},
            )
        )
    return out


def run(inp: DetectorInput) -> list[RawFinding]:
    apps = {a.id: a for a in inp.apps}
    out = [f for r in inp.routes if (f := _route(r, inp, apps)) is not None]
    out.extend(_config(inp.config))
    return out
