"""The session detector (spec §6.4): cookie flags, token cookies, lifetimes, fixation."""

from __future__ import annotations

import regex

from app.analyzers.detectors import (
    DetectorInput,
    file_confidence,
    route_confidence,
    route_finding,
    step_down,
)
from app.analyzers.limits import REGEX_TIMEOUT_S
from app.analyzers.model import RawFinding, Site
from app.analyzers.textutil import LOW_CONFIDENCE_PATH

COOKIE_INSECURE_CONFIG = "vibescan.session.cookie_insecure_config"
TOKEN_COOKIE_FLAGS = "vibescan.session.token_cookie_flags"
LONG_LIFETIME = "vibescan.session.long_lifetime"
FIXATION_ON_LOGIN = "vibescan.session.fixation_on_login"
RULE_IDS = (COOKIE_INSECURE_CONFIG, TOKEN_COOKIE_FLAGS, LONG_LIFETIME, FIXATION_ON_LOGIN)

TOKEN_COOKIE_NAME = regex.compile(r"(?i)sess|sid|token|auth|jwt|access|refresh")
DAY_S = 86_400
# Django's SESSION_COOKIE_AGE is flagged above 14 days; every other lifetime above 30.
LIFETIME_MAX_DAYS = {"SESSION_COOKIE_AGE": 14}
DEFAULT_LIFETIME_MAX_DAYS = 30


def _is_httponly(setting: str) -> bool:
    return "httponly" in setting.lower()


def _is_secure(setting: str) -> bool:
    low = setting.lower()
    return not _is_httponly(setting) and ("secure" in low or "https_only" in low)


def _site_finding(
    rule_id: str,
    site: Site,
    *,
    severity: str,
    confidence: str,
    slots: dict[str, str],
    variant: str | None = None,
    details: dict | None = None,
) -> RawFinding:
    return RawFinding(
        rule_id=rule_id,
        severity=severity,
        confidence=confidence,
        file=site.file,
        line_start=site.line,
        line_end=site.line,
        slots=slots,
        variant=variant,
        fw=site.framework,
        route_ids=[],
        details=dict(details or {}),
    )


def _cookie_config(site: Site) -> RawFinding | None:
    settings = [s for s in site.data.get("settings") or [] if isinstance(s, dict)]
    if not settings:
        return None
    names = [str(s.get("setting", "")) for s in settings]
    loud = any(
        _is_httponly(name) or (_is_secure(name) and s.get("explicit"))
        for name, s in zip(names, settings, strict=True)
    )
    confidence = "high" if any(s.get("explicit") for s in settings) else "medium"
    # A dev settings module drops one step; a low-confidence path is the same signal.
    dev = bool(site.data.get("dev")) or LOW_CONFIDENCE_PATH.search(site.file) is not None
    return _site_finding(
        COOKIE_INSECURE_CONFIG,
        site,
        severity="medium" if loud else "low",
        confidence=step_down(confidence, int(dev)),
        slots={"file": site.file, "settings": ", ".join(names)},
        variant="httponly_only" if all(_is_httponly(n) for n in names) else None,
        details={"settings": [dict(s) for s in settings]},
    )


def _is_token_name(name: str) -> bool:
    try:
        return TOKEN_COOKIE_NAME.search(name, timeout=REGEX_TIMEOUT_S) is not None
    except TimeoutError:
        return False


def _token_cookie(site: Site) -> RawFinding | None:
    name = site.data.get("name")
    missing = [str(m) for m in site.data.get("missing") or []]
    if not isinstance(name, str) or not missing or not _is_token_name(name):
        return None
    return _site_finding(
        TOKEN_COOKIE_FLAGS,
        site,
        severity="medium",
        confidence=file_confidence("high", site.file),
        slots={"name": name, "missing": " and ".join(missing)},
        variant="secure_only" if missing == ["Secure"] else None,
        details={"name": name, "missing": missing},
    )


def _lifetime(site: Site) -> RawFinding | None:
    seconds = site.data.get("seconds")
    if isinstance(seconds, bool) or not isinstance(seconds, int | float):
        return None
    setting = str(site.data.get("setting", ""))
    limit_days = LIFETIME_MAX_DAYS.get(setting, DEFAULT_LIFETIME_MAX_DAYS)
    if seconds <= limit_days * DAY_S:
        return None
    return _site_finding(
        LONG_LIFETIME,
        site,
        severity="low",
        confidence=file_confidence("high", site.file),
        slots={"days": str(round(seconds / DAY_S))},
        details={"setting": setting, "seconds": seconds},
    )


_SITE_RULES = {
    "cookie_config": _cookie_config,
    "set_cookie": _token_cookie,
    "session_lifetime": _lifetime,
}


def run(inp: DetectorInput) -> list[RawFinding]:
    out: list[RawFinding] = []
    for site in inp.sites:
        rule = _SITE_RULES.get(site.kind)
        finding = rule(site) if rule else None
        if finding is not None:
            out.append(finding)
    for route in inp.routes:
        if (
            route.login_handler
            and "session_write" in route.markers
            and "session_rotated" not in route.markers
        ):
            out.append(
                route_finding(
                    FIXATION_ON_LOGIN,
                    route,
                    severity="medium",
                    confidence=route_confidence("medium", route),
                )
            )
    return out
