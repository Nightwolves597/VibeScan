"""The exposure detector (spec §6.5): debug mode and routes, admin consoles, CORS, listening
interfaces, ALLOWED_HOSTS and directory listing."""

from __future__ import annotations

from collections.abc import Iterator

from app.analyzers.classify import segment_tokens
from app.analyzers.configscan import truthy
from app.analyzers.detectors import (
    DetectorInput,
    file_confidence,
    route_confidence,
    route_finding,
)
from app.analyzers.model import FRAMEWORK_LABELS, ConfigFlag, RawFinding, Route, Site

DEBUG_MODE = "vibescan.exposure.debug_mode"
DEBUG_ROUTE = "vibescan.exposure.debug_route"
ADMIN_CONSOLE_CONFIG = "vibescan.exposure.admin_console_config"
CORS_WILDCARD = "vibescan.exposure.cors_wildcard"
BIND_ALL_INTERFACES = "vibescan.exposure.bind_all_interfaces"
ALLOWED_HOSTS_WILDCARD = "vibescan.exposure.allowed_hosts_wildcard"
DIRECTORY_LISTING = "vibescan.exposure.directory_listing"
RULE_IDS = (
    DEBUG_MODE,
    DEBUG_ROUTE,
    ADMIN_CONSOLE_CONFIG,
    CORS_WILDCARD,
    BIND_ALL_INTERFACES,
    ALLOWED_HOSTS_WILDCARD,
    DIRECTORY_LISTING,
)

DANGEROUS_DEBUG_TOKENS = frozenset({"seed", "eval", "exec", "shell", "console"})
ADMIN_CONSOLE_KEYS = frozenset({"adminConsole", "admin_console", "adminPanel", "admin"})
ADMIN_CREDENTIAL_KEYS = ("basicAuth", "password")
DEFAULT_PASSWORDS = frozenset(
    {"admin:admin", "admin", "admin123", "password", "changeme", "root", "guest"}
)
CORS_ORIGIN_KEYS = ("origins", "origin")
DEBUG_CONFIG_SOURCES = frozenset({"json", "yaml"})


def _finding(
    rule_id: str,
    file: str,
    line: int,
    *,
    severity: str,
    confidence: str,
    slots: dict[str, str] | None = None,
    variant: str | None = None,
    fw: str | None = None,
    details: dict | None = None,
) -> RawFinding:
    return RawFinding(
        rule_id=rule_id,
        severity=severity,
        confidence=confidence,
        file=file,
        line_start=line,
        line_end=line,
        slots=dict(slots or {}),
        variant=variant,
        fw=fw,
        route_ids=[],
        details=dict(details or {}),
    )


def _site_finding(rule_id: str, site: Site, severity: str, **kw) -> RawFinding:
    return _finding(
        rule_id,
        site.file,
        site.line,
        severity=severity,
        confidence=file_confidence("high", site.file),
        fw=site.framework,
        **kw,
    )


# --- code sites ----------------------------------------------------------------------------


def _debug_site(site: Site, inp: DetectorInput) -> RawFinding | None:
    if truthy(site.data.get("value", True)) is False:
        return None
    fw = site.framework or ""
    if fw == "flask":
        severity = "high" if site.data.get("binds_all") else "medium"
    elif fw == "django":
        severity = "high" if site.data.get("allowed_hosts_wildcard") else "medium"
    else:
        severity = "medium"
    label = FRAMEWORK_LABELS.get(fw, fw)
    return _site_finding(DEBUG_MODE, site, severity, slots={"file": site.file, "fw": label})


def _bind_all_site(site: Site, inp: DetectorInput) -> RawFinding | None:
    app = next((a for a in inp.apps if a.id == site.app_id), None)
    severity = "low" if app is not None and app.has_dockerfile else "medium"
    return _site_finding(BIND_ALL_INTERFACES, site, severity)


def _cors_site(site: Site, inp: DetectorInput) -> RawFinding | None:
    mode = site.data.get("mode")
    credentials = bool(site.data.get("credentials"))
    if mode == "reflect" and credentials:
        return _site_finding(
            CORS_WILDCARD, site, "high", slots={"file": site.file}, variant="credentials"
        )
    if mode not in ("reflect", "star"):
        return None
    severity = "medium" if credentials else "low"
    return _site_finding(CORS_WILDCARD, site, severity, slots={"file": site.file})


def _allowed_hosts_site(site: Site, inp: DetectorInput) -> RawFinding | None:
    if not site.data.get("wildcard"):
        return None
    return _site_finding(ALLOWED_HOSTS_WILDCARD, site, "low")


def _static_site(site: Site, inp: DetectorInput) -> RawFinding | None:
    mount = site.data.get("mount")
    mount = mount if isinstance(mount, str) and mount else site.file
    return _site_finding(DIRECTORY_LISTING, site, "medium", slots={"mount": mount})


_SITE_RULES = {
    "debug": _debug_site,
    "bind_all": _bind_all_site,
    "cors": _cors_site,
    "allowed_hosts": _allowed_hosts_site,
    "static": _static_site,
}


# --- routes --------------------------------------------------------------------------------


def _debug_route(route: Route) -> RawFinding | None:
    if "debug" not in route.classes or route.auth.state != "none":
        return None
    tokens = {t for seg in segment_tokens(route.path) for t in seg}
    dangerous = route.mutating or bool(tokens & DANGEROUS_DEBUG_TOKENS)
    base = "high" if route.path_status == "resolved" else "medium"
    return route_finding(
        DEBUG_ROUTE,
        route,
        severity="high" if dangerous else "medium",
        confidence=route_confidence(base, route),
    )


# --- config flags --------------------------------------------------------------------------


def _split(key: str) -> tuple[str, str]:
    """``("a.b", "c")`` for ``"a.b.c"``; ``("", key)`` for an undotted key."""
    prefix, _, leaf = key.rpartition(".")
    return prefix, leaf


def _sibling(flags: dict[tuple[str, str], ConfigFlag], flag: ConfigFlag, leaf: str):
    prefix, _ = _split(flag.key)
    return flags.get((flag.file, f"{prefix}.{leaf}" if prefix else leaf))


def _is_default_credential(value: object) -> bool:
    if not isinstance(value, str):
        return False
    if value in DEFAULT_PASSWORDS:
        return True
    _, sep, password = value.partition(":")
    return bool(sep) and password in DEFAULT_PASSWORDS


def _config_findings(config: list[ConfigFlag]) -> Iterator[RawFinding]:
    flags = {(f.file, f.key): f for f in config}
    for flag in config:
        prefix, leaf = _split(flag.key)
        owner = _split(prefix)[1] if prefix else ""
        if flag.key == "debug" and flag.source in DEBUG_CONFIG_SOURCES:
            if truthy(flag.value) is True:
                yield _finding(
                    DEBUG_MODE,
                    flag.file,
                    flag.line,
                    severity="low",
                    confidence=file_confidence("medium", flag.file),
                    slots={"file": flag.file},
                    variant="config",
                )
        elif leaf == "enabled" and owner in ADMIN_CONSOLE_KEYS and truthy(flag.value) is True:
            default_creds = any(
                (cred := _sibling(flags, flag, key)) is not None
                and _is_default_credential(cred.value)
                for key in ADMIN_CREDENTIAL_KEYS
            )
            yield _finding(
                ADMIN_CONSOLE_CONFIG,
                flag.file,
                flag.line,
                severity="high" if default_creds else "medium",
                confidence=file_confidence("medium", flag.file),
                slots={"file": flag.file},
                variant="default_creds" if default_creds else None,
            )
        elif leaf in CORS_ORIGIN_KEYS and owner == "cors" and _has_star(flag.value):
            credentials = _sibling(flags, flag, "credentials")
            allowed = credentials is not None and truthy(credentials.value) is True
            yield _finding(
                CORS_WILDCARD,
                flag.file,
                flag.line,
                severity="medium" if allowed else "low",
                confidence="low",
                slots={"file": flag.file},
            )


def _has_star(value: object) -> bool:
    if isinstance(value, str):
        return "*" in (part.strip() for part in value.split(","))
    if isinstance(value, list):
        return "*" in value
    return False


def run(inp: DetectorInput) -> list[RawFinding]:
    out: list[RawFinding] = []
    for site in inp.sites:
        rule = _SITE_RULES.get(site.kind)
        finding = rule(site, inp) if rule else None
        if finding is not None:
            out.append(finding)
    for route in inp.routes:
        finding = _debug_route(route)
        if finding is not None:
            out.append(finding)
    out.extend(_config_findings(inp.config))
    return out
