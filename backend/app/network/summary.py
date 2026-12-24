"""Coverage, counts and the stored `network_json` of one network scan (spec §9.5, §9.7); pure.

Also the two registry callbacks: `result_shape` (the `ScanOut.network` block) and
`public_target` (`ScanOut.target`, plan decision 14).
"""

import dataclasses
import json
from collections.abc import Mapping
from typing import Any

from app.network.observations import (
    NetScanPlan,
    PhaseResult,
    PortObs,
    Probes,
    ScanObs,
    TargetObs,
)
from app.network.transport import EgressTotals

PHASES: tuple[tuple[str, int, int], ...] = (
    ("net_resolve", 0, 3),
    ("net_listeners", 3, 6),
    ("net_ports", 6, 40),
    ("net_services", 40, 55),
    ("net_http", 55, 75),
    ("net_tls", 75, 90),
    ("net_ratelimit", 90, 95),
    ("summary", 95, 99),
)
NETWORK_JSON_MAX = 256 * 1024
DOC_VERSION = 1
CATEGORIES = ("exposure", "protocols", "api_auth", "rate_limit", "dos")

UNREACHABLE = "target_unreachable"
# Which partial reason wins when two phases of one category were cut for different reasons.
_PARTIAL_ORDER = ("time_limit", "cap_reached", "tls_probe_limited", "server_errors", "probe_off")
_MISSING = PhaseResult("partial", "time_limit")  # a phase with no result never reads as "ran"

# Worst first; a trailing "?" (rows this machine could not offer) is ignored for the ranking.
_GRADE_RANK = ("F", "C", "B", "A")
# Admin consoles (mapper: admin_console_exposed) by exposed path and by landing page.
CONSOLE_PATHS = frozenset(
    {"/admin", "/phpmyadmin/", "/adminer.php", "/console", "/h2-console", "/manager/html"}
    | {"/wp-admin/"}
)
CONSOLE_SIGNATURES_EXCLUDED = frozenset({"werkzeug_debugger", "directory_listing"})
CONSOLE_LANDINGS = frozenset(
    {
        "phpmyadmin",
        "adminer",
        "pgadmin",
        "grafana",
        "jenkins",
        "kibana",
        "rabbitmq",
        "minio",
        "portainer",
    }
)
_HIDDEN_TARGET_KEYS = ("ips", "probes", "custom_ports", "resolved_at")


# ---- coverage ---------------------------------------------------------------------------------


def _unreachable(results: Mapping[str, PhaseResult], obs: ScanObs) -> bool:
    ports = results.get("net_ports")
    if ports is not None:
        return ports.status == "skipped" and ports.reason == UNREACHABLE
    with_ports = [t for t in obs.targets.values() if t.ports]
    return bool(with_ports) and all(not t.reachable for t in with_ports)


def _one(result: PhaseResult) -> tuple[str, str | None]:
    if result.status == "ran":
        return "ran", None
    return result.status, result.reason or ("time_limit" if result.status == "partial" else None)


def _worst_partial(reasons: list[str | None]) -> str:
    for reason in _PARTIAL_ORDER:
        if reason in reasons:
            return reason
    return next((r for r in reasons if r), "time_limit")


def _protocols(results: Mapping[str, PhaseResult], probes: Probes) -> tuple[str, str | None]:
    if not probes.banners and not probes.tls:
        return "skipped", "probe_off"
    parts = []
    if probes.banners:
        parts.append(_one(results.get("net_services", _MISSING)))
    else:
        parts.append(("partial", "probe_off"))
    if probes.tls:
        parts.append(_one(results.get("net_tls", _MISSING)))
    else:
        parts.append(("partial", "probe_off"))
    if all(status == "ran" for status, _ in parts):
        return "ran", None
    return "partial", _worst_partial([reason for status, reason in parts if status != "ran"])


def network_coverage(
    results: Mapping[str, PhaseResult], obs: ScanObs, probes: Probes
) -> tuple[dict[str, str], dict[str, str]]:
    """`(coverage, coverage_reasons)` for the five network categories (spec §9.5).

    Reasons are given for every category that did not run; `dos` is always `n/a`.
    """
    out: dict[str, tuple[str, str | None]] = {}
    if _unreachable(results, obs):
        for category in CATEGORIES[:-1]:
            out[category] = ("skipped", UNREACHABLE)
    else:
        out["exposure"] = _one(results.get("net_ports", _MISSING))
        out["protocols"] = _protocols(results, probes)
        if not probes.http:
            out["api_auth"] = ("skipped", "probe_off")
        else:
            out["api_auth"] = _one(results.get("net_http", _MISSING))
        if not probes.rate_limit or not probes.http:
            out["rate_limit"] = ("skipped", "probe_off")
        else:
            out["rate_limit"] = _one(results.get("net_ratelimit", _MISSING))
    out["dos"] = ("n/a", "not_applicable")
    coverage = {c: out[c][0] for c in CATEGORIES}
    reasons: dict[str, str] = {}
    for category in CATEGORIES:
        status, reason = out[category]
        if status != "ran" and reason:
            reasons[category] = reason
    return coverage, reasons


# ---- counts ---------------------------------------------------------------------------------


def _open_ports(obs: ScanObs) -> list[PortObs]:
    return [p for t in obs.targets.values() for p in t.ports.values() if p.state == "open"]


def _answered(p: PortObs) -> bool:
    """Something on the port spoke: a product, a banner, an HTTP answer or a TLS handshake."""
    return bool(
        p.product
        or p.banner
        or (p.http is not None and p.http.status is not None)
        or (p.tls is not None and p.tls.negotiated)
    )


def _letter(grade: str) -> str:
    return grade.rstrip("?")


def worst_grade(ports: list[PortObs]) -> str | None:
    letters = [_letter(p.tls.grade) for p in ports if p.tls is not None]
    ranked = [g for g in _GRADE_RANK if g in letters]
    return ranked[0] if ranked else None


def _console(p: PortObs) -> bool:
    h = p.http
    if h is None or h.status is None:
        return False
    if h.landing in CONSOLE_LANDINGS:
        return True
    return any(
        hp.cls == "exposed"
        and hp.path in CONSOLE_PATHS
        and (hp.signature or "") not in CONSOLE_SIGNATURES_EXCLUDED
        for hp in h.paths
    )


def network_counts(obs: ScanObs) -> dict[str, Any]:
    """`summary.network` / `ScanOut.network` (spec §10.7)."""
    ports = _open_ports(obs)
    return {
        "targets": len(obs.targets),
        "open_ports": len(ports),
        "services": sum(1 for p in ports if _answered(p)),
        "http_services": sum(1 for p in ports if p.http is not None and p.http.status is not None),
        "tls_ports": sum(1 for p in ports if p.tls is not None and p.tls.negotiated),
        "worst_tls_grade": worst_grade(ports),
        "exposed_consoles": sum(1 for p in ports if _console(p)),
    }


# ---- network_json -------------------------------------------------------------------------------


def _bind(bind: str | None) -> str | None:
    if bind == "exposed":
        return "all"
    return "loopback" if bind == "loopback" else None


def _scheme(p: PortObs) -> str | None:
    if p.http is not None:
        return p.http.scheme
    if p.tls is not None and p.tls.negotiated:
        return "https"
    return None


def _port_doc(p: PortObs) -> dict[str, Any]:
    doc: dict[str, Any] = {
        "port": p.port,
        "state": p.state,
        "service": p.service,
        "product": p.product,
        "version": p.version,
        "banner": p.banner,
        "bind": _bind(p.bind),
        "process": p.process,
        "scheme": _scheme(p),
        "http": None,
        "tls": None,
    }
    if p.http is not None:
        h = p.http
        doc["http"] = {
            "status": h.status,
            "server": h.server,
            "title": h.title,
            "paths": [
                {
                    "path": hp.path,
                    "method": hp.method,
                    "status": hp.status,
                    "class": hp.cls,
                    "signature": hp.signature,
                }
                for hp in h.paths
            ],
        }
    if p.tls is not None:
        t = p.tls
        cert = None
        if t.cert is not None:
            c = t.cert
            cert = {
                "subject": c.subject,
                "issuer": c.issuer,
                "sans": list(c.sans),
                "not_before": c.not_before,
                "not_after": c.not_after,
                "days_left": c.days_left,
                "key": c.key,
                "sig_hash": c.sig_hash,
                "self_signed": c.self_signed,
                "trusted": c.trusted,
                "name_ok": c.name_ok,
            }
        doc["tls"] = {
            "grade": t.grade,
            "versions": dict(t.versions),
            "negotiated": {
                "version": t.negotiated.get("version") or None,
                "cipher": t.negotiated.get("cipher") or None,
            },
            "weak": dict(t.weak),
            "cert": cert,
        }
    return doc


def _listed(p: PortObs) -> bool:
    """Closed and filtered plan ports are only counted; custom and open ports are listed."""
    return p.custom or p.state == "open"


def _size(value: object) -> int:
    return len(json.dumps(value, separators=(", ", ": ")).encode())


def _target_doc(t: TargetObs, budget: int | None) -> dict[str, Any]:
    states = [p.state for p in t.ports.values()]
    doc: dict[str, Any] = {
        "ip": t.ip,
        "label": t.label,
        "reachable": t.reachable,
        "counts": {s: states.count(s) for s in ("open", "closed", "filtered")},
        "ports": [],
    }
    listed = sorted((p for p in t.ports.values() if _listed(p)), key=lambda p: p.port)
    entries = [_port_doc(p) for p in listed]
    if budget is None:
        doc["ports"] = entries
        return doc
    # Open ports first, then custom ones; each kept while the target stays inside its budget.
    order = sorted(range(len(listed)), key=lambda i: (listed[i].state != "open", listed[i].port))
    used = _size(doc) + len(', "truncated": true')
    kept: set[int] = set()
    for i in order:
        cost = _size(entries[i]) + 2
        if used + cost > budget:
            continue
        kept.add(i)
        used += cost
    doc["ports"] = [entries[i] for i in range(len(entries)) if i in kept]
    if len(kept) < len(entries):
        doc["truncated"] = True
    return doc


def _local_tls(local_tls: object) -> dict[str, bool] | None:
    if local_tls is None:
        return None
    if dataclasses.is_dataclass(local_tls) and not isinstance(local_tls, type):
        raw = dataclasses.asdict(local_tls)
    elif isinstance(local_tls, Mapping):
        raw = dict(local_tls)
    else:
        return None
    return {k: bool(raw.get(k)) for k in ("legacy_versions", "weak_ciphers")}


def network_document(
    plan: NetScanPlan,
    obs: ScanObs,
    totals: EgressTotals,
    timings: dict[str, float],
    local_tls: object,
) -> dict[str, Any]:
    """`scans.network_json` (spec §9.7 without `finding_fps`), at most NETWORK_JSON_MAX bytes.

    Above the limit each target keeps an equal share of the room: open ports first, the rest
    left out and the target marked `truncated: true` (its counts stay whole).
    """
    caps = plan.caps
    rl = obs.rate_limit
    doc: dict[str, Any] = {
        "version": DOC_VERSION,
        "target": {
            "mode": plan.mode,
            "label": plan.label,
            "host": plan.host,
            "ip": plan.ips[0] if plan.ips else None,
            "scope": plan.scope,
        },
        "probes": dataclasses.asdict(plan.probes),
        "custom_ports": sorted({p.spec.port for p in plan.ports if p.spec.custom}),
        "caps": {
            "concurrency": caps.concurrency,
            "connections": caps.max_connections,
            "http": caps.max_http,
            "tls": caps.max_tls,
            "wall_s": caps.wall_s,
        },
        "local_tls": _local_tls(local_tls),
        "listeners_source": plan.listeners_source,
        "targets": [],
        "rate_limit": None
        if rl is None
        else {
            "path": rl.path,
            "outcome": rl.outcome,
            "requests": rl.requests,
            "first_429_at": rl.first_429_at,
            "headers": list(rl.headers),
        },
        "egress": totals.as_dict(),
        "timings": dict(timings),
    }
    targets = list(obs.targets.values())
    doc["targets"] = [_target_doc(t, None) for t in targets]
    if _size(doc) <= NETWORK_JSON_MAX or not targets:
        return doc
    doc["targets"] = []
    room = NETWORK_JSON_MAX - _size(doc) - 64
    share = max(0, room // len(targets))
    doc["targets"] = [_target_doc(t, share) for t in targets]
    return doc


# ---- registry callbacks -----------------------------------------------------------------------


def result_shape(summary: Mapping[str, Any]) -> dict[str, Any] | None:
    """The stored `summary.network` counts, or None when the scan has none (yet)."""
    network = summary.get("network")
    return dict(network) if isinstance(network, Mapping) and network else None


def public_target(target: Mapping[str, Any]) -> dict[str, Any]:
    """`target_json` minus `ips`, `probes`, `custom_ports`, `resolved_at`, plus `rate_limit`."""
    probes = target.get("probes")
    rate_limit = isinstance(probes, Mapping) and probes.get("rate_limit") is True
    out = {k: v for k, v in target.items() if k not in _HIDDEN_TARGET_KEYS}
    out["rate_limit"] = rate_limit
    return out
