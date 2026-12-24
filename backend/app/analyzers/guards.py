"""Effective auth and limiter state (spec §5.2) and edge (reverse proxy / gateway) configs.

The word rules apply to identifiers only, and only to their final dotted component; adapters
never pass string contents, comments or mounted router variables.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

import regex

from app.analyzers.limits import REGEX_TIMEOUT_S
from app.analyzers.model import Evidence, State, cap_evidence
from app.analyzers.textutil import rx_search

AUTH_WORD = regex.compile(
    r"(?i)auth|login|logged|session|token|jwt|guard|protect|verify|permission"
    r"|role|admin_?required|require_?(user|admin)|current_?user|api_?key"
)
LIMIT_WORD = regex.compile(r"(?i)limit|throttle|brute")
NOT_AUTH = frozenset({"get_db", "db", "limiter", "cors", "csrf"})

EDGE_FILES_MAX = 20
_IDENTIFIER_MAX = 256


def _final(identifier: str) -> str:
    return identifier.rsplit(".", 1)[-1][:_IDENTIFIER_MAX]


def _word(rx: regex.Pattern, name: str) -> bool:
    try:
        return rx.search(name, timeout=REGEX_TIMEOUT_S) is not None
    except TimeoutError:
        return False


def auth_word(identifier: str) -> bool:
    """``AUTH_WORD`` on the final dotted component; ``NOT_AUTH`` names (any case) never match."""
    name = _final(identifier)
    return name.lower() not in NOT_AUTH and _word(AUTH_WORD, name)


def limit_word(identifier: str) -> bool:
    """``LIMIT_WORD`` on the final dotted component of an identifier (keyword argument names
    such as ``body_limit`` or ``limit`` are not identifiers here: callers never pass them)."""
    return _word(LIMIT_WORD, _final(identifier))


def resolve_auth(
    route: Sequence[Evidence],
    router: Sequence[Evidence],
    app: Sequence[Evidence],
    *,
    unknown: bool,
    edge: bool,
) -> State:
    """``explicit`` (route/router) > ``global`` (app) > ``heuristic`` (route/router) >
    ``unknown`` > ``edge`` > ``none``; the evidence is the items behind the chosen state."""
    local = [*route, *router]
    explicit = [e for e in local if e.strength == "explicit"]
    if explicit:
        return State("explicit", cap_evidence(explicit))
    if app:
        return State("global", cap_evidence(app))
    heuristic = [e for e in local if e.strength == "heuristic"]
    if heuristic:
        return State("heuristic", cap_evidence(heuristic))
    if unknown:
        return State("unknown")
    if edge:
        return State("edge")
    return State("none")


def resolve_limit(
    route: Sequence[Evidence],
    router: Sequence[Evidence],
    app: Sequence[Evidence],
    *,
    exempt: bool,
    edge: bool,
) -> State:
    """``exempt`` (wins over a global limit) > ``route`` > ``router`` > ``global`` > ``edge``
    > ``none``."""
    if exempt:
        return State("exempt")
    for state, items in (("route", route), ("router", router), ("global", app)):
        if items:
            return State(state, cap_evidence(items))
    if edge:
        return State("edge")
    return State("none")


@dataclass(frozen=True)
class Edge:
    auth: bool = False
    limit: bool = False
    files: tuple[str, ...] = ()

    def to_json(self) -> dict:
        return {"auth": self.auth, "limit": self.limit, "files": list(self.files[:EDGE_FILES_MAX])}


def _keywords(*words: str) -> regex.Pattern:
    """A keyword on a line, before any ``#`` comment, as a whole word."""
    alternatives = "|".join(words)
    return regex.compile(rf"^[^#\n]*?(?<![\w-])(?:{alternatives})(?![\w-])", regex.M)


# nginx: `auth_basic off;` switches basic auth off, so it is not edge auth.
_NGINX_AUTH = _keywords("auth_request", r"auth_basic(?![ \t]+off\b)")
_NGINX_LIMIT = _keywords("limit_req_zone", "limit_req")
_CADDY_AUTH = _keywords("basicauth", "basic_auth", "forward_auth")  # basic_auth: Caddy 2.8+
_CADDY_LIMIT = _keywords("rate_limit")
_TRAEFIK_AUTH = _keywords("forwardAuth", "basicAuth")
_TRAEFIK_LIMIT = _keywords("rateLimit")
# Traefik's camelCase keys are common words elsewhere (an OpenAPI security scheme named
# `basicAuth`, an `x-` extension `rateLimit`), so they count only in a file that is a Traefik
# config: it names traefik (labels, CRDs) or declares `middlewares`.
_TRAEFIK_CONTEXT = regex.compile(r"(?i)traefik|(?<![\w-])middlewares(?![\w-])")
_KONG_LIMIT = _keywords("rate-limiting")
_GATEWAY_LIMIT = _keywords("throttling_rate_limit", "ThrottlingRateLimit")


def _rules(
    rel: str, text: str, counter: Counter
) -> tuple[list[regex.Pattern], list[regex.Pattern]]:
    """(auth patterns, limit patterns) that apply to this file by its name (and, for Traefik
    keys, by its content)."""
    base = rel.replace("\\", "/").rsplit("/", 1)[-1]
    lower = base.lower()
    auth: list[regex.Pattern] = []
    limit: list[regex.Pattern] = []
    if lower.endswith(".conf"):
        auth.append(_NGINX_AUTH)
        limit.append(_NGINX_LIMIT)
    if base.startswith("Caddyfile"):
        auth.append(_CADDY_AUTH)
        limit.append(_CADDY_LIMIT)
    if lower.endswith((".yaml", ".yml", ".toml")):
        limit.append(_KONG_LIMIT)
        if rx_search(_TRAEFIK_CONTEXT, text, counter) is not None:
            auth.append(_TRAEFIK_AUTH)
            limit.append(_TRAEFIK_LIMIT)
    if lower.endswith((".tf", ".json", ".yaml", ".yml")):
        limit.append(_GATEWAY_LIMIT)
    return auth, limit


def scan_edge(texts: Mapping[str, str], counter: Counter) -> Edge:
    """Edge auth (nginx ``auth_request`` / ``auth_basic``, Caddy ``basicauth`` /
    ``forward_auth``, Traefik ``forwardAuth`` / ``basicAuth``) and edge limiters (nginx
    ``limit_req_zone`` / ``limit_req``, Caddy ``rate_limit``, Traefik ``rateLimit``, Kong
    ``rate-limiting``, API Gateway ``throttling_rate_limit`` / ``ThrottlingRateLimit``) in the
    upload's config files, outside ``#`` comments."""
    auth = limit = False
    files: list[str] = []
    for rel in sorted(texts):
        text = texts[rel]
        auth_rx, limit_rx = _rules(rel, text, counter)
        if not auth_rx and not limit_rx:
            continue
        hit_auth = any(rx_search(rx, text, counter) is not None for rx in auth_rx)
        hit_limit = any(rx_search(rx, text, counter) is not None for rx in limit_rx)
        if hit_auth or hit_limit:
            files.append(rel)
        auth = auth or hit_auth
        limit = limit or hit_limit
    return Edge(auth, limit, tuple(files))
