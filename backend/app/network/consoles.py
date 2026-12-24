"""The HTTP phase (`net_http`): landing pages, well-known paths and SPA-safe fingerprints.

Which ports (spec §6.5): open plan ports of the web family (and the other `http` ports), ports
whose plan entry says TLS (unless they speak first, like IMAPS), silent custom and listener
ports, and the ports whose identification probe is HTTP (`http:<name>` / `tls_http:<name>`).
TLS-flagged and silent ports try `https` first, the rest `http`; the other scheme is tried only
when the first gave no usable answer, so a port answering both is recorded once, as `https`.

Per web service: `GET /` (status, `Server`, `X-Powered-By`, HSTS, title, password field,
landing signature, `Location`), then one `GET /vibescan-<16 hex>-check` canary whose 200 answer
becomes the fallback signature (a single-page app answers every path with its shell, which is
then `absent`, never `exposed`), then one `HEAD` canary per extension of the HEAD-only paths
(`/vibescan-<16 hex>-check`, `….sql`, `….sqlite3`), so a catch-all that types its answer by
extension answers a canary exactly as it answers the dump. A HEAD-only path is `absent` when any
canary answered 200 with its media type, whatever the size: proof of a dump is a 200 with a
non-empty, path-specific media type (`application/sql`, an SQLite or archive type, or
`application/octet-stream` no canary got), never `text/plain`, HTML, JSON or no `Content-Type`.
Then tier A, tier B while the HTTP budget keeps room for it, the HEAD-only paths and one more
request, then `HEAD` for those. Services identified by an HTTP identification probe
run that probe's fixed requests instead (spec §6.4) and record `facts`; status-only requests
never read the body. Bodies stay inside this module: only `HttpObs`, `HttpPath` and facts leave
it, and `.env` files leave only their key count and secret-looking key *names*.
"""

from __future__ import annotations

import asyncio
import hashlib
import html
import json
import re
import secrets
from collections.abc import Awaitable, Callable, Iterable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit

from app.netpolicy import EgressDenied
from app.network.banners import NAME_MAX, sanitise
from app.network.http_probe import HttpError, HttpResponse, Method, Scheme, http_request
from app.network.observations import (
    HttpObs,
    HttpPath,
    NetScanPlan,
    PhaseResult,
    PortObs,
    Progress,
    ScanObs,
)
from app.network.ports import NEVER_SEND_PORTS, PortSpec
from app.network.transport import NetTransport
from app.textcheck import FORBIDDEN_CONTROLS

PHASE = "net_http"
TITLE_MAX = 120

TIER_A = (
    "/.env",
    "/.git/HEAD",
    "/admin",
    "/docs",
    "/openapi.json",
    "/swagger-ui/",
    "/graphql",
    "/actuator",
    "/actuator/env",
    "/phpmyadmin/",
    "/adminer.php",
    "/console",
    "/__debug__/",
    "/server-status",
    "/metrics",
    "/login",
)
TIER_B = (
    "/.env.local",
    "/.env.production",
    "/.git/config",
    "/.svn/entries",
    "/.DS_Store",
    "/redoc",
    "/swagger.json",
    "/v3/api-docs",
    "/api-docs",
    "/graphiql",
    "/h2-console",
    "/manager/html",
    "/wp-admin/",
    "/debug/pprof/",
    "/_profiler",
    "/telescope",
    "/phpinfo.php",
    "/elmah.axd",
    "/api/users",
    "/api/admin",
    "/signin",
    "/api/auth/login",
)
HEAD_ONLY = ("/actuator/heapdump", "/backup.sql", "/db.sqlite3")
# One HEAD canary per extension of the HEAD-only paths (`/actuator/heapdump` has none).
HEAD_CANARY_SUFFIXES = ("", ".sql", ".sqlite3")
LOGIN_PATHS = ("/login", "/signin", "/api/auth/login", "/auth/login", "/user/login")

_STOP_REASONS = {"cap_reached": "cap_reached", "wall_exceeded": "time_limit"}
_PASSIVE_FAMILIES = frozenset({"custom", "listener"})
_ADMIN_PATHS = frozenset(
    {
        "/admin",
        "/phpmyadmin/",
        "/adminer.php",
        "/console",
        "/h2-console",
        "/manager/html",
        "/wp-admin/",
    }
)
_HTTPS_REQUIRED = re.compile(
    rb"(?i)plain HTTP request was sent to HTTPS port|speaking plain HTTP to an SSL-enabled"
    rb"|client sent an HTTP request to an HTTPS server"
)


def _noop(_fraction: float) -> None:
    return None


# ---- small text helpers ------------------------------------------------------------------


def _escape_char(ch: str) -> str:
    code = ord(ch)
    if code < 0x100:
        return f"\\x{code:02x}"
    if code < 0x10000:
        return f"\\u{code:04x}"
    return f"\\U{code:08x}"


def _clean(text: str, limit: int) -> str:
    """`text` with control and bidi characters escaped, cut at `limit` at a whole escape."""
    out: list[str] = []
    size = 0
    for ch in text:
        piece = _escape_char(ch) if FORBIDDEN_CONTROLS.fullmatch(ch) else ch
        if size + len(piece) > limit:
            break
        out.append(piece)
        size += len(piece)
    return "".join(out)


_TITLE = re.compile(rb"(?is)<title\b[^>]{0,256}>(.{0,1024}?)</title\s*>")
_PASSWORD = re.compile(rb"(?i)<input\b[^>]{0,256}\btype\s*=\s*[\"']?password\b")


def page_title(body: bytes) -> str | None:
    """The first `<title>`, unescaped, whitespace collapsed, ≤ 120 characters; None if none."""
    found = _TITLE.search(body)
    if found is None:
        return None
    text = " ".join(html.unescape(found.group(1).decode("utf-8", "replace")).split())
    return _clean(text, TITLE_MAX) or None


def has_password_field(body: bytes) -> bool:
    return _PASSWORD.search(body) is not None


def length_bucket(n: int) -> str:
    """`0`, `<1k`, `<16k`, `<64k` or `64k+` (sizes are bucketed, never stored exactly)."""
    if n <= 0:
        return "0"
    if n < 1024:
        return "<1k"
    if n < 16 * 1024:
        return "<16k"
    if n < 64 * 1024:
        return "<64k"
    return "64k+"


def _content_type(resp: HttpResponse) -> str:
    return (resp.header("content-type") or "").lower()


def _looks_html(body: bytes) -> bool:
    return body.lstrip()[:1] == b"<"


def _is_html(resp: HttpResponse) -> bool:
    return "html" in _content_type(resp) or _looks_html(resp.body)


def _json_value(body: bytes) -> Any:
    try:
        return json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None


# ---- .env ---------------------------------------------------------------------------------

_ENV_LINE = re.compile(rb"(?m)^([A-Z][A-Z0-9_]{1,63})=")
_SECRET_NAME = re.compile(r"^(?:[A-Z0-9_]*_(?:SECRET|KEY|TOKEN)|[A-Z0-9_]*PASSWORD[A-Z0-9_]*)$")
_ENV_NAMES_MAX = 20


def env_summary(body: bytes) -> dict:
    """`{"keys": n, "key_names": [...]}`: the dotenv key count and the secret-looking names.

    Names only (never values), and only those like `*_SECRET`, `*_KEY`, `*_TOKEN`,
    `*PASSWORD*` or `DATABASE_URL`. An HTML page is never a dotenv file.
    """
    if _looks_html(body):
        return {"keys": 0, "key_names": []}
    keys = [m.group(1).decode("ascii") for m in _ENV_LINE.finditer(body)]
    names: list[str] = []
    for key in keys:
        secret = key == "DATABASE_URL" or _SECRET_NAME.match(key) is not None
        if secret and key not in names and len(names) < _ENV_NAMES_MAX:
            names.append(key)
    return {"keys": len(keys), "key_names": names}


# ---- path fingerprints (data) -------------------------------------------------------------

Fingerprint = Callable[[HttpResponse], str | None]


def _search(name: str, pattern: bytes, *, html_ok: bool = True) -> Fingerprint:
    compiled = re.compile(pattern)

    def check(resp: HttpResponse) -> str | None:
        if not html_ok and _is_html(resp):
            return None
        return name if compiled.search(resp.body) else None

    return check


def _all_of(name: str, *patterns: bytes, html_ok: bool = True) -> Fingerprint:
    compiled = [re.compile(pattern) for pattern in patterns]

    def check(resp: HttpResponse) -> str | None:
        if not html_ok and _is_html(resp):
            return None
        return name if all(c.search(resp.body) for c in compiled) else None

    return check


def _first(*checks: Fingerprint) -> Fingerprint:
    def check(resp: HttpResponse) -> str | None:
        for one in checks:
            if (name := one(resp)) is not None:
                return name
        return None

    return check


def _dotenv(resp: HttpResponse) -> str | None:
    if _is_html(resp):
        return None
    return "dotenv" if len(_ENV_LINE.findall(resp.body)) >= 2 else None


def _json_keys(name: str, *keys: str) -> Fingerprint:
    def check(resp: HttpResponse) -> str | None:
        value = _json_value(resp.body)
        return name if isinstance(value, dict) and any(k in value for k in keys) else None

    return check


_USER_KEYS = frozenset({"email", "username", "role"})


def _user_records(resp: HttpResponse) -> str | None:
    """A JSON object or array of objects with `email` / `username` / `role` keys."""
    value = _json_value(resp.body)
    if isinstance(value, dict):
        rows = [value, *(v for v in value.values() if isinstance(v, dict))]
        rows += [r for v in value.values() if isinstance(v, list) for r in v[:5]]
    elif isinstance(value, list):
        rows = value[:5]
    else:
        return None
    hit = any(isinstance(row, dict) and _USER_KEYS & set(row) for row in rows)
    return "user_records" if hit else None


_OCTET = "application/octet-stream"
_ARCHIVES = ("application/gzip", "application/x-gzip", "application/zip", "application/x-tar")
_SQL_TYPES = frozenset(("application/sql", "application/x-sql", "text/x-sql", *_ARCHIVES, _OCTET))
_SQLITE_TYPES = frozenset(("application/vnd.sqlite3", "application/x-sqlite3", _OCTET))


def _binary(name: str, media_types: frozenset[str]) -> Fingerprint:
    """HEAD-only paths: a 200 whose media type is one a real file of that kind is sent with,
    and whose declared length is not 0. `text/plain`, HTML, JSON or no `Content-Type` is never
    proof: a catch-all route sends those for any path. (`classify` has already set aside an
    answer whose media type a canary got, so `application/octet-stream` from a server that
    answers everything with it is not proof either.)"""

    def check(resp: HttpResponse) -> str | None:
        if _media_type(resp) not in media_types or _declared_length(resp) == 0:
            return None
        return name

    return check


_ADMIN_TITLE = (
    rb"(?i)<title\b[^>]{0,256}>[^<]{0,256}(?:admin|dashboard|control panel|console|management)"
)
_WERKZEUG = _search("werkzeug_debugger", rb"Werkzeug Debugger|__debugger__")
_SWAGGER_UI = _search("swagger_ui", rb"(?i)swagger-ui")
_REDOC = _search("redoc", rb"(?i)<redoc\b|redoc\.standalone|redoc\.min\.js")
_OPENAPI = _json_keys("openapi", "openapi", "swagger")
_GRAPHQL = _first(
    _search(
        "graphql_explorer",
        rb"(?i)graphiql|GraphQL Playground|apollo sandbox|embeddable-sandbox|apollo-server-landing",
    ),
    _search(
        "graphql_explorer",
        rb"(?i)\"errors\"\s*:.{0,200}(?:must provide (?:a )?query|query (?:is )?missing"
        rb"|no query|GET query missing)",
    ),
)
_ADMIN = _search("admin_page", _ADMIN_TITLE)

FINGERPRINTS: dict[str, Fingerprint] = {
    "/.env": _dotenv,
    "/.env.local": _dotenv,
    "/.env.production": _dotenv,
    "/.git/HEAD": _search("git_head", rb"\A(?:ref: refs/|[0-9a-f]{40}\s*\Z)", html_ok=False),
    "/.git/config": _search("git_config", rb"(?m)^\s*\[core\]", html_ok=False),
    "/.svn/entries": _search("svn_entries", rb"\A(?:\d+\s*\n|<\?xml[^>]{0,256}>\s*<wc-entries)"),
    "/.DS_Store": _search("ds_store", rb"\A\x00\x00\x00\x01Bud1"),
    "/admin": _first(_WERKZEUG, _ADMIN),
    "/docs": _first(_SWAGGER_UI, _REDOC),
    "/openapi.json": _OPENAPI,
    "/swagger-ui/": _SWAGGER_UI,
    "/graphql": _GRAPHQL,
    "/actuator": _json_keys("actuator", "_links"),
    "/actuator/env": _json_keys("actuator_env", "propertySources"),
    "/phpmyadmin/": _search(
        "phpmyadmin", rb"(?i)<title\b[^>]{0,256}>[^<]{0,256}phpMyAdmin|pma_username"
    ),
    "/adminer.php": _search("adminer", rb"(?i)<title\b[^>]{0,256}>[^<]{0,256}Adminer|adminer\.org"),
    "/console": _first(_WERKZEUG, _search("h2_console", rb"H2 Console"), _ADMIN),
    "/__debug__/": _search("django_debug_toolbar", rb"(?i)djDebug|django-debug-toolbar"),
    "/server-status": _search("apache_status", rb"Apache Server Status"),
    "/metrics": _all_of("prometheus_metrics", rb"(?m)^# HELP ", rb"(?m)^# TYPE ", html_ok=False),
    "/redoc": _REDOC,
    "/swagger.json": _OPENAPI,
    "/v3/api-docs": _OPENAPI,
    "/api-docs": _first(_OPENAPI, _SWAGGER_UI),
    "/graphiql": _GRAPHQL,
    "/h2-console": _search("h2_console", rb"H2 Console"),
    "/manager/html": _search("tomcat_manager", rb"Tomcat Web Application Manager"),
    "/wp-admin/": _search("wordpress_admin", rb"(?i)wp-admin|wp-login|wordpress"),
    "/debug/pprof/": _search("pprof", rb"Types of profiles available"),
    "/_profiler": _search(
        "symfony_profiler", rb"(?i)<title\b[^>]{0,256}>[^<]{0,256}Profiler|sf-toolbar"
    ),
    "/telescope": _search("laravel_telescope", rb"(?i)<title\b[^>]{0,256}>[^<]{0,256}Telescope"),
    "/phpinfo.php": _first(
        _all_of("phpinfo", rb"PHP Version", rb"<table"), _search("phpinfo", rb"<title>phpinfo\(\)")
    ),
    "/elmah.axd": _search("elmah", rb"(?i)Error log for|ELMAH"),
    "/api/users": _user_records,
    "/api/admin": _user_records,
    "/actuator/heapdump": _binary("heapdump", frozenset((_OCTET,))),
    "/backup.sql": _binary("sql_dump", _SQL_TYPES),
    "/db.sqlite3": _binary("sqlite_db", _SQLITE_TYPES),
}


def _title_has(word: bytes) -> bytes:
    return rb"(?i)<title\b[^>]{0,256}>[^<]{0,256}" + word


ROOT_SIGNATURES: tuple[tuple[str, re.Pattern[bytes]], ...] = tuple(
    (name, re.compile(pattern))
    for name, pattern in (
        (
            "django_debug",
            rb"because you have <code>DEBUG = True</code>|because DEBUG=True is in your settings",
        ),
        ("werkzeug_debugger", rb"Werkzeug Debugger|__debugger__"),
        (
            "laravel_debug",
            rb"(?i)<title\b[^>]{0,256}>[^<]{0,256}(?:Ignition|Whoops)|window\.ignite"
            rb"|Whoops! There was an error",
        ),
        ("spring_whitelabel", rb"Whitelabel Error Page"),
        ("express_default", rb"<pre>Cannot GET /</pre>"),
        (
            "nextjs_dev",
            rb"\"buildId\"\s*:\s*\"development\"|/_next/static/chunks/react-refresh|nextjs-portal",
        ),
        ("vite_dev", rb"/@vite/client"),
        (
            "directory_listing",
            rb"(?i)<title>\s*Index of /|<h1>\s*Index of /|Directory listing for /",
        ),
        ("phpmyadmin", _title_has(rb"phpMyAdmin")),
        ("adminer", _title_has(rb"Adminer")),
        ("pgadmin", _title_has(rb"pgAdmin")),
        ("grafana", rb"(?i)<title\b[^>]{0,256}>[^<]{0,256}Grafana|grafanaBootData"),
        ("jenkins", _title_has(rb"Jenkins")),
        (
            "kibana",
            rb"(?i)<title\b[^>]{0,256}>[^<]{0,256}(?:Kibana|Elastic)\s*<|kbn-injected-metadata",
        ),
        ("rabbitmq", _title_has(rb"RabbitMQ Management")),
        ("minio", _title_has(rb"MinIO")),
        ("portainer", rb"(?i)<title\b[^>]{0,256}>[^<]{0,256}Portainer|ng-app=\"portainer\""),
        ("gradio", rb"(?i)window\.gradio_config|<gradio-app"),
        ("streamlit", _title_has(rb"Streamlit")),
        ("jupyter", rb"(?i)<title\b[^>]{0,256}>[^<]{0,256}Jupyter|jupyter-config-data"),
    )
)


def landing(body: bytes) -> str | None:
    """The first root signature found in `body` (framework error pages, consoles, listings)."""
    for name, pattern in ROOT_SIGNATURES:
        if pattern.search(body):
            return name
    return None


# ---- classification -----------------------------------------------------------------------


@dataclass(frozen=True)
class Fallback:
    """What a single-page app answers for a path that cannot exist (the canary).

    A HEAD canary's fallback (`head_fallback_of`) has no title or body digest and is only
    compared with `matches_head`."""

    status: int
    bucket: str
    title: str | None
    digest: str
    media_type: str = ""

    def matches(self, resp: HttpResponse) -> bool:
        if resp.status != self.status:
            return False
        if hashlib.sha256(resp.body).hexdigest() == self.digest:
            return True
        # Same shell with a per-request nonce: same title and size class.
        title = page_title(resp.body)
        return title is not None and title == self.title and _bucket(resp) == self.bucket

    def matches_head(self, resp: HttpResponse) -> bool:
        """A HEAD answer like the canary's: same status and media type, whatever its size (a
        catch-all can size its answer by path, so a size class proves nothing)."""
        return resp.status == self.status and _media_type(resp) == self.media_type


def _declared_length(resp: HttpResponse) -> int | None:
    raw = (resp.header("content-length") or "").strip()
    return int(raw) if raw.isdigit() else None


def _bucket(resp: HttpResponse) -> str:
    """The body's size class; a cut body counts at its declared length when that is larger."""
    size = len(resp.body)
    declared = _declared_length(resp)
    if resp.truncated and declared is not None:
        size = max(size, declared)
    return length_bucket(size)


def _head_bucket(resp: HttpResponse) -> str:
    return length_bucket(_declared_length(resp) or 0)


def _media_type(resp: HttpResponse) -> str:
    """The `Content-Type` without parameters, lower-cased (`""` when there is none)."""
    return _content_type(resp).split(";", 1)[0].strip()


def fallback_of(resp: HttpResponse) -> Fallback | None:
    """The canary's answer as a fallback signature; only a 200 counts."""
    if resp.status != 200:
        return None
    return Fallback(
        200,
        _bucket(resp),
        page_title(resp.body),
        hashlib.sha256(resp.body).hexdigest(),
        _media_type(resp),
    )


def head_fallback_of(resp: HttpResponse) -> Fallback | None:
    """A HEAD canary's answer as a HEAD fallback (status and media type); only a 200 counts."""
    if resp.status != 200:
        return None
    return Fallback(200, _head_bucket(resp), None, "", _media_type(resp))


def _location_path(resp: HttpResponse) -> str:
    try:
        return urlsplit(resp.header("location") or "").path
    except ValueError:
        return ""


def classify(
    path: str,
    method: str,
    resp: HttpResponse | None,
    fallback: Fallback | None,
    *,
    head_fallbacks: Iterable[Fallback] = (),
) -> HttpPath:
    """One path's class (spec §6.5): exposed, absent, protected, redirect or error.

    A HEAD answer is `absent` when it has the media type of the GET canary's 200 or of any HEAD
    canary's (`head_fallbacks`), whatever its size; a GET answer is compared with the GET
    canary's only."""
    if resp is None:
        return HttpPath(path, method, None, "error", "0")
    head = method == "HEAD"
    bucket = _head_bucket(resp) if head else _bucket(resp)
    title = None if head else page_title(resp.body)
    status = resp.status
    hp = HttpPath(path, method, status, "absent", bucket, title)
    if status == 200:
        if head:
            seen = (fallback, *head_fallbacks)
            hidden = any(f is not None and f.matches_head(resp) for f in seen)
        else:
            hidden = fallback is not None and fallback.matches(resp)
        if hidden:
            return hp
        check = FINGERPRINTS.get(path)
        signature = check(resp) if check is not None else None
        if signature is None:
            return hp
        hp.cls, hp.signature = "exposed", signature
        if signature == "dotenv":
            hp.extra = env_summary(resp.body)
        elif head:
            hp.extra = {"content_type": sanitise(_content_type(resp).encode("latin-1"))[:NAME_MAX]}
        elif path in _ADMIN_PATHS and _is_html(resp):
            hp.extra = {"password_form": has_password_field(resp.body)}
    elif status in (401, 403):
        hp.cls = "protected"
    elif 300 <= status < 400:
        target = _location_path(resp).rstrip("/") or "/"
        hp.cls = "protected" if target in LOGIN_PATHS else "redirect"
    elif status >= 500:
        hp.cls = "error"
    return hp


# ---- one HTTP service ---------------------------------------------------------------------


@dataclass
class _Service:
    t: NetTransport
    ip: str
    real_port: int
    plan_port: int
    host: str | None
    schemes: tuple[Scheme, ...]
    ident: str | None
    port: PortObs
    scheme: Scheme = "http"
    answered: bool = False  # some request got a response

    async def request(
        self, path: str, method: Method = "GET", *, read_body: bool = True
    ) -> HttpResponse:
        resp = await http_request(
            self.t,
            self.ip,
            self.real_port,
            scheme=self.scheme,
            host=self.host,
            path=path,
            method=method,
            purpose="http",
            host_port=self.plan_port,
            read_body=read_body,
        )
        self.answered = True
        return resp


def _wants_https(resp: HttpResponse) -> bool:
    return resp.status == 400 and _HTTPS_REQUIRED.search(resp.body) is not None


async def _root(svc: _Service) -> HttpResponse | None:
    """`GET /` on the first scheme that answers; `svc.scheme` is left on that scheme."""
    first: tuple[Scheme, HttpResponse] | None = None
    for index, scheme in enumerate(svc.schemes):
        svc.scheme = scheme
        try:
            resp = await svc.request("/")
        except HttpError as exc:
            svc.t.check()  # a socket closed by cancel or kill: stop here
            https_first = svc.schemes[0] == "https"
            if exc.reason == "too_large" or (not https_first and exc.reason == "timeout"):
                break
            continue
        if scheme == "http" and _wants_https(resp) and index + 1 < len(svc.schemes):
            first = (scheme, resp)
            continue
        return resp
    if first is not None:
        svc.scheme, resp = first
        return resp
    return None


def _default_port(scheme: str) -> int:
    return 443 if scheme == "https" else 80


def _location(resp: HttpResponse, svc: _Service) -> str | None:
    """Same-origin `Location` (without query or fragment), else only the other host's name."""
    raw = resp.header("location")
    if raw is None:
        return None
    try:
        parts = urlsplit(raw.strip())
        other_port = parts.port
    except ValueError:
        return None
    if not parts.netloc:
        return sanitise((parts.path or "/").encode("latin-1", "replace"))
    scheme = parts.scheme.lower() or svc.scheme
    other = ((parts.hostname or "").lower(), other_port or _default_port(scheme))
    ours = ((svc.host or svc.ip).lower(), svc.plan_port)
    if scheme == svc.scheme and other == ours:
        text = f"{scheme}://{parts.netloc}{parts.path or '/'}"
        return sanitise(text.encode("latin-1", "replace"))
    return sanitise((parts.hostname or "").encode("latin-1", "replace")) or None


def _header_text(resp: HttpResponse, name: str) -> str | None:
    value = resp.header(name)
    return sanitise(value.encode("latin-1", "replace")) if value is not None else None


def _root_obs(svc: _Service, resp: HttpResponse) -> HttpObs:
    return HttpObs(
        scheme=svc.scheme,
        status=resp.status,
        server=_header_text(resp, "server"),
        x_powered_by=_header_text(resp, "x-powered-by"),
        hsts=resp.header("strict-transport-security") is not None,
        title=page_title(resp.body),
        password_form=has_password_field(resp.body),
        landing=landing(resp.body),
        location=_location(resp, svc) if 300 <= resp.status < 400 else None,
        paths=[],
        error=None,
    )


class _Cut(Exception):
    """The HTTP budget has no room for the rest of this service's paths."""


async def _path(
    svc: _Service,
    path: str,
    method: Method,
    fallback: Fallback | None,
    head_fallbacks: tuple[Fallback, ...] = (),
) -> HttpPath:
    try:
        resp = await svc.request(path, method)
    except HttpError:
        svc.t.check()
        return classify(path, method, None, fallback)
    return classify(path, method, resp, fallback, head_fallbacks=head_fallbacks)


def _canary_path(suffix: str = "") -> str:
    return f"/vibescan-{secrets.token_hex(8)}-check{suffix}"


async def _web(svc: _Service) -> tuple[bool, bool]:
    """Root, the GET and HEAD canaries and the path list; returns (answered, cut)."""
    root = await _root(svc)
    if root is None:
        return False, False
    obs = svc.port.http = _root_obs(svc, root)
    fallback: Fallback | None = None
    head_fallbacks: list[Fallback] = []
    try:
        canary = await svc.request(_canary_path())
    except HttpError:
        svc.t.check()
    else:
        fallback = fallback_of(canary)
    for suffix in HEAD_CANARY_SUFFIXES:
        try:
            head_canary = await svc.request(_canary_path(suffix), "HEAD")
        except HttpError:
            svc.t.check()
        else:
            found = head_fallback_of(head_canary)
            if found is not None:
                head_fallbacks.append(found)
    for path in TIER_A:
        obs.paths.append(await _path(svc, path, "GET", fallback))
    cut = False
    for path in TIER_B:
        if svc.t.remaining("http") < len(TIER_B) + len(HEAD_ONLY) + 1:
            cut = True
            break
        obs.paths.append(await _path(svc, path, "GET", fallback))
    for path in HEAD_ONLY:
        if svc.t.remaining("http") < 1:
            cut = True
            break
        obs.paths.append(await _path(svc, path, "HEAD", fallback, tuple(head_fallbacks)))
    if cut:
        obs.error = "cap_reached"
    return True, cut


# ---- identification requests (spec §6.4) --------------------------------------------------


def _version_of(body: bytes, key: str) -> str | None:
    value = _json_value(body)
    found = value.get(key) if isinstance(value, dict) else None
    if not isinstance(found, str) or not found:
        return None
    return sanitise(found.encode("utf-8", "replace"))[:NAME_MAX] or None


async def _docker(svc: _Service) -> None:
    ping = await svc.request("/_ping")
    ok = ping.status == 200 and ping.body.strip() == b"OK"
    svc.port.facts["docker_open"] = ok
    if not ok:
        return
    version = await svc.request("/version")
    engine = _version_of(version.body, "Version") if version.status == 200 else None
    if engine is not None:
        svc.port.facts["engine_version"] = engine


_AUTH_STATUSES = (401, 403)  # spec §6.4: the service demanded a password


def _auth_required(svc: _Service, resp: HttpResponse) -> None:
    """Record a 401/403 as a confirmed password requirement (the mapper then raises nothing)."""
    if resp.status in _AUTH_STATUSES:
        svc.port.facts["auth_required"] = True


async def _elasticsearch(svc: _Service) -> None:
    root = await svc.request("/")
    svc.port.facts["es_open"] = root.status == 200 and b'"cluster_name"' in root.body
    _auth_required(svc, root)


async def _couchdb(svc: _Service) -> None:
    root = await svc.request("/")
    _auth_required(svc, root)  # `require_valid_user`: a 401 on `/` itself, no welcome body
    if root.status != 200 or b"couchdb" not in root.body.lower():
        return
    dbs = await svc.request("/_all_dbs", read_body=False)
    svc.port.facts["couch_admin_party"] = dbs.status == 200
    _auth_required(svc, dbs)


async def _etcd(svc: _Service) -> None:
    resp = await svc.request("/version")
    svc.port.facts["etcd_open"] = resp.status == 200 and b"etcd" in resp.body


def _api(path: str) -> Callable[[_Service], Awaitable[None]]:
    async def probe(svc: _Service) -> None:
        resp = await svc.request(path)
        svc.port.facts["api_open"] = resp.status == 200

    return probe


def _open(
    path: str, *, ok: tuple[int, ...] = (200,), auth: bool = False
) -> Callable[[_Service], Awaitable[None]]:
    async def probe(svc: _Service) -> None:
        resp = await svc.request(path, read_body=False)
        svc.port.facts["open"] = resp.status in ok
        if auth:
            _auth_required(svc, resp)

    return probe


async def _ollama(svc: _Service) -> None:
    resp = await svc.request("/api/version")
    svc.port.facts["local_ai"] = resp.status == 200 and b"version" in resp.body


async def _lmstudio(svc: _Service) -> None:
    resp = await svc.request("/v1/models", read_body=False)
    svc.port.facts["local_ai"] = resp.status == 200


async def _inspector(svc: _Service) -> None:
    resp = await svc.request("/json/version")
    svc.port.facts["inspector_open"] = resp.status == 200 and b"Protocol-Version" in resp.body


async def _jupyter(svc: _Service) -> None:
    api = await svc.request("/api")
    if api.status != 200:
        svc.port.facts["jupyter_no_token"] = False
        return
    kernels = await svc.request("/api/kernels", read_body=False)
    svc.port.facts["jupyter_no_token"] = kernels.status == 200


async def _kube(svc: _Service) -> None:
    resp = await svc.request("/version", read_body=False)
    svc.port.facts["k8s_version_status"] = resp.status


async def _kubelet(svc: _Service) -> None:
    resp = await svc.request("/pods", read_body=False)
    svc.port.facts["kubelet_pods_status"] = resp.status


IDENTIFICATIONS: dict[str, Callable[[_Service], Awaitable[None]]] = {
    "docker": _docker,
    "elasticsearch": _elasticsearch,
    "couchdb": _couchdb,
    "etcd": _etcd,
    "consul": _api("/v1/status/leader"),
    "vault": _api("/v1/sys/health"),
    "prometheus": _api("/api/v1/status/buildinfo"),
    "qdrant": _open("/collections", auth=True),
    "influxdb": _open("/ping", ok=(200, 204)),
    "clickhouse": _open("/ping"),
    "neo4j": _open("/"),
    "ollama": _ollama,
    "lmstudio": _lmstudio,
    "inspector": _inspector,
    "jupyter": _jupyter,
    "kube": _kube,
    "kubelet": _kubelet,
}


async def _identify(svc: _Service) -> bool:
    """The probe's fixed requests; True when the first one was answered."""
    try:
        await IDENTIFICATIONS[svc.ident or ""](svc)
    except HttpError:
        svc.t.check()  # a socket closed by cancel or kill: stop here
    return svc.answered


# ---- the phase ----------------------------------------------------------------------------


def _schemes(spec: PortSpec, port: PortObs) -> tuple[tuple[Scheme, ...], str | None] | None:
    """The schemes to try (in order) and the identification name, or None to leave the port."""
    if spec.connect_only or spec.port in NEVER_SEND_PORTS:
        return None
    probe = spec.id_probe or ""
    kind, _, name = probe.partition(":")
    if kind == "tls_http" and name in IDENTIFICATIONS:
        return ("https",), name
    if kind == "http" and name in IDENTIFICATIONS:
        return ("http",), name
    if spec.http:
        return (("https", "http") if spec.tls else ("http", "https")), None
    if spec.tls and not spec.speaks_first:
        return ("https", "http"), None
    if spec.family in _PASSIVE_FAMILIES and port.banner is None:
        return ("https", "http"), None
    return None


def http_services(t: NetTransport, plan: NetScanPlan, obs: ScanObs) -> list[_Service]:
    out: list[_Service] = []
    for planned in plan.ports:
        target = obs.targets.get(planned.ip)
        port = target.ports.get(planned.spec.port) if target is not None else None
        if port is None or port.state != "open":
            continue
        chosen = _schemes(planned.spec, port)
        if chosen is None:
            continue
        schemes, ident = chosen
        out.append(
            _Service(
                t=t,
                ip=planned.ip,
                real_port=planned.real_port,
                plan_port=planned.spec.port,
                host=plan.host,
                schemes=schemes,
                ident=ident,
                port=port,
                scheme=schemes[0],
            )
        )
    return out


async def run_http(
    t: NetTransport, plan: NetScanPlan, obs: ScanObs, *, progress: Progress = _noop
) -> PhaseResult:
    """Load the landing page and the well-known paths of every HTTP service."""
    if not plan.probes.http:
        return PhaseResult("skipped", "probe_off")
    services = http_services(t, plan, obs)
    total = len(services)
    if total == 0:
        return PhaseResult("skipped", "no_http_service", 0, 0)
    pending: Iterable[_Service] = iter(services)
    stop: str | None = None
    cut = False
    answered = 0
    finished = 0

    async def one(svc: _Service) -> None:
        nonlocal stop, cut, answered
        if stop is not None:
            return
        svc.port.probed.add(PHASE)
        try:
            if svc.ident is not None:
                ok = await _identify(svc)
            else:
                ok, was_cut = await _web(svc)
                cut = cut or was_cut
        except EgressDenied as exc:
            reason = _STOP_REASONS.get(exc.code)
            if reason is None:
                raise  # cancelled, killed, not_allowed: the scan ends
            stop = stop or reason
            if svc.port.http is not None:
                svc.port.http.error = reason
            ok = svc.answered
        if ok:
            answered += 1

    async def worker() -> None:
        nonlocal finished
        for svc in pending:  # shared by every worker: each service is taken once
            await one(svc)
            finished += 1
            progress(finished / total)

    workers = [asyncio.create_task(worker()) for _ in range(min(t.caps.concurrency, total))]
    try:
        await asyncio.gather(*workers)
    except BaseException:
        for task in workers:
            task.cancel()
        await asyncio.gather(*workers, return_exceptions=True)
        raise
    if stop is not None:
        return PhaseResult("partial", stop, answered, total)
    if answered == 0:
        return PhaseResult("skipped", "no_http_service", 0, total)
    if cut:
        return PhaseResult("partial", "cap_reached", answered, total)
    return PhaseResult("ran", None, answered, total)
