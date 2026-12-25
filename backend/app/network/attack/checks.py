"""Pure judges for the local attack: they read responses and say what is wrong. No I/O here.

Every check is read-only. Probes only use GET, HEAD, OPTIONS and TRACE with harmless marker
values, so attacking your own app never changes its data.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlsplit

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class Finding:
    check: str
    title: str
    severity: str
    url: str
    evidence: str
    detail: str
    fix: str
    owasp: str = ""
    confidence: str = "high"  # "high" | "medium" | "low"
    also: list[str] = field(default_factory=list)  # other places with the same problem

    def key(self) -> tuple[str, str]:
        return (self.check, self.url)

    def to_json(self) -> dict[str, Any]:
        return {
            "check": self.check,
            "title": self.title,
            "severity": self.severity,
            "url": self.url,
            "evidence": self.evidence[:600],
            "detail": self.detail,
            "fix": self.fix,
            "owasp": self.owasp,
            "confidence": self.confidence,
            "also": self.also[:20],
        }


# --- HTML link extraction -----------------------------------------------------------------------


@dataclass
class Form:
    action: str
    method: str
    inputs: list[str]
    has_password: bool
    values: dict[str, str] = field(default_factory=dict)  # what the page pre-filled
    passwords: list[str] = field(default_factory=list)  # names of the password boxes


@dataclass
class PageLinks:
    links: list[str] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    forms: list[Form] = field(default_factory=list)


class _LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.out = PageLinks()
        self._form: Form | None = None

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        a = {k.lower(): (v or "") for k, v in attrs}
        if tag in ("a", "link", "area") and a.get("href"):
            self.out.links.append(a["href"])
        elif tag in ("iframe", "frame") and a.get("src"):
            self.out.links.append(a["src"])
        elif tag == "script" and a.get("src"):
            self.out.scripts.append(a["src"])
        elif tag == "form":
            self._form = Form(
                action=a.get("action", ""),
                method=(a.get("method") or "get").lower(),
                inputs=[],
                has_password=False,
            )
            self.out.forms.append(self._form)
        elif tag in ("input", "textarea", "select") and self._form is not None:
            if a.get("name"):
                self._form.inputs.append(a["name"])
                self._form.values[a["name"]] = a.get("value", "")
            if a.get("type", "").lower() == "password":
                self._form.has_password = True
                self._form.passwords.append(a.get("name", ""))

    def handle_endtag(self, tag: str) -> None:
        if tag == "form":
            self._form = None


def parse_html(text: str) -> PageLinks:
    parser = _LinkParser()
    try:
        parser.feed(text[:600_000])
        parser.close()
    except Exception:  # noqa: BLE001 - broken HTML still yields what was parsed
        pass
    return parser.out


def has_password_field(text: str) -> bool:
    return bool(re.search(r"(?i)<input[^>]+type\s*=\s*[\"']?password", text))


_API_PATH = re.compile(
    r"""["'`](/(?:api|v1|v2|rest|graphql)(?:/(?:[A-Za-z0-9_\-.~:@{}]|\$\{[^{}`]{1,80}\})*)*)"""
    r"""(?:\?[^"'`\s]*)?["'`]"""
)
_PLACEHOLDER = re.compile(r"\$\{[^{}]*\}|\{[^{}/]*\}|(?<=/):[A-Za-z_]\w*")


def fill_path(path: str) -> str:
    """`/api/users/${id}`, `/users/{id}` and `/users/:id` with 1 where the value goes."""
    return _PLACEHOLDER.sub("1", path)


def api_paths(text: str) -> list[str]:
    seen: list[str] = []
    for m in _API_PATH.finditer(text[:2_000_000]):
        path = fill_path(m.group(1)).rstrip("/") or "/"
        if path not in seen and not set(path) & set("${}:") and len(path) < 200:
            seen.append(path)
    return seen


_IMPORT = re.compile(
    r"""(?:\bfrom\s*|\bimport\s*\(?\s*)["']((?:\.{0,2}/)[^"'\s]+\.(?:[cm]?[jt]sx?|vue|svelte)"""
    r"""(?:\?[^"'\s]*)?)["']"""
)


def script_imports(text: str) -> list[str]:
    """Other scripts of the app that this one loads (dev servers send one file per module)."""
    found = dict.fromkeys(m.group(1) for m in _IMPORT.finditer(text[:2_000_000]))
    return [f for f in found if "node_modules" not in f and not f.startswith("/@")]


_LOCAL_URL = re.compile(r"""\bhttps?://(?:localhost|127\.0\.0\.1):(\d{2,5})\b""")


def local_ports(text: str) -> list[int]:
    """Ports of other local servers the app talks to, usually its own back end."""
    ports = (int(m.group(1)) for m in _LOCAL_URL.finditer(text[:2_000_000]))
    return list(dict.fromkeys(p for p in ports if 0 < p < 65536))


# Following these could log the tester out or change data, even with a plain GET.
RISKY_PATH = re.compile(
    r"(?i)(log-?_?out|sign-?_?out|delete|remove|destroy|cancel|unsubscribe|deactivate|reset|"
    r"purge|wipe|clear|approve|reject|confirm|send|pay|checkout|refund|revoke|disable)"
)


def same_origin_path(base_url: str, ref: str, origin_host: str) -> str | None:
    """`ref` resolved against `base_url`, as a path+query, when it stays on the target."""
    ref = ref.strip()
    if not ref or ref.startswith(("#", "javascript:", "mailto:", "tel:", "data:", "blob:")):
        return None
    full = urljoin(base_url, ref)
    parts = urlsplit(full)
    if parts.scheme not in ("http", "https"):
        return None
    if parts.netloc and parts.netloc.lower() != origin_host.lower():
        return None
    path = parts.path or "/"
    return path + ("?" + parts.query if parts.query else "")


def query_params(path: str) -> list[str]:
    return [k for k, _ in parse_qsl(urlsplit(path).query, keep_blank_values=True)]


# --- signatures ---------------------------------------------------------------------------------

SQL_ERRORS = re.compile(
    r"(?i)(you have an error in your sql syntax|warning: mysql|mysqli?_|sqlstate\[|"
    r"unclosed quotation mark after the character string|quoted string not properly terminated|"
    r"syntax error at or near|unterminated quoted string|pg::syntaxerror|psycopg2?\.errors|"
    r"sqlite3?\.operationalerror|sqlite_error|unrecognized token:|near \"[^\"]*\": syntax error|"
    r"ora-0\d{4}|microsoft ole db provider for (sql server|odbc)|odbc sql server driver|"
    r"sequelizedatabaseerror|prismaclientknownrequesterror|knex: |er_parse_error|"
    r"incorrect syntax near|sql syntax.*mariadb)"
)

STACK_TRACES = re.compile(
    r"(Traceback \(most recent call last\)|"
    r"\bat [\w$.<>]+ \((?:[A-Za-z]:)?[\\/][^()\n]+\.(?:js|ts|mjs|cjs):\d+:\d+\)|"
    r"Exception in thread \"|java\.lang\.\w+Exception|"
    r"System\.\w+Exception|"
    r"<b>(?:Fatal|Parse) error</b>:|Stack trace:\s*\n\s*#0|"
    r"Werkzeug Debugger|You're seeing this error because you have <code>DEBUG = True|"
    r"ActionController::RoutingError|"
    r"node_modules[\\/][^\s\"'<]+\.js:\d+)"
)

# Errors that only a stray quote causes (a plain number never does).
QUOTE_BREAK = re.compile(
    r"(?i)(unrecognized token|unterminated quoted string|unclosed quotation mark|"
    r"quoted string not properly terminated|syntax error at or near \"?'|near \"'|"
    r"right syntax to use near '|incorrect syntax near ')"
)

TRAVERSAL_HITS = re.compile(r"(root:[x*!]?:0:0:|\[fonts\]|for 16-bit app support|\[boot loader\])")


def sql_error(text: str) -> str | None:
    m = SQL_ERRORS.search(text)
    return _around(text, m.start(), m.end()) if m else None


def xss_in_attribute(text: str, marker: str) -> bool:
    """The marker sits in a quoted attribute and its own quote closed it: `x="vsx" vsxq=..."`."""
    m = re.escape(marker)
    return bool(re.search(rf"""<[a-zA-Z][^<>]*=(?:"[^"<>]*{m}" {m}q=|'[^'<>]*{m}' {m}q=)""", text))


def stack_trace(text: str) -> str | None:
    m = STACK_TRACES.search(text)
    return _around(text, m.start(), m.end()) if m else None


def _around(text: str, start: int, end: int, pad: int = 80) -> str:
    snippet = text[max(0, start - pad) : min(len(text), end + pad)]
    return " ".join(snippet.split())


# --- sensitive files ----------------------------------------------------------------------------


def _env_file(text: str) -> bool:
    lines = [
        ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")
    ]
    if not lines or "<html" in text[:500].lower():
        return False
    assigns = [ln for ln in lines if re.match(r"^(export\s+)?[A-Z_][A-Z0-9_]*\s*=", ln)]
    return len(assigns) >= 1 and len(assigns) >= len(lines) * 0.6


def _sqlish(text: str) -> bool:
    return bool(re.search(r"(?i)\b(create table|insert into|drop table)\b", text[:20000]))


@dataclass(frozen=True)
class SensitiveFile:
    path: str
    severity: str
    title: str
    detail: str
    fix: str
    test: Any  # (text: str, raw: bytes) -> bool


SENSITIVE_FILES: tuple[SensitiveFile, ...] = (
    *(
        SensitiveFile(
            p,
            "critical",
            f"Your {p.lstrip('/')} file can be downloaded",
            "Anyone who can reach the app can read every secret in it: database passwords, "
            "API keys, signing secrets.",
            "Never serve the project folder. Serve only the build/public folder, keep .env "
            "outside it, and rotate every key that was in the file.",
            lambda t, r: _env_file(t),
        )
        for p in ("/.env", "/.env.local", "/.env.development", "/.env.production", "/.env.backup")
    ),
    SensitiveFile(
        "/.git/config",
        "high",
        "Your .git folder is public",
        "The whole source code and its history (including deleted secrets) can be downloaded "
        "with tools like git-dumper.",
        "Block /.git in the web server or don't serve the project root.",
        lambda t, r: "[core]" in t or "[remote " in t,
    ),
    SensitiveFile(
        "/.git/HEAD",
        "high",
        "Your .git folder is public",
        "The whole source code and its history can be downloaded.",
        "Block /.git in the web server or don't serve the project root.",
        lambda t, r: t.startswith("ref: refs/"),
    ),
    SensitiveFile(
        "/.npmrc",
        "critical",
        "Your .npmrc (with a registry token) is public",
        "An npm auth token lets someone publish packages as you.",
        "Remove .npmrc from the served folder and revoke the token on npmjs.com.",
        lambda t, r: "_authToken" in t or "_auth=" in t,
    ),
    SensitiveFile(
        "/.aws/credentials",
        "critical",
        "AWS credentials can be downloaded",
        "These keys give access to your AWS account.",
        "Stop serving the home/project folder and deactivate the keys in AWS IAM now.",
        lambda t, r: "aws_access_key_id" in t.lower(),
    ),
    SensitiveFile(
        "/id_rsa",
        "critical",
        "A private SSH key can be downloaded",
        "Anyone can log in wherever this key is trusted.",
        "Remove it from the served folder and replace the key.",
        lambda t, r: "PRIVATE KEY-----" in t,
    ),
    SensitiveFile(
        "/.htpasswd",
        "high",
        "The .htpasswd password file is public",
        "Password hashes can be cracked offline.",
        "Move .htpasswd outside the web root.",
        lambda t, r: bool(re.search(r"^[^:\s]+:(\$apr1\$|\$2[aby]\$|\{SHA\})", t, re.M)),
    ),
    *(
        SensitiveFile(
            p,
            "high",
            f"A database file ({p.lstrip('/')}) can be downloaded",
            "The whole database, with user data and password hashes, can be copied.",
            "Keep database files outside the served folder.",
            lambda t, r: r.startswith(b"SQLite format 3"),
        )
        for p in (
            "/db.sqlite",
            "/db.sqlite3",
            "/database.sqlite",
            "/database.db",
            "/app.db",
            "/data.db",
            "/dev.db",
        )
    ),
    *(
        SensitiveFile(
            p,
            "high",
            f"A database dump ({p.lstrip('/')}) can be downloaded",
            "A SQL dump holds all the data of the database.",
            "Delete dumps from the served folder.",
            lambda t, r: _sqlish(t),
        )
        for p in ("/dump.sql", "/backup.sql", "/database.sql", "/db.sql")
    ),
    *(
        SensitiveFile(
            p,
            "high",
            f"A backup archive ({p.lstrip('/')}) can be downloaded",
            "Backups usually contain the source code and its secrets.",
            "Delete backups from the served folder.",
            lambda t, r: r.startswith(b"PK\x03\x04") or r.startswith(b"\x1f\x8b"),
        )
        for p in ("/backup.zip", "/site.zip", "/www.zip", "/backup.tar.gz", "/source.zip")
    ),
    SensitiveFile(
        "/docker-compose.yml",
        "medium",
        "docker-compose.yml is public",
        "It often lists database passwords and internal service names.",
        "Don't serve the project root.",
        lambda t, r: "services:" in t and "<html" not in t[:300].lower(),
    ),
    SensitiveFile(
        "/phpinfo.php",
        "medium",
        "phpinfo() is public",
        "It shows server paths, versions and environment variables.",
        "Delete phpinfo.php.",
        lambda t, r: "phpinfo()" in t or "PHP Version" in t,
    ),
    SensitiveFile(
        "/server-status",
        "medium",
        "Apache server-status is public",
        "It shows every request the server handles, including private URLs.",
        "Restrict mod_status to localhost-only admin access.",
        lambda t, r: "Apache Server Status" in t,
    ),
    SensitiveFile(
        "/web.config",
        "medium",
        "web.config is public",
        "It can hold connection strings and machine keys.",
        "Block it in the server configuration.",
        lambda t, r: "<configuration" in t,
    ),
    SensitiveFile(
        "/.DS_Store",
        "low",
        ".DS_Store is public",
        "It lists the file names in the folder, which helps find hidden files.",
        "Delete .DS_Store files and add them to .gitignore.",
        lambda t, r: r[4:8] == b"Bud1",
    ),
)


# --- debug and admin endpoints ------------------------------------------------------------------


@dataclass(frozen=True)
class Endpoint:
    path: str
    severity: str
    title: str
    detail: str
    fix: str
    test: Any  # (status: int, text: str) -> bool
    confidence: str = "high"


DEBUG_ENDPOINTS: tuple[Endpoint, ...] = (
    Endpoint(
        "/console",
        "critical",
        "The Werkzeug debug console is open",
        "Anyone who reaches it can run any Python code on your computer.",
        "Never run Flask with debug=True where others can connect; set FLASK_DEBUG=0.",
        lambda s, t: s == 200 and "Werkzeug" in t and "console" in t.lower(),
    ),
    Endpoint(
        "/actuator/env",
        "high",
        "Spring Boot actuator /env is open",
        "It shows configuration values, sometimes including passwords.",
        "Expose only health/info actuator endpoints, or put them behind authentication.",
        lambda s, t: s == 200 and "propertySources" in t,
    ),
    Endpoint(
        "/actuator/heapdump",
        "high",
        "Spring Boot heap dump is open",
        "A heap dump contains everything in memory: sessions, passwords, keys.",
        "Disable the heapdump endpoint.",
        lambda s, t: s == 200 and len(t) > 0,
        "medium",
    ),
    Endpoint(
        "/actuator",
        "medium",
        "Spring Boot actuator endpoints are listed",
        "It shows which management endpoints are switched on.",
        "Expose only health/info actuator endpoints.",
        lambda s, t: s == 200 and "_links" in t,
    ),
    Endpoint(
        "/graphql?query=%7B__schema%7BqueryType%7Bname%7D%7D%7D",
        "medium",
        "GraphQL introspection is open",
        "Anyone can download your full API schema, including hidden admin queries.",
        "Turn off introspection in production (e.g. introspection: false in Apollo).",
        lambda s, t: s == 200 and "__schema" in t and "queryType" in t,
    ),
    Endpoint(
        "/metrics",
        "low",
        "Prometheus metrics are public",
        "Metrics reveal routes, traffic and internal names.",
        "Serve /metrics on a separate admin port or behind auth.",
        lambda s, t: s == 200 and "# HELP" in t and "# TYPE" in t,
    ),
    Endpoint(
        "/__debug__/",
        "high",
        "Django debug toolbar is reachable",
        "It shows SQL queries, settings and request data.",
        "Only enable the toolbar for INTERNAL_IPS in development.",
        lambda s, t: s == 200 and "djDebug" in t,
    ),
)

API_DOC_PATHS = (
    "/docs",
    "/swagger",
    "/swagger-ui.html",
    "/swagger-ui/",
    "/api-docs",
    "/openapi.json",
    "/redoc",
    "/api/docs",
)
ADMIN_PATHS = (
    "/admin",
    "/admin/",
    "/administrator",
    "/dashboard/admin",
    "/api/admin",
    "/admin/users",
    "/manage",
)
LISTING_PATHS = (
    "/",
    "/static/",
    "/uploads/",
    "/files/",
    "/public/",
    "/assets/",
    "/images/",
    "/backup/",
)


def is_listing(text: str) -> bool:
    return (
        bool(re.search(r"(?i)<title>\s*(index of /|directory listing for)", text))
        or "Index of /" in text[:2000]
    )


def looks_admin(text: str) -> bool:
    return bool(re.search(r"(?i)\b(admin|administrator|users?|manage|dashboard)\b", text[:50000]))


# --- headers, cookies, CORS ---------------------------------------------------------------------


def header_findings(url: str, headers: dict[str, str], *, html: bool, https: bool) -> list[Finding]:
    h = {k.lower(): v for k, v in headers.items()}
    out: list[Finding] = []
    csp = h.get("content-security-policy", "")
    if html and not csp:
        out.append(
            Finding(
                "header-csp",
                "No Content-Security-Policy",
                "medium",
                url,
                "header missing",
                "Without a CSP, any XSS bug can load scripts from anywhere and steal sessions.",
                "Add a Content-Security-Policy header, starting with default-src 'self'. "
                "In Express use helmet(); in Next.js set it in next.config.js headers().",
                "A05 Security Misconfiguration",
            )
        )
    if html and "x-frame-options" not in h and "frame-ancestors" not in csp:
        out.append(
            Finding(
                "header-frame",
                "Page can be framed (clickjacking)",
                "medium",
                url,
                "no X-Frame-Options or frame-ancestors",
                "Another site can load your app in an invisible frame and trick users into "
                "clicking buttons.",
                "Send X-Frame-Options: DENY or CSP frame-ancestors 'none'.",
                "A05 Security Misconfiguration",
            )
        )
    if h.get("x-content-type-options", "").lower() != "nosniff":
        out.append(
            Finding(
                "header-nosniff",
                "No X-Content-Type-Options: nosniff",
                "low",
                url,
                "header missing",
                "Browsers may guess file types and run an uploaded file as a script.",
                "Send X-Content-Type-Options: nosniff.",
                "A05 Security Misconfiguration",
            )
        )
    if html and "referrer-policy" not in h:
        out.append(
            Finding(
                "header-referrer",
                "No Referrer-Policy",
                "low",
                url,
                "header missing",
                "Full URLs, including tokens in query strings, leak to other sites through the "
                "Referer header.",
                "Send Referrer-Policy: strict-origin-when-cross-origin.",
                "A05 Security Misconfiguration",
            )
        )
    if https and "strict-transport-security" not in h:
        out.append(
            Finding(
                "header-hsts",
                "No Strict-Transport-Security",
                "low",
                url,
                "header missing",
                "Browsers may be downgraded to plain HTTP on first visit.",
                "Send Strict-Transport-Security: max-age=31536000; includeSubDomains.",
                "A02 Cryptographic Failures",
            )
        )
    for name in ("server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version"):
        value = h.get(name, "")
        if value and (name != "server" or re.search(r"\d", value)):
            out.append(
                Finding(
                    "header-version",
                    "Server reveals its software version",
                    "low",
                    url,
                    f"{name}: {value}",
                    "Version numbers tell attackers exactly which known bugs to try.",
                    "Remove the header (Express: app.disable('x-powered-by'); nginx: "
                    "server_tokens off).",
                    "A05 Security Misconfiguration",
                )
            )
            break
    return out


SESSIONISH = re.compile(r"(?i)(sess|sid|token|auth|jwt|login|user|remember)")


def cookie_findings(url: str, set_cookies: Iterable[str], *, https: bool) -> list[Finding]:
    out: list[Finding] = []
    for raw in set_cookies:
        name = raw.split("=", 1)[0].strip()
        attrs = [a.strip().lower() for a in raw.split(";")[1:]]
        flags = {a.split("=", 1)[0] for a in attrs}
        sessionish = bool(SESSIONISH.search(name))
        if sessionish and "httponly" not in flags:
            out.append(
                Finding(
                    "cookie-httponly",
                    f"Cookie '{name}' can be read by JavaScript",
                    "medium",
                    url,
                    raw[:200],
                    "Any XSS bug can steal this session cookie and log in as the user.",
                    "Set the HttpOnly flag on session cookies.",
                    "A05 Security Misconfiguration",
                )
            )
        if sessionish and "samesite" not in flags:
            out.append(
                Finding(
                    "cookie-samesite",
                    f"Cookie '{name}' has no SameSite",
                    "low",
                    url,
                    raw[:200],
                    "Other sites can make requests that carry this cookie (CSRF).",
                    "Set SameSite=Lax (or Strict) on session cookies.",
                    "A01 Broken Access Control",
                )
            )
        if https and sessionish and "secure" not in flags:
            out.append(
                Finding(
                    "cookie-secure",
                    f"Cookie '{name}' is sent over plain HTTP",
                    "medium",
                    url,
                    raw[:200],
                    "The cookie can be sniffed on any network that downgrades to HTTP.",
                    "Set the Secure flag on session cookies.",
                    "A02 Cryptographic Failures",
                )
            )
    return out


EVIL_ORIGIN = "http://evil.vibescan.test"


def cors_finding(url: str, headers: dict[str, str]) -> Finding | None:
    h = {k.lower(): v for k, v in headers.items()}
    allow = h.get("access-control-allow-origin", "")
    creds = h.get("access-control-allow-credentials", "").lower() == "true"
    if allow == EVIL_ORIGIN:
        return Finding(
            "cors-reflect",
            "CORS trusts any website" + (" with logged-in users' cookies" if creds else ""),
            "high" if creds else "medium",
            url,
            f"Access-Control-Allow-Origin: {allow}"
            + ("; Access-Control-Allow-Credentials: true" if creds else ""),
            "Your app echoes back whatever Origin it gets, so any website a user visits can call "
            "your "
            "API" + (" as that user and read the replies." if creds else " and read the replies."),
            "Allow only your own front-end origins (a fixed list), never reflect the Origin "
            "header.",
            "A01 Broken Access Control",
        )
    if allow == "null":
        return Finding(
            "cors-null",
            "CORS trusts the 'null' origin",
            "medium",
            url,
            "Access-Control-Allow-Origin: null",
            "Sandboxed iframes and local files send Origin: null, so attackers can use them to "
            "call your API.",
            "Remove 'null' from allowed origins.",
            "A01 Broken Access Control",
        )
    return None


# --- secrets in client-side code ----------------------------------------------------------------

SECRET_PATTERNS: tuple[tuple[str, str, str, re.Pattern[str]], ...] = (
    ("AWS access key", "critical", "secret-aws", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    (
        "Stripe live secret key",
        "critical",
        "secret-stripe",
        re.compile(r"\b(sk|rk)_live_[0-9A-Za-z]{20,}"),
    ),
    (
        "Stripe test secret key",
        "medium",
        "secret-stripe-test",
        re.compile(r"\bsk_test_[0-9A-Za-z]{20,}"),
    ),
    (
        "Anthropic API key",
        "critical",
        "secret-anthropic",
        re.compile(r"\bsk-ant-[A-Za-z0-9_\-]{20,}"),
    ),
    (
        "OpenAI API key",
        "critical",
        "secret-openai",
        re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_\-]{32,}"),
    ),
    ("GitHub token", "critical", "secret-github", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}")),
    ("Slack token", "critical", "secret-slack", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}")),
    (
        "Private key",
        "critical",
        "secret-private-key",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
    ),
    ("Google API key", "medium", "secret-google", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    (
        "SendGrid API key",
        "critical",
        "secret-sendgrid",
        re.compile(r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b"),
    ),
    (
        "Twilio auth token",
        "high",
        "secret-twilio",
        re.compile(r"(?i)twilio[^\n]{0,40}['\"][0-9a-f]{32}['\"]"),
    ),
)

_JWT = re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}")
_GENERIC = re.compile(
    r"""(?i)["']?(?:api[_-]?secret|client[_-]?secret|secret[_-]?key|private[_-]?key|db[_-]?password|database[_-]?password|admin[_-]?password)["']?\s*[:=]\s*["']([^"'\s]{10,})["']"""
)


def mask(value: str) -> str:
    return value[:8] + "…" + f"({len(value)} chars)" if len(value) > 10 else value[:3] + "…"


def _jwt_role(token: str) -> str | None:
    try:
        payload = token.split(".")[1]
        payload += "=" * (-len(payload) % 4)
        doc = json.loads(base64.urlsafe_b64decode(payload))
    except (IndexError, ValueError, binascii.Error):
        return None
    role = doc.get("role") if isinstance(doc, dict) else None
    return role if isinstance(role, str) else None


def secret_findings(url: str, text: str) -> list[Finding]:
    out: list[Finding] = []
    seen: set[str] = set()
    body = text[:3_000_000]
    for label, severity, check, pattern in SECRET_PATTERNS:
        for m in pattern.finditer(body):
            value = m.group(0)
            if value in seen:
                continue
            seen.add(value)
            out.append(
                Finding(
                    check,
                    f"{label} is visible to every visitor",
                    severity,
                    url,
                    mask(value),
                    "This file is sent to every browser that opens your app, so anyone can copy "
                    "the key "
                    "and use it (and run up your bill or read your data).",
                    "Move the call that needs this key to your server, keep the key in a "
                    "server-side "
                    "environment variable, and revoke/rotate this key now.",
                    "A02 Cryptographic Failures",
                )
            )
            break
    for m in _JWT.finditer(body):
        token = m.group(0)
        if token in seen:
            continue
        seen.add(token)
        if _jwt_role(token) == "service_role":
            out.append(
                Finding(
                    "secret-supabase-service",
                    "Supabase service_role key is in the front-end",
                    "critical",
                    url,
                    mask(token),
                    "The service_role key bypasses Row Level Security: anyone can read, change or "
                    "delete every row in your database.",
                    "Use only the anon key in the browser; keep service_role on the server and "
                    "rotate it in Supabase.",
                    "A01 Broken Access Control",
                )
            )
    for m in _GENERIC.finditer(body):
        value = m.group(1)
        if value in seen or value.lower() in (
            "undefined",
            "process.env",
            "changeme",
            "placeholder",
        ):
            continue
        seen.add(value)
        out.append(
            Finding(
                "secret-generic",
                "Something that looks like a password or secret is in the front-end",
                "medium",
                url,
                _around(body, m.start(), m.start() + len(m.group(0).split(value)[0])) + mask(value),
                "Code shipped to the browser is public. Secrets in it are not secret.",
                "Move secrets to server-side environment variables.",
                "A02 Cryptographic Failures",
                confidence="medium",
            )
        )
        if len([f for f in out if f.check == "secret-generic"]) >= 3:
            break
    return out


# --- API data exposure --------------------------------------------------------------------------

SENSITIVE_KEYS = re.compile(
    r"(?i)^(password|passwd|pwd|password_?hash|hashed_?password|hash|salt|secret|client_?secret|"
    r"api_?key|access_?token|refresh_?token|auth_?token|token|private_?key|ssn|social_?security|"
    r"credit_?card|card_?number|cvv|otp|reset_?token|session_?id)$"
)


def _walk_keys(doc: Any, depth: int = 0) -> Iterable[tuple[str, Any]]:
    if depth > 6:
        return
    if isinstance(doc, dict):
        for k, v in list(doc.items())[:200]:
            yield str(k), v
            yield from _walk_keys(v, depth + 1)
    elif isinstance(doc, list):
        for item in doc[:50]:
            yield from _walk_keys(item, depth + 1)


def api_data_findings(url: str, doc: Any) -> list[Finding]:
    out: list[Finding] = []
    leaked = sorted(
        {k for k, v in _walk_keys(doc) if SENSITIVE_KEYS.match(k) and v not in (None, "", [], {})}
    )
    if leaked:
        out.append(
            Finding(
                "api-sensitive-fields",
                "API returns secret fields without logging in",
                "high",
                url,
                "fields: " + ", ".join(leaked[:8]),
                "This endpoint answered a request with no login and its reply contains fields like "
                "passwords, hashes or tokens.",
                "Require authentication on the endpoint and never send password hashes or tokens "
                "to the client: select only the fields the page needs.",
                "A01 Broken Access Control",
            )
        )
    emails = 0
    for k, v in _walk_keys(doc):
        if (
            k.lower() in ("email", "e-mail", "mail", "email_address")
            and isinstance(v, str)
            and "@" in v
        ):
            emails += 1
    if emails >= 2:
        out.append(
            Finding(
                "api-user-list",
                "API lists users' emails without logging in",
                "medium",
                url,
                f"{emails} email addresses in the reply",
                "Anyone can download your users' personal data from this endpoint.",
                "Require authentication (and an admin role) on user listings.",
                "A01 Broken Access Control",
                confidence="medium",
            )
        )
    return out


# --- grading ------------------------------------------------------------------------------------


def grade(findings: list[Finding]) -> str:
    sev = {f.severity for f in findings}
    if "critical" in sev:
        return "F"
    if "high" in sev:
        return "D"
    mediums = sum(1 for f in findings if f.severity == "medium")
    if mediums >= 3:
        return "C"
    if mediums:
        return "B"
    return "A"


def counts(findings: list[Finding]) -> dict[str, int]:
    return {s: sum(1 for f in findings if f.severity == s) for s in SEVERITIES}
