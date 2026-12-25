"""Attack your own local app: crawl it, then run safe probes and collect findings.

Mostly GET/HEAD/OPTIONS/TRACE requests with harmless marker values. The only POSTs are
wrong-on-purpose logins to the app's own sign-in form or API (to test for injection, default
passwords and missing rate limits); nothing is registered, created or deleted. Every request
goes to a loopback address (see target.py), capped in count and time.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import secrets
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit

import httpx

from app.network.attack import checks
from app.network.attack.checks import Finding
from app.network.attack.target import Target

USER_AGENT = "VibeScan-LocalAttack/1.0 (testing your own app)"
MAX_BODY = 768 * 1024
MAX_PAGES = 40
MAX_SCRIPTS = 15
MAX_PARAM_TARGETS = 30
MAX_API_CALLS = 30
STATIC_EXT = re.compile(
    r"(?i)\.(png|jpe?g|gif|webp|svg|ico|bmp|css|woff2?|ttf|eot|otf|mp[34]|webm|avi|mov|pdf|zip|"
    r"gz|tar|rar|7z|exe|dmg|wasm|map|txt|xml|json)(\?|$)"
)
REDIRECT_PARAM = re.compile(
    r"(?i)^(next|url|redirect|redirect_?ur[il]|return|return_?to|returnurl|continue|dest|destination|goto|callback|r|to|target)$"
)
FILE_PARAM = re.compile(
    r"(?i)^(file|filename|path|filepath|page|template|tpl|doc|document|include|inc|dir|folder|img|image|download|load|view|name)$"
)
GUESS_PARAMS = ("q", "search", "id", "page", "file", "next", "url")
REDIRECT_TARGET = "https://vibescan-redirect.test/x"

PHASES: tuple[tuple[str, str], ...] = (
    ("connect", "Connecting to your app"),
    ("crawl", "Mapping your app's pages and scripts"),
    ("headers", "Checking security headers, cookies and CORS"),
    ("files", "Looking for exposed secret files"),
    ("debug", "Looking for debug consoles and open admin pages"),
    (
        "inputs",
        "Attacking inputs: SQL injection, XSS, template injection, path traversal, redirects",
    ),
    ("errors", "Checking error pages for leaked stack traces"),
    ("secrets", "Scanning JavaScript for leaked keys"),
    ("apis", "Calling your APIs without logging in"),
    ("login", "Testing the login: injection, default and guessable passwords"),
)


class BudgetSpent(Exception):
    pass


@dataclass
class Resp:
    status: int
    headers: httpx.Headers
    raw: bytes
    path: str

    @property
    def text(self) -> str:
        return self.raw.decode("utf-8", "replace")

    @property
    def ctype(self) -> str:
        return self.headers.get("content-type", "").lower()

    @property
    def is_html(self) -> bool:
        return "html" in self.ctype

    @property
    def is_json(self) -> bool:
        return "json" in self.ctype

    def fingerprint(self) -> str:
        return hashlib.sha256(self.raw[:4096]).hexdigest()


@dataclass
class AttackRun:
    id: str
    target: str
    started_at: float
    status: str = "running"  # running | done | failed | cancelled
    phase: str = "connect"
    phase_label: str = PHASES[0][1]
    phase_index: int = 0
    finished_at: float | None = None
    requests: int = 0
    error: str | None = None
    notes: list[str] = field(default_factory=list)
    dev_server: str | None = None
    pages: list[dict[str, Any]] = field(default_factory=list)
    endpoints: list[dict[str, Any]] = field(default_factory=list)
    findings: dict[tuple[str, str], Finding] = field(default_factory=dict)

    # One finding per kind of problem; other places with it go in its `also` list (friendlier
    # than ten rows of the same bug). The input attacks collapse by kind too.
    SITE_WIDE = (
        "header-",
        "cookie-",
        "secret-generic",
        "sourcemap",
        "trace",
        "errors-",
        "cors-",
        "sqli",
        "xss-reflected",
        "ssti",
        "path-traversal",
        "open-redirect",
        "csrf-form",
    )

    def add(self, finding: Finding) -> None:
        key = (finding.check, "*") if finding.check.startswith(self.SITE_WIDE) else finding.key()
        if finding.check.startswith("cookie-"):
            key = (finding.check, finding.title)
        existing = self.findings.get(key)
        if existing is None:
            self.findings[key] = finding
        elif finding.url != existing.url and finding.url not in existing.also:
            # Same bug in another place: list it under the first one instead of repeating it.
            existing.also.append(finding.url)

    def sorted_findings(self) -> list[Finding]:
        return sorted(
            self.findings.values(), key=lambda f: (checks.SEVERITY_RANK[f.severity], f.check, f.url)
        )

    def summary(self) -> dict[str, Any]:
        found = self.sorted_findings()
        done = self.status != "running"
        return {
            "id": self.id,
            "target": self.target,
            "status": self.status,
            "phase": self.phase,
            "phase_label": self.phase_label,
            "progress": 1.0 if done else round(self.phase_index / len(PHASES), 3),
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "requests": self.requests,
            "counts": checks.counts(found),
            "grade": checks.grade(found) if done and self.status == "done" else None,
            "error": self.error,
        }

    def to_json(self) -> dict[str, Any]:
        from app.network.attack import report

        out = self.summary()
        out.update(
            notes=self.notes,
            dev_server=self.dev_server,
            pages=self.pages[:MAX_PAGES],
            endpoints=self.endpoints[:MAX_API_CALLS],
            findings=[f.to_json() for f in self.sorted_findings()],
            phases=[{"id": p, "label": label} for p, label in PHASES],
        )
        out["fix_prompt"] = report.fix_prompt(out) if self.status == "done" else None
        return out


class Prober:
    def __init__(
        self,
        target: Target,
        ip: str,
        run: AttackRun,
        *,
        max_requests: int,
        timeout: float,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.target = target
        self.run = run
        self.max_requests = max_requests
        self.sem = asyncio.Semaphore(6)
        self.client = httpx.AsyncClient(
            base_url=target.origin_for(ip),
            headers={"Host": target.host_header, "User-Agent": USER_AGENT, "Accept": "*/*"},
            verify=False,  # local dev certificates are usually self-signed
            trust_env=False,  # never through a proxy: loopback only
            follow_redirects=False,
            timeout=httpx.Timeout(timeout),
            transport=transport,
        )

    async def aclose(self) -> None:
        await self.client.aclose()

    async def fetch(
        self,
        path: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        content: bytes | None = None,
    ) -> Resp | None:
        if self.run.requests >= self.max_requests:
            raise BudgetSpent()
        self.run.requests += 1
        if not path.startswith("/"):
            path = "/" + path
        async with self.sem:
            try:
                async with self.client.stream(
                    method, path, headers=headers, content=content
                ) as resp:
                    chunks, size = [], 0
                    async for chunk in resp.aiter_bytes():
                        chunks.append(chunk)
                        size += len(chunk)
                        if size >= MAX_BODY:
                            break
                    raw = b"".join(chunks)[:MAX_BODY]
                    return Resp(resp.status_code, resp.headers, raw, path)
            except (httpx.HTTPError, OSError, ValueError):
                return None


def _with_param(path: str, name: str, value: str) -> str:
    parts = urlsplit(path)
    query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != name]
    query.append((name, value))
    return (parts.path or "/") + "?" + urlencode(query)


def _similar(a: Resp | None, b: Resp | None) -> bool:
    """True when `a` looks like the app's catch-all/404 page `b` (SPA fallbacks answer 200 "
    "everywhere)."""
    if a is None or b is None:
        return False
    if a.status != b.status:
        return False
    if a.fingerprint() == b.fingerprint():
        return True
    la, lb = len(a.raw), len(b.raw)
    return bool(la and lb) and abs(la - lb) <= max(64, lb * 0.03) and a.is_html and b.is_html


def _detect_dev_server(text: str, headers: httpx.Headers) -> str | None:
    if "/@vite/client" in text:
        return "Vite dev server"
    if (
        "/_next/static/development" in text
        or "next/dist/client/dev" in text
        or "__NEXT_DATA__" in text
        and '"dev":true' in text
    ):
        return "Next.js dev server"
    if "webpack-dev-server" in text or "/webpack-dev-server" in text or "sockjs-node" in text:
        return "webpack dev server"
    if headers.get("x-powered-by", "").lower().startswith("next.js") and "development" in text:
        return "Next.js dev server"
    return None


async def run_attack(
    run: AttackRun,
    target: Target,
    *,
    max_requests: int = 900,
    deadline_s: float = 300.0,
    timeout: float = 8.0,
    test_user: str = "",
    test_password: str = "",
    transport: httpx.AsyncBaseTransport | None = None,
    on_phase: Callable[[AttackRun], None] | None = None,
) -> AttackRun:
    started = time.monotonic()

    def phase(i: int) -> None:
        run.phase_index = i
        run.phase, run.phase_label = PHASES[i]
        if on_phase:
            on_phase(run)

    def late() -> bool:
        return time.monotonic() - started > deadline_s

    # --- connect: the first loopback address that answers ---------------------------------------
    phase(0)
    prober: Prober | None = None
    first: Resp | None = None
    for ip in target.connect_ips:
        candidate = Prober(
            target, ip, run, max_requests=max_requests, timeout=timeout, transport=transport
        )
        try:
            first = await candidate.fetch(target.path)
        except BudgetSpent:
            first = None
        if first is not None:
            prober = candidate
            break
        await candidate.aclose()
    if prober is None or first is None:
        run.status = "failed"
        run.error = (
            f"Nothing answered at {target.display}. Start your app first (for example npm run "
            f"dev), "
            "check the port number, then try again."
        )
        run.finished_at = time.time()
        return run

    try:
        await _attack(run, target, prober, first, phase, late, test_user, test_password)
        if late():
            run.notes.append(
                "Stopped early: the 5-minute time limit was reached. Results so far are shown."
            )
        run.status = "done"
    except BudgetSpent:
        run.notes.append(
            f"Stopped after {max_requests} requests (the safety limit). Results so far are shown."
        )
        run.status = "done"
    except asyncio.CancelledError:
        run.status = "cancelled"
        raise
    finally:
        run.finished_at = time.time()
        await prober.aclose()
    return run


async def _attack(  # noqa: C901, PLR0913
    run: AttackRun,
    target: Target,
    p: Prober,
    first: Resp,
    phase,
    late,
    test_user: str = "",
    test_password: str = "",
) -> None:
    https = target.scheme == "https"
    origin_host = target.host_header
    base_url = f"{target.scheme}://{origin_host}"
    nonce = secrets.token_hex(4)

    baseline_404 = await p.fetch(f"/vibescan-not-a-page-{nonce}")
    run.dev_server = _detect_dev_server(first.text, first.headers)
    if run.dev_server:
        run.notes.append(
            f"This looks like a {run.dev_server}. Dev servers skip production settings, so some "
            f"header "
            "findings may only apply here. For the real picture, build and run the production "
            "version "
            "(e.g. npm run build then npm start) and attack that too."
        )

    # --- crawl -----------------------------------------------------------------------------------
    phase(1)
    pages: dict[str, Resp] = {}
    scripts: dict[str, str] = {}
    script_paths: list[str] = []
    api_list: list[str] = []
    param_targets: dict[str, set[str]] = {}
    post_forms: list[tuple[str, checks.Form]] = []
    set_cookies: list[tuple[str, str]] = []
    queue: deque[str] = deque([target.path])
    if target.path != "/":
        queue.append("/")
    seen: set[str] = set()

    robots = await p.fetch("/robots.txt")
    if robots and robots.status == 200 and not robots.is_html:
        for line in robots.text.splitlines()[:200]:
            m = re.match(r"(?i)\s*(dis)?allow:\s*(/\S*)", line)
            if m and "*" not in m.group(2):
                queue.append(m.group(2))

    def note_cookies(path: str, r: Resp) -> None:
        for raw in r.headers.get_list("set-cookie"):
            set_cookies.append((path, raw))

    note_cookies(target.path, first)
    while queue and len(pages) < MAX_PAGES and not late():
        path = queue.popleft()
        key = path.split("#")[0]
        if key in seen or STATIC_EXT.search(urlsplit(key).path):
            continue
        seen.add(key)
        r = first if key == target.path and key not in pages else await p.fetch(key)
        if r is None:
            continue
        pages[key] = r
        note_cookies(key, r)
        run.pages.append({"path": key, "status": r.status, "type": r.ctype.split(";")[0]})
        if query := checks.query_params(key):
            param_targets.setdefault(urlsplit(key).path or "/", set()).update(query)
        if 300 <= r.status < 400 and r.headers.get("location"):
            nxt = checks.same_origin_path(base_url + key, r.headers["location"], origin_host)
            if nxt:
                queue.append(nxt)
            continue
        if r.is_html:
            links = checks.parse_html(r.text)
            for ref in links.links:
                nxt = checks.same_origin_path(base_url + key, ref, origin_host)
                # Don't follow logout/delete-style links: a GET to one could end our session
                # or change the app's data.
                if nxt and nxt not in seen and not checks.RISKY_PATH.search(nxt):
                    queue.append(nxt)
            for ref in links.scripts:
                sp = checks.same_origin_path(base_url + key, ref, origin_host)
                if sp and sp not in script_paths:
                    script_paths.append(sp)
            for form in links.forms:
                action = (
                    checks.same_origin_path(base_url + key, form.action or key, origin_host) or key
                )
                if form.method == "get" and form.inputs:
                    param_targets.setdefault(urlsplit(action).path or "/", set()).update(
                        form.inputs
                    )
                elif form.method == "post":
                    post_forms.append((action, form))
        for api in checks.api_paths(r.text):
            if api not in api_list:
                api_list.append(api)

    script_queue = deque(script_paths)
    while script_queue and len(scripts) < MAX_SCRIPTS and not late():
        sp = script_queue.popleft()
        if sp in scripts:
            continue
        r = await p.fetch(sp)
        if r is None or r.status != 200 or r.is_html:
            continue
        scripts[sp] = r.text
        for api in checks.api_paths(r.text):
            if api not in api_list:
                api_list.append(api)
        # Dev servers (Vite, Next) ship one module per file; follow the app's own imports so the
        # secret scan and API discovery see the real code, not just the bootstrap script.
        for imp in checks.script_imports(r.text):
            nxt = checks.same_origin_path(base_url + sp, imp, origin_host)
            if nxt and nxt not in scripts and nxt not in script_queue:
                script_queue.append(nxt)

    # --- headers, cookies, CORS ------------------------------------------------------------------
    phase(2)
    html_page = next((r for r in pages.values() if r.status == 200 and r.is_html), first)
    for f in checks.header_findings(
        target.path, dict(html_page.headers), html=html_page.is_html, https=https
    ):
        run.add(f)
    for path, raw in set_cookies:
        for f in checks.cookie_findings(path, [raw], https=https):
            run.add(f)
    cors_paths = [target.path] + [a for a in api_list[:3] if "{" not in a and ":" not in a]
    for path in cors_paths:
        r = await p.fetch(path, headers={"Origin": checks.EVIL_ORIGIN})
        if r is not None and (f := checks.cors_finding(path, dict(r.headers))):
            run.add(f)
            break
    for action, form in post_forms[:10]:
        if not any(re.search(r"(?i)csrf|xsrf|_token|authenticity", n) for n in form.inputs):
            run.add(
                Finding(
                    "csrf-form",
                    "Form has no CSRF token",
                    "low",
                    action,
                    f"POST form with fields: {', '.join(form.inputs[:6]) or '(none)'}",
                    "If this form relies on a login cookie, another website can submit it on a "
                    "user's behalf.",
                    "Add a CSRF token (csurf, Django's {% csrf_token %}, SameSite=Lax cookies) to "
                    "state-changing forms.",
                    "A01 Broken Access Control",
                    confidence="low",
                )
            )

    # --- exposed files ---------------------------------------------------------------------------
    phase(3)

    async def check_file(sf: checks.SensitiveFile) -> None:
        r = await p.fetch(sf.path)
        if r is None or r.status != 200 or _similar(r, baseline_404):
            return
        try:
            hit = sf.test(r.text, r.raw)
        except Exception:  # noqa: BLE001 - a judge must not stop the run
            hit = False
        if hit:
            preview = r.text[:160].replace("\n", " ⏎ ")
            if sf.path.startswith("/.env"):
                preview = " ⏎ ".join(
                    ln.split("=", 1)[0] + "=…" for ln in r.text.splitlines()[:6] if "=" in ln
                )
            run.add(
                Finding(
                    "file-" + sf.path.strip("/").replace("/", "-"),
                    sf.title,
                    sf.severity,
                    sf.path,
                    preview,
                    sf.detail,
                    sf.fix,
                    "A05 Security Misconfiguration",
                )
            )

    await asyncio.gather(*(check_file(sf) for sf in checks.SENSITIVE_FILES))
    for path in checks.LISTING_PATHS:
        r = await p.fetch(path)
        if r is not None and r.status == 200 and checks.is_listing(r.text):
            run.add(
                Finding(
                    "dir-listing",
                    "Folder contents are listed",
                    "medium",
                    path,
                    "Directory index page",
                    "Anyone can browse every file in this folder, including ones you didn't mean "
                    "to share.",
                    "Turn off directory listing (Express: don't use serve-index; nginx: autoindex "
                    "off).",
                    "A05 Security Misconfiguration",
                )
            )

    # --- debug and admin -------------------------------------------------------------------------
    phase(4)
    if baseline_404 is not None and "DEBUG = True" in baseline_404.text:
        run.add(
            Finding(
                "django-debug",
                "Django is running with DEBUG = True",
                "high",
                baseline_404.path,
                "Django debug 404 page",
                "Error pages show settings, URL lists and code, which helps attackers a lot.",
                "Set DEBUG = False outside your own machine.",
                "A05 Security Misconfiguration",
            )
        )
    for ep in checks.DEBUG_ENDPOINTS:
        r = await p.fetch(ep.path)
        if r is None or _similar(r, baseline_404):
            continue
        if ep.test(r.status, r.text):
            run.add(
                Finding(
                    "debug-" + urlsplit(ep.path).path.strip("/").replace("/", "-"),
                    ep.title,
                    ep.severity,
                    ep.path,
                    r.text[:160],
                    ep.detail,
                    ep.fix,
                    "A05 Security Misconfiguration",
                    confidence=ep.confidence,
                )
            )
    for path in checks.API_DOC_PATHS:
        r = await p.fetch(path)
        if r is None or r.status != 200 or _similar(r, baseline_404):
            continue
        if re.search(r"(?i)swagger|openapi|redoc", r.text[:20000]):
            run.add(
                Finding(
                    "api-docs",
                    "API documentation is public",
                    "info",
                    path,
                    "API docs page",
                    "Fine on your own machine. In production it shows attackers every endpoint.",
                    "Disable docs in production or put them behind login.",
                    "A05 Security Misconfiguration",
                )
            )
            break
    for path in checks.ADMIN_PATHS:
        r = await p.fetch(path)
        if r is None or r.status != 200 or _similar(r, baseline_404):
            continue
        if (r.is_html and not checks.has_password_field(r.text) and checks.looks_admin(r.text)) or (
            r.is_json and len(r.raw) > 2
        ):
            run.add(
                Finding(
                    "admin-open",
                    "Admin area opens without logging in",
                    "high",
                    path,
                    r.text[:160],
                    "This admin page loaded for a visitor who is not logged in.",
                    "Check the session and an admin role on the server for every admin route "
                    "(not just by hiding the link in the UI).",
                    "A01 Broken Access Control",
                    confidence="medium",
                )
            )
    allow = ""
    r = await p.fetch(target.path, method="OPTIONS")
    if r is not None:
        allow = r.headers.get("allow", "") + "," + r.headers.get("access-control-allow-methods", "")
    r = await p.fetch("/", method="TRACE", headers={"X-VibeScan-Trace": nonce})
    if r is not None and r.status == 200 and nonce in r.text:
        run.add(
            Finding(
                "trace-enabled",
                "TRACE method is enabled",
                "low",
                "/",
                "TRACE echoed the request",
                "TRACE echoes headers back, which can help steal cookies in some setups.",
                "Disable TRACE in the web server.",
                "A05 Security Misconfiguration",
            )
        )
    elif "TRACE" in allow.upper():
        run.add(
            Finding(
                "trace-enabled",
                "TRACE method is allowed",
                "low",
                "/",
                f"Allow: {allow.strip(',')}",
                "TRACE echoes headers back, which can help steal cookies in some setups.",
                "Disable TRACE in the web server.",
                "A05 Security Misconfiguration",
                confidence="medium",
            )
        )

    # --- input attacks ---------------------------------------------------------------------------
    phase(5)
    targets: list[tuple[str, str]] = []
    for path, names in param_targets.items():
        for name in sorted(names):
            targets.append((path, name))
    for path in dict.fromkeys([target.path.split("?")[0], "/"]):
        for name in GUESS_PARAMS:
            targets.append((path, name))
    live_apis = [a for a in api_list if "{" not in a and ":" not in a][:8]
    for api in live_apis:
        for name in ("id", "q", "search"):
            targets.append((api, name))
    targets = list(dict.fromkeys(targets))[: MAX_PARAM_TARGETS + 20]

    async def attack_param(path: str, name: str) -> None:
        if late():
            return
        base = await p.fetch(_with_param(path, name, "vs123"))
        if base is None:
            return
        base_text = base.text
        # SQL injection (error based): compare with a plain number, which any query accepts
        num = await p.fetch(_with_param(path, name, "1"))
        num_err = checks.sql_error(num.text) if num is not None else None
        r = await p.fetch(_with_param(path, name, "1'\""))
        err = checks.sql_error(r.text) if r is not None else None
        if err and (
            not num_err
            or (checks.QUOTE_BREAK.search(err) and not checks.QUOTE_BREAK.search(num_err))
        ):
            run.add(
                Finding(
                    "sqli",
                    "SQL injection",
                    "critical",
                    _with_param(path, name, "1'\""),
                    err,
                    f"Putting a quote in '{name}' breaks the database query. An attacker can "
                    "read or change your whole database this way.",
                    "Use parameterised queries / your ORM's placeholders; never build SQL with "
                    "string concatenation or f-strings.",
                    "A03 Injection",
                )
            )
        # Reflected XSS: the marker lands as raw HTML, or breaks out of an attribute it sits in.
        marker = f"vsx{nonce}"
        payload = f"{marker}<b> {marker}q=\"'"
        r = await p.fetch(_with_param(path, name, payload))
        reflected_tag = r is not None and r.is_html and f"{marker}<b>" in r.text
        reflected_attr = r is not None and r.is_html and checks.xss_in_attribute(r.text, marker)
        if reflected_tag or reflected_attr:
            run.add(
                Finding(
                    "xss-reflected",
                    "Reflected cross-site scripting (XSS)",
                    "high",
                    _with_param(path, name, payload),
                    checks._around(r.text, r.text.find(marker), r.text.find(marker) + 20),
                    f"Whatever is put in '{name}' is written into the page as raw HTML, so a link "
                    f"can "
                    "run attacker JavaScript in your users' browsers.",
                    "Escape output (React does this unless you use dangerouslySetInnerHTML; in "
                    "templates don't use |safe / {!! !!}).",
                    "A03 Injection",
                )
            )
        # Server-side template injection
        r = await p.fetch(_with_param(path, name, "vs{{1337*1337}}"))
        if r is not None and "vs1787569" in r.text and "vs1787569" not in base_text:
            run.add(
                Finding(
                    "ssti",
                    "Server-side template injection",
                    "critical",
                    _with_param(path, name, "vs{{1337*1337}}"),
                    "1337*1337 was calculated: vs1787569",
                    f"The server runs '{name}' as template code. That usually means an attacker "
                    f"can "
                    "run any code on the server.",
                    "Never pass user input to render_template_string / Template(); pass it as a "
                    "variable to a fixed template.",
                    "A03 Injection",
                )
            )
        # Path traversal
        if FILE_PARAM.match(name):
            for payload in (
                "../../../../../../../../etc/passwd",
                "..\\..\\..\\..\\..\\..\\windows\\win.ini",
                "....//....//....//....//etc/passwd",
            ):
                r = await p.fetch(_with_param(path, name, payload))
                hit = checks.TRAVERSAL_HITS.search(r.text) if r is not None else None
                if r is not None and hit and not checks.TRAVERSAL_HITS.search(base_text):
                    run.add(
                        Finding(
                            "path-traversal",
                            "Path traversal: files outside the app can be read",
                            "critical",
                            _with_param(path, name, payload),
                            checks._around(r.text, hit.start(), hit.end()),
                            f"'{name}' is used as a file path, and ../ lets anyone read any file "
                            f"on "
                            "the computer (passwords, keys, .env).",
                            "Only accept a file name from a fixed list, or resolve the path and "
                            "check it "
                            "stays inside the allowed folder.",
                            "A01 Broken Access Control",
                        )
                    )
                    break
        # Open redirect
        if REDIRECT_PARAM.match(name):
            r = await p.fetch(_with_param(path, name, REDIRECT_TARGET))
            loc = r.headers.get("location", "") if r is not None else ""
            if (
                r is not None
                and 300 <= r.status < 400
                and loc.startswith(("https://vibescan-redirect.test", "//vibescan-redirect.test"))
            ):
                run.add(
                    Finding(
                        "open-redirect",
                        "Open redirect",
                        "medium",
                        _with_param(path, name, REDIRECT_TARGET),
                        f"Location: {loc}",
                        f"'{name}' sends users to any website, which makes phishing links that "
                        f"start "
                        "with your domain.",
                        "Only redirect to relative paths or to a list of your own URLs.",
                        "A01 Broken Access Control",
                    )
                )

    batch = 4
    for i in range(0, len(targets), batch):
        if late():
            break
        await asyncio.gather(*(attack_param(path, name) for path, name in targets[i : i + batch]))

    for api in live_apis:
        m = re.match(r"^(.*/)(\d+)$", api)
        if not m:
            continue
        r = await p.fetch(m.group(1) + m.group(2) + "'")
        if r is not None and (err := checks.sql_error(r.text)):
            run.add(
                Finding(
                    "sqli",
                    "SQL injection",
                    "critical",
                    m.group(1) + m.group(2) + "'",
                    err,
                    "A quote in the URL breaks the database query.",
                    "Use parameterised queries / your ORM's placeholders.",
                    "A03 Injection",
                )
            )

    # --- error pages -----------------------------------------------------------------------------
    phase(6)
    for path in (
        f"/vibescan%27%22-{nonce}",
        f"/api/vibescan-{nonce}'",
        _with_param(target.path.split("?")[0], "id[]", "1"),
        _with_param("/api/" + nonce, "id", "%ff"),
    ):
        r = await p.fetch(path)
        if r is not None and (trace := checks.stack_trace(r.text)):
            run.add(
                Finding(
                    "errors-stacktrace",
                    "Error pages show stack traces",
                    "medium",
                    path,
                    trace,
                    "Crash details reveal file paths, library versions and code, which helps "
                    "attackers "
                    "find the next bug.",
                    "Catch errors and return a plain message; turn off debug mode "
                    "(NODE_ENV=production, DEBUG=False, app.debug = False).",
                    "A05 Security Misconfiguration",
                )
            )
            break

    # --- secrets in client code ------------------------------------------------------------------
    phase(7)
    for path, r in pages.items():
        if r.is_html:
            for f in checks.secret_findings(path, r.text):
                run.add(f)
    for path, text in scripts.items():
        for f in checks.secret_findings(path, text):
            run.add(f)
    for sp in list(scripts)[:6]:
        if late():
            break
        r = await p.fetch(sp.split("?")[0] + ".map")
        if r is not None and r.status == 200 and '"mappings"' in r.text and '"sources"' in r.text:
            run.add(
                Finding(
                    "sourcemap",
                    "Source maps are public",
                    "info",
                    sp.split("?")[0] + ".map",
                    "JavaScript source map served",
                    "Normal in development. In production it hands out your original source code.",
                    "Don't deploy .map files (Vite: build.sourcemap = false).",
                    "A05 Security Misconfiguration",
                )
            )
            if '"sourcesContent"' in r.text:
                for f in checks.secret_findings(sp + ".map", r.text):
                    run.add(f)
            break

    # --- APIs without login ----------------------------------------------------------------------
    phase(8)
    for api in [a for a in api_list if "{" not in a and ":" not in a][:MAX_API_CALLS]:
        if late():
            break
        r = await p.fetch(api, headers={"Origin": checks.EVIL_ORIGIN})
        if r is None:
            continue
        run.endpoints.append({"path": api, "status": r.status, "type": r.ctype.split(";")[0]})
        if (f := checks.cors_finding(api, dict(r.headers))) is not None:
            run.add(f)
        if r.status == 200 and r.is_json:
            try:
                doc = json.loads(r.text)
            except ValueError:
                continue
            for f in checks.api_data_findings(api, doc):
                run.add(f)

    # --- login --------------------------------------------------------------------------------
    phase(9)
    if not late():
        await _attack_login(run, p, pages, post_forms, api_list, test_user, test_password)
    run.phase_index = len(PHASES)


async def _attack_login(
    run: AttackRun,
    p: Prober,
    pages: dict[str, Resp],
    post_forms: list[tuple[str, checks.Form]],
    api_list: list[str],
    test_user: str,
    test_password: str,
) -> None:
    """Find the sign-in (a form, else one named in the app's code) and test it."""
    from app.network.attack import login as login_mod

    found: login_mod.Login | None = None
    page_cookies = ""
    for action, form in post_forms:
        if (candidate := login_mod.from_form(action, action, form)) is not None:
            found = candidate
            # Carry the cookies the form's page set (CSRF token cookies, etc.).
            page_resp = pages.get(candidate.page)
            if page_resp is not None:
                page_cookies = "; ".join(
                    raw.split(";", 1)[0] for raw in page_resp.headers.get_list("set-cookie")
                )
            break
    if found is None:
        found = await login_mod.from_api(p.fetch, api_list)
    if found is None:
        return

    # If the owner gave a real test account, a successful login with it proves the signal works
    # and lets the brute-force check run from a real baseline instead of guesses alone.
    known_user = test_user or None
    if test_user and test_password:
        failed = await found.submit(p.fetch, "vibescan-nobody@example.com", "vibescan-wrong")
        ok = await found.submit(p.fetch, test_user, test_password)
        if failed is not None and login_mod.got_in(ok, failed):
            run.notes.append(
                "Signed in with the test account you gave, so the login checks are reliable."
            )

    await login_mod.test_login(found, p.fetch, run.add, page_cookies, known_user)
