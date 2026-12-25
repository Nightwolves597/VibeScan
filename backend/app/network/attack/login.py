"""Finds the app's login and tests it: SQL/NoSQL injection, default passwords, brute force.

Only made-up names and passwords are sent, plus the test account its owner typed in. Nothing is
registered or changed.
"""

from __future__ import annotations

import json
import re
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlencode

from app.network.attack import checks
from app.network.attack.checks import Finding, Form

LOGIN_PATH = re.compile(r"(?i)/(log-?in|sign-?in|authenticate|auth|token|sessions?)$")
SIGNUP = re.compile(r"(?i)(sign-?_?up|register|create|confirm|repeat|new_?password|reset|forgot)")
USER_FIELD = re.compile(r"(?i)(user|email|login|^log$|name|account)")
LIMITED = re.compile(
    r"(?i)(too many|rate limit|try again (later|in)|temporarily (locked|blocked)|captcha)"
)
WRONG = re.compile(
    r"(?i)\b(invalid|incorrect|wrong|failed|denied|unauthori[sz]ed|not found|error)\b"
)
TOKENISH = re.compile(r"(?i)^(access_?token|token|jwt|id_?token|session_?token|auth_?token)$")
GUESSES = 12
DEFAULTS = (("admin", "admin"), ("admin", "password"), ("admin@example.com", "admin"))
SQL_BYPASS = ("' OR '1'='1' -- ", "' OR 1=1 -- ", "admin' -- ")

Send = Callable[..., Awaitable[Any]]  # Prober.fetch


@dataclass
class Login:
    path: str
    page: str  # where the form was found; the API path itself for an API login
    kind: str  # "form" | "json"
    user_fields: tuple[str, ...]
    password_field: str
    extra: dict[str, str]  # hidden fields such as a CSRF token

    def body(self, user: Any, password: Any) -> tuple[bytes, str]:
        doc = {**self.extra, **dict.fromkeys(self.user_fields, user), self.password_field: password}
        if self.kind == "json":
            return json.dumps(doc).encode(), "application/json"
        return urlencode(doc).encode(), "application/x-www-form-urlencoded"

    async def submit(self, send: Send, user: Any, password: Any, cookies: str = "") -> Any:
        content, ctype = self.body(user, password)
        headers = {"Content-Type": ctype}
        if cookies:
            headers["Cookie"] = cookies
        return await send(self.path, method="POST", headers=headers, content=content)


def from_form(page: str, action: str, form: Form) -> Login | None:
    """A sign-in form has one password box and nothing that says sign-up."""
    if form.method != "post" or len(form.passwords) != 1 or not form.passwords[0]:
        return None
    if SIGNUP.search(action) or any(SIGNUP.search(n) for n in form.inputs):
        return None
    password = form.passwords[0]
    user = next((n for n in form.inputs if n != password and USER_FIELD.search(n)), None)
    if user is None:
        return None
    extra = {k: v for k, v in form.values.items() if k not in (user, password)}
    return Login(action, page, "form", (user,), password, extra)


async def from_api(send: Send, paths: list[str]) -> Login | None:
    """An API login found in the app's own code; works out which fields it wants."""
    for path in [p for p in paths if LOGIN_PATH.search(p) and not SIGNUP.search(p)][:4]:
        spare: Login | None = None
        for kind, users in (
            ("json", ("email",)),
            ("json", ("username",)),
            ("json", ("email", "username")),
            ("form", ("username",)),
        ):
            login = Login(path, path, kind, users, "password", {})
            r = await login.submit(send, "vibescan@example.com", "vibescan-wrong")
            if r is None or r.status in (404, 405, 501):
                break
            if r.status in (400, 415, 422):  # wrong fields, or this app's "wrong password"
                if spare is None and r.status == 400:
                    spare = login
                continue
            if r.status < 500 and not (r.status == 200 and r.is_html):
                return login
        if spare is not None:
            return spare
    return None


def _token(doc: Any, depth: int = 0) -> str | None:
    if isinstance(doc, dict) and depth < 4:
        for key, value in doc.items():
            if TOKENISH.match(str(key)) and isinstance(value, str) and len(value) > 8:
                return value
        for value in doc.values():
            if found := _token(value, depth + 1):
                return found
    return None


def token_of(r: Any) -> str | None:
    if not r.is_json:
        return None
    try:
        return _token(json.loads(r.text))
    except ValueError:
        return None


def cookies_of(r: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    for raw in r.headers.get_list("set-cookie"):
        name, _, value = raw.split(";", 1)[0].partition("=")
        if value and value.strip('"'):
            out[name.strip()] = value.strip()
    return out


def got_in(r: Any, failed: Any) -> bool:
    """Whether [r] is a successful login, judged against a login that certainly failed."""
    if r is None or failed is None or r.status >= 400:
        return False
    if token_of(r) and not token_of(failed):
        return True
    if failed.status >= 400:
        return not (r.is_html and WRONG.search(r.text) and checks.has_password_field(r.text))
    if 300 <= r.status < 400:
        where = r.headers.get("location", "")
        return where != failed.headers.get("location", "") and not re.search(
            r"(?i)(login|signin|sign-in|error|fail)", where
        )
    if checks.has_password_field(r.text):
        return False
    if set(cookies_of(r)) - set(cookies_of(failed)):
        return True
    return bool(WRONG.search(failed.text)) and not WRONG.search(r.text)


async def test_login(
    login: Login, send: Send, add: Callable[[Finding], None], cookies: str, known_user: str | None
) -> None:
    """[known_user]: a real user name, to see whether the app tells it apart from a made-up one."""
    stranger = "vibescan-nobody@example.com"

    async def submit(user: Any, password: Any = "vibescan-wrong") -> Any:
        return await login.submit(send, user, password, cookies)

    failed = await submit(stranger)
    if failed is None or failed.status in (404, 405) or failed.status == 429:
        return

    def report(check: str, title: str, severity: str, evidence: str, detail: str, fix: str) -> None:
        add(Finding(check, title, severity, login.path, evidence, detail, fix, OWASP[check]))

    quoted = await submit("vibescan'\"")
    error = checks.sql_error(quoted.text) if quoted is not None else None
    if error and not checks.sql_error(failed.text):
        report(
            "sqli-login",
            "SQL injection in the login",
            "critical",
            error,
            "A quote in the user name breaks the database query. Attackers use this to log in as "
            "anyone or to copy the database.",
            "Use parameterised queries / your ORM's placeholders; never build SQL from text.",
        )
    for payload in SQL_BYPASS:
        if got_in(await submit(payload, payload), failed):
            report(
                "login-bypass",
                "Anyone can log in without a password",
                "critical",
                f"user name: {payload.strip()}",
                "A well-known SQL trick typed into the login box logs you in without a password.",
                "Use parameterised queries / your ORM's placeholders for the login query.",
            )
            break
    if login.kind == "json" and got_in(await submit({"$ne": None}, {"$ne": None}), failed):
        report(
            "login-nosql",
            "Anyone can log in without a password (NoSQL injection)",
            "critical",
            '{"$ne": null} sent as user name and password',
            "The login passes objects straight to the database, so “not equal to nothing” matches "
            "the first user.",
            "Check that the user name and password are text (typeof x === 'string', or a schema "
            "such as zod) before the database query.",
        )
    for user, password in DEFAULTS:
        if got_in(await submit(user, password), failed):
            report(
                "login-default",
                "A default password works",
                "critical",
                f"{user} / {password}",
                "Bots try this pair within minutes of a site going online.",
                "Delete the account or give it a long random password.",
            )
            break
    if known_user:
        real = await submit(known_user)
        same = (
            real is None
            or real.status == 429
            or (
                real.status == failed.status
                and real.text.replace(known_user, "") == failed.text.replace(stranger, "")
            )
        )
        if not same and not got_in(real, failed) and real.is_json:
            report(
                "login-user-enum",
                "The login tells strangers which accounts exist",
                "low",
                f"real user: {real.status} {real.text[:80]} | made-up: {failed.status} "
                f"{failed.text[:80]}",
                "A wrong password gets a different answer when the account exists, so "
                "attackers can "
                "collect valid user names.",
                "Answer both cases with the same message, for example “Wrong email or password”.",
            )
    for _ in range(GUESSES):
        r = await submit(stranger)
        if r is None or r.status in (403, 423, 429) or LIMITED.search(r.text):
            return
    report(
        "login-no-limit",
        "Passwords can be guessed without limit (brute force)",
        "medium",
        f"{GUESSES + 1} wrong passwords in a row, none slowed down or blocked",
        "A bot can try thousands of passwords a minute until one works.",
        "Limit tries per account and per address, for example 5 a minute (express-rate-limit, "
        "slowapi, Flask-Limiter, django-axes, or your host's rate limiting).",
    )


OWASP = {
    "sqli-login": "A03 Injection",
    "login-bypass": "A03 Injection",
    "login-nosql": "A03 Injection",
    "login-default": "A07 Identification and Authentication Failures",
    "login-user-enum": "A07 Identification and Authentication Failures",
    "login-no-limit": "A07 Identification and Authentication Failures",
}
