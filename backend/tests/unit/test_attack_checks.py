"""Local attack: target validation and the pure judges."""

import base64
import json

import pytest

from app.network.attack import checks
from app.network.attack.target import TargetError, parse_target


@pytest.mark.parametrize(
    "raw",
    [
        "google.com",
        "http://10.0.0.5:3000",
        "http://192.168.1.4",
        "http://169.254.169.254/",
        "http://localhost.evil.com",
        "http://127.0.0.1.nip.io",
        "http://0x7f000001",
        "http://2130706433",
        "ftp://localhost",
        "http://user:pw@localhost:3000",
        "",
        "http://local host",
    ],
)
def test_only_this_computer_can_be_attacked(raw):
    with pytest.raises(TargetError):
        parse_target(raw)


@pytest.mark.parametrize(
    ("raw", "display", "ips"),
    [
        ("localhost:3000", "http://localhost:3000/", ("127.0.0.1", "::1")),
        ("http://127.0.0.2:8080/app?x=1", "http://127.0.0.2:8080/app?x=1", ("127.0.0.2",)),
        ("http://[::1]:5173", "http://[::1]:5173/", ("::1",)),
        ("https://app.localhost", "https://app.localhost/", ("127.0.0.1", "::1")),
    ],
)
def test_loopback_targets_parse(raw, display, ips):
    t = parse_target(raw)
    assert t.display == display
    assert t.connect_ips == ips


def _jwt(payload):
    def b(d):
        return base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")

    return b({"alg": "HS256"}) + "." + b(payload) + ".c2lnbmF0dXJlc2lnbmF0dXJl"


# Fake keys are built at runtime so GitHub push protection doesn't flag the test file.
FAKE_AWS = "AKIA" + "ABCDEFGHIJKLMNOP"
FAKE_OPENAI = "sk-" + "proj-" + "abcdefghijklmnopqrstuvwxyz0123456789ABCD"


def test_secrets_in_front_end_code():
    js = (
        f'const a="{FAKE_AWS}";'
        f'const o="{FAKE_OPENAI}";'
        f'const s="{_jwt({"role": "service_role"})}";'
        f'const anon="{_jwt({"role": "anon"})}";'
    )
    found = {f.check: f for f in checks.secret_findings("/app.js", js)}
    assert {"secret-aws", "secret-openai", "secret-supabase-service"} <= set(found)
    assert all(f.severity == "critical" for f in found.values())
    assert FAKE_AWS not in found["secret-aws"].evidence  # masked


def test_supabase_anon_key_is_fine():
    assert checks.secret_findings("/app.js", f'k="{_jwt({"role": "anon"})}"') == []


def test_cors_reflection():
    f = checks.cors_finding(
        "/",
        {
            "Access-Control-Allow-Origin": checks.EVIL_ORIGIN,
            "Access-Control-Allow-Credentials": "true",
        },
    )
    assert f is not None and f.severity == "high"
    assert checks.cors_finding("/", {"Access-Control-Allow-Origin": "https://myapp.com"}) is None


def test_headers_on_a_bare_html_page():
    found = {
        f.check
        for f in checks.header_findings("/", {"X-Powered-By": "Express"}, html=True, https=False)
    }
    assert {
        "header-csp",
        "header-frame",
        "header-nosniff",
        "header-referrer",
        "header-version",
    } <= found


def test_good_headers_pass():
    good = {
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
    }
    assert checks.header_findings("/", good, html=True, https=False) == []


def test_session_cookie_flags():
    found = {f.check for f in checks.cookie_findings("/", ["session=abc; Path=/"], https=True)}
    assert found == {"cookie-httponly", "cookie-samesite", "cookie-secure"}
    assert checks.cookie_findings("/", ["theme=dark"], https=True) == []


def test_sql_errors_and_stack_traces():
    assert checks.sql_error('sqlite3.OperationalError: unrecognized token: "\'"')
    assert checks.sql_error("You have an error in your SQL syntax; check the manual")
    assert checks.sql_error("<html>all good</html>") is None
    assert checks.stack_trace('Traceback (most recent call last):\n  File "app.py"')
    assert checks.stack_trace("    at handler (C:\\app\\server.js:12:5)")


def test_env_file_judge_ignores_html_fallbacks():
    env = next(f for f in checks.SENSITIVE_FILES if f.path == "/.env")
    assert env.test("DB_URL=postgres://x\nSECRET=abc\n", b"")
    assert not env.test("<!doctype html><html><body>app</body></html>", b"")


def test_api_data_findings():
    doc = [
        {"id": 1, "email": "a@x.com", "password_hash": "$2b$"},
        {"id": 2, "email": "b@x.com", "password_hash": "$2b$"},
    ]
    found = {f.check for f in checks.api_data_findings("/api/users", doc)}
    assert found == {"api-sensitive-fields", "api-user-list"}
    assert checks.api_data_findings("/api/me", {"error": "login required"}) == []


def test_grades():
    f = lambda sev: checks.Finding("x", "t", sev, "/", "", "", "")  # noqa: E731
    assert checks.grade([]) == "A"
    assert checks.grade([f("low")]) == "A"
    assert checks.grade([f("medium")]) == "B"
    assert checks.grade([f("medium")] * 3) == "C"
    assert checks.grade([f("high")]) == "D"
    assert checks.grade([f("critical")]) == "F"


def test_link_extraction():
    page = checks.parse_html(
        '<a href="/a?x=1">a</a><script src="/s.js"></script>'
        '<form method="post" action="/t"><input name="amount"><input type="password" name="p"></form>'
    )
    assert page.links == ["/a?x=1"] and page.scripts == ["/s.js"]
    assert page.forms[0].method == "post" and page.forms[0].has_password
    assert (
        checks.same_origin_path("http://localhost:3000/", "https://other.com/x", "localhost:3000")
        is None
    )
    assert (
        checks.same_origin_path("http://localhost:3000/a/", "b?c=1", "localhost:3000") == "/a/b?c=1"
    )
    assert checks.api_paths('fetch("/api/users");x="/api/items/1"') == [
        "/api/users",
        "/api/items/1",
    ]
