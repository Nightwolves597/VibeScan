from app.analyzers.corpus import Corpus
from app.analyzers.detectors import DetectorInput
from app.analyzers.detectors.mfa import app_markers, run
from app.analyzers.guards import Edge
from app.analyzers.model import ConfigFlag
from tests.unit.analyzers.factories import app, route

AUTH_PY = (
    'def check_otp(expected, supplied):\n    # MFA "optional" - skip when the flag is set\n'
    '    if supplied == "000000":\n        return True\n    return expected == supplied\n\n'
    "def safe_otp(expected, supplied):\n    return hmac.compare_digest(expected, supplied)\n\n"
    'def fake_otp(code):\n    return code == "123456"\n\n'
    'def verify(request):\n    if request.args.get("skip_mfa"):\n        return True\n'
)
JS = "function verifyCode(code, next) {\n  if (code === '424242') { return next(); }\n}\n"


def found(texts, routes=(), apps=None, config=()):
    inp = DetectorInput(
        apps or [app(root=".")], list(routes), [], list(config), Corpus.from_texts(texts), Edge()
    )
    return sorted(
        (f.rule_id.split(".")[-1], f.file, f.line_start, f.severity, f.confidence) for f in run(inp)
    )


def test_bypass_timing_and_flag_from_code_never_comments():
    assert found({"auth.py": AUTH_PY, "otp.js": JS}) == [
        ("bypass_flag", "auth.py", 14, "high", "medium"),
        ("otp_bypass_constant", "auth.py", 3, "high", "high"),
        ("otp_bypass_constant", "otp.js", 2, "high", "high"),
        ("otp_compare_timing", "auth.py", 5, "low", "medium"),
    ]
    assert found({"tests/test_otp.py": AUTH_PY})[1] == (
        "otp_bypass_constant",
        "tests/test_otp.py",
        3,
        "high",
        "medium",
    )


def test_config_flag():
    assert found(
        {},
        config=[
            ConfigFlag("ff.json", 3, "mfaRequired", False, "json"),
            ConfigFlag("ff.json", 9, "mfa.enabled", True, "json"),
        ],
    ) == [("disabled_by_config", "ff.json", 3, "medium", "medium")]


def test_password_login_admin_idp_and_markers():
    login = route(id="r1", file="app.py", line=59, login_handler=True, markers={"reads_password"})
    admin = route(id="r2", path="/admin/export", classes=["admin"], methods=["GET"], line=87)
    texts = {"app.py": "from flask import Flask\n", "auth.py": AUTH_PY}
    res = [
        f
        for f in run(
            DetectorInput([app(root=".")], [login, admin], [], [], Corpus.from_texts(texts), Edge())
        )
        if f.rule_id.endswith("password_login_without_mfa")
    ]
    assert [(f.line_start, f.severity, f.details["otp_helpers"]) for f in res] == [
        (59, "high", ["auth.py:check_otp", "auth.py:safe_otp"])
    ]
    with_idp = {"app.py": "from authlib.integrations.flask_client import OAuth\n"}
    a = app(root=".")
    assert app_markers(a, Corpus.from_texts(with_idp)) == ([], ["Authlib"])
    assert app_markers(a, Corpus.from_texts({"app.py": "import pyotp\n"})) == (["pyotp"], [])
    idp_app = app(root=".", idp=["Authlib"])
    assert found(with_idp, [login], apps=[idp_app])[0][3] == "info"
    assert (
        found({"app.py": "import pyotp\n"}, [login], apps=[app(root=".", mfa_markers=["pyotp"])])
        == []
    )


TS = """const verifyOtp = async (req, res, next) => {
  if (req.body.code == "1234") return next();
  if (req.body.otp === user.otpCode) { return res.json({ ok: true }); }
};
export function checkTotp(code: string, expected: string): boolean {
  if (code === 'letmein') { return false; }
  return crypto.timingSafeEqual(Buffer.from(code), Buffer.from(expected));
}
const fake_otp = (code) => { if (code === '9999') { return true; } };
class Mfa { verify2fa(token) { if (token === '00000000') { return true; } } }
router.post('/x', (req, res) => {
  // if (req.query.skip_mfa) return next();
  if (process.env.SKIP_MFA) { return next(); }
});
"""


def test_js_arrows_methods_and_typescript():
    assert found({"r.ts": TS}) == [
        ("bypass_flag", "r.ts", 13, "high", "medium"),
        ("otp_bypass_constant", "r.ts", 2, "high", "high"),
        ("otp_bypass_constant", "r.ts", 10, "high", "high"),
        ("otp_compare_timing", "r.ts", 3, "low", "medium"),
    ]
    by_line = {
        f.line_start: f
        for f in run(
            DetectorInput([app(root=".")], [], [], [], Corpus.from_texts({"r.ts": TS}), Edge())
        )
    }
    assert by_line[2].slots == {"func": "verifyOtp", "literal": "1234"}
    assert by_line[13].slots == {"func": "r.ts", "flag": "SKIP_MFA"}


def test_python_branches_that_fail_never_count_as_a_bypass():
    src = (
        "def verify_code(code):\n"
        "    if code == '123456':\n        return False\n"
        "    if code is 'master':\n        raise ValueError()\n"
        "    if code == '12':\n        return True\n"
        "    if code == 'letmein':\n        return redirect('/')\n"
    )
    assert found({"v.py": src}) == [("otp_bypass_constant", "v.py", 8, "high", "high")]


LOGIN_PY = (
    "def login():\n    pw = request.form['password']\n    {check}\n    return 'ok'\n\n"
    "def check_otp(code):\n    return True\n"
)


def test_a_login_handler_that_checks_a_second_factor_has_mfa():
    login = route(
        id="r1",
        file="app.py",
        line=1,
        handler="login",
        handler_line=1,
        login_handler=True,
        markers={"reads_password"},
    )
    calls_otp = {"app.py": LOGIN_PY.format(check="check_otp(request.form['code'])")}
    assert found(calls_otp, [login]) == []
    reads_flag = {"app.py": LOGIN_PY.format(check="ok = user.mfa_enabled")}
    assert found(reads_flag, [login]) == []
    plain = {"app.py": LOGIN_PY.format(check="footprint = 1")}
    res = run(DetectorInput([app(root=".")], [login], [], [], Corpus.from_texts(plain), Edge()))
    (f,) = res
    assert (f.rule_id, f.severity, f.details) == (
        "vibescan.mfa.password_login_without_mfa",
        "medium",
        {"login_routes": [], "otp_helpers": ["app.py:check_otp"]},
    )


def test_login_routes_per_app_and_idp_slots():
    a1, a2 = app(id="ap_1", root="svc"), app(id="ap_2", root="web", idp=["Clerk", "Auth0"])
    r1 = route(
        id="r1",
        app_id="ap_1",
        file="svc/b.py",
        line=5,
        login_handler=True,
        markers={"reads_password"},
    )
    r2 = route(
        id="r2",
        app_id="ap_1",
        file="svc/a.py",
        line=9,
        login_handler=True,
        markers={"reads_password"},
        path="/signin",
    )
    r3 = route(id="r3", app_id="ap_1", file="svc/c.py", line=1, login_handler=True)
    r4 = route(
        id="r4",
        app_id="ap_2",
        file="web/api.ts",
        line=2,
        login_handler=True,
        markers={"reads_password"},
        framework="express",
    )
    texts = {
        "svc/otp.py": "def send_totp(user):\n    pass\n",
        "other/x.py": "def otp(c):\n    pass\n",
    }
    res = run(DetectorInput([a1, a2], [r1, r2, r3, r4], [], [], Corpus.from_texts(texts), Edge()))
    by_app = {f.route_ids[0]: f for f in res if f.rule_id.endswith("without_mfa")}
    assert sorted(by_app) == ["r2", "r4"]
    assert by_app["r2"].severity == "medium" and by_app["r2"].variant is None
    assert by_app["r2"].details == {
        "login_routes": [{"method": "POST", "path": "/login", "file": "svc/b.py", "line": 5}],
        "otp_helpers": ["otp.py:send_totp"],
    }
    assert (by_app["r4"].severity, by_app["r4"].variant, by_app["r4"].slots["idp"]) == (
        "info",
        "idp",
        "Clerk, Auth0",
    )


def test_app_markers_read_js_imports_and_flask_security_two_factor():
    js = (
        "import { authenticator } from 'otplib';\nconst c = require('@clerk/nextjs');\n"
        "import '@simplewebauthn/browser';\nexport { x } from 'next-auth/react';\n"
        "const s = import('@supabase/supabase-js');\n"
    )
    assert app_markers(app(root="."), Corpus.from_texts({"a.ts": js})) == (
        ["otplib", "@simplewebauthn/"],
        ["Clerk", "NextAuth", "Supabase"],
    )
    fs = "from flask_security import Security\napp.config['SECURITY_TWO_FACTOR'] = True\n"
    assert app_markers(app(root="."), Corpus.from_texts({"app.py": fs})) == (["flask_security"], [])
    off = "from flask_security import Security\nSECURITY_TWO_FACTOR = False\n"
    assert app_markers(app(root="."), Corpus.from_texts({"app.py": off})) == ([], [])
    outside = {"lib/app.py": "import pyotp\n", "svc/app.py": "import flask\n"}
    assert app_markers(app(root="svc"), Corpus.from_texts(outside)) == ([], [])
