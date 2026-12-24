import re

from app.analyzers.remediation import RULES, render_remediation, render_title, route_label, rule_cwe


def test_registry_is_complete_and_consistent():
    assert len(RULES) == 28
    for rule_id, spec in RULES.items():
        assert re.fullmatch(
            r"vibescan\.(rate_limit|mfa|api_auth|session|exposure)\.[a-z_]+", rule_id
        )
        assert spec.category == rule_id.split(".")[1] and re.fullmatch(r"CWE-\d+", spec.cwe)
        assert spec.why and spec.fix.get("*") and spec.see.startswith("https://")


def test_titles():
    assert route_label(["POST"], "/login") == "POST /login" and route_label(["*"], "/x") == "ANY /x"
    assert route_label(["POST", "*"], "/api/session") == "POST/ANY /api/session"
    assert render_title(
        "vibescan.rate_limit.login_unlimited", {"route": "POST /login", "fw": "Flask"}
    ) == ("POST /login has no rate limit (Flask login)")
    assert render_title(
        "vibescan.rate_limit.login_unlimited",
        {"route": "POST /login", "fw": "Flask", "suffix": "edge_limit"},
    ) == ("POST /login has no rate limit (Flask login) (a proxy may limit it)")
    assert render_title(
        "vibescan.api_auth.no_auth_layer", {"fw": "FastAPI", "n": "9", "m": "4"}
    ) == ("No route of this FastAPI app checks who is calling (9 routes, 4 change data)")
    assert render_title("vibescan.mfa.password_login_without_mfa", {"idp": "Auth0"}, "idp") == (
        "Sign-in is handled by Auth0; check that it enforces MFA"
    )
    assert render_title(
        "vibescan.mfa.otp_bypass_constant", {"func": "check_otp", "literal": "000000"}
    ) == ("check_otp accepts the fixed code 000000 (MFA bypass)")
    long = render_title(
        "vibescan.session.token_cookie_flags", {"name": "x\x00" * 500, "missing": "HttpOnly"}
    )
    assert len(long) <= 200 and "\x00" not in long


def test_remediation_shape_and_variants():
    text = render_remediation("vibescan.rate_limit.login_unlimited", "flask")
    why, fix, see = text.split("\n\n")
    assert why.startswith("Anyone can try passwords against this endpoint")
    assert '@limiter.limit("5 per minute; 20 per hour")' in fix and see.startswith("See: https://")
    assert "express-rate-limit" in render_remediation(
        "vibescan.rate_limit.login_unlimited", "express"
    )
    assert rule_cwe("vibescan.session.cookie_insecure_config", "httponly_only") == "CWE-1004"
    assert rule_cwe("vibescan.exposure.admin_console_config", "default_creds") == "CWE-1392"


def test_variants_change_why_and_fix_and_unknown_frameworks_fall_back():
    idp = render_remediation("vibescan.mfa.password_login_without_mfa", "flask", "idp")
    assert "identity provider" in idp and "pyotp" not in idp
    assert "pyotp" in render_remediation("vibescan.mfa.password_login_without_mfa", "flask")
    cors = render_remediation("vibescan.exposure.cors_wildcard", None, "credentials")
    assert cors.startswith("Any website the user visits can call this API as the logged-in user")
    assert render_remediation("vibescan.rate_limit.login_unlimited", "rails") == (
        render_remediation("vibescan.rate_limit.login_unlimited", None)
    )
    assert rule_cwe("vibescan.session.cookie_insecure_config") == "CWE-614"
    assert render_title("vibescan.exposure.debug_mode", {"file": "f.json"}, "config") == (
        "Debug mode is on in f.json"
    )
