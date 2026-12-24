import pytest

from app.network.rules import RESOLVING_PHASES, RULES, TITLES, rule_id

TABLE = [  # name, category, cwe, (loopback, private, public)
    ("db_port_exposed", "exposure", "CWE-1327", ("info", "high", "critical")),
    ("datastore_no_auth", "exposure", "CWE-306", ("low", "critical", "critical")),
    ("container_api_exposed", "exposure", "CWE-306", ("low", "critical", "critical")),
    ("remote_debugger_exposed", "exposure", "CWE-489", ("low", "critical", "critical")),
    ("admin_console_exposed", "exposure", "CWE-1327", ("info", "medium", "high")),
    ("debug_endpoint_exposed", "exposure", "CWE-215", ("info", "high", "high")),
    ("secret_file_exposed", "exposure", "CWE-538", ("low", "critical", "critical")),
    ("source_repo_exposed", "exposure", "CWE-527", ("info", "high", "high")),
    ("backup_file_exposed", "exposure", "CWE-530", ("low", "critical", "critical")),
    ("metrics_exposed", "exposure", "CWE-200", ("info", "medium", "medium")),
    ("directory_listing", "exposure", "CWE-548", ("info", "medium", "medium")),
    ("remote_access_exposed", "exposure", "CWE-1327", ("info", "medium", "high")),
    ("local_ai_exposed", "exposure", "CWE-306", ("info", "medium", "high")),
    ("infra_port_exposed", "exposure", "CWE-1327", ("info", "medium", "high")),
    ("listener_all_interfaces", "exposure", "CWE-1327", (None, "low", None)),
    ("listeners_loopback", "exposure", None, ("info", None, None)),
    ("version_disclosed", "exposure", "CWE-200", ("info", "info", "low")),
    ("telnet_exposed", "protocols", "CWE-319", ("info", "high", "critical")),
    ("ftp_plaintext", "protocols", "CWE-319", ("info", "high", "high")),
    ("smtp_no_starttls", "protocols", "CWE-319", ("info", "medium", "medium")),
    ("mail_plaintext", "protocols", "CWE-319", ("info", "medium", "medium")),
    ("db_no_tls", "protocols", "CWE-319", ("info", "medium", "high")),
    ("http_login_plaintext", "protocols", "CWE-319", ("info", "high", "high")),
    ("http_no_https_redirect", "protocols", "CWE-319", (None, "low", "low")),
    ("hsts_missing", "protocols", "CWE-319", (None, None, "low")),
    ("tls_legacy_protocol", "protocols", "CWE-757", ("info", "medium", "medium")),
    ("tls_weak_cipher", "protocols", "CWE-327", ("low", "high", "high")),
    ("tls_no_forward_secrecy", "protocols", "CWE-327", ("info", "low", "low")),
    ("tls_cert_expired", "protocols", "CWE-298", ("info", "medium", "high")),
    ("tls_cert_expiring", "protocols", "CWE-298", ("info", "low", "medium")),
    ("tls_cert_self_signed", "protocols", "CWE-295", ("info", "low", "medium")),
    ("tls_cert_untrusted", "protocols", "CWE-295", ("info", "low", "medium")),
    ("tls_hostname_mismatch", "protocols", "CWE-297", ("info", "medium", "medium")),
    ("tls_weak_key", "protocols", "CWE-326", ("info", "medium", "medium")),
    ("tls_sha1_signature", "protocols", "CWE-328", ("info", "medium", "medium")),
    ("api_docs_public", "api_auth", "CWE-200", ("info", "low", "medium")),
    ("graphql_explorer_public", "api_auth", "CWE-200", ("info", "low", "medium")),
    ("admin_api_unauth", "api_auth", "CWE-306", ("low", "high", "high")),
    ("no_rate_limit_observed", "rate_limit", "CWE-307", ("low", "medium", "medium")),
    ("rate_limit_present", "rate_limit", "CWE-307", ("info", "info", "info")),
]


def test_forty_rules_exactly_as_the_spec_table():
    assert len(RULES) == 40 == len(TABLE) and set(TITLES) == set(RULES)
    assert [(r.name, r.category, r.cwe, r.severity) for r in RULES.values()] == TABLE
    assert rule_id("datastore_no_auth") == "vibescan.net.datastore_no_auth"
    assert all(r.category != "dos" for r in RULES.values())


def test_every_rule_names_the_phase_that_can_resolve_it():
    assert RESOLVING_PHASES == ("net_ports", "net_services", "net_http", "net_tls", "net_ratelimit")
    assert all(r.phase in RESOLVING_PHASES for r in RULES.values())
    assert all(r.confidence in ("high", "medium", "low") for r in RULES.values())
    assert {n for n, r in RULES.items() if r.phase == "net_tls"} == {
        n for n in RULES if n.startswith("tls_")
    }
    assert {n for n, r in RULES.items() if r.phase == "net_ratelimit"} == {
        "no_rate_limit_observed",
        "rate_limit_present",
    }
    assert RULES["listeners_loopback"].phase == RULES["db_port_exposed"].phase == "net_ports"


@pytest.mark.parametrize("name", [row[0] for row in TABLE])
def test_every_rule_has_a_why_and_a_fix(name):
    from app.network.mapper import render_remediation

    text = render_remediation(
        name, {"host": "nas.local", "port": "6379", "service": "redis", "keys": "JWT_SECRET"}
    )
    why, _, fix = text.partition("\n\n")
    assert why.strip() and fix.strip() and "{" not in text


def test_remediation_placeholders_are_escaped_and_defaulted():
    from app.network.mapper import render_remediation

    text = render_remediation("secret_file_exposed", {"host": "nas‮.local", "keys": "A_KEY\x1b[31m"})
    assert "‮" not in text and "\x1b" not in text and "\\u202e" in text and "\\x1b" in text
    assert "{" not in render_remediation("db_port_exposed", {})


def test_rate_limit_copy_is_honest_and_names_the_libraries():
    from app.network.mapper import render_remediation

    why, _, fix = render_remediation(
        "no_rate_limit_observed", {"host": "nas.local", "port": "80"}
    ).partition("\n\n")
    assert "VibeScan never tries passwords" in why
    assert all(lib in fix for lib in ("slowapi", "express-rate-limit", "django-axes"))
