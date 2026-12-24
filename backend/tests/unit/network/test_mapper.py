import json
import re

from app.network.mapper import MapContext, map_rate_limit, map_target, severity_for, subject_for
from app.network.observations import (
    CertFacts,
    HttpObs,
    HttpPath,
    Listener,
    PortObs,
    RateLimitObs,
    TargetObs,
    TlsObs,
)
from app.network.rules import RULES


def target(*ports, listeners=()):
    return TargetObs("192.168.1.20", "nas.local", {p.port: p for p in ports}, True, list(listeners))


def ctx(scope="private", this_machine=False):
    return MapContext("nas.local", "nas.local", scope, this_machine)


def by_rule(drafts):
    return {d.rule_id.removeprefix("vibescan.net."): d for d in drafts}


def redis_open():
    return PortObs(6379, 6379, "open", service="redis", facts={"redis": "pong"})


def test_scope_columns_and_the_stronger_rule_wins():
    for scope, sev in (("loopback", "low"), ("private", "critical"), ("public", "critical")):
        got = by_rule(map_target(target(redis_open()), ctx(scope)))
        assert set(got) == {"datastore_no_auth"} and got["datastore_no_auth"].severity == sev
    pg = by_rule(
        map_target(
            target(PortObs(5432, 5432, "open", service="postgres", facts={"pg_ssl": "N"})), ctx()
        )
    )
    assert (pg["db_port_exposed"].severity, pg["db_port_exposed"].confidence) == ("high", "high")
    assert pg["db_no_tls"].severity == "medium"


def test_draft_shape_subject_and_no_secret_values():
    env = HttpPath(
        "/.env",
        "GET",
        200,
        "exposed",
        "<1k",
        None,
        "dotenv",
        {"keys": 3, "key_names": ["JWT_SECRET"]},
    )
    http = HttpObs("http", 200, None, None, False, "Shop", False, None, None, [env], None)
    d = by_rule(map_target(target(PortObs(8080, 8080, "open", service="http", http=http)), ctx()))[
        "secret_file_exposed"
    ]
    assert (d.source_tool, d.file, d.line_start, d.context, d.category) == (
        "network",
        None,
        None,
        [],
        "exposure",
    )
    assert (
        d.evidence["subject"] == "nas.local:8080/.env"
        and d.evidence["location"] == "nas.local:8080/.env"
    )
    assert "JWT_SECRET" in d.remediation and "fake" not in repr(d) and len(d.snippet) <= 200


def test_subjects_survive_an_address_change_of_the_same_target():
    a = map_target(target(redis_open()), ctx())
    moved = TargetObs("192.168.1.99", "nas.local", {6379: redis_open()})
    assert [d.evidence["subject"] for d in a] == [
        d.evidence["subject"] for d in map_target(moved, ctx())
    ]


def test_variants():
    sm = PortObs(25, 25, "open", service="smtp", facts={"starttls": False, "auth_clear": True})
    ftp_tls = PortObs(21, 21, "open", service="ftp", facts={"auth_tls": True})
    got = by_rule(map_target(target(sm, ftp_tls), ctx()))
    assert (got["smtp_no_starttls"].severity, got["ftp_plaintext"].severity) == ("high", "low")
    env = HttpPath("/actuator/env", "GET", 200, "exposed", "<1k", None, "actuator_env")
    http = HttpObs("http", 200, None, None, False, None, False, None, None, [env], None)
    port = PortObs(8080, 8080, "open", service="http", http=http)
    assert by_rule(map_target(target(port), ctx()))["debug_endpoint_exposed"].severity == "critical"
    assert (
        by_rule(map_target(target(port), ctx("loopback")))["debug_endpoint_exposed"].severity
        == "info"
    )


def test_this_computer_uses_the_bind_and_consolidates_loopback_listeners():
    lis = [
        Listener("127.0.0.1", 8000, 1, "python", "loopback", "VibeScan"),
        Listener("127.0.0.1", 11434, 2, "ollama", "loopback", "Ollama (VibeScan's local AI)"),
        Listener("0.0.0.0", 5000, 3, "node", "exposed"),
    ]
    ports = [
        PortObs(8000, 8000, "open", bind="loopback"),
        PortObs(11434, 11434, "open", bind="loopback"),
        PortObs(5000, 5000, "open", bind="exposed", process="node"),
    ]
    got = map_target(
        TargetObs("127.0.0.1", "This computer", {p.port: p for p in ports}, True, lis),
        MapContext("this_machine", None, "loopback", True),
    )
    rules = sorted(d.rule_id for d in got)
    assert rules == ["vibescan.net.listener_all_interfaces", "vibescan.net.listeners_loopback"]
    loop = next(d for d in got if d.rule_id.endswith("listeners_loopback"))
    assert (
        loop.severity == "info"
        and "VibeScan" in loop.snippet
        and loop.evidence["subject"] == "this_machine:0#loopback"
    )
    assert next(d for d in got if d.rule_id.endswith("all_interfaces")).severity == "low"


def test_sni_failure_produces_no_tls_or_plaintext_finding():
    bad = TlsObs(
        "?",
        dict.fromkeys(("tls1_3", "tls1_2", "tls1_1", "tls1_0"), "not_tested"),
        {},
        {},
        None,
        "handshake_failed",
        False,
    )
    assert (
        map_target(target(PortObs(443, 443, "open", service="https", tls=bad)), ctx("loopback"))
        == []
    )


def test_rate_limit_outcomes():
    rl = RateLimitObs(
        "192.168.1.20", 80, "http", "/login", "not_observed", 20, [200] * 20, None, [], None
    )
    (d,) = map_rate_limit(rl, ctx())
    assert (d.rule_id, d.severity, d.confidence) == (
        "vibescan.net.no_rate_limit_observed",
        "medium",
        "low",
    )
    assert "VibeScan never tries passwords" in d.title + d.remediation
    lim = RateLimitObs(
        "192.168.1.20",
        80,
        "http",
        "/login",
        "limited",
        6,
        [200] * 5 + [429],
        6,
        ["retry-after"],
        None,
    )
    assert map_rate_limit(lim, ctx())[0].rule_id == "vibescan.net.rate_limit_present"
    stopped = RateLimitObs(
        "192.168.1.20",
        80,
        "http",
        "/login",
        "stopped",
        3,
        [200, 200, 500],
        None,
        [],
        "server_errors",
    )
    assert map_rate_limit(stopped, ctx()) == []


# --- additional cases named by the brief -------------------------------------------------------


def test_long_subjects_are_capped_with_a_hash_tail():
    long = "/" + "a" * 399
    s = subject_for("nas.local", 8080, long)
    assert (
        len(s) == 300
        and re.fullmatch(r"#[0-9a-f]{16}", s[-17:])
        and s[:283] == f"nas.local:8080{long}"[:283]
    )
    other = "/" + "a" * 300 + "b" * 99
    assert subject_for("nas.local", 8080, other) != s
    kept = "/" + "a" * 249
    assert subject_for("nas.local", 8080, kept) == f"nas.local:8080{kept}"
    assert subject_for("this_machine", 0, "", "loopback") == "this_machine:0#loopback"
    env = HttpPath(long, "GET", 200, "exposed", "<1k", None, "dotenv", {"keys": 2, "key_names": []})
    http = HttpObs("http", 200, None, None, False, None, False, None, None, [env], None)
    (d,) = map_target(target(PortObs(8080, 8080, "open", service="http", http=http)), ctx())
    assert d.evidence["subject"] == s and len(d.title) <= 200 and len(d.snippet) <= 200


GOOD = dict(
    subject="nas.local",
    issuer="Local CA",
    sans=["nas.local"],
    serial="01",
    not_before="2026-01-01T00:00:00Z",
    not_after="2099-01-01T00:00:00Z",
    days_left=90,
    key="RSA 2048",
    key_bits=2048,
    sig_hash="sha256",
    self_signed=False,
    trusted=True,
    name_ok=True,
)
MODERN = {
    "tls1_3": "offered",
    "tls1_2": "offered",
    "tls1_1": "not_offered",
    "tls1_0": "not_offered",
}
SAFE = {"broken": "not_offered", "static_rsa": "not_offered"}


def tls_port(grade="B", cert=None, versions=None, weak=None, port=443):
    o = TlsObs(
        grade,
        {**MODERN, **(versions or {})},
        {"version": "TLSv1.3", "cipher": "TLS_AES_128_GCM_SHA256"},
        {**SAFE, **(weak or {})},
        CertFacts(**{**GOOD, **(cert or {})}),
        None,
        False,
    )
    return PortObs(port, port, "open", service="https", tls=o)


def test_expiring_soon_raises_to_medium():
    soon = by_rule(map_target(target(tls_port(cert={"days_left": 7})), ctx()))
    assert set(soon) == {"tls_cert_expiring"} and soon["tls_cert_expiring"].severity == "medium"
    later = by_rule(map_target(target(tls_port(cert={"days_left": 20})), ctx()))
    assert later["tls_cert_expiring"].severity == "low"
    assert (
        by_rule(map_target(target(tls_port(cert={"days_left": 7})), ctx("loopback")))[
            "tls_cert_expiring"
        ].severity
        == "info"
    )
    assert map_target(target(tls_port(grade="A", cert={"days_left": 45})), ctx()) == []


def test_tls_problems_map_one_rule_each():
    weak = tls_port(
        grade="F",
        versions={"tls1_0": "offered"},
        weak={"broken": "offered", "static_rsa": "offered"},
        cert={
            "days_left": -3,
            "self_signed": True,
            "trusted": False,
            "name_ok": False,
            "key": "RSA 1000",
            "key_bits": 1000,
            "sig_hash": "sha1",
        },
    )
    got = by_rule(map_target(target(weak), ctx("public")))
    assert set(got) == {
        "tls_legacy_protocol",
        "tls_weak_cipher",
        "tls_no_forward_secrecy",
        "tls_cert_expired",
        "tls_cert_self_signed",
        "tls_hostname_mismatch",
        "tls_weak_key",
        "tls_sha1_signature",
    }
    assert (got["tls_weak_key"].severity, got["tls_cert_expired"].severity) == ("high", "high")
    assert all(d.confidence == "high" and d.evidence["tls"]["grade"] == "F" for d in got.values())
    assert got["tls_weak_cipher"].evidence["subject"] == "nas.local:443"
    future = by_rule(
        map_target(target(tls_port(cert={"not_before": "2098-01-01T00:00:00Z"})), ctx("public"))
    )
    assert future["tls_cert_expired"].severity == "medium"
    untrusted = by_rule(
        map_target(
            target(tls_port(cert={"trusted": False, "key": "EC P-224", "key_bits": 224})), ctx()
        )
    )
    assert (
        set(untrusted) == {"tls_cert_untrusted", "tls_weak_key"}
        and untrusted["tls_weak_key"].severity == "medium"
    )


def test_version_disclosed_from_banner_and_server_header():
    ssh = PortObs(
        22,
        22,
        "open",
        service="ssh",
        product="OpenSSH",
        version="9.6",
        banner="SSH-2.0-OpenSSH_9.6",
    )
    assert by_rule(map_target(target(ssh), ctx()))["version_disclosed"].severity == "info"
    pub = by_rule(map_target(target(ssh), ctx("public")))["version_disclosed"]
    assert (
        pub.severity == "low"
        and pub.confidence == "high"
        and "OpenSSH 9.6" in pub.title + pub.snippet
    )
    plain = HttpObs("http", 200, "nginx", None, False, None, False, None, None, [], None)
    assert (
        map_target(target(PortObs(8080, 8080, "open", service="http", http=plain)), ctx("public"))
        == []
    )
    versioned = HttpObs(
        "http", 200, "nginx/1.25.3", "PHP/8.2", False, None, False, None, None, [], None
    )
    d = by_rule(
        map_target(
            target(PortObs(8080, 8080, "open", service="http", http=versioned)), ctx("public")
        )
    )
    assert set(d) == {"version_disclosed"}
    assert d["version_disclosed"].evidence["headers"] == {
        "server": "nginx/1.25.3",
        "x_powered_by": "PHP/8.2",
        "hsts": False,
    }


def test_hsts_only_on_public_https():
    root = HttpObs("https", 200, None, None, False, None, False, None, None, [], None)
    port = PortObs(443, 443, "open", service="https", http=root)
    assert "hsts_missing" in by_rule(map_target(target(port), ctx("public")))
    assert (
        map_target(target(port), ctx("private")) == map_target(target(port), ctx("loopback")) == []
    )
    with_hsts = HttpObs("https", 200, None, None, True, None, False, None, None, [], None)
    assert (
        map_target(
            target(PortObs(443, 443, "open", service="https", http=with_hsts)), ctx("public")
        )
        == []
    )
    plain = HttpObs("http", 200, None, None, False, None, False, None, None, [], None)
    assert (
        map_target(target(PortObs(80, 80, "open", service="http", http=plain)), ctx("public")) == []
    )


def test_a_failed_root_produces_no_http_finding():
    env = HttpPath(
        "/.env", "GET", 200, "exposed", "<1k", None, "dotenv", {"keys": 3, "key_names": []}
    )
    failed = HttpObs("http", None, None, None, False, None, True, None, None, [env], "timeout")
    assert (
        map_target(target(PortObs(8080, 8080, "open", service="http", http=failed)), ctx("public"))
        == []
    )


def test_login_form_over_http_and_the_missing_redirect():
    login = HttpObs("http", 200, None, None, False, "Shop login", True, None, None, [], None)
    tls_root = HttpObs("https", 200, None, None, True, None, False, None, None, [], None)
    p80 = PortObs(80, 80, "open", service="http", http=login)
    p443 = PortObs(443, 443, "open", service="https", http=tls_root)
    got = by_rule(map_target(target(p80, p443), ctx()))
    assert set(got) == {"http_login_plaintext", "http_no_https_redirect"}
    assert got["http_login_plaintext"].evidence["subject"] == "nas.local:80/"
    assert got["http_no_https_redirect"].severity == "low"
    moved = HttpObs("http", 301, None, None, False, None, False, None, "nas.local", [], None)
    assert (
        map_target(target(PortObs(80, 80, "open", service="http", http=moved), p443), ctx()) == []
    )


def test_paths_and_landings_map_to_their_rules():
    paths = [
        HttpPath(
            p, "HEAD" if p.startswith("/backup") else "GET", 200, "exposed", "<1k", None, sig, extra
        )
        for p, sig, extra in (
            ("/.git/HEAD", "git_head", {}),
            ("/.DS_Store", "ds_store", {}),
            ("/openapi.json", "openapi", {}),
            ("/graphql", "graphql_explorer", {}),
            ("/metrics", "prometheus_metrics", {}),
            ("/phpmyadmin/", "phpmyadmin", {"password_form": False}),
            ("/api/users", "admin_api", {}),
            ("/backup.sql", None, {}),
            ("/console", "werkzeug_debugger", {}),
        )
    ]
    paths.append(HttpPath("/admin", "GET", 401, "protected", "<1k"))
    http = HttpObs(
        "http", 200, None, None, False, "Index of /", False, "directory_listing", None, paths, None
    )
    got = {
        (d.rule_id.removeprefix("vibescan.net."), d.evidence["path"]): d
        for d in map_target(
            target(PortObs(8080, 8080, "open", service="http", http=http)), ctx("public")
        )
    }
    assert set(got) == {
        ("source_repo_exposed", "/.git/HEAD"),
        ("source_repo_exposed", "/.DS_Store"),
        ("api_docs_public", "/openapi.json"),
        ("graphql_explorer_public", "/graphql"),
        ("metrics_exposed", "/metrics"),
        ("admin_console_exposed", "/phpmyadmin/"),
        ("admin_api_unauth", "/api/users"),
        ("backup_file_exposed", "/backup.sql"),
        ("remote_debugger_exposed", "/console"),
        ("directory_listing", "/"),
    }
    assert got[("source_repo_exposed", "/.DS_Store")].severity == "medium"
    assert got[("source_repo_exposed", "/.git/HEAD")].severity == "high"
    assert got[("admin_console_exposed", "/phpmyadmin/")].severity == "critical"
    assert got[("admin_api_unauth", "/api/users")].confidence == "low"
    assert got[("backup_file_exposed", "/backup.sql")].evidence["method"] == "HEAD"


def test_identification_facts_map_to_their_rules():
    ports = [
        PortObs(
            2375,
            2375,
            "open",
            service="docker",
            facts={"docker_open": True, "engine_version": "24.0.7"},
        ),
        PortObs(9229, 9229, "open", service="node-inspector", facts={"inspector_open": True}),
        PortObs(11434, 11434, "open", service="ollama", facts={"local_ai": True}),
        PortObs(23, 23, "open", service="telnet", facts={"telnet": True}),
        PortObs(110, 110, "open", service="pop3", facts={"stls": False}),
        PortObs(3389, 3389, "open", service="rdp"),
        PortObs(5672, 5672, "open", service="amqp"),
        PortObs(3306, 3306, "open", service="mysql", version="8.0.36", facts={"mysql_ssl": False}),
        PortObs(11211, 11211, "open", service="memcached", facts={"memcached_version": "1.6.21"}),
    ]
    got = {
        (d.rule_id.removeprefix("vibescan.net."), d.evidence["port"]): d
        for d in map_target(target(*ports), ctx())
    }
    assert set(got) == {
        ("container_api_exposed", 2375),
        ("remote_debugger_exposed", 9229),
        ("local_ai_exposed", 11434),
        ("telnet_exposed", 23),
        ("mail_plaintext", 110),
        ("remote_access_exposed", 3389),
        ("infra_port_exposed", 5672),
        ("db_port_exposed", 3306),
        ("db_no_tls", 3306),
        ("version_disclosed", 3306),
        ("datastore_no_auth", 11211),
    }
    assert got[("remote_access_exposed", 3389)].confidence == "medium"
    assert got[("db_port_exposed", 3306)].confidence == "high"
    snippet = got[("datastore_no_auth", 11211)].snippet
    assert snippet.startswith("192.168.1.20:11211 memcached") and len(snippet) <= 200


def test_closed_ports_and_unidentified_database_ports():
    closed = PortObs(6379, 6379, "closed", service="redis")
    quiet = PortObs(27017, 27017, "open", service="mongodb")
    got = map_target(target(closed, quiet), ctx())
    assert [(d.rule_id, d.confidence, d.severity) for d in got] == [
        ("vibescan.net.db_port_exposed", "medium", "high")
    ]


def test_a_database_that_demands_a_password_is_not_db_port_exposed():
    for answer in ("noauth", "denied"):
        redis = PortObs(6379, 6379, "open", service="redis", facts={"redis": answer})
        for scope in ("loopback", "private", "public"):
            assert map_target(target(redis), ctx(scope)) == []
    other = PortObs(6379, 6379, "open", service="redis", facts={"redis": "other"})
    got = by_rule(map_target(target(other), ctx("public")))
    assert set(got) == {"db_port_exposed"}
    assert (got["db_port_exposed"].severity, got["db_port_exposed"].confidence) == (
        "critical",
        "medium",
    )


# I1: the six probe rows of the final review. A database that demanded a password raises
# nothing; a reply the probe did not recognise is "port open" at confidence medium.
_I1_ROWS = (
    (
        "es_401",
        PortObs(
            9200,
            9200,
            "open",
            service="elasticsearch",
            facts={"es_open": False, "auth_required": True},
        ),
        None,
    ),
    (
        "couchdb_all_dbs_401",
        PortObs(
            5984,
            5984,
            "open",
            service="couchdb",
            facts={"couch_admin_party": False, "auth_required": True},
        ),
        None,
    ),
    (
        "qdrant_collections_401",
        PortObs(6333, 6333, "open", service="qdrant", facts={"open": False, "auth_required": True}),
        None,
    ),
    (
        "redis_other_reply",
        PortObs(6379, 6379, "open", service="redis", facts={"redis": "other"}),
        "port open",
    ),
    (
        "web_app_on_9200_404",
        PortObs(9200, 9200, "open", service="elasticsearch", facts={"es_open": False}),
        "port open",
    ),
    ("redis_noauth", PortObs(6379, 6379, "open", service="redis", facts={"redis": "noauth"}), None),
)
_DB_COLUMNS = {"private": "high", "public": "critical"}


def test_i1_secured_or_unrecognised_databases_in_the_private_and_public_columns():
    for name, port, observed in _I1_ROWS:
        for scope, severity in _DB_COLUMNS.items():
            got = [
                (d.rule_id, d.severity, d.confidence, d.evidence["observed"])
                for d in map_target(target(port), ctx(scope))
            ]
            want = (
                []
                if observed is None
                else [("vibescan.net.db_port_exposed", severity, "medium", [observed])]
            )
            assert got == want, (name, scope)


def test_only_a_positive_identification_says_protocol_answered():
    identified = (
        PortObs(5984, 5984, "open", service="couchdb", facts={"couch_admin_party": False}),
        PortObs(5432, 5432, "open", service="postgres", facts={"pg_ssl": "S"}),
        PortObs(3306, 3306, "open", service="mysql", facts={"mysql_ssl": True}),
        PortObs(1433, 1433, "open", service="mssql", product="Microsoft SQL Server"),
        PortObs(27017, 27017, "open", service="mongodb", version="7.0"),
    )
    unrecognised = (
        PortObs(8086, 8086, "open", service="influxdb", facts={"open": False}),
        PortObs(6333, 6333, "open", service="qdrant", facts={"open": False}),
        PortObs(5432, 5432, "open", service="postgres", facts={"silent": True}),
    )
    for scope, severity in _DB_COLUMNS.items():
        for port, (observed, confidence) in [
            *((p, ("protocol answered", "high")) for p in identified),
            *((p, ("port open", "medium")) for p in unrecognised),
        ]:
            d = by_rule(map_target(target(port), ctx(scope)))["db_port_exposed"]
            assert (d.severity, d.confidence, d.evidence["observed"]) == (
                severity,
                confidence,
                [observed],
            ), (port, scope)


def test_discovered_text_is_escaped_everywhere():
    evil = PortObs(
        22, 22, "open", service="ssh", product="Open‮SSH", version="9\x1b[31m.6", banner="x\x00y"
    )
    (d,) = map_target(target(evil), ctx("public"))
    blob = d.title + d.snippet + d.remediation + json.dumps(d.evidence, ensure_ascii=False)
    assert not any(ch in blob for ch in ("‮", "\x1b", "\x00"))


def test_severity_for_columns_and_raise():
    rule = RULES["debug_endpoint_exposed"]
    assert severity_for(rule, "loopback") == "info" and severity_for(rule, "public") == "high"
    assert severity_for(rule, "loopback", bind="exposed") == "high"
    assert severity_for(rule, "public", bind="loopback") == "info"
    assert severity_for(rule, "private", raise_to="critical") == "critical"
    assert severity_for(rule, "loopback", raise_to="critical") == "info"
    assert severity_for(RULES["hsts_missing"], "private", raise_to="high") is None
    assert severity_for(rule, "private", raise_to="low") == "high"


def test_own_listeners_stay_informational():
    lis = [Listener("0.0.0.0", 8000, 1, "python", "exposed", "VibeScan")]
    port = PortObs(
        8000, 8000, "open", service="http", bind="exposed", product="uvicorn", version="0.30"
    )
    got = map_target(
        TargetObs("192.168.1.5", "This computer", {8000: port}, True, lis),
        MapContext("this_machine", None, "loopback", True),
    )
    assert got and {d.severity for d in got} == {"info"}
