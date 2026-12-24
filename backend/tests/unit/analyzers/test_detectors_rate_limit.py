from app.analyzers.corpus import Corpus
from app.analyzers.detectors import DetectorInput
from app.analyzers.detectors.rate_limit import run
from app.analyzers.guards import Edge
from app.analyzers.model import ConfigFlag, State
from tests.unit.analyzers.factories import app, ev, route, site

NO_EDGE = Edge()


def found(routes, *, config=(), sites=(), edge=NO_EDGE, apps=None):
    inp = DetectorInput(
        apps or [app()], routes, list(sites), list(config), Corpus.from_texts({}), edge
    )
    return sorted(
        (f.rule_id.split(".")[-1], f.line_start, f.severity, f.confidence, f.slots.get("suffix"))
        for f in run(inp)
    )


def test_classes_states_and_confidence():
    rs = [
        route(id="r1", path="/login", line=10, login_handler=True),
        route(id="r2", path="/password-reset", classes=["reset"], line=20),
        route(id="r3", path="/verify-otp", classes=["otp"], methods=["GET"], line=30),
        route(id="r4", path="/signup", classes=["signup"], line=40, test_code=True),
        route(id="r5", path="/checkout", classes=["payment"], line=50),
        route(
            id="r6",
            path="/auth/session",
            classes=["login"],
            line=60,
            rate_limit=State("global", [ev()]),
        ),
        route(id="r7", path="/login2", line=70, rate_limit=State("exempt", [])),
        route(id="r8", path="/blog/login-tips", methods=["GET"], line=80),
    ]
    assert found(rs) == [
        ("auth_global_only", 60, "low", "medium", None),
        ("login_unlimited", 10, "high", "high", None),
        ("otp_unlimited", 30, "high", "high", None),
        ("payment_unlimited", 50, "medium", "medium", None),
        ("reset_unlimited", 20, "high", "high", None),
        ("signup_unlimited", 40, "medium", "low", None),
    ]


def test_edge_limit_and_unapplied_limiter():
    r = route(id="r1", path="/api/session", line=7, rate_limit=State("edge", []))
    assert found([r]) == [("login_unlimited", 7, "medium", "low", "edge_limit")]
    r2 = route(id="r2", path="/login", line=9, markers={"limiter_unapplied"})
    assert found([r2], sites=[site("limiter_import", lib="flask_limiter")]) == [
        ("login_unlimited", 9, "high", "medium", "limiter_unapplied")
    ]


def test_config_flags_one_finding_per_file():
    cfg = [
        ConfigFlag("config/flags.json", 4, "rateLimit.enabled", False, "json"),
        ConfigFlag("config/flags.json", 4, "rateLimit.loginAttemptsPerMinute", 0, "json"),
        ConfigFlag(".env.example", 2, "RATE_LIMIT_ENABLED", "false", "env"),
        ConfigFlag("ok.json", 1, "rateLimit.enabled", True, "json"),
    ]
    assert found([], config=cfg) == [
        ("disabled_by_config", 2, "medium", "low", None),
        ("disabled_by_config", 4, "medium", "medium", None),
    ]


def test_details_name_the_app_limiter_and_libraries_and_skip_unlimited_states():
    limiter = ev(marker="Limiter(default_limits)", scope="app", strength="explicit")
    a = app(limiters=[limiter])
    r = route(id="r1", path="/login", line=3, rate_limit=State("global", [limiter]))
    sites = [
        site("limiter_import", lib="flask_limiter"),
        site("limiter_import", lib="flask_limiter", line=9),
        site("limiter_import", lib="slowapi", app_id="ap_other"),
    ]
    inp = DetectorInput([a], [r], sites, [], Corpus.from_texts({}), Edge(limit=True))
    (f,) = run(inp)
    assert f.details == {
        "class": "login",
        "limiter_libraries_seen": ["flask_limiter"],
        "app_limiter": limiter.to_json(),
        "edge": True,
    }
    assert f.route_ids == ["r1"] and f.slots["route"] == "POST /login"
    limited = [
        route(id=f"r{i}", rate_limit=State(state, [ev()]))
        for i, state in enumerate(("route", "router", "unknown", "exempt"))
    ]
    signup_global = route(id="s", classes=["signup"], rate_limit=State("global", [ev()]))
    assert found([*limited, signup_global]) == []


def test_method_rules_login_handler_class_and_webhook_payment():
    rs = [
        route(id="a", path="/me", classes=[], line=1, login_handler=True),
        route(id="b", path="/otp/check", classes=["otp", "login"], methods=["PUT"], line=2),
        route(id="c", path="/pay", classes=["payment", "webhook"], line=3),
        route(id="d", path="/login", methods=["DELETE"], line=4),
        route(id="e", path="/api/token", methods=["*"], line=5),
    ]
    assert found(rs) == [
        ("login_unlimited", 1, "high", "high", None),
        ("login_unlimited", 5, "high", "high", None),
        ("otp_unlimited", 2, "high", "high", None),
    ]


def test_config_switch_values_and_suffix_keys():
    cfg = [
        ConfigFlag("a.yaml", 7, "security.rate_limit.enabled", "off", "yaml"),
        ConfigFlag("b.env", 1, "RATELIMIT_ENABLED", "0", "env"),
        ConfigFlag("c.json", 2, "auth.max_login_attempts", "0", "json"),
        ConfigFlag("d.json", 2, "auth.max_login_attempts", 5, "json"),
        ConfigFlag("e.json", 2, "rateLimit.enabled", "maybe", "json"),
        ConfigFlag("f.json", 2, "loginAttemptsPerMinute", False, "json"),
    ]
    inp = DetectorInput([app()], [], [], cfg, Corpus.from_texts({}), Edge())
    got = sorted((f.file, f.line_start, f.slots, f.details["keys"]) for f in run(inp))
    assert got == [
        ("a.yaml", 7, {"file": "a.yaml"}, ["security.rate_limit.enabled"]),
        ("b.env", 1, {"file": "b.env"}, ["RATELIMIT_ENABLED"]),
        ("c.json", 2, {"file": "c.json"}, ["auth.max_login_attempts"]),
    ]
