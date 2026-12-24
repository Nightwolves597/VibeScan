from app.analyzers.detectors import DetectorInput
from app.analyzers.detectors.session import run
from tests.unit.analyzers.factories import app, route, site

try:
    from app.analyzers.corpus import Corpus
    from app.analyzers.guards import Edge
except ModuleNotFoundError:  # M3-B05 (same wave) not merged yet; this detector never reads them
    from types import SimpleNamespace as Edge

    Corpus = Edge(from_texts=lambda texts: None)


def found(sites=(), routes=()):
    inp = DetectorInput([app()], list(routes), list(sites), [], Corpus.from_texts({}), Edge())
    return sorted(
        (
            f.rule_id.split(".")[-1],
            f.line_start,
            f.severity,
            f.confidence,
            f.slots.get("settings") or f.slots.get("name") or f.slots.get("days"),
        )
        for f in run(inp)
    )


def s(setting, value, line, explicit=True, expected=True):
    return {
        "setting": setting,
        "value": value,
        "expected": expected,
        "line": line,
        "explicit": explicit,
    }


def test_cookie_config_severity_matrix():
    flask = site(
        "cookie_config",
        lib="flask",
        dev=False,
        settings=[s("SESSION_COOKIE_SECURE", False, 26), s("SESSION_COOKIE_HTTPONLY", False, 27)],
    )
    cs = site(
        "cookie_config",
        lib="cookie-session",
        dev=False,
        settings=[s("secure", None, 34, explicit=False)],
    )
    dev = site(
        "cookie_config", lib="django", dev=True, settings=[s("SESSION_COOKIE_HTTPONLY", False, 9)]
    )
    assert found([flask, cs, dev]) == [
        ("cookie_insecure_config", 5, "low", "medium", "secure"),
        (
            "cookie_insecure_config",
            5,
            "medium",
            "high",
            "SESSION_COOKIE_SECURE, SESSION_COOKIE_HTTPONLY",
        ),
        ("cookie_insecure_config", 5, "medium", "medium", "SESSION_COOKIE_HTTPONLY"),
    ]
    assert [
        f.variant for f in run(DetectorInput([app()], [], [dev], [], Corpus.from_texts({}), Edge()))
    ] == ["httponly_only"]


def test_token_cookies_lifetimes_and_fixation():
    sites = [
        site("set_cookie", name="session_token", missing=["HttpOnly", "Secure"]),
        site("set_cookie", name="last_note", missing=["HttpOnly", "Secure"]),
        site("set_cookie", name="jwt", missing=["Secure"]),
        site("session_lifetime", setting="SESSION_COOKIE_AGE", seconds=31_536_000),
        site("session_lifetime", setting="maxAge", seconds=20 * 86_400),
    ]
    login = route(id="r1", login_handler=True, markers={"session_write"})
    rotated = route(
        id="r2", line=30, login_handler=True, markers={"session_write", "session_rotated"}
    )
    assert found(sites, [login, rotated]) == [
        ("fixation_on_login", 10, "medium", "medium", None),
        ("long_lifetime", 5, "low", "high", "365"),
        ("token_cookie_flags", 5, "medium", "high", "jwt"),
        ("token_cookie_flags", 5, "medium", "high", "session_token"),
    ]


def test_rule_ids_variants_and_titles_render_every_slot():
    import string

    from app.analyzers.detectors import session
    from app.analyzers.remediation import RULES

    sites = [
        site("set_cookie", name="refresh", missing=["Secure"]),
        site("set_cookie", name="sid", missing=[]),
        site(
            "cookie_config",
            file="settings/dev.py",
            lib="django",
            dev=True,
            settings=[s("SESSION_COOKIE_SECURE", False, 4)],
        ),
        site("session_lifetime", setting="PERMANENT_SESSION_LIFETIME", seconds=31 * 86_400),
    ]
    login = route(id="r1", login_handler=True, markers={"session_write"}, test_code=True)
    findings = run(DetectorInput([app()], [login], sites, [], Corpus.from_texts({}), Edge()))
    got = sorted((f.rule_id.split(".")[-1], f.severity, f.confidence, f.variant) for f in findings)
    assert got == [
        ("cookie_insecure_config", "medium", "medium", None),
        ("fixation_on_login", "medium", "low", None),
        ("long_lifetime", "low", "high", None),
        ("token_cookie_flags", "medium", "high", "secure_only"),
    ]
    assert set(session.RULE_IDS) <= set(RULES) and len(session.RULE_IDS) == 4
    for f in findings:
        spec = RULES[f.rule_id]
        template = spec.titles.get(f.variant or "default", spec.titles["default"])
        names = {n for _, n, _, _ in string.Formatter().parse(template) if n} - {"suffix"}
        assert names <= set(f.slots), (f.rule_id, names, f.slots)
