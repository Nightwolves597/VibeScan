from app.analyzers.detectors import DetectorInput
from app.analyzers.detectors.exposure import run
from app.analyzers.model import ConfigFlag, Site
from tests.unit.analyzers.factories import app, route

try:
    from app.analyzers.corpus import Corpus
    from app.analyzers.guards import Edge
except ModuleNotFoundError:  # M3-B05 (same wave) not merged yet; this detector never reads them
    from types import SimpleNamespace as Edge

    Corpus = Edge(from_texts=lambda texts: None)


def at(kind, line, fw="flask", **data):
    return Site(kind, "app.py", line, "ap_00000000", fw, data)


def found(sites=(), routes=(), config=(), apps=None):
    inp = DetectorInput(
        apps or [app()], list(routes), list(sites), list(config), Corpus.from_texts({}), Edge()
    )
    return sorted(
        (f.rule_id.split(".")[-1], f.file, f.line_start, f.severity, f.confidence) for f in run(inp)
    )


def test_code_sites():
    sites = [
        at("debug", 151, value=True, binds_all=True, source="run"),
        at("bind_all", 151, host="0.0.0.0", call="app.run"),
        at(
            "debug",
            7,
            fw="django",
            value=True,
            binds_all=False,
            source="settings",
            allowed_hosts_wildcard=True,
        ),
        at("allowed_hosts", 8, fw="django", wildcard=True),
        at("debug", 19, fw="fastapi", value=True, binds_all=False, source="ctor"),
        at("cors", 20, fw="fastapi", mode="reflect", credentials=True),
        at("cors", 21, fw="express", mode="star", credentials=True),
        at("cors", 51, fw="django", mode="star", credentials=False),
        at("static", 9, mount="/files", reason="serve_index"),
    ]
    assert found(sites, apps=[app(has_dockerfile=True)]) == [
        ("allowed_hosts_wildcard", "app.py", 8, "low", "high"),
        ("bind_all_interfaces", "app.py", 151, "low", "high"),
        ("cors_wildcard", "app.py", 20, "high", "high"),
        ("cors_wildcard", "app.py", 21, "medium", "high"),
        ("cors_wildcard", "app.py", 51, "low", "high"),
        ("debug_mode", "app.py", 7, "high", "high"),
        ("debug_mode", "app.py", 19, "medium", "high"),
        ("debug_mode", "app.py", 151, "high", "high"),
        ("directory_listing", "app.py", 9, "medium", "high"),
    ]
    assert found([at("bind_all", 106, host="0.0.0.0", call="uvicorn.run")])[0][3] == "medium"


def test_debug_routes():
    seed = route(
        id="r1", path="/debug/seed/", classes=["debug"], methods=["*"], mutating=True, line=13
    )
    ping = route(
        id="r2", path="/diagnostics/ping/", classes=["debug"], methods=["*"], mutating=False, line=9
    )
    assert found(routes=[seed, ping]) == [
        ("debug_route", "app.py", 9, "medium", "high"),
        ("debug_route", "app.py", 13, "high", "high"),
    ]


def test_config_flags():
    ff = "config/feature-flags.json"
    cfg = [
        ConfigFlag(ff, 2, "debug", True, "json"),
        ConfigFlag(ff, 5, "cors.origins", ["*"], "json"),
        ConfigFlag(ff, 5, "cors.credentials", True, "json"),
        ConfigFlag(ff, 6, "adminConsole.enabled", True, "json"),
        ConfigFlag(ff, 6, "adminConsole.basicAuth", "admin:admin", "json"),
        ConfigFlag(".env.example", 3, "DEBUG", "true", "env"),
        ConfigFlag("c.yml", 4, "app.debug", "true", "yaml"),
    ]
    assert found(config=cfg) == [
        ("admin_console_config", ff, 6, "high", "medium"),
        ("cors_wildcard", ff, 5, "medium", "low"),
        ("debug_mode", ff, 2, "low", "medium"),
    ]


def test_variants_rule_ids_and_titles_render_every_slot():
    import string

    from app.analyzers.detectors import exposure
    from app.analyzers.remediation import RULES

    ff = "config/app.json"
    sites = [
        at("cors", 20, fw="fastapi", mode="reflect", credentials=True),
        at("static", 9, mount="/files"),
    ]
    cfg = [
        ConfigFlag(ff, 3, "admin.enabled", "true", "json"),
        ConfigFlag(ff, 4, "admin.password", "ops:changeme", "json"),
        ConfigFlag(ff, 6, "adminPanel.enabled", True, "json"),
        ConfigFlag(ff, 7, "adminPanel.password", "s3cr3t!x", "json"),
        ConfigFlag(ff, 9, "cors.origin", "*", "json"),
        ConfigFlag("tests/fixtures/c.json", 1, "debug", "yes", "json"),
    ]
    seed = route(
        id="r1", path="/debug/seed/", classes=["debug"], methods=["*"], mutating=True, line=13
    )
    findings = run(DetectorInput([app()], [seed], sites, cfg, Corpus.from_texts({}), Edge()))
    got = sorted(
        (f.rule_id.split(".")[-1], f.line_start, f.severity, f.confidence, f.variant)
        for f in findings
    )
    assert got == [
        ("admin_console_config", 3, "high", "medium", "default_creds"),
        ("admin_console_config", 6, "medium", "medium", None),
        ("cors_wildcard", 9, "low", "low", None),
        ("cors_wildcard", 20, "high", "high", "credentials"),
        ("debug_mode", 1, "low", "low", "config"),
        ("debug_route", 13, "high", "high", None),
        ("directory_listing", 9, "medium", "high", None),
    ]
    assert set(exposure.RULE_IDS) <= set(RULES) and len(exposure.RULE_IDS) == 7
    for f in findings:
        spec = RULES[f.rule_id]
        template = spec.titles.get(f.variant or "default", spec.titles["default"])
        names = {n for _, n, _, _ in string.Formatter().parse(template) if n} - {"suffix"}
        assert names <= set(f.slots), (f.rule_id, names, f.slots)
