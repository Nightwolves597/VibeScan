import json
from collections import Counter

from app.analyzers.analyze import analyze
from app.analyzers.model import Manifest, ManifestFile
from app.intake.inventory import build_inventory
from tests.conftest import FIXTURE_PROJECTS

SAMPLE = FIXTURE_PROJECTS / "vibescan-sample"
SKIP = {"EXPECTED.json", "FROZEN.md"}


def run_sample():
    files = [
        ManifestFile(f.rel_path, f.language, f.size_bytes, f.framework_hints)
        for f in build_inventory(SAMPLE)
        if not f.skipped_reason and f.rel_path not in SKIP
    ]
    return analyze(SAMPLE, Manifest(str(SAMPLE), files, None, {}))


def test_sample_matches_the_acceptance_table():
    want = json.loads((SAMPLE / "EXPECTED.json").read_text(encoding="utf-8"))
    out = run_sample()
    assert (
        len(out.routes) == want["routes_total"]
        and len(out.apps) == want["apps"]
        and out.truncated is False
    )
    assert dict(Counter(r.framework for r in out.routes)) == want["by_framework"]
    assert dict(Counter(r.auth.state for r in out.routes)) == want["auth"]
    assert [u["key"] for u in out.unsupported] == want["unsupported"] and out.status == "ran"
    got = sorted([f.rule_id, f.file, f.line_start, f.severity, f.confidence] for f in out.findings)
    assert got == sorted(want["findings"])
    for rule in want["must_not"]:
        hits = [
            f
            for f in out.findings
            if f.rule_id.startswith(rule["rule_id_prefix"])
            and f.file == rule["file"]
            and ("line" not in rule or f.line_start == rule["line"])
        ]
        assert hits == [], rule
    assert not [f for f in out.findings if f.file.endswith(tuple(want["no_findings_in_suffixes"]))]


def test_sample_details_the_spec_names():
    out = run_sample()
    by = {(f.rule_id, f.file, f.line_start): f for f in out.findings}
    fl = by[("vibescan.mfa.password_login_without_mfa", "apps/storefront-flask/app.py", 59)]
    assert fl.details["otp_helpers"] == ["auth.py:check_otp"]
    ex = by[("vibescan.mfa.password_login_without_mfa", "apps/api-express/routes/auth.js", 10)]
    assert [r["path"] for r in ex.details["login_routes"]] == ["/notes/login-by-filter"]
    fa = by[("vibescan.api_auth.no_auth_layer", "apps/orders-fastapi/main.py", 19)]
    assert (fa.slots["n"], fa.slots["m"]) == ("9", "4")
    dj = by[("vibescan.api_auth.no_auth_layer", "apps/admin-django/adminpanel/urls.py", 5)]
    assert (dj.slots["n"], dj.slots["m"]) == ("8", "3")
    login = next(
        r for r in out.routes if r.file == "apps/api-express/routes/auth.js" and r.line == 10
    )
    assert login.path == "/auth/login"
