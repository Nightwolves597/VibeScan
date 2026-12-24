"""Golden framework fixtures (spec §13.2): every route and finding of each fixture app."""

import json

import pytest

from app.analyzers.analyze import analyze
from app.analyzers.model import Manifest, ManifestFile
from app.intake.inventory import build_inventory
from tests.conftest import FIXTURE_PROJECTS

ROOT = FIXTURE_PROJECTS / "routes"
CASES = sorted(p.name for p in ROOT.iterdir() if (p / "EXPECTED.json").is_file())


def run(case):
    src = ROOT / case
    files = [
        ManifestFile(f.rel_path, f.language, f.size_bytes, f.framework_hints)
        for f in build_inventory(src)
        if not f.skipped_reason and f.rel_path != "EXPECTED.json"
    ]
    return analyze(src, Manifest(str(src), files, None, {}))


def test_every_directory_has_its_expectations():
    assert CASES == [
        "django",
        "edge",
        "express",
        "fastapi",
        "flask",
        "nextjs",
        "nothing",
        "nuxt",
        "sveltekit",
        "unsupported",
    ]


@pytest.mark.parametrize("case", CASES)
def test_golden(case):
    want = json.loads((ROOT / case / "EXPECTED.json").read_text(encoding="utf-8"))
    out = run(case)
    routes = {
        (
            r.framework,
            tuple(r.methods),
            r.path,
            r.file,
            r.line,
            r.auth.state,
            r.rate_limit.state,
            tuple(r.classes),
        )
        for r in out.routes
    }
    assert routes == {
        (
            w["framework"],
            tuple(w["methods"]),
            w["path"],
            w["file"],
            w["line"],
            w["auth"],
            w["rate_limit"],
            tuple(w["classes"]),
        )
        for w in want["routes"]
    }
    found = {(f.rule_id, f.file, f.line_start, f.severity, f.confidence) for f in out.findings}
    assert found == {
        (w["rule_id"], w["file"], w["line"], w["severity"], w["confidence"])
        for w in want["findings"]
    }
    for rule in want["must_not"]:
        assert not [
            f
            for f in out.findings
            if f.rule_id.startswith(rule["rule_id_prefix"])
            and f.file.startswith(rule["file_prefix"])
        ], rule
    assert out.status == want["status"] and sorted(u["key"] for u in out.unsupported) == sorted(
        want["unsupported"]
    )
