import json

import pytest

from app.db.models import Finding, Scan
from app.db.session import SessionFactory, init_db, make_engine
from app.findings.rescore import rescore_summary
from app.findings.scoring import compute_summary
from tests.unit.test_merge import d


@pytest.fixture
def sf(settings):  # own copy: test_store.py lands in the same wave (W3)
    settings.ensure_dirs()
    engine = make_engine(settings.db_path)
    init_db(engine)
    factory = SessionFactory(engine)
    with factory() as s:
        s.add(Scan(id="s1", mode="full", status="done", phase="done", progress_pct=100))
        s.commit()
    yield factory
    engine.dispose()


def test_by_tool_and_corroborated_from_drafts():
    merged = d()
    merged.evidence = {"tool": "bandit", "tools": ["bandit", "semgrep"]}
    s = compute_summary(
        [merged, d("semgrep", "s.x"), d("analyzer", "m", category="meta")], {"injection": "ran"}
    )
    assert (s["by_tool"], s["corroborated"]) == ({"bandit": 1, "semgrep": 1, "analyzer": 1}, 1)


def test_rescore_recomputes_by_tool_from_rows(sf):
    with sf() as s:
        row = s.get(Scan, "s1")
        row.summary_json = json.dumps(
            {"coverage": {"injection": "ran"}, "languages": {"python": {}}}
        )
        s.add(
            Finding(
                scan_id="s1",
                fingerprint="2:a",
                category="injection",
                title="t",
                severity="high",
                confidence="high",
                source_tool="semgrep",
                rule_id="r",
                status="open",
                evidence_json=json.dumps({"tools": ["bandit", "semgrep"]}),
            )
        )
        s.commit()
    out = rescore_summary(sf, "s1")
    assert (
        out["by_tool"]["semgrep"] == 1
        and out["corroborated"] == 1
        and out["languages"] == {"python": {}}
    )
