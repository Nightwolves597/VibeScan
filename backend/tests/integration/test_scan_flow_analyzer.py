# ruff: noqa: F811  (pytest fixtures imported from test_run_scan are redefined as parameters)
"""End-to-end acceptance of the route analyzer (M3 spec §13.3, §14): the frozen sample scan,
hostile uploads that must never fail a scan, and the AI seam (an analyzer finding is eligible)."""

import json
import zipfile

import pytest

from app.ai.chunking import eligible
from app.jobs.cancel import CancelToken
from app.jobs.pipeline import run_scan
from tests.conftest import FIXTURE_PROJECTS
from tests.helpers import make_zip, make_zip_infos, zip_info
from tests.unit.test_run_scan import _load, _seed, needs_bandit, sf, tmp_data_dir  # noqa: F401

SAMPLE = FIXTURE_PROJECTS / "vibescan-sample"


def sample_zip(tmp_path):
    files = {
        p.relative_to(SAMPLE).as_posix(): p.read_bytes()
        for p in sorted(SAMPLE.rglob("*"))
        if p.is_file() and p.name not in ("EXPECTED.json", "FROZEN.md")
    }
    return make_zip(tmp_path, files, name="vibescan-sample.zip")


@needs_bandit
def test_sample_full_scan_acceptance(sf, settings, tmp_path):
    sid = _seed(sf, sample_zip(tmp_path))
    run_scan(sid, sf, settings, CancelToken())
    scan, _, events, findings, _ = _load(sf, sid)
    s = json.loads(scan.summary_json)
    assert scan.status == "done" and s["grade"] is not None and s["incomplete"] is False
    cov, why = s["coverage"], s["coverage_reasons"]
    for c in ("rate_limit", "mfa", "api_auth"):
        assert (cov[c], why[c]) == ("partial", "framework_unsupported")
    assert (cov["session"], cov["exposure"], cov["email_auth"]) == ("ran", "ran", "n/a")
    assert "no_detector" not in why.values()
    assert s["routes"] == {
        "status": "partial",
        "reason": "framework_unsupported",
        "total": 49,
        "apps": 5,
        "by_framework": {"django": 8, "express": 17, "fastapi": 9, "flask": 13, "nextjs": 2},
        "auth": {"explicit": 0, "heuristic": 3, "global": 0, "edge": 0, "none": 46, "unknown": 0},
        "unprotected_mutating": 20,
        "sensitive_unlimited": 6,
        "unsupported": ["Sinatra", "Go net/http", "Spring", "PHP"],
        "truncated": False,
    }
    assert s["scanner"]["analyzer"]["status"] == "ran"
    at151 = [
        f
        for f in findings
        if f.file == "apps/storefront-flask/app.py"
        and f.line_start == 151
        and f.category == "exposure"
    ]
    assert len(at151) == 1 and {"analyzer", "bandit"} <= set(
        json.loads(at151[0].evidence_json)["tools"]
    )
    assert {"vibescan.exposure.debug_mode", "vibescan.exposure.bind_all_interfaces"} <= {
        m["rule_id"] for m in json.loads(at151[0].evidence_json)["merged"]
    } | {at151[0].rule_id}
    pcts = [e.progress_pct for e in events if e.progress_pct is not None]
    assert (
        pcts == sorted(pcts)
        and max(pcts[:-1]) <= 99
        and any(e.phase == "analyzers" for e in events)
    )
    login = next(
        f
        for f in findings
        if f.rule_id == "vibescan.rate_limit.login_unlimited"
        and f.file == "apps/storefront-flask/app.py"
    )
    assert login in eligible(findings) and "POST /login" in login.title


HOSTILE = {
    "ten_thousand_routes": {
        "package.json": b'{"dependencies": {"express": "4"}}',
        "server.js": b"const express = require('express');\nconst app = express();\n"
        + b"".join(f"app.post('/r{i}', h);\n".encode() for i in range(10_000)),
    },
    "one_mib_line": {"a.js": b"var a=1;" * 131_072},
    "deep_nesting": {
        "a.py": b"x = " + b"(" * 50_000 + b")" * 50_000,
        "b.js": b"f" + b"(" * 50_000 + b")" * 50_000,
    },
    "invalid_utf8": {"app.py": b"from flask import Flask\napp = Flask(__name__)\nx = '\xff\xfe'\n"},
    "include_cycle": {
        "manage.py": b"",
        "site/settings.py": b"INSTALLED_APPS = []\nROOT_URLCONF = 'a.urls'\n",
        "a/urls.py": b"from django.urls import include, path\n"
        b"urlpatterns = [path('b/', include('b.urls'))]\n",
        "b/urls.py": b"from django.urls import include, path\n"
        b"urlpatterns = [path('a/', include('a.urls'))]\n",
    },
}


def stored_zip(tmp_path, files):
    """Stored (not deflated): these bodies compress past intake's ratio guard (max_ratio 100,
    a zip-bomb skip), which would drop them before the analyzer ever reads them."""
    entries = [(zip_info(name), data) for name, data in files.items()]
    return make_zip_infos(tmp_path, entries, name="hostile.zip", compression=zipfile.ZIP_STORED)


@pytest.mark.parametrize("name", sorted(HOSTILE))
def test_hostile_uploads_never_fail_the_scan(sf, settings, tmp_path, name):
    sid = _seed(sf, stored_zip(tmp_path, HOSTILE[name]))
    run_scan(sid, sf, settings, CancelToken())
    scan = _load(sf, sid)[0]
    s = json.loads(scan.summary_json)
    assert scan.status == "done" and s["scanner"]["analyzer"]["status"] in ("ran", "partial")
    if name == "ten_thousand_routes":
        assert s["routes"]["truncated"] is True and s["routes"]["total"] == 5000
        assert s["coverage"]["api_auth"] == "partial" and "api_auth" not in s["coverage_reasons"]
