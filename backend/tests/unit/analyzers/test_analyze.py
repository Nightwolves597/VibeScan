import itertools
import time

import pytest

from app.analyzers import analyze as analyze_mod
from app.analyzers.analyze import DETECTORS, analyze
from app.analyzers.model import Manifest, ManifestFile


def project(tmp_path, files: dict[str, str | bytes], selected=None, limits=None):
    for rel, data in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data.encode() if isinstance(data, str) else data)
    mf = [ManifestFile(rel, None, (tmp_path / rel).stat().st_size, []) for rel in sorted(files)]
    return Manifest(str(tmp_path), mf, selected, limits or {})


FLASK = (
    "from flask import Flask, request\napp = Flask(__name__)\n\n@app.post('/login')\ndef login():\n"
    "    return verify_password(request.form['password'])\n"
)


def test_small_project_end_to_end(tmp_path):
    out = analyze(
        tmp_path,
        project(
            tmp_path,
            {
                "app.py": FLASK,
                "Dockerfile": "FROM python\n",
                "flags.json": '{"mfaRequired": false}',
            },
        ),
    )
    assert out.status == "ran" and [r.path for r in out.routes] == ["/login"]
    assert out.apps[0].has_dockerfile is True and out.routes[0].id.startswith("rt_")
    assert {f.rule_id for f in out.findings} == {
        "vibescan.rate_limit.login_unlimited",
        "vibescan.mfa.password_login_without_mfa",
        "vibescan.mfa.disabled_by_config",
    }
    assert out.routes[0].finding_rules == [
        "vibescan.mfa.password_login_without_mfa",
        "vibescan.rate_limit.login_unlimited",
    ]
    assert set(out.stats) >= {
        "files_considered",
        "files_parsed",
        "parse_failed",
        "files_skipped",
        "regex_timeouts",
        "frameworks",
        "unsupported",
        "routes_total",
        "detectors",
        "detectors_ran",
        "rechecked",
        "soft_deadline",
        "app_module_file",
    }
    assert len(out.stats["detectors_ran"]) == 28


def test_ten_thousand_routes_truncate_at_the_cap(tmp_path):
    js = "const express = require('express');\nconst app = express();\n" + "".join(
        f"app.post('/r{i}', h);\n" for i in range(10_000)
    )
    out = analyze(
        tmp_path,
        project(tmp_path, {"package.json": '{"dependencies": {"express": "4"}}', "server.js": js}),
    )
    assert (len(out.routes), out.truncated, out.status, out.stats["routes_total"]) == (
        5000,
        True,
        "partial",
        10_000,
    )


def test_syntax_error_file_is_counted_and_not_rechecked(tmp_path):
    files = {"app.py": FLASK, "broken.py": "from app import app\n@app.get('/x')\ndef x(:\n"}
    out = analyze(tmp_path, project(tmp_path, files))
    assert out.stats["parse_failed"] == 1 and out.status == "ran"
    assert "broken.py" not in out.stats["rechecked"] and "app.py" in out.stats["rechecked"]
    many = {**files, **{f"b{i}.py": "def (:\n" for i in range(4)}}
    assert analyze(tmp_path, project(tmp_path, many)).status == "partial"


def test_soft_deadline_keeps_what_was_read(tmp_path):
    ticks = itertools.count(0.0, 1.0)
    out = analyze(
        tmp_path,
        project(tmp_path, {"app.py": FLASK, "z.py": "x = 1\n"}, limits={"soft_deadline_s": 1.5}),
        clock=lambda: next(ticks),
    )
    assert (
        out.status == "partial"
        and out.stats["soft_deadline"] is True
        and out.stats["detectors_ran"] == []
    )


def test_selected_categories_run_only_their_detectors(tmp_path):
    out = analyze(tmp_path, project(tmp_path, {"app.py": FLASK}, selected=["session"]))
    session_ids = next(ids for name, _, ids in DETECTORS if name == "session")
    assert (
        out.stats["detectors_ran"] == sorted(session_ids)
        and out.findings == []
        and len(out.routes) == 1
    )


@pytest.mark.parametrize(
    "files",
    [
        {"min.js": "a=1;" * 300_000},
        {"deep.py": "x = " + "(" * 50_000 + ")" * 50_000},
        {"deep.js": "f" + "(" * 50_000 + ")" * 50_000},
        {"bad.py": b"x = '\xff\xfe'\n"},
        {
            "package.json": '{"dependencies": {"express": "4"}}',
            "r.js": "const app = require('express')();\napp.get(/(a+)+$/, h);\n",
        },
    ],
)
def test_hostile_files_never_raise(tmp_path, files):
    assert analyze(tmp_path, project(tmp_path, files)).status in ("ran", "partial")


def test_soft_deadline_marks_the_inventory_truncated(tmp_path):
    # spec §5.6: the soft deadline writes what it has with truncated = true
    ticks = itertools.count(0.0, 1.0)
    files = {"app.py": FLASK, "z.py": "x = 1\n"}
    out = analyze(
        tmp_path,
        project(tmp_path, files, limits={"soft_deadline_s": 1.5}),
        clock=lambda: next(ticks),
    )
    assert out.truncated is True and [r.path for r in out.routes] == ["/login"]


def test_dockerfile_counts_in_an_ancestor_but_not_in_a_sibling(tmp_path):
    files = {
        "svc/api/app.py": FLASK,
        "svc/Dockerfile": "FROM python\n",
        "web/Dockerfile": "FROM x\n",
    }
    out = analyze(tmp_path, project(tmp_path, files))
    assert [(a.root, a.has_dockerfile) for a in out.apps] == [("svc/api", True)]
    out = analyze(
        tmp_path, project(tmp_path, {"svc/api/app.py": FLASK, "web/Dockerfile": "FROM x\n"})
    )
    assert [(a.root, a.has_dockerfile) for a in out.apps] == [("svc/api", False)]


# --- Fault isolation (final review I3) --------------------------------------------------------

EXPRESS = (
    "const express = require('express');\nconst app = express();\n"
    "app.post('/login', (req, res) => checkPassword(req.body.password));\n"
)
TWO_APPS = {
    "svc/app.py": FLASK,
    "web/package.json": '{"dependencies": {"express": "4"}}',
    "web/server.js": EXPRESS,
    "lib/util.py": "def helper():\n    return 1\n",
}


def _valid_child_document(out) -> None:
    """The parent accepts the document (``extra="forbid"`` models): nothing new leaks in."""
    from app.analyzers.__main__ import _document
    from app.analyzers.run import ChildOutput

    ChildOutput.model_validate(_document(out))


@pytest.mark.parametrize("exc", [RecursionError, MemoryError, KeyError])
def test_a_raising_adapter_keeps_the_other_apps(tmp_path, monkeypatch, exc):
    baseline = analyze(tmp_path, project(tmp_path, TWO_APPS))
    assert baseline.status == "ran"
    assert {a.framework for a in baseline.apps} == {"flask", "express"}
    assert "web/server.js" in baseline.stats["rechecked"]

    def boom(root, corpus, edge):
        raise exc("too deep")

    monkeypatch.setitem(analyze_mod.ADAPTERS, "express", boom)
    started = time.monotonic()
    out = analyze(tmp_path, project(tmp_path, TWO_APPS))
    assert time.monotonic() - started < 2
    assert out.status == "partial"
    assert [(a.framework, a.root) for a in out.apps] == [("flask", "svc")]
    assert [(r.file, r.path) for r in out.routes] == [("svc/app.py", "/login")]
    assert {f.rule_id for f in out.findings} == {
        "vibescan.rate_limit.login_unlimited",
        "vibescan.mfa.password_login_without_mfa",
    }
    assert {f.file for f in out.findings} == {"svc/app.py"}
    # the failed app's files, and files no surviving app covers, are not rechecked
    assert out.stats["rechecked"] == ["svc/app.py"]
    assert out.stats["detectors_ran"] == baseline.stats["detectors_ran"]
    assert out.stats["frameworks"] == {"flask": 1}
    _valid_child_document(out)


def test_an_app_at_the_upload_root_that_fails_rechecks_nothing(tmp_path, monkeypatch):
    def boom(root, corpus, edge):
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setitem(analyze_mod.ADAPTERS, "flask", boom)
    out = analyze(tmp_path, project(tmp_path, {"app.py": FLASK, "z.py": "x = 1\n"}))
    assert (out.status, out.apps, out.routes, out.stats["rechecked"]) == ("partial", [], [], [])
    _valid_child_document(out)


def test_a_raising_detector_keeps_the_others(tmp_path, monkeypatch):
    def boom(inp):
        raise RecursionError("maximum recursion depth exceeded")

    patched = tuple(
        (name, boom if name == "mfa" else run, ids) for name, run, ids in analyze_mod.DETECTORS
    )
    monkeypatch.setattr(analyze_mod, "DETECTORS", patched)
    mfa_ids = next(ids for name, _, ids in DETECTORS if name == "mfa")
    out = analyze(tmp_path, project(tmp_path, {"app.py": FLASK}))
    assert out.status == "partial"
    assert {f.rule_id for f in out.findings} == {"vibescan.rate_limit.login_unlimited"}
    assert out.routes[0].finding_rules == ["vibescan.rate_limit.login_unlimited"]
    ran = set(out.stats["detectors_ran"])
    assert ran and not ran & set(mfa_ids)
    assert len(ran) == 28 - len(mfa_ids)
    assert out.stats["rechecked"] == ["app.py"]
    _valid_child_document(out)


def test_every_adapter_and_detector_failing_still_writes_a_document(tmp_path, monkeypatch):
    def boom(*args):
        raise MemoryError

    for name in analyze_mod.ADAPTERS:
        monkeypatch.setitem(analyze_mod.ADAPTERS, name, boom)
    monkeypatch.setattr(
        analyze_mod, "DETECTORS", tuple((n, boom, ids) for n, _, ids in analyze_mod.DETECTORS)
    )
    out = analyze(tmp_path, project(tmp_path, TWO_APPS))
    assert (out.status, out.apps, out.findings) == ("partial", [], [])
    assert (out.stats["detectors_ran"], out.stats["rechecked"]) == ([], [])
    _valid_child_document(out)
