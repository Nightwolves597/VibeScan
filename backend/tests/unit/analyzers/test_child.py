"""The real child, as the pipeline runs it."""

import json
from pathlib import Path

import app
from app.jobs.procs import default_memory_cap, run_hardened, scanner_env, venv_python

HOSTILE = {
    "app/__init__.py": "open('MARK_app', 'w').write('x')\n",
    "sitecustomize.py": "open('MARK_site', 'w').write('x')\n",
    "usercustomize.py": "open('MARK_user', 'w').write('x')\n",
    "conftest.py": "open('MARK_conftest', 'w').write('x')\n",
    "package.json": '{"scripts": {"postinstall": "touch MARK_npm"}, "dependencies": {"express": "4"}}',
    "server.js": "const express = require('express');\nconst app = express();\napp.post('/login', h);\n",
}


def test_real_child_runs_isolated_and_never_imports_the_upload(tmp_path):
    src, scratch = tmp_path / "src", tmp_path / "scratch"
    for base in (src, scratch):  # also in cwd: -I must ignore it
        for rel, text in HOSTILE.items():
            (base / rel).parent.mkdir(parents=True, exist_ok=True)
            (base / rel).write_text(text, encoding="utf-8")
    manifest = {
        "version": 1,
        "src": str(src),
        "selected": None,
        "limits": {},
        "files": [
            {"rel": r, "language": None, "size": len(t), "hints": []}
            for r, t in sorted(HOSTILE.items())
        ],
    }
    (scratch / "analyzer-in.json").write_text(json.dumps(manifest), encoding="utf-8")
    argv = [
        venv_python(),
        "-I",
        "-m",
        "app.analyzers",
        str(scratch / "analyzer-in.json"),
        str(scratch / "analyzer-out.json"),
    ]
    proc = run_hardened(
        argv,
        cwd=scratch,
        timeout_s=120,
        env=scanner_env(scratch),
        memory_cap_bytes=default_memory_cap(),
    )
    assert proc.returncode == 0, proc.stderr.decode(errors="replace")
    out = json.loads((scratch / "analyzer-out.json").read_text(encoding="utf-8"))
    assert out["version"] == 1 and [r["path"] for r in out["routes"]] == ["/login"]
    assert Path(out["stats"]["app_module_file"]).resolve() == Path(app.__file__).resolve()
    assert sorted(p.name for p in tmp_path.rglob("MARK_*")) == []


def test_child_without_arguments_fails_cleanly(tmp_path):
    proc = run_hardened(
        [venv_python(), "-I", "-m", "app.analyzers"],
        cwd=tmp_path,
        timeout_s=60,
        env=scanner_env(tmp_path),
        memory_cap_bytes=default_memory_cap(),
    )
    assert proc.returncode == 1 and not list(tmp_path.glob("*.json"))


def test_main_fills_titles_and_cwes_and_leaves_no_tmp(tmp_path):
    from app.analyzers.__main__ import main

    src = tmp_path / "src"
    src.mkdir()
    text = "const express = require('express');\nconst app = express();\napp.post('/login', h);\n"
    (src / "server.js").write_text(text, encoding="utf-8")
    manifest = {
        "version": 1,
        "src": str(src),
        "selected": None,
        "limits": {},
        "files": [{"rel": "server.js", "language": None, "size": len(text), "hints": []}],
    }
    (tmp_path / "in.json").write_text(json.dumps(manifest), encoding="utf-8")
    assert main([str(tmp_path / "in.json"), str(tmp_path / "out.json")]) == 0
    out = json.loads((tmp_path / "out.json").read_text(encoding="utf-8"))
    assert out["findings"] and all(f["title"] and f["cwe"] for f in out["findings"])
    assert not list(tmp_path.glob("*.tmp"))
    assert main([str(tmp_path / "missing.json"), str(tmp_path / "out2.json")]) == 1
    assert not (tmp_path / "out2.json").exists() and not list(tmp_path.glob("*.tmp"))
