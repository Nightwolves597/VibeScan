import importlib.util
import shutil
import sys
from pathlib import Path

import pytest

from app.intake.workspace import create_workspace
from app.jobs.cancel import CancelToken
from app.jobs.procs import ProcResult
from app.scanners import bandit_runner
from app.scanners.bandit_runner import BANDIT_CATEGORY_TESTS, bandit_argv, run_bandit
from app.scanners.parsers import parse_bandit_json
from tests.conftest import FIXTURE_PROJECTS

HAS_BANDIT = importlib.util.find_spec("bandit") is not None
needs_bandit = pytest.mark.skipif(not HAS_BANDIT, reason="bandit not installed in the venv")


def _ws_with(settings, project: Path, ws_root: Path | None = None):
    settings.ensure_dirs()
    ws = create_workspace(ws_root or settings.ws_dir)
    shutil.copytree(project, ws.src, dirs_exist_ok=True)
    return ws


def test_category_tests_inverts_the_mapping():
    assert BANDIT_CATEGORY_TESTS["injection"][:3] == ["B102", "B307", "B602"]
    assert "B105" in BANDIT_CATEGORY_TESTS["jwt"] and "B105" in BANDIT_CATEGORY_TESTS["exposure"]
    assert BANDIT_CATEGORY_TESTS["dos"] == ["B113"]
    assert BANDIT_CATEGORY_TESTS["session"] == ["B311"]
    assert BANDIT_CATEGORY_TESTS["rate_limit"] == []
    assert set(BANDIT_CATEGORY_TESTS) >= {
        "injection",
        "payload_svg",
        "jwt",
        "session",
        "dos",
        "exposure",
        "protocols",
    }


def test_bandit_argv_exact(settings, tmp_path):
    settings.ensure_dirs()
    ws = create_workspace(settings.ws_dir)
    argv = bandit_argv(ws, settings, None)
    assert argv == [
        sys.executable,
        "-I",
        "-m",
        "bandit",
        "-r",
        str(ws.src),
        "-f",
        "json",
        "-o",
        str(ws.scratch / "bandit.json"),
        "--exit-zero",
        "-q",
        "--ignore-nosec",
        "-c",
        str(settings.rules_dir / "bandit.yaml"),
        "-x",
        "*/.git/*,*/node_modules/*,*/__pycache__/*",
    ]
    assert bandit_argv(ws, settings, ["B608", "B602"])[-2:] == ["-t", "B608,B602"]
    assert (settings.rules_dir / "bandit.yaml").is_file()


def test_run_bandit_uses_run_hardened_with_hardened_options(settings, monkeypatch):
    settings.ensure_dirs()
    ws = create_workspace(settings.ws_dir)
    seen = {}

    def fake_run_hardened(
        argv, *, cwd, timeout_s, env, memory_cap_bytes, cancel=None, poll_s=0.25, on_tick=None
    ):
        seen.update(
            argv=argv,
            cwd=cwd,
            timeout_s=timeout_s,
            env=env,
            cap=memory_cap_bytes,
            cancel=cancel,
        )
        return ProcResult(returncode=0, stdout=b"", stderr=b"", duration_s=0.1)

    monkeypatch.setattr(bandit_runner, "run_hardened", fake_run_hardened)
    token = CancelToken()
    result, out = run_bandit(ws, settings, token)
    assert result.returncode == 0
    assert out == ws.scratch / "bandit.json"
    assert seen["argv"][:4] == [sys.executable, "-I", "-m", "bandit"]
    assert seen["cwd"] == ws.scratch
    assert seen["timeout_s"] == settings.scanner_timeout_s
    assert seen["env"]["HOME"] == str(ws.scratch)
    assert "SEMGREP_SEND_METRICS" in seen["env"]
    assert seen["cap"] > 0
    assert seen["cancel"] is token


def test_run_bandit_with_empty_test_ids_does_not_run(settings, monkeypatch):
    settings.ensure_dirs()
    ws = create_workspace(settings.ws_dir)
    monkeypatch.setattr(bandit_runner, "run_hardened", lambda *a, **k: pytest.fail("must not run"))
    result, out = run_bandit(ws, settings, CancelToken(), test_ids=[])
    assert result.returncode == 0 and result.duration_s == 0.0
    assert not out.exists()


@needs_bandit
def test_run_bandit_against_flask_vibe_finds_at_least_eight(settings, tmp_path_factory):
    # B101 skips are fnmatch globs over the whole path: keep the workspace out of test_* dirs
    ws = _ws_with(settings, FIXTURE_PROJECTS / "flask-vibe", ws_root=tmp_path_factory.mktemp("w"))
    result, out = run_bandit(ws, settings, CancelToken())
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    assert not (result.timed_out or result.killed_for_memory or result.cancelled)
    issues, errors = parse_bandit_json(out.read_bytes())
    assert errors == []
    assert len(issues) >= 8
    ids = {i.test_id for i in issues}
    expected = {"B608", "B602", "B301", "B506", "B105", "B311", "B501", "B324"}
    expected |= {"B201", "B104", "B113", "B101"}
    assert expected <= ids
    files = {Path(i.filename).name for i in issues}
    assert {"app.py", "auth.py", "config.py", "storage.py"} <= files


@needs_bandit
def test_run_bandit_targeted_only_runs_selected_tests(settings):
    ws = _ws_with(settings, FIXTURE_PROJECTS / "flask-vibe")
    result, out = run_bandit(ws, settings, CancelToken(), test_ids=["B608"])
    assert result.returncode == 0
    issues, _ = parse_bandit_json(out.read_bytes())
    assert issues and {i.test_id for i in issues} == {"B608"}


@needs_bandit
def test_run_bandit_reports_unparseable_file_in_errors(settings):
    ws = _ws_with(settings, FIXTURE_PROJECTS / "flask-vibe")
    (ws.src / "legacy").mkdir()
    (ws.src / "legacy" / "old_print.py").write_text('print "hello"\n', encoding="utf-8")
    result, out = run_bandit(ws, settings, CancelToken())
    assert result.returncode == 0
    issues, errors = parse_bandit_json(out.read_bytes())
    assert len(issues) >= 8  # the other files are still scanned
    assert len(errors) == 1 and "old_print.py" in errors[0]


@needs_bandit
def test_run_bandit_in_unicode_workspace_path(settings, tmp_path):
    odd_root = tmp_path / "Ümer Waheed" / "vibe scan" / "ws"
    odd_root.mkdir(parents=True)
    ws = _ws_with(settings, FIXTURE_PROJECTS / "flask-vibe", ws_root=odd_root)
    result, out = run_bandit(ws, settings, CancelToken())
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    issues, errors = parse_bandit_json(out.read_bytes())
    assert errors == [] and len(issues) >= 8
    assert all(str(ws.src) in i.filename for i in issues)


@needs_bandit
def test_run_bandit_cancel_before_start_returns_cancelled(settings):
    ws = _ws_with(settings, FIXTURE_PROJECTS / "flask-vibe")
    token = CancelToken()
    token.set()
    result, _ = run_bandit(ws, settings, token)
    assert result.cancelled is True


def _eval_project(root: Path, rel: str) -> Path:
    target = root / rel
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("def run(x):\n    return eval(x)\n", encoding="utf-8")
    return root


@needs_bandit
def test_run_bandit_scans_dot_github_directories(settings, tmp_path):
    project = _eval_project(tmp_path / "proj", "src/.github/scripts/deploy.py")
    ws = _ws_with(settings, project)
    result, out = run_bandit(ws, settings, CancelToken())
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    issues, _ = parse_bandit_json(out.read_bytes())
    # Bandit reports filenames with the platform separator; the pipeline normalises them later.
    assert any(
        i.test_id == "B307" and i.filename.replace("\\", "/").endswith("/.github/scripts/deploy.py")
        for i in issues
    )


@needs_bandit
def test_run_bandit_in_workspace_path_containing_dot_git_substring(settings, tmp_path):
    project = _eval_project(tmp_path / "proj", "app.py")
    odd_root = tmp_path / "my.github.io" / "ws"
    odd_root.mkdir(parents=True)
    ws = _ws_with(settings, project, ws_root=odd_root)
    assert ".git" in str(ws.src)
    result, out = run_bandit(ws, settings, CancelToken())
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    issues, _ = parse_bandit_json(out.read_bytes())
    assert any(i.test_id == "B307" for i in issues)


@needs_bandit
def test_run_bandit_still_excludes_git_node_modules_and_pycache(settings, tmp_path):
    project = tmp_path / "proj"
    for rel in (".git/hooks/x.py", "node_modules/pkg/y.py", "pkg/__pycache__/z.py", "keep.py"):
        _eval_project(project, rel)
    ws = _ws_with(settings, project)
    result, out = run_bandit(ws, settings, CancelToken())
    assert result.returncode == 0
    issues, _ = parse_bandit_json(out.read_bytes())
    assert {Path(i.filename).name for i in issues} == {"keep.py"}


@needs_bandit
def test_assert_used_is_skipped_only_for_test_files(settings, tmp_path, tmp_path_factory):
    project = tmp_path / "proj"
    for rel in ("app.py", "tests/test_a.py", "test_root.py", "conftest.py", "pkg/b_test.py"):
        (project / rel).parent.mkdir(parents=True, exist_ok=True)
        (project / rel).write_text("def f(x):\n    assert x\n", encoding="utf-8")
    # the fnmatch skips see the whole path, so keep this workspace out of the test-named tmp_path
    ws = _ws_with(settings, project, ws_root=tmp_path_factory.mktemp("w"))
    result, out = run_bandit(ws, settings, CancelToken())
    assert result.returncode == 0
    issues, _ = parse_bandit_json(out.read_bytes())
    assert [Path(i.filename).name for i in issues if i.test_id == "B101"] == ["app.py"]
