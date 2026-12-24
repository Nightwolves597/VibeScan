# ruff: noqa: F811  (pytest fixtures imported from test_run_scan are redefined as parameters)
"""Egress proof for the static pipeline (spec §10.4).

The proxy sink proves that the Python layers of Semgrep and Bandit made no connection. It cannot
prove that semgrep-core ignores proxy variables: test (c) runs Semgrep with no network at all
(`unshare -rn` on Linux, `sandbox-exec` deny-network on macOS) and must still succeed."""

import importlib.util
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from app.config import Settings
from app.intake.workspace import create_workspace
from app.jobs.cancel import CancelToken
from app.jobs.pipeline import run_scan
from app.jobs.procs import PROXY_ENV_KEYS, ProcResult, scanner_env, venv_python
from app.scanners.parsers import parse_semgrep_json
from app.scanners.semgrep_rules import load_ruleset
from app.scanners.semgrep_runner import semgrep_argv, semgrep_env
from tests.conftest import FIXTURE_PROJECTS
from tests.helpers import zip_project
from tests.script_helpers import load_script
from tests.unit.test_run_scan import CAPS_OK, _load, _seed, sf, tmp_data_dir  # noqa: F401

SEMGREP = importlib.util.find_spec("semgrep") is not None
needs_semgrep = pytest.mark.skipif(not SEMGREP, reason="semgrep extra not installed")
FIXTURE_RULES = Path(__file__).resolve().parents[1] / "fixtures" / "semgrep" / "rules"


@pytest.fixture
def egress_rules(settings, tmp_path, monkeypatch):
    rules = tmp_path / "rules"
    shutil.copytree(settings.rules_dir, rules)  # vendored packs too, when this machine has them
    shutil.copytree(FIXTURE_RULES, rules / "custom", dirs_exist_ok=True)
    monkeypatch.setattr(Settings, "rules_dir", property(lambda self: rules))
    return rules


@needs_semgrep
@pytest.mark.semgrep
def test_a_full_scan_makes_no_connection(sf, settings, tmp_path, egress_rules, monkeypatch):  # (a)
    settings.capabilities_path.write_text(
        json.dumps(
            {**CAPS_OK, "semgrep": {"available": True, "version": "1.181.0", "reason": None}}
        ),
        encoding="utf-8",
    )
    with load_script("smoke_test").ConnectSink() as sink:
        monkeypatch.setattr(settings, "child_proxy_for_tests", sink.url)
        scan_id = _seed(sf, zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe"))
        run_scan(scan_id, sf, settings, CancelToken())
        row = _load(sf, scan_id)[0]
        semgrep = json.loads(row.summary_json)["scanner"]["semgrep"]
        assert row.status == "done" and semgrep["status"] == "ran", semgrep
        assert sink.connections == []


def test_argv_and_env_are_offline(settings, tmp_path, egress_rules):  # (b)
    ws = create_workspace(tmp_path / "ws")
    argv = semgrep_argv(load_ruleset(egress_rules), ws, 2, 1536)
    for flag in (
        "--metrics=off",
        "--disable-version-check",
        "--oss-only",
        "--no-secrets-validation",
        "--no-git-ignore",
        "--disable-nosem",
        "--project-root",
    ):
        assert flag in argv, flag
    configs = [argv[i + 1] for i, a in enumerate(argv) if a == "--config"]
    assert configs and not [c for c in configs if c.startswith(("p/", "r/", "http"))]
    env = semgrep_env(ws, settings)
    assert (env["SEMGREP_SEND_METRICS"], env["SEMGREP_ENABLE_VERSION_CHECK"]) == ("off", "0")
    assert not set(PROXY_ENV_KEYS) & set(env)


@needs_semgrep
@pytest.mark.semgrep
def test_semgrep_runs_with_no_network_at_all(settings, tmp_path, egress_rules):  # (c)
    if sys.platform.startswith("linux"):
        if (
            not shutil.which("unshare")
            or subprocess.run(["unshare", "-rn", "true"]).returncode != 0
        ):
            pytest.skip("unprivileged user namespaces are not available (CI step sets the sysctl)")
        wrap = ["unshare", "-rn"]
    elif sys.platform == "darwin":
        probe = ["sandbox-exec", "-p", "(version 1)(allow default)(deny network*)", "true"]
        if not shutil.which("sandbox-exec") or subprocess.run(probe).returncode != 0:
            pytest.skip("sandbox-exec is missing or refuses")
        wrap = probe[:3]
    else:
        pytest.skip("no network sandbox on this platform")
    ws = create_workspace(tmp_path / "ws")
    (ws.src / "app.py").write_text("eval(user_input)\n", encoding="utf-8")
    argv = semgrep_argv(load_ruleset(egress_rules), ws, 2, 1536)
    done = subprocess.run([*wrap, *argv], cwd=ws.scratch, env=scanner_env(ws.scratch), timeout=600)
    assert done.returncode == 0
    assert parse_semgrep_json((ws.scratch / "semgrep.json").read_bytes()).results


def test_analyzer_child_gets_the_scanner_env(sf, settings, tmp_path, monkeypatch):
    seen: list[tuple[list[str], Path, dict]] = []

    def record(argv, *, cwd, env, **_kw):
        seen.append((list(argv), Path(cwd), dict(env)))
        return ProcResult(1, b"", b"", 0.0)

    monkeypatch.setattr("app.analyzers.run.run_hardened", record)
    scan_id = _seed(sf, zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe"))
    run_scan(scan_id, sf, settings, CancelToken())
    assert len(seen) == 1
    argv, cwd, env = seen[0]
    assert argv[:4] == [venv_python(), "-I", "-m", "app.analyzers"]
    assert cwd.name == "scratch"
    assert env == scanner_env(cwd, proxy=settings.child_proxy_for_tests)
    assert not set(PROXY_ENV_KEYS) & set(env)
