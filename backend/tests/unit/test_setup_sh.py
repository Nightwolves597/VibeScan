from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from tests.script_helpers import (
    FakeOllama,
    closed_port,
    lock_line,
    start_bash_holder,
    start_epoch,
    stop_holder,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
SETUP_SH = REPO_ROOT / "setup.sh"

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("bash") is None,
    reason="bash scripts run on POSIX only",
)

EXPECTED_STEPS = [
    "[dry-run] step 1: preflight (OS, package manager, curl, disk, RAM, data dir)",
    "[dry-run] step 2: install uv",
    "[dry-run] step 3: install Python 3.13 and backend dependencies",
    "[dry-run] step 4: capability smoke scans (Semgrep, Bandit) -> data/capabilities.json",
    "[dry-run] step 5: fetch Semgrep rule packs (non-fatal)",
    "[dry-run] step 6: install Ollama",
    "[dry-run] step 7: start or reuse Ollama",
    "[dry-run] step 8: pull and calibrate the model",
    "[dry-run] step 9: end-to-end smoke test (scripts/smoke_test.py)",
    "[dry-run] step 10: write .setup-done",
]


def copy_repo_skeleton(dest: Path) -> Path:
    """A throwaway repo with only what the scripts look at, so dry runs never touch the checkout."""
    dest.mkdir(parents=True)
    shutil.copy(REPO_ROOT / "setup.sh", dest / "setup.sh")
    (dest / "backend").mkdir()
    (dest / "backend" / "uv.lock").write_text("version = 1\n", encoding="utf-8")
    (dest / "scripts").mkdir()
    return dest


def run_bash(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k != "VIBESCAN_DATA_DIR"}
    return subprocess.run(
        ["bash", str(script), *args],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=str(script.parent),
        env=env,
    )


def step_lines(stdout: str) -> list[str]:
    return [line for line in stdout.splitlines() if line.startswith("[dry-run] step ")]


def test_setup_sh_passes_bash_syntax_check():
    proc = subprocess.run(["bash", "-n", str(SETUP_SH)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr


def test_setup_sh_is_executable_with_lf_endings_and_strict_mode():
    data = SETUP_SH.read_bytes()
    assert b"\r\n" not in data
    assert data.startswith(b"#!/usr/bin/env bash\n")
    assert b"set -euo pipefail" in data
    assert os.access(SETUP_SH, os.X_OK)


def test_setup_dry_run_lists_all_steps_in_order_and_writes_nothing(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    proc = run_bash(repo / "setup.sh", "--dry-run")
    assert proc.returncode == 0, proc.stderr
    assert step_lines(proc.stdout) == EXPECTED_STEPS
    assert not (repo / "setup.log").exists()
    assert not (repo / "data").exists()
    assert not (repo / ".setup-done").exists()


def test_setup_dry_run_skip_model_marks_step_8(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    proc = run_bash(repo / "setup.sh", "--dry-run", "--skip-model")
    assert proc.returncode == 0, proc.stderr
    lines = step_lines(proc.stdout)
    assert lines[7] == "[dry-run] step 8: pull and calibrate the model (skipped: --skip-model)"
    assert len(lines) == 10


def test_setup_dry_run_shows_hardened_scanner_commands(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    out = run_bash(repo / "setup.sh", "--dry-run").stdout
    # Execution ruling: `python -m semgrep` is deprecated in Semgrep 1.181; use the entrypoint.
    expected_entry = r"-I -c from\ semgrep.console_scripts.entrypoint\ import\ main\;\ main\(\)"
    assert expected_entry in out
    assert "-m semgrep" not in out
    assert "scan --config" in out
    assert "--project-root" in out, "fixtures under tests/ are skipped by Semgrep without it"
    assert "--no-git-ignore" in out
    assert "--metrics=off --disable-version-check" in out
    assert "-I -m bandit -r" in out
    assert "--exit-zero" in out
    assert "uv sync --frozen --no-dev --extra semgrep" in out
    assert "retry the same command once" in out
    assert "-X utf8 -I" in out
    assert "https://astral.sh/uv/0.11.14/install.sh" in out
    assert "OLLAMA_NO_CLOUD=1 OLLAMA_NUM_PARALLEL=1 OLLAMA_MAX_LOADED_MODELS=1" in out
    assert "OLLAMA_MODELS=" in out and "/data/models" in out
    assert "pull_model.py" in out and "calibrate.py" in out
    assert "smoke_test.py" in out and "fetch_rules.py" in out
    assert "uv run" not in out, "setup must never call uv run"


def test_setup_dry_run_from_path_with_spaces(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibe scan" / "my repo")
    proc = run_bash(repo / "setup.sh", "--dry-run")
    assert proc.returncode == 0, proc.stderr
    assert step_lines(proc.stdout) == EXPECTED_STEPS
    assert "vibe\\ scan/my\\ repo" in proc.stdout, "paths must be quoted (printf %q)"


def test_setup_dry_run_respects_vibescan_data_dir(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    env = dict(os.environ)
    env["VIBESCAN_DATA_DIR"] = str(tmp_path / "elsewhere")
    proc = subprocess.run(
        ["bash", str(repo / "setup.sh"), "--dry-run"],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=str(repo),
        env=env,
    )
    assert proc.returncode == 0, proc.stderr
    assert str(tmp_path / "elsewhere") + "/capabilities.json" in proc.stdout


def test_setup_unknown_option_exits_64(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    proc = run_bash(repo / "setup.sh", "--bogus")
    assert proc.returncode == 64
    assert "unknown option: --bogus" in proc.stderr


def test_setup_help_prints_usage(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    proc = run_bash(repo / "setup.sh", "--help")
    assert proc.returncode == 0
    assert "--skip-model" in proc.stdout and "--dry-run" in proc.stdout
    assert "--force" in proc.stdout


def test_setup_network_failure_exits_1_and_reports_full_log(tmp_path):
    """A failing uv download must exit 1 with the Full log line, not leak curl's own exit code."""
    if shutil.which("uv", path="/usr/bin:/bin") is not None:
        pytest.skip("a system uv would make setup skip the install step")
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    home = tmp_path / "home"
    home.mkdir()
    fakebin = tmp_path / "fakebin"
    fakebin.mkdir()
    for name, body in {
        "curl": "echo 'curl: (6) Could not resolve host' >&2\nexit 6\n",
        "brew": "exit 0\n",
    }.items():
        tool = fakebin / name
        tool.write_text("#!/bin/sh\n" + body, encoding="utf-8")
        tool.chmod(0o755)
    env = {
        "HOME": str(home),
        "PATH": f"{fakebin}:/usr/bin:/bin",
        "VIBESCAN_DATA_DIR": str(repo / "data"),
        "VIBESCAN_MIN_FREE_GB": "1",  # CI temp dirs can sit on a small disk
    }
    proc = subprocess.run(
        ["bash", str(repo / "setup.sh")],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=str(repo),
        env=env,
    )
    assert proc.returncode == 1, (proc.returncode, proc.stdout, proc.stderr)
    # setup.sh merges stderr into the tee'd log stream, so read both streams and the log file.
    output = proc.stdout + proc.stderr
    log_text = (repo / "setup.log").read_text(encoding="utf-8")
    for text in (output, log_text):
        assert "Could not resolve host" in text
        assert "could not download or install uv" in text
        assert f"[setup] Full log: {repo / 'setup.log'}" in text


def make_fakebin(
    tmp_path: Path,
    *,
    uname_m: str | None = None,
    curl_body: str | None = None,
    real_curl: bool = False,
) -> Path:
    """A PATH prefix with stubs so a real (non-dry) run never touches the network or Homebrew."""
    fakebin = tmp_path / "fakebin"
    fakebin.mkdir()
    stubs = {"brew": "exit 0\n"}
    if not real_curl:
        stubs["curl"] = curl_body or "exit 22\n"
    real_uname = shutil.which("uname") or "/usr/bin/uname"
    if uname_m:
        stubs["uname"] = (
            f'if [ "$1" = "-m" ]; then echo {uname_m}; else exec {real_uname} "$@"; fi\n'
        )
    for name, body in stubs.items():
        tool = fakebin / name
        tool.write_text("#!/bin/sh\n" + body, encoding="utf-8")
        tool.chmod(0o755)
    return fakebin


def run_real_setup(
    repo: Path, fakebin: Path, *args: str, **env_extra: str
) -> subprocess.CompletedProcess[str]:
    home = repo.parent / "home"
    home.mkdir(exist_ok=True)
    env = {
        "HOME": str(home),
        "PATH": f"{fakebin}:/usr/bin:/bin",
        "VIBESCAN_DATA_DIR": str(repo / "data"),
        "VIBESCAN_MIN_FREE_GB": "1",  # CI temp dirs can sit on a small disk
        **env_extra,
    }
    return subprocess.run(
        ["bash", str(repo / "setup.sh"), *args],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=str(repo),
        env=env,
    )


def make_done_repo(
    tmp_path: Path,
    *,
    semgrep: str | None,
    model: str | None = None,
    marker_extra: dict | None = None,
) -> Path:
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    venv_py = repo / "backend" / ".venv" / "bin" / "python"
    venv_py.parent.mkdir(parents=True)
    venv_py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    venv_py.chmod(0o755)
    (repo / "data").mkdir()
    (repo / "data" / "capabilities.json").write_text('{"bandit": {"available": true}}', "utf-8")
    digest = hashlib.sha256((repo / "backend" / "uv.lock").read_bytes()).hexdigest()
    (repo / ".setup-done").write_text(
        json.dumps(
            {"uv_lock_sha256": digest, "semgrep": semgrep, "model": model, **(marker_extra or {})},
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return repo


FORBID = {"VIBESCAN_TEST_FORBID_INSTALL": "1"}


def test_setup_done_marker_short_circuits_and_cannot_fall_into_installs(tmp_path):
    repo = make_done_repo(tmp_path, semgrep="1.181.0")
    proc = run_real_setup(repo, make_fakebin(tmp_path, uname_m="x86_64"), **FORBID)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 0, out
    assert "already set up" in out
    assert "VIBESCAN_TEST_FORBID_INSTALL" not in out


def test_setup_marker_without_semgrep_is_reprobed_on_x86_64(tmp_path):
    repo = make_done_repo(tmp_path, semgrep=None)
    proc = run_real_setup(repo, make_fakebin(tmp_path, uname_m="x86_64"), **FORBID)
    out = proc.stdout + proc.stderr
    assert "already set up" not in out
    assert proc.returncode == 1, out
    assert "refusing to run step 2" in out


def test_setup_marker_without_semgrep_is_still_current_off_x86_64(tmp_path):
    repo = make_done_repo(tmp_path, semgrep=None)
    proc = run_real_setup(repo, make_fakebin(tmp_path, uname_m="arm64"), **FORBID)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "already set up" in proc.stdout + proc.stderr


def test_setup_refuses_while_vibescan_is_running(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    (repo / "data").mkdir()
    holder = start_bash_holder()
    try:
        (repo / "data" / "run.lock").write_text(lock_line(holder.pid), encoding="utf-8")
        proc = run_real_setup(repo, make_fakebin(tmp_path), **FORBID)
    finally:
        stop_holder(holder)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 1, out
    assert f"VibeScan is running (pid {holder.pid}). Close VibeScan first" in out
    assert "If VibeScan is not running, delete" in out and "run.lock" in out
    assert "step 1:" not in out


def test_setup_refuses_while_another_setup_runs(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    (repo / "data").mkdir()
    holder = start_bash_holder()
    try:
        (repo / "data" / "run.lock").write_text(
            lock_line(holder.pid, kind="setup"), encoding="utf-8"
        )
        proc = run_real_setup(repo, make_fakebin(tmp_path), **FORBID)
    finally:
        stop_holder(holder)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 1, out
    assert f"another setup is already running (pid {holder.pid})" in out
    assert "If no setup is running, delete" in out and "run.lock" in out


@pytest.mark.parametrize(
    "lock_text",
    ["pid=999999 start=1700000000 kind=run\n", "999999\n"],
    ids=["new-format", "old-format"],
)
def test_setup_reclaims_a_stale_run_lock_and_the_forbid_guard_stops_at_step_2(tmp_path, lock_text):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    (repo / "data").mkdir()
    (repo / "data" / "run.lock").write_text(lock_text, encoding="utf-8")
    proc = run_real_setup(repo, make_fakebin(tmp_path), **FORBID)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 1, out
    assert "Close VibeScan first" not in out
    assert "stale run.lock (pid 999999 is not running); reclaiming it" in out
    assert "step 1:" in out and "refusing to run step 2" in out
    assert not (repo / "data" / "run.lock").exists(), "setup releases the lock when it stops"


def test_setup_reclaims_a_lock_whose_pid_is_another_program_or_a_reused_pid(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    (repo / "data").mkdir()
    lock = repo / "data" / "run.lock"
    other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    holder = start_bash_holder()
    fakebin = make_fakebin(tmp_path)
    try:
        lock.write_text(lock_line(other.pid), encoding="utf-8")
        python_case = run_real_setup(repo, fakebin, **FORBID)
        lock.write_text(lock_line(holder.pid, start=start_epoch(holder.pid) - 3600), "utf-8")
        reused_case = run_real_setup(repo, fakebin, **FORBID)
    finally:
        stop_holder(other)
        stop_holder(holder)
    assert f"stale run.lock (pid {other.pid} now belongs to another program" in (
        python_case.stdout + python_case.stderr
    )
    assert f"stale run.lock (pid {holder.pid} was reused by a different shell)" in (
        reused_case.stdout + reused_case.stderr
    )
    assert "Close VibeScan first" not in python_case.stdout + reused_case.stdout


def test_setup_treats_a_live_shell_working_in_the_repo_as_the_owner_despite_a_clock_step(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    (repo / "data").mkdir()
    holder = start_bash_holder(cwd=repo)
    try:
        (repo / "data" / "run.lock").write_text(
            lock_line(holder.pid, start=start_epoch(holder.pid) - 3600), "utf-8"
        )
        proc = run_real_setup(repo, make_fakebin(tmp_path), **FORBID)
    finally:
        stop_holder(holder)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 1 and "Close VibeScan first" in out, out


def test_setup_holds_the_run_lock_while_it_works(tmp_path):
    """curl is the 'work' here: it checks the lock setup took, then fails so setup stops."""
    if shutil.which("uv", path="/usr/bin:/bin") is not None:
        pytest.skip("a system uv would make setup skip the install step")
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    seen = tmp_path / "lock-seen.txt"
    curl_body = f'cp "{repo}/data/run.lock" "{seen}" 2>/dev/null\nexit 22\n'
    proc = run_real_setup(repo, make_fakebin(tmp_path, curl_body=curl_body))
    assert proc.returncode == 1, proc.stdout + proc.stderr
    text = seen.read_text(encoding="utf-8")
    assert re.fullmatch(r"pid=\d+ start=\d+ kind=setup\n", text), text
    assert not (repo / "data" / "run.lock").exists(), "released when setup stops"


def test_setup_ctrl_c_is_reported_as_interrupted_not_as_a_failed_step(tmp_path):
    if shutil.which("uv", path="/usr/bin:/bin") is not None:
        pytest.skip("a system uv would make setup skip the install step")
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    # The "download" interrupts setup.sh itself (its parent) the way Ctrl+C would.
    fakebin = make_fakebin(tmp_path, curl_body="kill -INT $PPID\nsleep 1\nexit 0\n")
    proc = run_real_setup(repo, fakebin)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 130, out
    assert "interrupted" in out
    assert "failed unexpectedly" not in out


def test_setup_marker_records_whether_ollama_was_reused_and_whether_models_are_in_data():
    text = SETUP_SH.read_text(encoding="utf-8")
    assert '"ollama_reused": reused == "1"' in text
    assert '"ollama_models_in_data": models_in_data == "1"' in text
    written = text[text.index("step_marker() {") :]
    assert "ollama_models_dir" not in written, "no absolute path in the marker: the folder may move"
    assert "OLLAMA_MODELS_IN_DATA=1" in text
    assert text.count("OLLAMA_REUSED=1") == 2


def done_run(tmp_path, fake, *args, model="qwen2.5-coder:1.5b", url=None, marker_extra=None):
    repo = make_done_repo(tmp_path, semgrep="1.181.0", model=model, marker_extra=marker_extra)
    fakebin = make_fakebin(tmp_path, uname_m="x86_64", real_curl=True)
    return run_real_setup(repo, fakebin, *args, VIBESCAN_OLLAMA_URL=url or fake.url, **FORBID)


def test_setup_is_not_current_when_the_marker_model_is_missing_from_the_running_ollama(tmp_path):
    with FakeOllama(tags=["something-else:1b"]) as fake:
        proc = done_run(tmp_path, fake)
    out = proc.stdout + proc.stderr
    assert "already set up" not in out
    assert "the model qwen2.5-coder:1.5b is not in the Ollama that is running" in out
    assert proc.returncode == 1 and "refusing to run step 2" in out


def test_setup_stays_current_when_the_model_is_there(tmp_path):
    with FakeOllama(tags=["qwen2.5-coder:1.5b"]) as fake:
        proc = done_run(tmp_path, fake)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "already set up" in proc.stdout + proc.stderr


@pytest.mark.parametrize("variant", ["skip-model", "null-model", "reused-no-ollama"])
def test_setup_stays_current_when_the_model_cannot_or_need_not_be_checked(tmp_path, variant):
    with FakeOllama(tags=[]) as fake:
        if variant == "skip-model":
            proc = done_run(tmp_path, fake, "--skip-model")
        elif variant == "null-model":
            proc = done_run(tmp_path, fake, model=None)
        else:  # someone else's Ollama (own store) that is not running now: nothing to check on disk
            proc = done_run(
                tmp_path,
                fake,
                url=f"http://127.0.0.1:{closed_port()}",
                marker_extra={"ollama_models_in_data": False},
            )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "already set up" in proc.stdout + proc.stderr


def run_done_without_ollama(tmp_path, marker_extra, manifest=None, *args):
    """The marker names qwen2.5-coder:1.5b and no Ollama answers; manifest is a path below data/models."""
    repo = make_done_repo(
        tmp_path, semgrep="1.181.0", model="qwen2.5-coder:1.5b", marker_extra=marker_extra
    )
    if manifest:
        target = repo / "data" / "models" / "manifests" / manifest
        target.parent.mkdir(parents=True)
        target.write_text("{}", encoding="utf-8")
    fakebin = make_fakebin(tmp_path, uname_m="x86_64", real_curl=True)
    return run_real_setup(
        repo,
        fakebin,
        *args,
        VIBESCAN_OLLAMA_URL=f"http://127.0.0.1:{closed_port()}",
        **FORBID,
    )


def test_setup_is_not_current_when_the_bundled_models_have_no_manifest_on_disk(tmp_path):
    """No Ollama answers (the bundled one only runs under run.sh) and data/models lost the model."""
    proc = run_done_without_ollama(tmp_path, {"ollama_models_in_data": True})
    out = proc.stdout + proc.stderr
    assert "already set up" not in out
    assert "the model qwen2.5-coder:1.5b is missing from" in out
    assert proc.returncode == 1 and "refusing to run step 2" in out


def test_setup_is_current_when_the_manifest_is_on_disk(tmp_path):
    proc = run_done_without_ollama(
        tmp_path,
        {"ollama_models_in_data": True},
        "registry.ollama.ai/library/qwen2.5-coder/1.5b",
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "already set up" in proc.stdout + proc.stderr


def test_setup_skip_model_ignores_the_missing_manifest(tmp_path):
    proc = run_done_without_ollama(tmp_path, {"ollama_models_in_data": True}, None, "--skip-model")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "already set up" in proc.stdout + proc.stderr


@pytest.mark.parametrize(
    ("legacy", "current"),
    [
        ({}, False),
        ({"ollama_models_dir": "/old/abs/models"}, False),
        ({"ollama_models_dir": None}, True),
    ],
)
def test_setup_understands_markers_from_before_the_in_data_flag(tmp_path, legacy, current):
    proc = run_done_without_ollama(tmp_path, legacy)
    out = proc.stdout + proc.stderr
    assert ("already set up" in out) is current, out


@pytest.mark.parametrize(
    ("model", "expected"),
    [
        ("qwen2.5-coder:7b", "registry.ollama.ai/library/qwen2.5-coder/7b"),
        ("llama3", "registry.ollama.ai/library/llama3/latest"),
        ("someone/model:q4", "registry.ollama.ai/someone/model/q4"),
        ("hf.co/user/model:Q4_K_M", "hf.co/user/model/Q4_K_M"),
        ("host:5000/ns/name", "host:5000/ns/name/latest"),
    ],
)
def test_manifest_path_follows_the_ollama_store_layout(model, expected):
    text = SETUP_SH.read_text(encoding="utf-8")
    start = text.index("manifest_path() {")
    func = text[start : text.index("\n}\n", start) + 3]
    proc = subprocess.run(
        ["bash", "-c", f'{func}\nmanifest_path /m "$1"', "bash", model],
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.stdout == f"/m/manifests/{expected}", proc.stderr


def test_setup_ignores_a_non_loopback_ollama_url(tmp_path):
    repo = make_done_repo(tmp_path, semgrep="1.181.0", model="qwen2.5-coder:1.5b")
    fakebin = make_fakebin(tmp_path, uname_m="x86_64", real_curl=True)
    proc = run_real_setup(repo, fakebin, VIBESCAN_OLLAMA_URL="http://evil.example:11434", **FORBID)
    assert "ignoring VIBESCAN_OLLAMA_URL" in proc.stdout + proc.stderr


def test_setup_checks_free_disk_on_the_repo_and_data_dirs(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    proc = run_real_setup(repo, make_fakebin(tmp_path), VIBESCAN_MIN_FREE_GB="999999999")
    out = proc.stdout + proc.stderr
    assert proc.returncode == 1, out
    assert "at least 999999999 GB of free disk space is needed" in out
    assert "Full log:" in out


@pytest.mark.parametrize("value", ["abc", "-5", "1.5", "10GB", " 7", "0x10", "1" * 30])
def test_setup_falls_back_to_15_gb_for_an_invalid_min_free_gb(tmp_path, value):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    fakebin = make_fakebin(tmp_path)
    proc = run_real_setup(repo, fakebin, VIBESCAN_MIN_FREE_GB=value)
    out = proc.stdout + proc.stderr
    assert f"ignoring VIBESCAN_MIN_FREE_GB='{value}'" in out
    assert "using 15" in out
    assert "syntax error" not in out and "value too great" not in out


def test_setup_accepts_a_min_free_gb_with_leading_zeros(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    proc = run_real_setup(repo, make_fakebin(tmp_path), VIBESCAN_MIN_FREE_GB="00999999")
    out = proc.stdout + proc.stderr
    assert "ignoring VIBESCAN_MIN_FREE_GB" not in out
    assert "at least 999999 GB of free disk space is needed" in out, out
