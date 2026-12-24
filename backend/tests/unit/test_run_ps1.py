# backend/tests/unit/test_run_ps1.py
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

from tests.script_helpers import lock_line, start_epoch, start_shell_holder, stop_holder

REPO_ROOT = Path(__file__).resolve().parents[3]
RUN_PS1 = REPO_ROOT / "run.ps1"
COMMON_LIB = REPO_ROOT / "scripts" / "windows" / "vibescan-common.ps1"

EXPECTED_PREFIXES = [
    "[dry-run] step 1: check .setup-done against backend\\uv.lock",
    "[dry-run] step 2: single-instance lock ",
    "[dry-run] step 3: ensure Ollama (reuse http://127.0.0.1:11434 or start .tools\\ollama\\ollama.exe serve with OLLAMA_NO_CLOUD=1 OLLAMA_NUM_PARALLEL=1 OLLAMA_MAX_LOADED_MODELS=1",
    "[dry-run] step 4: pick the first free port in 8000-8010",
    "[dry-run] step 5: start ",
    "[dry-run] step 6: wait for /api/health (<= 60 s) and open the browser",
    "[dry-run] step 7: on exit: stop uvicorn (taskkill /T), stop Ollama only if this script started it, remove ",
]

PS7_ONLY = [
    (r"\|\|", "'||' pipeline chain (7.0+)"),
    (r"&&", "'&&' pipeline chain (7.0+)"),
    (r"\?\?", "'??' null-coalescing (7.0+)"),
    (r"-Parallel\b", "ForEach-Object -Parallel (7.0+)"),
    (r"\? .* :", "ternary operator (7.0+)"),
]


def powershell_exe() -> str | None:
    return shutil.which("powershell") or shutil.which("pwsh")


def script_bytes() -> bytes:
    return RUN_PS1.read_bytes()


def lib_text() -> str:
    return COMMON_LIB.read_bytes().decode("ascii")


def test_run_ps1_is_ascii_crlf_without_bom():
    data = script_bytes()
    assert not data.startswith(b"\xef\xbb\xbf")
    data.decode("ascii")
    assert b"\r\n" in data
    assert b"\n" not in data.replace(b"\r\n", b"")


def test_run_ps1_declares_lifecycle_pieces():
    text = script_bytes().decode("ascii")
    for needle in (
        "[switch]$DryRun",
        "[switch]$NoBrowser",
        "Get-FileHash",
        "run.lock",
        "System.Net.Sockets.TcpListener",
        "Wait-Process",
        "Invoke-RestMethod",
        "Start-ProcessInJob",
        "'-m', 'uvicorn', 'app.main:app', '--host', '127.0.0.1', '--port'",
    ):
        assert needle in text, needle
    assert "Get-Process -Id" in lib_text() and "Get-LockStatus" in text
    assert "VibeScan.JobObject" in lib_text()
    assert "taskkill" in lib_text() and "Stop-Process" in lib_text()
    assert "uv run" not in text and "uv sync" not in text, "run must never call uv"
    assert "Set-Content" not in text, (
        "write the lock with Write-Utf8NoBom (5.1 Set-Content adds a BOM)"
    )


def test_run_ps1_puts_children_in_a_kill_on_close_job_object():
    text = script_bytes().decode("ascii")
    lib = lib_text()
    for needle in (
        "CreateJobObject",
        "SetInformationJobObject",
        "AssignProcessToJobObject",
        "ExtendedLimit",  # JOBOBJECT_EXTENDED_LIMIT_INFORMATION
        "0x2000",  # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        "Add-Type -TypeDefinition",
    ):
        assert needle in lib, needle
    assert "vibescan-common.ps1" in text
    # both long-lived children start through Start-ProcessInJob: uvicorn and (only when we start it) Ollama
    assert text.count("Start-ProcessInJob -Exe $VenvPy") == 1
    assert text.count("Start-ProcessInJob -Exe $Exe") == 1
    assert "Start-Process -FilePath" not in text, (
        "the backend and Ollama must not be started by a plain Start-Process"
    )
    assert text.count("Confirm-StartedInJob $script:BackendProc") == 1
    assert text.count("Confirm-StartedInJob $script:OllamaProc") == 1


def test_job_helper_starts_children_suspended_then_assigns_then_resumes():
    lib = lib_text()
    start = lib.index("public static int StartSuspended")
    body = lib[start : lib.index("public static bool Contains")]
    assert "0x4u" in body, "CREATE_SUSPENDED"
    order = [
        body.index("CreateProcessW("),
        body.index("AssignProcessToJobObject(jobHandle"),
        body.index("ResumeThread("),
    ]
    assert order == sorted(order), "create suspended, assign to the job, then resume"
    # run.ps1 itself is never put into the job: the browser it opens would die with it
    text = script_bytes().decode("ascii")
    assert "GetCurrentProcess" not in text
    assert "Add-DescendantsToJob" in lib, "kept as a fallback"


def test_run_ps1_only_enrols_children_that_are_newer_than_their_parent_and_allow_listed():
    lib = lib_text()
    assert "CreationDate" in lib and "$script:JobChildAllowList" in lib
    for name in ("python.exe", "pythonw.exe", "ollama.exe", "ollama_llama_server.exe"):
        assert f"'{name}'" in lib, name
    # a child is never enrolled on its ParentProcessId alone
    assert "Select-JobChildren" in lib[lib.index("function Get-JobChildren") :]


def test_run_ps1_warns_when_the_interpreter_is_outside_the_job():
    text = script_bytes().decode("ascii")
    assert "IsProcessInJob" in lib_text()
    assert "Get-ProcessesOutsideJob" in text
    assert (
        "closing this window may leave scanner processes running; use Ctrl+C to stop VibeScan"
        in text
    )


def test_run_ps1_starts_ollama_without_a_hidden_window_and_tree_kills_it():
    text = script_bytes().decode("ascii")
    assert "-WindowStyle Hidden" not in text
    assert "-WindowStyle" not in text
    start = text.index("function Start-OllamaProcess")
    assert "Start-ProcessInJob" in text[start : text.index("function Test-ModelAvailable")]
    stop = text[text.index("function Stop-Everything") :]
    assert "Stop-ProcessTree -Proc $script:BackendProc -GraceSeconds 5" in stop
    assert "Stop-ProcessTree -Proc $script:OllamaProc" in stop
    lib = lib_text()
    tree = lib[lib.index("function Stop-ProcessTree") : lib.index("$script:JobObjectSource")]
    assert "'/T', '/F'" in tree and "WaitForExit" in tree


def test_run_ps1_applies_ollama_models_only_to_the_ollama_it_starts():
    text = script_bytes().decode("ascii")
    top = text[: text.index("function Write-Run ")]
    assert "$env:OLLAMA_MODELS =" not in top, "OLLAMA_MODELS must not be set for a reused Ollama"
    start = text[
        text.index("function Start-OllamaProcess") : text.index("function Test-ModelAvailable")
    ]
    assert "$env:OLLAMA_MODELS = $modelsDir" in start
    assert "New-Item" not in start.split("$modelsDir = Get-MarkerModelsDir")[1], (
        "never recreate a models directory (it could be a ghost path from before the folder moved)"
    )
    assert "Test-MarkerModelsInData" in text
    lib = lib_text()
    assert "ollama_models_in_data" in lib
    assert "ollama_models_dir" in lib, "markers written by older setups are still understood"
    assert "$OllamaEnvText" not in text, "the step text must come from Get-OllamaEnvText"
    assert "Get-OllamaEnvText" in text
    assert "is not available in this Ollama - run setup.cmd again" in text
    assert "/api/tags" in text


def test_run_ps1_only_trusts_a_complete_unpacked_ollama():
    text = script_bytes().decode("ascii")
    confirm = text[text.index("function Confirm-Ollama") : text.index("function Test-PortFree")]
    assert (
        "(Test-Path -LiteralPath $OllamaExe) -and (Test-Path -LiteralPath $OllamaComplete)"
        in confirm
    )
    assert "$OllamaComplete = Join-Path $RepoRoot '.tools\\ollama\\.complete'" in text


def test_run_ps1_fails_when_the_backend_dies_after_startup():
    text = script_bytes().decode("ascii")
    assert "the backend stopped unexpectedly" in text
    assert "$exitCode = 6" in text


def test_run_ps1_avoids_powershell7_only_syntax():
    offenders = []
    for number, line in enumerate(script_bytes().decode("ascii").split("\r\n"), start=1):
        for pattern, why in PS7_ONLY:
            if re.search(pattern, line):
                offenders.append(f"line {number}: {why}: {line.strip()}")
    assert offenders == [], "\n".join(offenders)


@pytest.mark.skipif(powershell_exe() is None, reason="no powershell/pwsh on PATH")
def test_run_ps1_tokenizes_without_errors():
    # Parse only: the path travels in an env var because `-Command <text> <extra>` would append the
    # extra argument to the command text and EXECUTE the script instead of tokenizing it.
    script = (
        "$errs = $null; "
        "[void][System.Management.Automation.PSParser]::Tokenize("
        "(Get-Content -Raw -LiteralPath $env:VIBESCAN_TOKENIZE_PATH), [ref]$errs); "
        "if ($errs.Count -gt 0) { $errs | ForEach-Object { "
        "Write-Output ('{0}: {1}' -f $_.Token.StartLine, $_.Message) }; exit 1 }"
    )
    env = {**os.environ, "VIBESCAN_TOKENIZE_PATH": str(RUN_PS1)}
    proc = subprocess.run(
        [powershell_exe(), "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "step 1" not in proc.stdout, "the tokenizer test must not execute the script"


# ---- Windows only: real dry runs ------------------------------------------------------------

windows_only = pytest.mark.skipif(
    sys.platform != "win32", reason="run.ps1 dry runs need Windows PowerShell"
)


def make_ready_repo(
    dest: Path, *, marker: bool = True, venv: bool = True, lock_hash: str | None = None
) -> Path:
    dest.mkdir(parents=True)
    shutil.copy(RUN_PS1, dest / "run.ps1")
    (dest / "scripts" / "windows").mkdir(parents=True)
    shutil.copy(COMMON_LIB, dest / "scripts" / "windows" / COMMON_LIB.name)
    backend = dest / "backend"
    backend.mkdir()
    # write_bytes: write_text would turn \n into CRLF on Windows and break the pinned digest below
    (backend / "uv.lock").write_bytes(b"version = 1\nrevision = 3\n")
    (dest / "data").mkdir()
    (dest / "data" / "capabilities.json").write_text('{"bandit": {"available": true}}', "utf-8")
    if venv:
        py = backend / ".venv" / "Scripts" / "python.exe"
        py.parent.mkdir(parents=True)
        py.write_bytes(b"")
    if marker:
        digest = lock_hash or hashlib.sha256((backend / "uv.lock").read_bytes()).hexdigest()
        (dest / ".setup-done").write_text(
            json.dumps(
                {
                    "uv_lock_sha256": digest,
                    "python": "Python 3.13.9",
                    "bandit": "1.9.4",
                    "semgrep": None,
                    "ollama": None,
                    "model": None,
                    "completed_at": "2026-10-16T00:00:00Z",
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
    return dest


def run_ps1(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k != "VIBESCAN_DATA_DIR"}
    argv = [
        "powershell",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        str(script),
        *args,
    ]
    return subprocess.run(
        argv, capture_output=True, text=True, timeout=300, cwd=str(script.parent), env=env
    )


def step_lines(stdout: str) -> list[str]:
    return [line.rstrip() for line in stdout.splitlines() if line.startswith("[dry-run] step ")]


@windows_only
def test_run_dry_run_lists_steps_and_starts_nothing(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan")
    proc = run_ps1(repo / "run.ps1", "-DryRun")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    lines = step_lines(proc.stdout)
    assert len(lines) == 7
    for line, prefix in zip(lines, EXPECTED_PREFIXES, strict=True):
        assert line.startswith(prefix), (line, prefix)
    assert "-m uvicorn app.main:app --host 127.0.0.1 --port" in proc.stdout
    assert "[dry-run] nothing was started" in proc.stdout
    assert not (repo / "data" / "run.lock").exists()


@windows_only
def test_run_ps1_refuses_without_setup_marker(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan", marker=False)
    proc = run_ps1(repo / "run.ps1", "-DryRun")
    assert proc.returncode == 2
    assert "Run setup.cmd first" in proc.stdout + proc.stderr


@windows_only
def test_run_ps1_refuses_when_uv_lock_changed(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan", lock_hash="0" * 64)
    proc = run_ps1(repo / "run.ps1", "-DryRun")
    assert proc.returncode == 2
    out = proc.stdout + proc.stderr
    assert "uv.lock changed since setup" in out
    assert "Run setup.cmd again" in out


@windows_only
def test_run_ps1_accepts_upper_case_hash_in_marker(tmp_path):
    digest = hashlib.sha256(b"version = 1\nrevision = 3\n").hexdigest().upper()
    repo = make_ready_repo(tmp_path / "vibescan", lock_hash=digest)
    proc = run_ps1(repo / "run.ps1", "-DryRun")
    assert proc.returncode == 0, proc.stdout + proc.stderr


@windows_only
def test_run_ps1_refuses_when_capabilities_json_is_missing(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan")
    (repo / "data" / "capabilities.json").unlink()
    proc = run_ps1(repo / "run.ps1", "-DryRun")
    assert proc.returncode == 2
    out = proc.stdout + proc.stderr
    assert "capabilities.json is missing" in out and "Run setup.cmd again" in out


@windows_only
def test_run_ps1_refuses_when_venv_missing(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan", venv=False)
    proc = run_ps1(repo / "run.ps1", "-DryRun")
    assert proc.returncode == 2
    assert "backend\\.venv is missing" in proc.stdout + proc.stderr


@windows_only
@pytest.mark.parametrize(
    "lock_text",
    ["pid=999999 start=1700000000 kind=run\n", "999999\n"],
    ids=["new-format", "old-format"],
)
def test_run_ps1_reclaims_stale_lock(tmp_path, lock_text):
    repo = make_ready_repo(tmp_path / "vibescan")
    (repo / "data" / "run.lock").write_text(lock_text, encoding="utf-8")
    proc = run_ps1(repo / "run.ps1", "-DryRun")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "stale lock (pid 999999 is not running); reclaiming it" in proc.stdout


@windows_only
def test_run_ps1_reclaims_garbage_lock(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan")
    (repo / "data" / "run.lock").write_text("not a pid", encoding="utf-8")
    proc = run_ps1(repo / "run.ps1", "-DryRun")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "stale lock (the lock file is empty or unreadable)" in proc.stdout


@windows_only
def test_run_ps1_refuses_when_lock_is_held_by_a_live_powershell(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan")
    lock = repo / "data" / "run.lock"
    holder = start_shell_holder(lock)
    try:
        proc = run_ps1(repo / "run.ps1", "-DryRun")
    finally:
        stop_holder(holder)
    assert proc.returncode == 3
    assert f"already running (pid {holder.pid})" in proc.stdout + proc.stderr


@windows_only
def test_run_ps1_tells_apart_a_running_setup(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan")
    holder = start_shell_holder(repo / "data" / "run.lock", kind="setup")
    try:
        proc = run_ps1(repo / "run.ps1", "-DryRun")
    finally:
        stop_holder(holder)
    assert proc.returncode == 3
    assert f"setup is still running (pid {holder.pid})" in proc.stdout + proc.stderr


@windows_only
def test_run_ps1_reclaims_a_lock_whose_pid_is_now_another_program(tmp_path):
    """The window was closed and Windows gave the pid to a python.exe: not a VibeScan shell."""
    repo = make_ready_repo(tmp_path / "vibescan")
    other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        (repo / "data" / "run.lock").write_text(lock_line(other.pid), encoding="utf-8")
        proc = run_ps1(repo / "run.ps1", "-DryRun")
    finally:
        stop_holder(other)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert f"stale lock (pid {other.pid} now belongs to another program" in proc.stdout


@windows_only
def test_run_ps1_reclaims_a_lock_whose_pid_was_reused_by_another_powershell(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan")
    lock = repo / "data" / "run.lock"
    holder = start_shell_holder(lock)
    try:
        lock.write_text(lock_line(holder.pid, start=start_epoch(holder.pid) - 3600), "utf-8")
        proc = run_ps1(repo / "run.ps1", "-DryRun")
    finally:
        stop_holder(holder)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert f"stale lock (pid {holder.pid} was reused by a different PowerShell)" in proc.stdout


@windows_only
def test_run_ps1_accepts_a_start_time_within_two_seconds(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan")
    lock = repo / "data" / "run.lock"
    holder = start_shell_holder(lock)
    try:
        lock.write_text(lock_line(holder.pid, start=start_epoch(holder.pid) + 2), "utf-8")
        proc = run_ps1(repo / "run.ps1", "-DryRun")
    finally:
        stop_holder(holder)
    assert proc.returncode == 3, proc.stdout + proc.stderr


@windows_only
def test_run_ps1_old_format_lock_is_held_only_by_a_powershell_that_predates_it(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan")
    lock = repo / "data" / "run.lock"
    holder = start_shell_holder(lock)
    try:
        lock.write_text(f"{holder.pid}\n", encoding="utf-8")  # mtime: now, after the holder started
        held = run_ps1(repo / "run.ps1", "-DryRun")
        long_ago = start_epoch(holder.pid) - 3600
        os.utime(lock, (long_ago, long_ago))  # the lock is older than the process: pid reuse
        reused = run_ps1(repo / "run.ps1", "-DryRun")
    finally:
        stop_holder(holder)
    assert held.returncode == 3, held.stdout + held.stderr
    assert reused.returncode == 0, reused.stdout + reused.stderr
    assert "started after this old-format lock was written" in reused.stdout


def write_marker(repo: Path, **fields: object) -> None:
    marker = repo / ".setup-done"
    doc = json.loads(marker.read_text(encoding="utf-8"))
    doc.update(fields)
    marker.write_text(json.dumps(doc), encoding="utf-8")


@windows_only
@pytest.mark.parametrize(
    ("fields", "sets_models"),
    [
        ({"ollama_models_in_data": True}, True),
        ({"ollama_models_in_data": False}, False),
        ({}, True),
        ({"ollama_models_dir": "C:\\gone\\old\\models"}, True),
        ({"ollama_models_dir": None}, False),
    ],
    ids=["in-data", "reused", "oldest-marker", "old-absolute-dir", "old-null-dir"],
)
def test_run_step_3_text_only_mentions_ollama_models_when_it_would_set_it(
    tmp_path, fields, sets_models
):
    repo = make_ready_repo(tmp_path / "vibescan")
    write_marker(repo, **fields)
    proc = run_ps1(repo / "run.ps1", "-DryRun")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    step3 = next(line for line in step_lines(proc.stdout) if line.startswith("[dry-run] step 3"))
    if sets_models:
        assert f"OLLAMA_MODELS={repo / 'data' / 'models'}" in step3, step3
    else:
        assert "OLLAMA_MODELS=" not in step3 and "OLLAMA_MODELS stays unset" in step3, step3
