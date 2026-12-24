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

from tests.script_helpers import lock_line, start_shell_holder, stop_holder

REPO_ROOT = Path(__file__).resolve().parents[3]
SETUP_PS1 = REPO_ROOT / "setup.ps1"
COMMON_LIB = REPO_ROOT / "scripts" / "windows" / "vibescan-common.ps1"

EXPECTED_STEPS = [
    "[dry-run] step 1: preflight (Windows version, CPU architecture, disk, RAM, data dir)",
    "[dry-run] step 2: ensure winget (App Installer) is available (non-fatal)",
    "[dry-run] step 3: install uv",
    "[dry-run] step 4: install Python 3.13 and backend dependencies",
    "[dry-run] step 5: capability smoke scans (Semgrep, Bandit) -> data\\capabilities.json",
    "[dry-run] step 6: fetch Semgrep rule packs (non-fatal)",
    "[dry-run] step 7: install Ollama (standalone zip under .tools\\ollama)",
    "[dry-run] step 8: start or reuse Ollama",
    "[dry-run] step 9: pull and calibrate the model",
    "[dry-run] step 10: end-to-end smoke test (scripts\\smoke_test.py)",
    "[dry-run] step 11: Desktop shortcut, optional long paths, write .setup-done",
]

SEMGREP_ENTRY = "from semgrep.console_scripts.entrypoint import main; main()"

# (regex, why it is PowerShell 7 only). Applied to every line of the script, comments included.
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
    return SETUP_PS1.read_bytes()


def test_setup_ps1_is_ascii_crlf_without_bom():
    data = script_bytes()
    assert not data.startswith(b"\xef\xbb\xbf")
    data.decode("ascii")  # raises on any non-ASCII byte
    assert b"\r\n" in data
    assert b"\n" not in data.replace(b"\r\n", b"")


def test_setup_ps1_declares_51_safety_settings_and_switches():
    text = script_bytes().decode("ascii")
    assert "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12" in text
    assert "$ProgressPreference = 'SilentlyContinue'" in text
    for switch in (
        "[switch]$Force",
        "[switch]$SkipModel",
        "[switch]$DryRun",
        "[switch]$EnableLongPaths",
    ):
        assert switch in text, switch
    assert "function Write-Log" in text
    assert "Unblock-File" in text
    assert (
        "Add-AppxPackage -RegisterByFamilyName "
        "-MainPackage Microsoft.DesktopAppInstaller_8wekyb3d8bbwe"
    ) in text
    assert "https://astral.sh/uv/$UvVersion/install.ps1" in text
    assert "$UvVersion = '0.11.14'" in text, "the uv installer must be pinned"
    assert "https://ollama.com/download/ollama-windows-amd64.zip" in text
    assert "https://ollama.com/download/ollama-windows-arm64.zip" in text
    assert "Get-FileHash" in text and "SHA256" in text
    assert "New-Object -ComObject WScript.Shell" in text
    assert "uv run" not in text, "setup must never call uv run"
    assert "Set-Content" not in text, (
        "Set-Content -Encoding UTF8 writes a BOM in 5.1; use Write-Utf8NoBom"
    )


def test_setup_ps1_downloads_with_bits_then_webclient_never_invoke_webrequest():
    text = script_bytes().decode("ascii")
    assert "Start-BitsTransfer" in text
    assert "System.Net.WebClient" in text and ".DownloadFile(" in text
    assert "Invoke-WebRequest" not in text, "5.1 buffers the whole 1.4 GB body in memory"
    # one line before and one after the download
    assert "download started:" in text and "download finished" in text


def test_setup_ps1_bits_runs_asynchronously_with_timeouts_and_always_removes_the_job():
    text = script_bytes().decode("ascii")
    bits = text[text.index("function Save-DownloadBits") : text.index("function Save-Download {")]
    assert "-Asynchronous" in bits
    assert "$noProgressLimit = 600" in bits, "give up after 10 minutes without progress"
    assert "$transientLimit = 120" in bits, "give up on a TransientError lasting over 2 minutes"
    assert "'TransientError'" in bits and "BytesTransferred" in bits
    assert "Complete-BitsTransfer" in bits and "Remove-BitsTransfer" in bits
    # the job is removed in a finally block unless it completed
    final = bits[bits.index("} finally {") :]
    assert "-not $completed" in final and "Remove-BitsTransfer" in final
    # a failure of the BITS path falls back to WebClient
    download = text[text.index("function Save-Download {") : text.index("function Move-WithRetry")]
    assert download.index("Save-DownloadBits") < download.index("DownloadFile")
    assert "catch {" in download


def test_setup_ps1_removing_the_old_ollama_folder_fails_loudly():
    text = script_bytes().decode("ascii")
    install = text[
        text.index("function Step-OllamaInstall") : text.index("function Start-OllamaServer")
    ]
    loop = install[
        install.index("foreach ($leftover") : install.index("New-Item -ItemType Directory")
    ]
    assert "-ErrorAction Stop" in loop and "SilentlyContinue" not in loop
    assert "Stop-Setup" in loop and "Test-Path -LiteralPath $leftover" in loop


def test_setup_ps1_ollama_unpack_is_atomic_and_checked():
    text = script_bytes().decode("ascii")
    for needle in (
        '"$zip.partial"',
        '"$OllamaDir.partial"',
        "'.complete'",
        "ContentLength",
        "sha256sum.txt",
        "Get-FileSha256Lower $zipPartial",
        "$script:ArmWindows",
        "Get-OllamaFallbackHint",
    ):
        assert needle in text, needle
    install = text[
        text.index("function Step-OllamaInstall") : text.index("function Start-OllamaServer")
    ]
    # .complete is written after the folder rename, and a missing .complete means "not installed"
    assert install.index("Move-WithRetry -From $dirPartial") < install.index(
        "Write-Utf8NoBom -Path $complete"
    )
    assert "(Test-Path -LiteralPath $complete)" in install
    assert "catch {" in install and "could not download or unpack Ollama" in install


def test_setup_ps1_ollama_is_tree_killed_and_not_started_hidden():
    text = script_bytes().decode("ascii")
    assert "-WindowStyle" not in text
    assert "'/T', '/F'" in COMMON_LIB.read_text(encoding="ascii")
    assert "Stop-Process -Id $script:OllamaProc.Id" not in text, (
        "kill the tree, not just the parent"
    )
    assert "Stop-ProcessTree -Proc $script:OllamaProc" in text


def test_setup_ps1_resets_lastexitcode_and_pins_python_flags():
    text = script_bytes().decode("ascii")
    assert "$global:LASTEXITCODE = 0" in text
    for line in text.split("\r\n"):
        if "'-I'" in line and "VenvPy" in line:
            assert "'-X', 'utf8', '-I'" in line, line


def test_setup_ps1_writes_the_marker_before_the_optional_long_paths_question():
    text = script_bytes().decode("ascii")
    finish = text[text.index("function Step-Finish") : text.index("function Invoke-Main")]
    body = finish[finish.index("New-DesktopShortcut") :]
    assert body.index("Write-Marker") < body.index("Enable-LongPaths") < body.index("Read-Host")
    marker = text[text.index("function Write-Marker") : text.index("function Step-Finish")]
    assert "ollama_reused" in marker and "ollama_models_in_data" in marker
    assert "ollama_models_dir" not in text, "no absolute path in the marker: the folder may move"


def test_setup_ps1_marker_current_checks_the_marker_model_against_the_running_ollama():
    text = script_bytes().decode("ascii")
    current = text[text.index("function Test-MarkerCurrent") : text.index("function Invoke-Step")]
    assert "-not $SkipModel -and $doc.model" in current
    assert "Test-OllamaReachable" in current
    assert "/api/tags" in current and "-notcontains [string]$doc.model" in current
    assert "return $false" in current[current.index("-notcontains") :]
    # nothing answers: the bundled models are checked on disk (the bundled Ollama only runs under run.cmd)
    offline = current[current.index("elseif (Test-MarkerModelsInData") :]
    assert "Get-OllamaManifestPath" in offline and "Test-Path -LiteralPath $manifest" in offline
    assert "return $false" in offline


def test_setup_ps1_uv_sync_retries_the_same_command_never_without_the_extra():
    text = script_bytes().decode("ascii")
    deps = text[text.index("function Step-Deps") : text.index("steps 5-8")]
    assert deps.count("-Arguments $syncArgs") == 2
    assert "'--extra', 'semgrep'" in deps
    assert "retrying the same command once" in deps
    assert "uv sync failed twice" in deps and "setup.log" in deps


def test_setup_ps1_long_path_warning_prints_the_computed_budget():
    text = script_bytes().decode("ascii")
    assert "capped at 240" not in text
    assert "Get-ScanPathBudget" in text and "259 -" in text
    assert "OneDrive" in text


def test_setup_ps1_uses_sanctioned_semgrep_entrypoint():
    text = script_bytes().decode("ascii")
    assert SEMGREP_ENTRY in text
    assert "-m semgrep" not in text, "python -m semgrep is deprecated in Semgrep 1.181"
    assert "'-m', 'semgrep'" not in text


def test_setup_ps1_avoids_powershell7_only_syntax():
    offenders = []
    for number, line in enumerate(script_bytes().decode("ascii").split("\r\n"), start=1):
        for pattern, why in PS7_ONLY:
            if re.search(pattern, line):
                offenders.append(f"line {number}: {why}: {line.strip()}")
    assert offenders == [], "\n".join(offenders)


@pytest.mark.skipif(powershell_exe() is None, reason="no powershell/pwsh on PATH")
def test_setup_ps1_tokenizes_without_errors():
    # Parse only: the path travels in an env var because `-Command <text> <extra>` would append the
    # extra argument to the command text and EXECUTE the script instead of tokenizing it.
    script = (
        "$errs = $null; "
        "[void][System.Management.Automation.PSParser]::Tokenize("
        "(Get-Content -Raw -LiteralPath $env:VIBESCAN_TOKENIZE_PATH), [ref]$errs); "
        "if ($errs.Count -gt 0) { $errs | ForEach-Object { "
        "Write-Output ('{0}: {1}' -f $_.Token.StartLine, $_.Message) }; exit 1 }"
    )
    env = {**os.environ, "VIBESCAN_TOKENIZE_PATH": str(SETUP_PS1)}
    proc = subprocess.run(
        [powershell_exe(), "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True,
        text=True,
        timeout=120,
        env=env,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "step 1" not in proc.stdout, "the tokenizer test must not execute the script"


# ---- Windows only: real dry runs -------------------------------------------------------------

windows_only = pytest.mark.skipif(
    sys.platform != "win32", reason="setup.ps1 dry runs need Windows PowerShell"
)


def copy_repo_skeleton(dest: Path) -> Path:
    """A throwaway repo with only what the script looks at, so dry runs never touch the checkout."""
    dest.mkdir(parents=True)
    shutil.copy(SETUP_PS1, dest / "setup.ps1")
    (dest / "scripts" / "windows").mkdir(parents=True)
    shutil.copy(COMMON_LIB, dest / "scripts" / "windows" / COMMON_LIB.name)
    (dest / "backend").mkdir()
    (dest / "backend" / "uv.lock").write_text("version = 1\n", encoding="utf-8")
    return dest


def run_ps1(
    script: Path, *args: str, env_extra: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k != "VIBESCAN_DATA_DIR"}
    env.update(env_extra or {})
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
def test_setup_dry_run_lists_all_steps_and_writes_nothing(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    proc = run_ps1(repo / "setup.ps1", "-DryRun")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert step_lines(proc.stdout) == EXPECTED_STEPS
    assert "[dry-run] nothing was executed or written" in proc.stdout
    assert not (repo / "setup.log").exists()
    assert not (repo / "data").exists()
    assert not (repo / ".setup-done").exists()
    assert not (repo / ".tools").exists()


@windows_only
def test_setup_dry_run_skip_model_marks_step_9(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    proc = run_ps1(repo / "setup.ps1", "-DryRun", "-SkipModel")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    lines = step_lines(proc.stdout)
    assert len(lines) == 11
    assert lines[8] == "[dry-run] step 9: pull and calibrate the model (skipped: -SkipModel)"


@windows_only
def test_setup_dry_run_shows_hardened_commands_and_env(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    out = run_ps1(repo / "setup.ps1", "-DryRun").stdout
    assert f'-X utf8 -I -c "{SEMGREP_ENTRY}" scan --config' in out
    assert "-m semgrep" not in out
    assert "--metrics=off --disable-version-check" in out
    assert "--no-git-ignore" in out
    assert "-I -m bandit -r" in out and "--exit-zero" in out
    assert "uv sync --frozen --no-dev --extra semgrep" in out
    assert "retry the same command once" in out
    assert "https://astral.sh/uv/0.11.14/install.ps1" in out
    assert ">= 15 GB free disk" in out
    assert (
        "OLLAMA_NO_CLOUD=1 OLLAMA_NUM_PARALLEL=1 OLLAMA_MAX_LOADED_MODELS=1 OLLAMA_MODELS="
    ) in out
    assert "\\data\\models" in out
    assert "ollama-windows-amd64.zip" in out and ".tools\\ollama" in out
    assert "pull_model.py" in out and "calibrate.py" in out
    assert "smoke_test.py" in out and "fetch_rules.py" in out
    assert "VibeScan.lnk" in out
    assert "uv run" not in out


@windows_only
def test_setup_dry_run_from_path_with_spaces(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibe scan" / "my repo")
    proc = run_ps1(repo / "setup.ps1", "-DryRun")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert step_lines(proc.stdout) == EXPECTED_STEPS
    quoted_python = '"' + str(repo / "backend" / ".venv" / "Scripts" / "python.exe") + '"'
    assert quoted_python in proc.stdout, "paths with spaces must be quoted in printed commands"


@windows_only
def test_setup_dry_run_respects_vibescan_data_dir(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    elsewhere = tmp_path / "elsewhere"
    proc = run_ps1(repo / "setup.ps1", "-DryRun", env_extra={"VIBESCAN_DATA_DIR": str(elsewhere)})
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert str(elsewhere / "capabilities.json") in proc.stdout
    assert not elsewhere.exists()


def make_done_repo(tmp_path: Path, *, semgrep: str | None) -> Path:
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    venv_py = repo / "backend" / ".venv" / "Scripts" / "python.exe"
    venv_py.parent.mkdir(parents=True)
    venv_py.write_bytes(b"")
    (repo / "data").mkdir()
    (repo / "data" / "capabilities.json").write_text('{"bandit": {"available": true}}', "utf-8")
    digest = hashlib.sha256((repo / "backend" / "uv.lock").read_bytes()).hexdigest()
    (repo / ".setup-done").write_text(
        json.dumps({"uv_lock_sha256": digest, "semgrep": semgrep}), encoding="utf-8"
    )
    return repo


FORBID = {"VIBESCAN_TEST_FORBID_INSTALL": "1", "VIBESCAN_MIN_FREE_GB": "1"}
is_amd64 = (
    os.environ.get("PROCESSOR_ARCHITEW6432") or os.environ.get("PROCESSOR_ARCHITECTURE")
) == "AMD64"


@windows_only
def test_setup_already_done_short_circuits_without_force(tmp_path):
    """A real (non-dry) run with a current marker must exit 0 before step 1 and only log."""
    repo = make_done_repo(tmp_path, semgrep="1.181.0")
    # Any step from 2 on is a hard failure here, so a regression cannot fall through to real installs.
    proc = run_ps1(repo / "setup.ps1", env_extra=FORBID)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "already set up" in proc.stdout
    assert "step 1:" not in proc.stdout
    assert "VIBESCAN_TEST_FORBID_INSTALL" not in proc.stdout + proc.stderr
    assert (repo / "setup.log").exists()


@windows_only
@pytest.mark.skipif(not is_amd64, reason="the Semgrep re-probe only applies on x64 Windows")
def test_setup_marker_without_semgrep_is_not_current_on_x64(tmp_path):
    repo = make_done_repo(tmp_path, semgrep=None)
    proc = run_ps1(repo / "setup.ps1", env_extra=FORBID)
    out = proc.stdout + proc.stderr
    assert "already set up" not in out
    assert proc.returncode == 1, out
    assert "VIBESCAN_TEST_FORBID_INSTALL is set; refusing to run step 2" in out


@windows_only
def test_setup_forbid_install_guard_stops_a_real_run_at_step_2(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    proc = run_ps1(repo / "setup.ps1", env_extra=FORBID)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 1, out
    assert "step 1:" in out
    assert "refusing to run step 2" in out


@windows_only
def test_setup_refuses_while_vibescan_is_running(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    (repo / "data").mkdir()
    holder = start_shell_holder(repo / "data" / "run.lock")
    try:
        proc = run_ps1(repo / "setup.ps1", env_extra=FORBID)
    finally:
        stop_holder(holder)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 1, out
    assert f"VibeScan is running (pid {holder.pid}). Close VibeScan first" in out
    assert "If VibeScan is not running, delete" in out and "run.lock" in out
    assert "step 1:" not in out


@windows_only
def test_setup_refuses_while_another_setup_runs(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    (repo / "data").mkdir()
    holder = start_shell_holder(repo / "data" / "run.lock", kind="setup")
    try:
        proc = run_ps1(repo / "setup.ps1", env_extra=FORBID)
    finally:
        stop_holder(holder)
    out = proc.stdout + proc.stderr
    assert proc.returncode == 1, out
    assert f"another setup is already running (pid {holder.pid})" in out
    assert "If no setup is running, delete" in out and "run.lock" in out


@windows_only
@pytest.mark.parametrize(
    "lock_text", ["pid=999999 start=1700000000 kind=run\n", "999999\n"], ids=["new", "old"]
)
def test_setup_reclaims_a_stale_run_lock(tmp_path, lock_text):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    (repo / "data").mkdir()
    (repo / "data" / "run.lock").write_text(lock_text, encoding="utf-8")
    proc = run_ps1(repo / "setup.ps1", env_extra=FORBID)
    out = proc.stdout + proc.stderr
    assert "Close VibeScan first" not in out
    assert "stale run.lock (pid 999999 is not running); reclaiming it" in out
    assert "refusing to run step 2" in out
    assert not (repo / "data" / "run.lock").exists(), "setup releases the lock when it stops"


@windows_only
def test_setup_reclaims_a_lock_whose_pid_is_another_program(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    (repo / "data").mkdir()
    other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        (repo / "data" / "run.lock").write_text(lock_line(other.pid), encoding="utf-8")
        proc = run_ps1(repo / "setup.ps1", env_extra=FORBID)
    finally:
        stop_holder(other)
    out = proc.stdout + proc.stderr
    assert "Close VibeScan first" not in out
    assert f"stale run.lock (pid {other.pid} now belongs to another program" in out


def test_setup_ps1_takes_run_lock_for_its_duration_and_releases_it_in_cleanup():
    text = script_bytes().decode("ascii")
    assert "Write-OwnLock -LockFile $LockFile -Kind 'setup'" in text
    cleanup = text[text.index("function Invoke-Cleanup") : text.index("function Stop-Setup")]
    assert "Remove-OwnLock -LockFile $LockFile" in cleanup
    # the lock is taken after the already-set-up short circuit, before step 1
    main = text[text.index("function Invoke-Main") :]
    assert (
        main.index("Test-MarkerCurrent")
        < main.index("Write-OwnLock")
        < main.index("Invoke-Step 1 ")
    )


@windows_only
def test_setup_stops_when_the_drive_is_too_small(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    proc = run_ps1(repo / "setup.ps1", env_extra={"VIBESCAN_MIN_FREE_GB": "999999999"})
    out = proc.stdout + proc.stderr
    assert proc.returncode == 1, out
    assert "at least 999999999 GB of free disk space is needed on" in out


def test_setup_ps1_removes_bits_jobs_left_by_a_closed_window():
    text = script_bytes().decode("ascii")
    lib = (REPO_ROOT / "scripts" / "windows" / "vibescan-common.ps1").read_text(encoding="ascii")
    assert "-DisplayName 'VibeScan Ollama'" in text
    assert "Remove-StaleBitsJobs -DisplayName 'VibeScan Ollama'" in text
    # after the lock is taken (never during -DryRun), before any step starts
    main = text[text.index("function Invoke-Main") :]
    assert (
        main.index("Write-OwnLock")
        < main.index("Remove-StaleBitsJobs")
        < main.index("Invoke-Step 1")
    )
    # exactly our own job name: never every job that merely starts with "VibeScan"
    assert "DisplayName -eq $DisplayName" in lib and "Remove-BitsTransfer" in lib
    assert "DisplayName -like" not in lib
