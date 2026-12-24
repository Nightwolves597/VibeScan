# VibeScan Scan Pipeline Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Turn an accepted upload into persisted, scored findings: a hardened child-process runner, Bandit under that runner, Bandit-JSON parsing and normalisation into the unified `Finding`, dedupe and scoring, the queue worker and phase pipeline, the scans/findings HTTP API, the two fixture projects, and the two stdlib scripts (`smoke_test.py`, `fetch_rules.py`) that setup relies on.

**Architecture:** `JobRunner` (one asyncio worker started in the FastAPI lifespan) pops scan ids from an `asyncio.Queue` and runs the synchronous `run_scan()` in `asyncio.to_thread`. `run_scan()` walks four phases (extract 5→20, inventory 20→30, bandit 30→80, summary 80→100), writing `ScanEvent` rows through `emit()` so the UI can poll. Bandit is the only scanner in this part and is launched exactly once per scan as `<venv python> -I -m bandit …` through `run_hardened()` (reader threads, psutil memory watchdog, wall-clock timeout, cooperative cancel, tree kill). Bandit JSON → `BanditIssue` → `FindingDraft` (categories, severities, context, path-based confidence) → `dedupe()` → `Finding` rows + `compute_summary()`.

**Tech Stack:** Python 3.13 via uv, FastAPI 0.143.2 / Starlette 1.8.0, SQLAlchemy 2.1.4, pydantic 2.14.1, psutil 7.2.2, Bandit 1.9.4 (as a module in the venv), pytest 9.1 + pytest-asyncio 1.4, ruff 0.17. Scripts under `scripts/` are stdlib only.

**Spec:** `docs/superpowers/specs/2026-10-16-vibescan-design.md` (design; §4 jobs, §8 steps 8–10, §9 Bandit ids, §14 normalisation/scoring, §16 step 6 and 9) and `docs/superpowers/plans/2026-10-16-00-interface-contract.md` (binding names, signatures, JSON shapes, fixtures). Read both before any task; the contract wins on names.

## Global Constraints

- Python: "3.13 via uv (`requires-python >=3.12,<3.15`). Not 3.14 (pydantic "initial" support, wheel gaps)." All `uv run …` commands in this plan run from `/Users/muhammad.waheed/Desktop/ali/backend`.
- Backend bind: "`python -m uvicorn app.main:app --host 127.0.0.1 --port 8000..8010` (1 worker, no reload)". `scripts/smoke_test.py` starts the backend with `--host 127.0.0.1` and nothing else in this plan binds a socket except an ephemeral `127.0.0.1` port probe.
- Sandbox: "Static-analysis-only pipeline: uploaded code is parsed, never executed, imported, built, or dependency-installed." Fixture projects are data: never `import` them, never run them; Bandit parses them with `ast` in a child process.
- Hardening: "**all** scanners and analyzers run in hardened child processes (timeout, memory watchdog, scrubbed env, tree-kill)". Every scanner launch goes through `run_hardened()`; Bandit only as `[venv_python(), "-I", "-m", "bandit", …]`; `shell=False`, argv lists, `cwd` = the per-scan scratch dir, absolute target path as argument.
- Offline: "After setup: no cloud, no external API, no telemetry." The scanner env contains `SEMGREP_SEND_METRICS=off` and `SEMGREP_ENABLE_VERSION_CHECK=0`; no `*_PROXY`, `*_TOKEN`, `GIT_*`, `AWS_*`, `SSH_*` is ever copied into a child env; the only network call in this part is `scripts/fetch_rules.py`, which runs during setup only.
- Data root: "`<repo>/data/` (git-ignored; one folder to wipe), override `VIBESCAN_DATA_DIR`. Workspaces use 8-char ids and a 240-char path guard." Workspaces are `data/ws/<short_id>/{src,scratch}`; the archive is deleted after extraction; the workspace is kept (retention is a later plan).
- Bandit flags (spec §8 step 5): `--ignore-nosec -c rules/bandit.yaml`, `--exit-zero`, JSON output to the scratch dir.
- Cross-platform: macOS and Windows 10/11 x64. `pathlib` everywhere; `os.walk(followlinks=False)`; POSIX children `start_new_session=True`, Windows `CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP`; tests that depend on one OS are marked `pytest.mark.skipif(sys.platform …)`.
- Commits: "Conventional prefixes `feat: fix: test: chore: docs: build: ci:`; every commit message ends with the line `Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>`." Run `git` from the repo root `/Users/muhammad.waheed/Desktop/ali`; never `git add -A`.
- Lint: `uv run ruff check .` must stay clean (`line-length = 100`, rules `E F I B UP`, `tests/fixtures` excluded). Fixture project files are intentionally insecure and excluded from ruff.

## Review Focus

1. A Python file Bandit cannot parse (Python 2 `print "x"`, a half-written file, a `.py` that is really a template): the scan must still finish `done`, every other file must be scanned, and the file must appear under scanner errors in diagnostics, not kill the scan. Tests: `test_run_bandit_reports_unparseable_file_in_errors` (P-08), `test_run_scan_keeps_going_when_a_file_cannot_be_parsed` (P-10).
2. A project with zero Python files (a pure Node/Dart upload) in a Bandit-only build: the scan must finish `done` with `total = 0`, Bandit-covered categories `ran`, and a clear event, not `failed`. Test: `test_run_scan_with_no_python_files_is_done_with_zero_findings` (P-10).
3. A data directory or workspace path containing spaces and non-ASCII characters (`C:\Users\Ümer Waheed\vibescan`): Bandit must receive the path as one argv element, and `normalize_bandit` must still relativise filenames to `/`-separated paths. Tests: `test_run_bandit_in_unicode_workspace_path` (P-08), `test_normalize_relativises_unicode_src_path` (P-05).
4. Cancel pressed while Bandit is running: the child tree must die, the scan must end `cancelled` (not `failed`, not `done`), and a second cancel must be a 409. Tests: `test_run_scan_cancelled_during_bandit_is_marked_cancelled` (P-10), `test_cancel_then_cancel_again_is_409` (P-12), `test_run_hardened_cancel_token` (P-02).
5. The backend process killed mid-scan (laptop lid, Ctrl-C, Windows shutdown): on the next start the scan left `running`/`queued` must be marked `failed` with a "Run again" hint instead of showing a spinner forever. Test: `test_start_marks_interrupted_scans_failed` (P-11).

---

## File map (what this part creates or modifies)

| Path | Responsibility |
|---|---|
| `backend/app/jobs/cancel.py` | `CancelToken` |
| `backend/app/jobs/procs.py` | `ProcResult`, `venv_python()`, `scanner_env()`, `default_memory_cap()`, `kill_tree()`, `run_hardened()` |
| `backend/app/findings/categories.py` (modify, append) | `CWE_TO_CATEGORY`, `BANDIT_TEST_TO_CATEGORY`, `category_for_bandit()`, `b311_context_matches()` (B-09's `Category`, `CATEGORY_META`, `REAL_CATEGORIES`, `BANDIT_CATEGORIES`, `NO_SEMGREP_RULES`, `detectors_for` untouched) |
| `backend/app/findings/schema.py` | `FindingDraft` |
| `backend/app/scanners/parsers.py` | `BanditIssue`, `parse_bandit_json()` |
| `backend/app/findings/normalize.py` | `BANDIT_SEVERITY`, `BANDIT_CONFIDENCE`, `read_context()`, `strip_bandit_prefixes()`, `humanise()`, `lower_confidence()`, `normalize_bandit()` |
| `backend/app/findings/dedupe.py` | `fingerprint()`, `dedupe()` |
| `backend/app/findings/scoring.py` | `SEVERITY_WEIGHTS`, `CONFIDENCE_FACTORS`, `grade_for()`, `compute_summary()` |
| `backend/tests/fixtures/projects/flask-vibe/`, `…/clean-control/` | fixture projects (data, never executed) |
| `backend/tests/helpers.py` (modify) | `zip_project()` |
| `backend/app/scanners/bandit_runner.py`, `backend/rules/bandit.yaml` | `BANDIT_CATEGORY_TESTS`, `run_bandit()` |
| `backend/app/jobs/pipeline.py` | `PHASE_PROGRESS`, `ScanCancelled`, `emit()`, `coverage_for()`, `run_scan()` |
| `backend/app/jobs/runner.py` | `JobRunner` |
| `backend/app/main.py` (modify) | lifespan creates/starts/stops `JobRunner`; routers `scans`, `findings` registered |
| `backend/app/api/serializers.py` | `event_to_out()`, `scan_to_out()`, `finding_to_out()` |
| `backend/app/api/scans.py`, `backend/app/api/findings.py` | the scans and findings routers |
| `backend/tests/integration/test_scan_flow.py` | API end-to-end on both fixture projects |
| `scripts/smoke_test.py`, `scripts/fetch_rules.py` | stdlib scripts used by setup |

Commands: every `uv ...` command runs from `/Users/muhammad.waheed/Desktop/ali/backend`; every `git ...` command runs from `/Users/muhammad.waheed/Desktop/ali`.

---

### Task P-01: Cooperative cancel token (`app/jobs/cancel.py`)

**Files:**
- Create: `backend/app/jobs/cancel.py`
- Test: `backend/tests/unit/test_cancel.py`

**Interfaces:**
- Consumes: nothing.
- Produces: `class CancelToken` with `set() -> None`, `is_set() -> bool`, `wait(timeout: float | None = None) -> bool` (thread-safe; backed by `threading.Event`). `run_hardened`, `JobRunner` and `run_scan` share one token per scan.

- [ ] **Step 1: Write the failing test**

`backend/tests/unit/test_cancel.py`:

```python
import threading

from app.jobs.cancel import CancelToken


def test_token_starts_clear_and_sets_once():
    token = CancelToken()
    assert token.is_set() is False
    token.set()
    assert token.is_set() is True
    token.set()  # idempotent
    assert token.is_set() is True


def test_wait_returns_false_on_timeout_and_true_when_set():
    token = CancelToken()
    assert token.wait(0.05) is False
    threading.Timer(0.05, token.set).start()
    assert token.wait(2.0) is True


def test_set_from_another_thread_is_visible():
    token = CancelToken()
    t = threading.Thread(target=token.set)
    t.start()
    t.join()
    assert token.is_set() is True
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `uv run pytest tests/unit/test_cancel.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'app.jobs.cancel'`

- [ ] **Step 3: Write the minimal implementation**

`backend/app/jobs/cancel.py`:

```python
"""Cooperative cancellation flag shared by the worker, the pipeline and run_hardened."""

import threading


class CancelToken:
    """Thread-safe, set-once flag. Set by the API thread, read by the scan thread."""

    def __init__(self) -> None:
        self._event = threading.Event()

    def set(self) -> None:
        self._event.set()

    def is_set(self) -> bool:
        return self._event.is_set()

    def wait(self, timeout: float | None = None) -> bool:
        return self._event.wait(timeout)
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `uv run pytest tests/unit/test_cancel.py -v`
Expected: `3 passed`

Run: `uv run ruff check .`
Expected: `All checks passed!`

- [ ] **Step 5: Commit**

```bash
git add backend/app/jobs/cancel.py backend/tests/unit/test_cancel.py
git commit -m "feat: thread-safe CancelToken for cooperative scan cancellation

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---
### Task P-02: Hardened subprocess runner (`app/jobs/procs.py`)

**Files:**
- Create: `backend/app/jobs/procs.py`
- Test: `backend/tests/unit/test_procs.py`

**Interfaces:**
- Consumes: `CancelToken` (P-01).
- Produces (contract): `@dataclass ProcResult(returncode: int | None, stdout: bytes, stderr: bytes, duration_s: float, timed_out: bool = False, killed_for_memory: bool = False, cancelled: bool = False)`; `venv_python() -> str`; `scanner_env(scratch: Path) -> dict[str, str]`; `default_memory_cap() -> int`; `kill_tree(proc: subprocess.Popen) -> None`; `run_hardened(argv: list[str], *, cwd: Path, timeout_s: int, env: dict[str, str], memory_cap_bytes: int, cancel: CancelToken | None = None, poll_s: float = 0.25) -> ProcResult`. Added beyond the contract: `FORBIDDEN_ENV_PREFIXES = ("GIT_", "AWS_", "SSH_")`, `FORBIDDEN_ENV_SUFFIXES = ("_PROXY", "_TOKEN")`, `tree_rss(pid: int) -> tuple[int, int]` (largest RSS, summed RSS over the process tree; `(0, 0)` when gone).

- [ ] **Step 1: Write the failing tests**

`backend/tests/unit/test_procs.py`:

```python
import subprocess
import sys
import threading
import time
from pathlib import Path

import psutil
import pytest

from app.jobs.cancel import CancelToken
from app.jobs.procs import (
    ProcResult,
    default_memory_cap,
    kill_tree,
    run_hardened,
    scanner_env,
    tree_rss,
    venv_python,
)

MIB = 1024 * 1024


def _run(code: str, *, scratch: Path, timeout_s: int = 30, cap: int = 2 * 1024**3, **kw) -> ProcResult:
    return run_hardened(
        [venv_python(), "-I", "-c", code],
        cwd=scratch,
        timeout_s=timeout_s,
        env=scanner_env(scratch),
        memory_cap_bytes=cap,
        **kw,
    )


@pytest.fixture
def scratch(tmp_path: Path) -> Path:
    d = tmp_path / "scratch"
    d.mkdir()
    return d


def test_venv_python_is_current_interpreter():
    assert venv_python() == sys.executable


def test_default_memory_cap_is_min_of_2gib_and_quarter_ram():
    cap = default_memory_cap()
    assert cap == min(2 * 1024**3, psutil.virtual_memory().total // 4)
    assert cap > 64 * MIB


def test_scanner_env_is_scrubbed_and_offline(scratch, monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://proxy:3128")
    monkeypatch.setenv("https_proxy", "http://proxy:3128")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_x")
    monkeypatch.setenv("GIT_DIR", "/x")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "y")
    monkeypatch.setenv("SSH_AUTH_SOCK", "/tmp/s")
    env = scanner_env(scratch)
    upper = {k.upper() for k in env}
    assert not any(k.endswith("_PROXY") or k.endswith("_TOKEN") for k in upper)
    assert not any(k.startswith(("GIT_", "AWS_", "SSH_")) for k in upper)
    assert env["SEMGREP_SEND_METRICS"] == "off"
    assert env["SEMGREP_ENABLE_VERSION_CHECK"] == "0"
    assert env["PYTHONDONTWRITEBYTECODE"] == "1"
    assert env["PYTHONSAFEPATH"] == "1"
    assert env["PYTHONIOENCODING"] == "utf-8"
    assert env["LANG"] == "C.UTF-8"
    assert env["HOME"] == env["TEMP"] == env["TMP"] == env["TMPDIR"] == str(scratch)
    assert env["PATH"].split(__import__("os").pathsep)[0] == str(Path(sys.executable).parent)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only env keys")
def test_scanner_env_windows_keys(scratch):
    env = scanner_env(scratch)
    for key in ("USERPROFILE", "HOMEDRIVE", "HOMEPATH", "SYSTEMROOT", "SYSTEMDRIVE", "APPDATA", "LOCALAPPDATA"):
        assert key in env, key
    assert env["USERPROFILE"] == str(scratch)
    assert env["HOMEDRIVE"] == scratch.drive
    assert env["HOMEDRIVE"] + env["HOMEPATH"] == str(scratch)


def test_child_runs_in_cwd_with_given_env_and_captures_output(scratch):
    code = "import os, sys; print(os.getcwd()); print(os.environ.get('HOME')); sys.stderr.write('err\\n')"
    res = _run(code, scratch=scratch)
    assert res.returncode == 0
    assert not (res.timed_out or res.killed_for_memory or res.cancelled)
    lines = res.stdout.decode().splitlines()
    assert Path(lines[0]).resolve() == scratch.resolve()
    assert lines[1] == str(scratch)
    assert res.stderr.strip() == b"err"
    assert 0 < res.duration_s < 30


def test_large_output_does_not_deadlock(scratch):
    res = _run("import sys; sys.stdout.write('x' * (3 * 1024 * 1024))", scratch=scratch)
    assert res.returncode == 0
    assert len(res.stdout) == 3 * 1024 * 1024


def test_timeout_kills_child_and_grandchild(scratch):
    code = (
        "import subprocess, sys, time\n"
        "p = subprocess.Popen([sys.executable, '-I', '-c', 'import time; time.sleep(60)'])\n"
        "print(p.pid, flush=True)\n"
        "time.sleep(60)\n"
    )
    started = time.monotonic()
    res = _run(code, scratch=scratch, timeout_s=2)
    assert res.timed_out is True
    assert time.monotonic() - started < 15
    grandchild = int(res.stdout.decode().split()[0])
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        if not psutil.pid_exists(grandchild):
            break
        try:
            if psutil.Process(grandchild).status() == psutil.STATUS_ZOMBIE:
                break
        except psutil.NoSuchProcess:
            break
        time.sleep(0.1)
    else:
        pytest.fail(f"grandchild {grandchild} survived the tree kill")
    assert psutil.pid_exists(__import__("os").getpid())  # the parent is never killed


def test_memory_cap_kills_allocating_child(scratch):
    code = "b = b'x' * (600 * 1024 * 1024); import time; time.sleep(30)"
    res = _run(code, scratch=scratch, timeout_s=60, cap=200 * MIB)
    assert res.killed_for_memory is True
    assert res.timed_out is False
    assert res.duration_s < 30


def test_run_hardened_cancel_token(scratch):
    token = CancelToken()
    threading.Timer(0.5, token.set).start()
    started = time.monotonic()
    res = _run("import time; time.sleep(30)", scratch=scratch, timeout_s=60, cancel=token)
    assert res.cancelled is True
    assert time.monotonic() - started < 10


def test_kill_tree_on_finished_process_is_safe(scratch):
    proc = subprocess.Popen([sys.executable, "-I", "-c", "pass"], cwd=scratch)
    proc.wait()
    kill_tree(proc)  # must not raise


def test_tree_rss_for_dead_pid_is_zero():
    proc = subprocess.Popen([sys.executable, "-I", "-c", "pass"])
    proc.wait()
    assert tree_rss(proc.pid) == (0, 0)


def test_nonexistent_executable_returns_failed_result(scratch):
    res = run_hardened(
        [str(scratch / "no-such-binary"), "--x"],
        cwd=scratch,
        timeout_s=5,
        env=scanner_env(scratch),
        memory_cap_bytes=256 * MIB,
    )
    assert res.returncode not in (0, None)
    assert b"no-such-binary" in res.stderr
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `uv run pytest tests/unit/test_procs.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'app.jobs.procs'`

- [ ] **Step 3: Write the implementation**

`backend/app/jobs/procs.py`:

```python
"""Hardened child processes: scrubbed env, timeout, memory watchdog, cancel, tree kill."""

import os
import signal
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path

import psutil

from app.jobs.cancel import CancelToken

FORBIDDEN_ENV_PREFIXES = ("GIT_", "AWS_", "SSH_")
FORBIDDEN_ENV_SUFFIXES = ("_PROXY", "_TOKEN")
_CHUNK = 64 * 1024


@dataclass
class ProcResult:
    returncode: int | None
    stdout: bytes
    stderr: bytes
    duration_s: float
    timed_out: bool = False
    killed_for_memory: bool = False
    cancelled: bool = False


def venv_python() -> str:
    """The backend always runs from its venv, so its interpreter is the scanner interpreter."""
    return sys.executable


def default_memory_cap() -> int:
    return min(2 * 1024**3, psutil.virtual_memory().total // 4)


def scanner_env(scratch: Path) -> dict[str, str]:
    """Explicit allow-list env. Nothing from os.environ except the Windows system roots."""
    scratch_s = str(scratch)
    env: dict[str, str] = {
        "PATH": os.pathsep.join([str(Path(sys.executable).parent), os.defpath]),
        "LANG": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONSAFEPATH": "1",
        "PYTHONIOENCODING": "utf-8",
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
        "TEMP": scratch_s,
        "TMP": scratch_s,
        "TMPDIR": scratch_s,
        "HOME": scratch_s,
    }
    if sys.platform == "win32":
        for key in ("SYSTEMROOT", "SYSTEMDRIVE"):
            value = os.environ.get(key)
            if value:
                env[key] = value
        drive = scratch.drive
        env["USERPROFILE"] = scratch_s
        env["HOMEDRIVE"] = drive
        env["HOMEPATH"] = scratch_s[len(drive):]
        env["APPDATA"] = scratch_s
        env["LOCALAPPDATA"] = scratch_s
    for key in list(env):
        upper = key.upper()
        if upper.startswith(FORBIDDEN_ENV_PREFIXES) or upper.endswith(FORBIDDEN_ENV_SUFFIXES):
            del env[key]  # defensive: the allow-list above never contains these
    return env


def tree_rss(pid: int) -> tuple[int, int]:
    """(largest RSS, summed RSS) over pid and all descendants; (0, 0) when the tree is gone."""
    try:
        root = psutil.Process(pid)
        procs = [root, *root.children(recursive=True)]
    except psutil.Error:
        return (0, 0)
    largest = total = 0
    for p in procs:
        try:
            rss = p.memory_info().rss
        except psutil.Error:
            continue
        largest = max(largest, rss)
        total += rss
    return (largest, total)


def kill_tree(proc: subprocess.Popen) -> None:
    """Kill the whole tree: session/process-group first, then any survivor psutil can see."""
    try:
        children = psutil.Process(proc.pid).children(recursive=True)
    except psutil.Error:
        children = []
    if sys.platform == "win32":
        taskkill = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32" / "taskkill.exe"
        try:
            subprocess.run(
                [str(taskkill), "/PID", str(proc.pid), "/T", "/F"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
                check=False,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        except (OSError, subprocess.TimeoutExpired):
            pass
    else:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    for child in children:
        try:
            child.kill()
        except psutil.Error:
            pass
    try:
        proc.kill()
    except OSError:
        pass


def _drain(stream, chunks: list[bytes]) -> None:
    try:
        for chunk in iter(lambda: stream.read(_CHUNK), b""):
            chunks.append(chunk)
    except (OSError, ValueError):
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass


def run_hardened(
    argv: list[str],
    *,
    cwd: Path,
    timeout_s: int,
    env: dict[str, str],
    memory_cap_bytes: int,
    cancel: CancelToken | None = None,
    poll_s: float = 0.25,
) -> ProcResult:
    started = time.monotonic()
    popen_kwargs: dict = {
        "cwd": str(cwd),
        "env": env,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "shell": False,
        "close_fds": True,
    }
    if sys.platform == "win32":
        popen_kwargs["creationflags"] = (
            subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP
        )
    else:
        popen_kwargs["start_new_session"] = True
    try:
        proc = subprocess.Popen(argv, **popen_kwargs)
    except OSError as exc:
        return ProcResult(
            returncode=127,
            stdout=b"",
            stderr=f"could not start {argv[0]}: {exc}".encode(),
            duration_s=time.monotonic() - started,
        )

    out_chunks: list[bytes] = []
    err_chunks: list[bytes] = []
    readers = [
        threading.Thread(target=_drain, args=(proc.stdout, out_chunks), daemon=True),
        threading.Thread(target=_drain, args=(proc.stderr, err_chunks), daemon=True),
    ]
    for t in readers:
        t.start()

    timed_out = killed_for_memory = cancelled = False
    while proc.poll() is None:
        elapsed = time.monotonic() - started
        if cancel is not None and cancel.is_set():
            cancelled = True
        elif elapsed > timeout_s:
            timed_out = True
        else:
            largest, _total = tree_rss(proc.pid)
            if largest > memory_cap_bytes:
                killed_for_memory = True
        if cancelled or timed_out or killed_for_memory:
            kill_tree(proc)
            break
        time.sleep(poll_s)
    try:
        proc.wait(timeout=30)
    except subprocess.TimeoutExpired:
        kill_tree(proc)
        proc.wait(timeout=30)
    for t in readers:
        t.join(timeout=30)
    return ProcResult(
        returncode=proc.returncode,
        stdout=b"".join(out_chunks),
        stderr=b"".join(err_chunks),
        duration_s=time.monotonic() - started,
        timed_out=timed_out,
        killed_for_memory=killed_for_memory,
        cancelled=cancelled,
    )
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `uv run pytest tests/unit/test_procs.py -v`
Expected: `12 passed` on macOS (`13 passed` on Windows where the env-keys test runs instead of being skipped; `test_memory_cap_kills_allocating_child` takes a few seconds while the child allocates)

Run: `uv run ruff check .`
Expected: `All checks passed!`

- [ ] **Step 5: Commit**

```bash
git add backend/app/jobs/procs.py backend/tests/unit/test_procs.py
git commit -m "feat: run_hardened child runner with scrubbed env, timeout, memory watchdog and tree kill

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---
### Task P-03: CWE table and Bandit test mapping (append to `app/findings/categories.py`)

**Files:**
- Modify: `backend/app/findings/categories.py` (created by part B Task B-09; append only — `Category`, `CATEGORY_META`, `REAL_CATEGORIES`, `BANDIT_CATEGORIES`, `NO_SEMGREP_RULES`, `detectors_for` stay byte-for-byte as B-09 wrote them because `app/api/system.py` imports them)
- Test: `backend/tests/unit/test_bandit_categories.py` (B-09's `tests/unit/test_categories.py` keeps testing the existing names)

**Interfaces:**
- Consumes: `Category`, `CATEGORY_META`, `REAL_CATEGORIES`, `BANDIT_CATEGORIES` (B-09).
- Produces (contract): `CWE_TO_CATEGORY: dict[int, Category]` (spec §14 step 3, 65 entries); `BANDIT_TEST_TO_CATEGORY: dict[str, Category]`; `category_for_bandit(test_id: str, cwe_id: int | None, code_line: str) -> Category`. Beyond the contract: `JWT_CONTEXT = re.compile(r"(?i)jwt|secret|token")`, `B311_CONTEXT = re.compile(r"(?i)token|otp|session|secret|nonce|code")`, `b311_context_matches(code_line: str) -> bool`.

- [ ] **Step 1: Write the failing tests**

`backend/tests/unit/test_bandit_categories.py`:

```python
import pytest

from app.findings.categories import (
    BANDIT_CATEGORIES,
    BANDIT_TEST_TO_CATEGORY,
    CWE_TO_CATEGORY,
    Category,
    b311_context_matches,
    category_for_bandit,
)


@pytest.mark.parametrize(
    "cwe,expected",
    [
        (89, Category.injection), (78, Category.injection), (1336, Category.injection),
        (79, Category.xss_csrf_ssrf), (352, Category.xss_csrf_ssrf), (918, Category.xss_csrf_ssrf),
        (22, Category.payload_svg), (502, Category.payload_svg), (611, Category.payload_svg),
        (321, Category.jwt), (347, Category.jwt),
        (330, Category.session), (614, Category.session), (1004, Category.session),
        (307, Category.rate_limit), (799, Category.rate_limit),
        (400, Category.dos), (1333, Category.dos),
        (200, Category.exposure), (798, Category.exposure), (532, Category.exposure),
        (295, Category.protocols), (327, Category.protocols), (916, Category.protocols),
        (308, Category.mfa),
        (287, Category.api_auth), (862, Category.api_auth), (639, Category.api_auth),
    ],
)
def test_cwe_table_spot_checks(cwe, expected):
    assert CWE_TO_CATEGORY[cwe] == expected


def test_cwe_table_is_exactly_the_spec_table():
    assert len(CWE_TO_CATEGORY) == 65
    assert 703 not in CWE_TO_CATEGORY  # Bandit's B101 CWE is deliberately unmapped
    assert set(CWE_TO_CATEGORY.values()) <= set(Category)
    assert Category.email_auth not in CWE_TO_CATEGORY.values()


def test_bandit_static_map_only_targets_bandit_categories():
    assert set(BANDIT_TEST_TO_CATEGORY.values()) <= BANDIT_CATEGORIES
    assert BANDIT_TEST_TO_CATEGORY["B608"] == Category.injection
    assert BANDIT_TEST_TO_CATEGORY["B602"] == Category.injection
    assert BANDIT_TEST_TO_CATEGORY["B301"] == Category.payload_svg
    assert BANDIT_TEST_TO_CATEGORY["B506"] == Category.payload_svg
    assert BANDIT_TEST_TO_CATEGORY["B311"] == Category.session
    assert BANDIT_TEST_TO_CATEGORY["B113"] == Category.dos
    assert BANDIT_TEST_TO_CATEGORY["B201"] == Category.exposure
    assert BANDIT_TEST_TO_CATEGORY["B104"] == Category.exposure
    assert BANDIT_TEST_TO_CATEGORY["B105"] == Category.exposure
    assert BANDIT_TEST_TO_CATEGORY["B501"] == Category.protocols
    assert BANDIT_TEST_TO_CATEGORY["B324"] == Category.protocols
    assert "B101" not in BANDIT_TEST_TO_CATEGORY


@pytest.mark.parametrize(
    "test_id,cwe,line,expected",
    [
        ("B608", 89, 'cur.execute(f"SELECT {x}")', Category.injection),
        ("B105", 259, 'JWT_SECRET = "secret123"', Category.jwt),
        ("B106", 259, 'jwt.encode(payload, "abc", algorithm="HS256")', Category.jwt),
        ("B107", 259, 'def login(token="x"):', Category.jwt),
        ("B105", 259, 'password = "hunter2"', Category.exposure),
        ("B311", 330, "token = str(random.random())", Category.session),
        ("B311", 330, "dice = random.randint(1, 6)", Category.session),
        ("B999", 287, "whatever", Category.api_auth),
        ("B999", 798, "whatever", Category.exposure),
        ("B999", None, "whatever", Category.uncategorised),
        ("B101", 703, "assert user.is_admin", Category.uncategorised),
        ("B404", 78, "import subprocess", Category.injection),
    ],
)
def test_category_for_bandit(test_id, cwe, line, expected):
    assert category_for_bandit(test_id, cwe, line) == expected


def test_b311_context():
    assert b311_context_matches("session_token = random.random()") is True
    assert b311_context_matches("otp = random.randint(0, 999999)") is True
    assert b311_context_matches("x = random.choice(colours)") is False
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `uv run pytest tests/unit/test_bandit_categories.py -v`
Expected: FAIL with `ImportError: cannot import name 'BANDIT_TEST_TO_CATEGORY' from 'app.findings.categories'`

- [ ] **Step 3: Append the mapping tables to `categories.py`**

Add `import re` to the top of `backend/app/findings/categories.py` (after `from enum import StrEnum`, ruff wants `import re` first: `import re` then a blank line then `from enum import StrEnum`), and append this block at the end of the file, after `detectors_for`:

```python
# --- Bandit / CWE mapping (spec §14 step 3 and contract) ---------------------------------------

_CWE_TABLE: dict[Category, tuple[int, ...]] = {
    Category.injection: (77, 78, 89, 90, 91, 94, 95, 917, 943, 1336),
    Category.xss_csrf_ssrf: (79, 116, 352, 601, 918),
    Category.payload_svg: (22, 434, 502, 611, 776, 915, 1321),
    Category.jwt: (321, 347),
    Category.session: (330, 338, 384, 613, 614, 1004),
    Category.rate_limit: (307, 799),
    Category.dos: (400, 409, 770, 1333),
    Category.exposure: (16, 200, 209, 215, 259, 489, 532, 548, 732, 798, 942, 1327),
    Category.protocols: (295, 311, 312, 319, 326, 327, 328, 757, 916),
    Category.mfa: (308,),
    Category.api_auth: (284, 285, 287, 306, 639, 862, 863),
}
CWE_TO_CATEGORY: dict[int, Category] = {
    cwe: cat for cat, cwes in _CWE_TABLE.items() for cwe in cwes
}

_BANDIT_TABLE: dict[Category, tuple[str, ...]] = {
    Category.injection: ("B608", "B602", "B603", "B604", "B605", "B606", "B607", "B307",
                         "B102", "B609", "B610", "B611"),
    Category.payload_svg: ("B301", "B302", "B403", "B506", "B202", "B313", "B314", "B315",
                           "B316", "B317", "B318", "B319", "B320", "B405", "B406", "B407",
                           "B408", "B409", "B410", "B411"),
    Category.session: ("B311",),
    Category.dos: ("B113",),
    Category.exposure: ("B201", "B104", "B108", "B105", "B106", "B107"),
    Category.protocols: ("B501", "B502", "B503", "B504", "B505", "B507", "B323", "B310",
                         "B312", "B321", "B401", "B402", "B303", "B324", "B304", "B305"),
}
BANDIT_TEST_TO_CATEGORY: dict[str, Category] = {
    test_id: cat for cat, ids in _BANDIT_TABLE.items() for test_id in ids
}

JWT_CONTEXT = re.compile(r"(?i)jwt|secret|token")
B311_CONTEXT = re.compile(r"(?i)token|otp|session|secret|nonce|code")
_HARDCODED_PASSWORD_TESTS = frozenset({"B105", "B106", "B107"})


def b311_context_matches(code_line: str) -> bool:
    return B311_CONTEXT.search(code_line) is not None


def category_for_bandit(test_id: str, cwe_id: int | None, code_line: str) -> Category:
    """Contract rules: B105-B107 are jwt when the line mentions jwt/secret/token, else exposure;
    B311 is always session (the normaliser lowers its severity to info outside token contexts);
    other known test ids use the static table; unknown ids fall back to the CWE table."""
    if test_id in _HARDCODED_PASSWORD_TESTS:
        return Category.jwt if JWT_CONTEXT.search(code_line) else Category.exposure
    if test_id in BANDIT_TEST_TO_CATEGORY:
        return BANDIT_TEST_TO_CATEGORY[test_id]
    if cwe_id is not None and cwe_id in CWE_TO_CATEGORY:
        return CWE_TO_CATEGORY[cwe_id]
    return Category.uncategorised
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `uv run pytest tests/unit/test_bandit_categories.py tests/unit/test_categories.py -v`
Expected: `48 passed` (28 CWE cases + 12 Bandit cases + 3 plain tests here, plus B-09's 5)

Run: `uv run pytest -q`
Expected: every test green, including part B's `/api/categories` tests.

Run: `uv run ruff check .`
Expected: `All checks passed!`

- [ ] **Step 5: Commit**

```bash
git add backend/app/findings/categories.py backend/tests/unit/test_bandit_categories.py
git commit -m "feat: CWE table and Bandit test-id mapping with B105-B107/B311 context rules

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---

### Task P-04: `FindingDraft` and the Bandit JSON parser (`app/findings/schema.py`, `app/scanners/parsers.py`)

**Files:**
- Create: `backend/app/findings/schema.py`
- Create: `backend/app/scanners/parsers.py`
- Create: `backend/tests/fixtures/bandit_out/golden.json`
- Test: `backend/tests/unit/test_parsers.py`

**Interfaces:**
- Consumes: nothing.
- Produces (contract): `@dataclass FindingDraft(category: str, title: str, severity: str, confidence: str, cwe: str | None, owasp: str | None, file: str | None, line_start: int | None, line_end: int | None, snippet: str, context: list[str], evidence: dict, remediation: str, source_tool: str, rule_id: str, severity_static: str | None = None)`; `@dataclass BanditIssue(test_id, test_name, severity, confidence, text, filename, line_number, line_range, code, cwe_id, more_info)`; `parse_bandit_json(data: bytes) -> tuple[list[BanditIssue], list[str]]`. Beyond the contract: `parse_bandit_json` raises `ValueError("bandit output is not valid JSON")` on undecodable input (the pipeline turns that into a scanner error).

- [ ] **Step 1: Write the golden fixture**

`backend/tests/fixtures/bandit_out/golden.json` (hand-written in the exact shape Bandit 1.9 emits with `-f json`; the second result has a two-line range, the third has **no** `issue_cwe` key, and `errors` names one unparseable file):

```json
{
  "errors": [
    {
      "filename": "/ws/src/legacy/old_print.py",
      "reason": "syntax error while parsing AST from file"
    }
  ],
  "generated_at": "2026-10-16T12:00:00Z",
  "metrics": {
    "_totals": {"CONFIDENCE.HIGH": 3, "SEVERITY.MEDIUM": 2, "SEVERITY.LOW": 1, "loc": 120, "nosec": 0, "skipped_tests": 0}
  },
  "results": [
    {
      "code": "12 import pickle\n13 data = pickle.loads(blob)\n14 return data\n",
      "col_offset": 11,
      "end_col_offset": 29,
      "filename": "/ws/src/utils.py",
      "issue_confidence": "HIGH",
      "issue_cwe": {"id": 502, "link": "https://cwe.mitre.org/data/definitions/502.html"},
      "issue_severity": "MEDIUM",
      "issue_text": "Pickle and modules that wrap it can be unsafe when used to deserialize untrusted data, possible security issue.",
      "line_number": 13,
      "line_range": [13],
      "more_info": "https://bandit.readthedocs.io/en/1.9.4/blacklists/blacklist_calls.html#b301-pickle",
      "test_id": "B301",
      "test_name": "blacklist"
    },
    {
      "code": "20     cur.execute(\n21         f\"SELECT * FROM users WHERE name = '{name}'\"\n22     )\n",
      "col_offset": 16,
      "end_col_offset": 60,
      "filename": "/ws/src/db.py",
      "issue_confidence": "LOW",
      "issue_cwe": {"id": 89, "link": "https://cwe.mitre.org/data/definitions/89.html"},
      "issue_severity": "MEDIUM",
      "issue_text": "Possible SQL injection vector through string-based query construction.",
      "line_number": 21,
      "line_range": [20, 21],
      "more_info": "https://bandit.readthedocs.io/en/1.9.4/plugins/b608_hardcoded_sql_expressions.html",
      "test_id": "B608",
      "test_name": "hardcoded_sql_expressions"
    },
    {
      "code": "7 def is_admin(user):\n8     assert user.role == \"admin\"\n9     return True\n",
      "col_offset": 4,
      "end_col_offset": 31,
      "filename": "/ws/src/auth.py",
      "issue_confidence": "HIGH",
      "issue_severity": "LOW",
      "issue_text": "Use of assert detected. The enclosed code will be removed when compiling to optimised byte code.",
      "line_number": 8,
      "line_range": [8],
      "more_info": "https://bandit.readthedocs.io/en/1.9.4/plugins/b101_assert_used.html",
      "test_id": "B101",
      "test_name": "assert_used"
    }
  ]
}
```

- [ ] **Step 2: Write the failing tests**

`backend/tests/unit/test_parsers.py`:

```python
import dataclasses
import json
from pathlib import Path

import pytest

from app.findings.schema import FindingDraft
from app.scanners.parsers import BanditIssue, parse_bandit_json

GOLDEN = Path(__file__).resolve().parents[1] / "fixtures" / "bandit_out" / "golden.json"


def test_finding_draft_fields_match_contract():
    names = [f.name for f in dataclasses.fields(FindingDraft)]
    assert names == [
        "category", "title", "severity", "confidence", "cwe", "owasp", "file", "line_start",
        "line_end", "snippet", "context", "evidence", "remediation", "source_tool", "rule_id",
        "severity_static",
    ]
    d = FindingDraft(
        category="injection", title="t", severity="high", confidence="medium", cwe="CWE-89",
        owasp="A03:2021", file="a.py", line_start=1, line_end=2, snippet="x", context=[],
        evidence={}, remediation="r", source_tool="bandit", rule_id="B608",
    )
    assert d.severity_static is None


def test_parse_golden_issues_and_errors():
    issues, errors = parse_bandit_json(GOLDEN.read_bytes())
    assert len(issues) == 3
    assert errors == ["/ws/src/legacy/old_print.py: syntax error while parsing AST from file"]
    first = issues[0]
    assert isinstance(first, BanditIssue)
    assert first.test_id == "B301"
    assert first.test_name == "blacklist"
    assert first.severity == "MEDIUM"
    assert first.confidence == "HIGH"
    assert first.filename == "/ws/src/utils.py"
    assert first.line_number == 13
    assert first.line_range == [13]
    assert first.cwe_id == 502
    assert first.code.startswith("12 import pickle")
    assert first.more_info.endswith("#b301-pickle")
    assert first.text.startswith("Pickle and modules")


def test_parse_handles_multiline_range_and_missing_cwe():
    issues, _ = parse_bandit_json(GOLDEN.read_bytes())
    sql = issues[1]
    assert sql.line_range == [20, 21]
    assert sql.cwe_id == 89
    assert_used = issues[2]
    assert assert_used.cwe_id is None
    assert assert_used.test_id == "B101"


def test_parse_tolerates_empty_results_and_missing_keys():
    issues, errors = parse_bandit_json(json.dumps({"results": []}).encode())
    assert issues == [] and errors == []
    issues, errors = parse_bandit_json(b"{}")
    assert issues == [] and errors == []
    partial = {"results": [{"test_id": "B999", "filename": "x.py", "line_number": 3}]}
    issues, _ = parse_bandit_json(json.dumps(partial).encode())
    assert issues[0].line_range == [3]
    assert issues[0].severity == "UNDEFINED"
    assert issues[0].confidence == "UNDEFINED"
    assert issues[0].code == ""
    assert issues[0].test_name == "B999"


def test_parse_rejects_non_json():
    with pytest.raises(ValueError, match="not valid JSON"):
        parse_bandit_json(b"Traceback (most recent call last)")
```

- [ ] **Step 3: Run the tests to verify they fail**

Run: `uv run pytest tests/unit/test_parsers.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'app.findings.schema'`

- [ ] **Step 4: Write the implementation**

`backend/app/findings/schema.py`:

```python
"""Tool-agnostic finding shape produced by normalisers and consumed by dedupe/scoring/persist."""

from dataclasses import dataclass, field


@dataclass
class FindingDraft:
    category: str
    title: str
    severity: str
    confidence: str
    cwe: str | None
    owasp: str | None
    file: str | None
    line_start: int | None
    line_end: int | None
    snippet: str
    context: list[str] = field(default_factory=list)
    evidence: dict = field(default_factory=dict)
    remediation: str = ""
    source_tool: str = "analyzer"
    rule_id: str = ""
    severity_static: str | None = None
```

`backend/app/scanners/parsers.py`:

```python
"""Parsers for scanner output files. Pure functions over bytes; never touch the workspace."""

import json
from dataclasses import dataclass


@dataclass
class BanditIssue:
    test_id: str
    test_name: str
    severity: str
    confidence: str
    text: str
    filename: str
    line_number: int
    line_range: list[int]
    code: str
    cwe_id: int | None
    more_info: str


def _cwe_id(raw: object) -> int | None:
    if isinstance(raw, dict):
        value = raw.get("id")
        return int(value) if isinstance(value, int | str) and str(value).isdigit() else None
    if isinstance(raw, int):
        return raw
    return None


def parse_bandit_json(data: bytes) -> tuple[list[BanditIssue], list[str]]:
    try:
        doc = json.loads(data.decode("utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        raise ValueError("bandit output is not valid JSON") from exc
    if not isinstance(doc, dict):
        raise ValueError("bandit output is not valid JSON")
    issues: list[BanditIssue] = []
    for raw in doc.get("results") or []:
        if not isinstance(raw, dict):
            continue
        line_number = int(raw.get("line_number") or 0)
        line_range = [int(n) for n in (raw.get("line_range") or []) if isinstance(n, int)]
        if not line_range:
            line_range = [line_number]
        test_id = str(raw.get("test_id") or "")
        issues.append(
            BanditIssue(
                test_id=test_id,
                test_name=str(raw.get("test_name") or test_id),
                severity=str(raw.get("issue_severity") or "UNDEFINED").upper(),
                confidence=str(raw.get("issue_confidence") or "UNDEFINED").upper(),
                text=str(raw.get("issue_text") or ""),
                filename=str(raw.get("filename") or ""),
                line_number=line_number,
                line_range=line_range,
                code=str(raw.get("code") or ""),
                cwe_id=_cwe_id(raw.get("issue_cwe")),
                more_info=str(raw.get("more_info") or ""),
            )
        )
    errors = [
        f"{e.get('filename', '?')}: {e.get('reason', 'unknown error')}"
        for e in (doc.get("errors") or [])
        if isinstance(e, dict)
    ]
    return issues, errors
```

- [ ] **Step 5: Run the tests to verify they pass**

Run: `uv run pytest tests/unit/test_parsers.py -v`
Expected: `5 passed`

Run: `uv run ruff check .`
Expected: `All checks passed!`

- [ ] **Step 6: Commit**

```bash
git add backend/app/findings/schema.py backend/app/scanners/parsers.py backend/tests/fixtures/bandit_out/golden.json backend/tests/unit/test_parsers.py
git commit -m "feat: FindingDraft and tolerant Bandit JSON parser with golden fixture

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---
### Task P-05: Bandit normaliser (`app/findings/normalize.py`)

**Files:**
- Create: `backend/app/findings/normalize.py`
- Test: `backend/tests/unit/test_normalize.py`

**Interfaces:**
- Consumes: `BanditIssue` (P-04), `FindingDraft` (P-04), `Category`, `CATEGORY_META`, `category_for_bandit`, `b311_context_matches` (P-03).
- Produces (contract): `BANDIT_SEVERITY`, `BANDIT_CONFIDENCE`, `read_context(src: Path, rel_path: str, line_start: int, line_end: int, radius: int = 10, max_line_chars: int = 400) -> list[str]`, `normalize_bandit(issues: list[BanditIssue], src: Path) -> list[FindingDraft]`. Beyond the contract: `LOW_CONFIDENCE_PATH = re.compile(r"(^|/)(tests?|__tests__|fixtures)/|\.spec\.|_test\.py$|\.example$|settings/dev\.py$")`, `strip_bandit_prefixes(code: str) -> list[str]` (drops Bandit's leading `N ` line numbers), `humanise(test_name: str) -> str`, `lower_confidence(level: str) -> str`, `relative_file(filename: str, src: Path) -> str`.

- [ ] **Step 1: Write the failing tests**

`backend/tests/unit/test_normalize.py`:

```python
from pathlib import Path

import pytest

from app.findings.normalize import (
    BANDIT_CONFIDENCE,
    BANDIT_SEVERITY,
    humanise,
    lower_confidence,
    normalize_bandit,
    read_context,
    relative_file,
    strip_bandit_prefixes,
)
from app.scanners.parsers import BanditIssue


def _issue(**kw) -> BanditIssue:
    base = dict(
        test_id="B608", test_name="hardcoded_sql_expressions", severity="MEDIUM",
        confidence="LOW", text="Possible SQL injection vector through string-based query construction.",
        filename="", line_number=3, line_range=[3], code="3 cur.execute(f\"SELECT {x}\")\n",
        cwe_id=89, more_info="https://bandit.readthedocs.io/en/1.9.4/plugins/b608.html",
    )
    base.update(kw)
    return BanditIssue(**base)


def _write(src: Path, rel: str, lines: list[str]) -> Path:
    p = src / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return p


def test_severity_and_confidence_maps():
    assert BANDIT_SEVERITY == {"HIGH": "high", "MEDIUM": "medium", "LOW": "low", "UNDEFINED": "info"}
    assert BANDIT_CONFIDENCE == {"HIGH": "high", "MEDIUM": "medium", "LOW": "low", "UNDEFINED": "low"}


def test_read_context_window_and_truncation(tmp_path):
    lines = [f"line {i}" for i in range(1, 41)]
    lines[19] = "x" * 1000  # line 20 is huge
    _write(tmp_path, "a.py", lines)
    ctx = read_context(tmp_path, "a.py", 20, 20, radius=2)
    assert len(ctx) == 5
    assert ctx[0] == "line 18" and ctx[-1] == "line 22"
    assert len(ctx[2]) == 400 and ctx[2].endswith("…")
    assert read_context(tmp_path, "a.py", 1, 1, radius=3) == ["line 1", "line 2", "line 3", "line 4"]
    assert read_context(tmp_path, "a.py", 40, 40, radius=3)[-1] == "line 40"


def test_read_context_missing_or_binary_file(tmp_path):
    assert read_context(tmp_path, "nope.py", 1, 1) == []
    (tmp_path / "bin.py").write_bytes(b"\xff\xfe\x00abc\n\x80\n")
    ctx = read_context(tmp_path, "bin.py", 1, 2)
    assert len(ctx) == 2 and all(isinstance(line, str) for line in ctx)


def test_strip_bandit_prefixes():
    code = "12 import pickle\n13 data = pickle.loads(blob)\n14     return data\n"
    assert strip_bandit_prefixes(code) == ["import pickle", "data = pickle.loads(blob)", "    return data"]
    assert strip_bandit_prefixes("") == []
    assert strip_bandit_prefixes("no prefix here\n") == ["no prefix here"]


@pytest.mark.parametrize(
    "name,expected",
    [
        ("hardcoded_sql_expressions", "Hardcoded SQL expressions"),
        ("subprocess_popen_with_shell_equals_true", "Subprocess popen with shell equals true"),
        ("request_without_timeout", "Request without timeout"),
        ("request_with_no_cert_validation", "Request with no cert validation"),
        ("flask_debug_true", "Flask debug true"),
        ("hashlib", "Hashlib"),
        ("yaml_load", "YAML load"),
        ("hardcoded_bind_all_interfaces", "Hardcoded bind all interfaces"),
    ],
)
def test_humanise(name, expected):
    assert humanise(name) == expected


def test_lower_confidence_steps():
    assert lower_confidence("high") == "medium"
    assert lower_confidence("medium") == "low"
    assert lower_confidence("low") == "low"


def test_relative_file_inside_and_outside_src(tmp_path):
    src = tmp_path / "src"
    (src / "pkg").mkdir(parents=True)
    assert relative_file(str(src / "pkg" / "a.py"), src) == "pkg/a.py"
    assert relative_file("/elsewhere/b.py", src) == "/elsewhere/b.py"
    assert relative_file("pkg\\c.py", src) == "pkg/c.py"


def test_normalize_full_draft(tmp_path):
    src = tmp_path / "src"
    _write(src, "db.py", ["import sqlite3", "", 'cur.execute(f"SELECT {x}")', "pass"])
    issue = _issue(filename=str(src / "db.py"))
    [d] = normalize_bandit([issue], src)
    assert d.category == "injection"
    assert d.title == "Hardcoded SQL expressions"
    assert d.severity == "medium" and d.severity_static == "medium"
    assert d.confidence == "low"
    assert d.cwe == "CWE-89"
    assert d.owasp == "A03:2021"
    assert d.file == "db.py"
    assert d.line_start == 3 and d.line_end == 3
    assert d.snippet == 'cur.execute(f"SELECT {x}")'
    assert d.context == ["import sqlite3", "", 'cur.execute(f"SELECT {x}")', "pass"]
    assert d.evidence == {
        "tool": "bandit", "test_id": "B608",
        "more_info": "https://bandit.readthedocs.io/en/1.9.4/plugins/b608.html",
    }
    assert d.remediation.startswith("Possible SQL injection") and "See: https://" in d.remediation
    assert d.source_tool == "bandit" and d.rule_id == "B608"


def test_normalize_line_range_cwe_none_and_blacklist_title(tmp_path):
    src = tmp_path / "src"
    _write(src, "u.py", [f"l{i}" for i in range(1, 30)])
    issue = _issue(
        test_id="B301", test_name="blacklist", filename=str(src / "u.py"), cwe_id=None,
        line_number=13, line_range=[12, 14],
        text="Pickle and modules that wrap it can be unsafe when used to deserialize untrusted data, possible security issue.",
        code="12 a\n13 b = pickle.loads(x)\n14 c\n",
    )
    [d] = normalize_bandit([issue], src)
    assert d.category == "payload_svg"
    assert d.cwe is None
    assert d.line_start == 12 and d.line_end == 14
    assert d.title == "Pickle and modules that wrap it can be unsafe when used to deserialize untrusted data"
    assert d.snippet == "a\nb = pickle.loads(x)\nc"


def test_normalize_jwt_and_b311_context_rules(tmp_path):
    src = tmp_path / "src"
    _write(src, "config.py", ['JWT_SECRET = "secret123"', "x = 1"])
    _write(src, "auth.py", ["token = str(random.random())", "dice = random.randint(1, 6)"])
    jwt = _issue(test_id="B105", test_name="hardcoded_password_string", severity="LOW",
                 confidence="MEDIUM", filename=str(src / "config.py"), cwe_id=259,
                 line_number=1, line_range=[1], code='1 JWT_SECRET = "secret123"\n')
    tok = _issue(test_id="B311", test_name="blacklist", severity="LOW", confidence="HIGH",
                 filename=str(src / "auth.py"), cwe_id=330, line_number=1, line_range=[1],
                 code="1 token = str(random.random())\n")
    dice = _issue(test_id="B311", test_name="blacklist", severity="LOW", confidence="HIGH",
                  filename=str(src / "auth.py"), cwe_id=330, line_number=2, line_range=[2],
                  code="2 dice = random.randint(1, 6)\n")
    out = normalize_bandit([jwt, tok, dice], src)
    assert [d.category for d in out] == ["jwt", "session", "session"]
    assert out[1].severity == "low"
    assert out[2].severity == "info"
    assert out[2].severity_static == "info"


def test_normalize_path_based_confidence_drop(tmp_path):
    src = tmp_path / "src"
    for rel in ("tests/test_db.py", "fixtures/x.py", "app/settings/dev.py", "a_test.py", "src/db.py"):
        _write(src, rel, ['cur.execute(f"SELECT {x}")'])
    issues = [
        _issue(filename=str(src / rel), confidence="HIGH", line_number=1, line_range=[1])
        for rel in ("tests/test_db.py", "fixtures/x.py", "app/settings/dev.py", "a_test.py", "src/db.py")
    ]
    out = normalize_bandit(issues, src)
    assert [d.confidence for d in out] == ["medium", "medium", "medium", "medium", "high"]


def test_normalize_relativises_unicode_src_path(tmp_path):
    src = tmp_path / "Ümer Waheed" / "ws" / "src"
    _write(src, "pkg/db.py", ['cur.execute(f"SELECT {x}")'])
    [d] = normalize_bandit([_issue(filename=str(src / "pkg" / "db.py"), line_number=1, line_range=[1])], src)
    assert d.file == "pkg/db.py"
    assert d.context == ['cur.execute(f"SELECT {x}")']


def test_normalize_caps_snippet_lines_and_width(tmp_path):
    src = tmp_path / "src"
    _write(src, "big.py", ["x = 1"] * 40)
    code = "".join(f"{i} {'y' * 900}\n" for i in range(1, 31))
    [d] = normalize_bandit([_issue(filename=str(src / "big.py"), code=code, line_number=1, line_range=[1, 30])], src)
    lines = d.snippet.split("\n")
    assert len(lines) == 20
    assert all(len(line) <= 400 for line in lines)
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `uv run pytest tests/unit/test_normalize.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'app.findings.normalize'`

- [ ] **Step 3: Write the implementation**

`backend/app/findings/normalize.py`:

```python
"""Bandit issues -> FindingDraft: categories, severities, snippets, context and confidence."""

import re
from pathlib import Path

from app.findings.categories import (
    CATEGORY_META,
    b311_context_matches,
    category_for_bandit,
)
from app.findings.schema import FindingDraft
from app.scanners.parsers import BanditIssue

BANDIT_SEVERITY = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low", "UNDEFINED": "info"}
BANDIT_CONFIDENCE = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low", "UNDEFINED": "low"}
LOW_CONFIDENCE_PATH = re.compile(
    r"(^|/)(tests?|__tests__|fixtures)/|\.spec\.|_test\.py$|\.example$|settings/dev\.py$"
)
_LINE_PREFIX = re.compile(r"^(\d+) ?(.*)$")
_ACRONYMS = frozenset(
    {"sql", "ssl", "tls", "xml", "jwt", "http", "https", "url", "yaml", "xss", "csrf",
     "ssrf", "ftp", "md5", "sha1", "api", "json", "html", "ip", "os", "xxe", "sqli"}
)
_CONFIDENCE_DOWN = {"high": "medium", "medium": "low", "low": "low"}
_SNIPPET_MAX_LINES = 20
_MAX_LINE_CHARS = 400


def _truncate(line: str, max_chars: int) -> str:
    line = line.rstrip("\r\n")
    return line if len(line) <= max_chars else line[: max_chars - 1] + "…"


def read_context(
    src: Path,
    rel_path: str,
    line_start: int,
    line_end: int,
    radius: int = 10,
    max_line_chars: int = 400,
) -> list[str]:
    try:
        text = (src / rel_path).read_text(encoding="utf-8", errors="replace")
    except (OSError, ValueError):
        return []
    lines = text.splitlines()
    lo = max(0, line_start - 1 - radius)
    hi = min(len(lines), line_end + radius)
    return [_truncate(line, max_line_chars) for line in lines[lo:hi]]


def strip_bandit_prefixes(code: str) -> list[str]:
    out: list[str] = []
    for raw in code.splitlines():
        m = _LINE_PREFIX.match(raw)
        out.append(m.group(2) if m else raw)
    return out


def _line_at(code: str, line_number: int) -> str | None:
    for raw in code.splitlines():
        m = _LINE_PREFIX.match(raw)
        if m and int(m.group(1)) == line_number:
            return m.group(2)
    return None


def humanise(test_name: str) -> str:
    words = [w for w in test_name.split("_") if w]
    if not words:
        return test_name
    out = [w.upper() if w.lower() in _ACRONYMS else w for w in words]
    if out[0].lower() not in _ACRONYMS:
        out[0] = out[0][:1].upper() + out[0][1:]
    return " ".join(out)


def _first_clause(text: str, limit: int = 120) -> str:
    clause = re.split(r"[.,;](?:\s|$)", text.strip(), maxsplit=1)[0].strip()
    return clause[:limit] if clause else text[:limit]


def lower_confidence(level: str) -> str:
    return _CONFIDENCE_DOWN.get(level, "low")


def relative_file(filename: str, src: Path) -> str:
    raw = filename.replace("\\", "/")
    try:
        return Path(filename).resolve().relative_to(src.resolve()).as_posix()
    except (ValueError, OSError):
        pass
    if not Path(filename).is_absolute() and not raw.startswith("/"):
        return raw[2:] if raw.startswith("./") else raw
    return raw


def normalize_bandit(issues: list[BanditIssue], src: Path) -> list[FindingDraft]:
    drafts: list[FindingDraft] = []
    for issue in issues:
        rel = relative_file(issue.filename, src)
        stripped = strip_bandit_prefixes(issue.code)
        snippet = "\n".join(
            _truncate(line, _MAX_LINE_CHARS) for line in stripped[:_SNIPPET_MAX_LINES]
        )
        code_line = _line_at(issue.code, issue.line_number) or snippet
        category = category_for_bandit(issue.test_id, issue.cwe_id, code_line)
        severity = BANDIT_SEVERITY.get(issue.severity, "info")
        if issue.test_id == "B311" and not b311_context_matches(code_line):
            severity = "info"
        confidence = BANDIT_CONFIDENCE.get(issue.confidence, "low")
        if LOW_CONFIDENCE_PATH.search(rel):
            confidence = lower_confidence(confidence)
        line_start = min(issue.line_range) if issue.line_range else issue.line_number
        line_end = max(issue.line_range) if issue.line_range else issue.line_number
        title = _first_clause(issue.text) if issue.test_name == "blacklist" else humanise(
            issue.test_name
        )
        remediation = issue.text
        if issue.more_info:
            remediation = f"{issue.text}\n\nSee: {issue.more_info}"
        drafts.append(
            FindingDraft(
                category=str(category),
                title=title,
                severity=severity,
                confidence=confidence,
                cwe=f"CWE-{issue.cwe_id}" if issue.cwe_id else None,
                owasp=CATEGORY_META[category]["owasp"] or None,
                file=rel,
                line_start=line_start,
                line_end=line_end,
                snippet=snippet,
                context=read_context(src, rel, line_start, line_end),
                evidence={"tool": "bandit", "test_id": issue.test_id, "more_info": issue.more_info},
                remediation=remediation,
                source_tool="bandit",
                rule_id=issue.test_id,
                severity_static=severity,
            )
        )
    return drafts
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `uv run pytest tests/unit/test_normalize.py -v`
Expected: `20 passed` (12 plain tests + 8 humanise cases)

Run: `uv run ruff check .`
Expected: `All checks passed!`

- [ ] **Step 5: Commit**

```bash
git add backend/app/findings/normalize.py backend/tests/unit/test_normalize.py
git commit -m "feat: normalise Bandit issues into FindingDrafts with context, humanised titles and path-based confidence

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---
### Task P-06: Fingerprints, dedupe and scoring (`app/findings/dedupe.py`, `app/findings/scoring.py`)

**Files:**
- Create: `backend/app/findings/dedupe.py`
- Create: `backend/app/findings/scoring.py`
- Test: `backend/tests/unit/test_dedupe_scoring.py`

**Interfaces:**
- Consumes: `FindingDraft` (P-04), `Finding` ORM model (part B; same attribute names).
- Produces (contract): `fingerprint(d: FindingDraft) -> str` (40-hex sha1), `dedupe(drafts: list[FindingDraft]) -> list[FindingDraft]`, `SEVERITY_WEIGHTS`, `CONFIDENCE_FACTORS`, `grade_for(risk: float) -> str`, `compute_summary(findings, coverage: dict[str, str], extra: dict | None = None) -> dict` with keys `risk, grade, by_severity (all five keys, zero-filled), by_category (only categories present), total, top (≤ 5), coverage, scanner_errors, ai`. Beyond the contract: the summary also carries `"scanner": extra.get("scanner", {})` (per-tool `ProcResult` facts for `GET /api/scans/{id}/diagnostics`) and `weight_of(severity: str, confidence: str) -> float`.

- [ ] **Step 1: Write the failing tests**

`backend/tests/unit/test_dedupe_scoring.py`:

```python
import re

from app.findings.dedupe import dedupe, fingerprint
from app.findings.schema import FindingDraft
from app.findings.scoring import (
    CONFIDENCE_FACTORS,
    SEVERITY_WEIGHTS,
    compute_summary,
    grade_for,
    weight_of,
)


def _d(**kw) -> FindingDraft:
    base = dict(
        category="injection", title="SQL", severity="high", confidence="high", cwe="CWE-89",
        owasp="A03:2021", file="db.py", line_start=3, line_end=3, snippet="cur.execute(q)",
        context=[], evidence={}, remediation="", source_tool="bandit", rule_id="B608",
    )
    base.update(kw)
    return FindingDraft(**base)


def test_fingerprint_is_sha1_and_ignores_whitespace_differences():
    a = fingerprint(_d(snippet="cur.execute(  q )"))
    b = fingerprint(_d(snippet="cur.execute( q )\n"))
    assert re.fullmatch(r"[0-9a-f]{40}", a)
    assert a == b


def test_fingerprint_changes_with_category_file_line_cwe():
    base = fingerprint(_d())
    assert fingerprint(_d(category="exposure")) != base
    assert fingerprint(_d(file="other.py")) != base
    assert fingerprint(_d(line_start=4)) != base
    assert fingerprint(_d(cwe=None)) != base
    assert fingerprint(_d(title="different title")) == base  # title is not part of the key


def test_fingerprint_uses_only_first_200_normalised_chars():
    long_a = _d(snippet="x" * 300)
    long_b = _d(snippet="x" * 200 + "y" * 100)
    assert fingerprint(long_a) == fingerprint(long_b)


def test_dedupe_keeps_first_occurrence_and_order():
    first = _d(title="first")
    dup = _d(title="dup")
    other = _d(file="b.py", title="other")
    out = dedupe([first, dup, other])
    assert [d.title for d in out] == ["first", "other"]
    assert dedupe([]) == []


def test_weights_factors_and_grades():
    assert SEVERITY_WEIGHTS == {"critical": 10.0, "high": 5.0, "medium": 2.0, "low": 0.5, "info": 0.0}
    assert CONFIDENCE_FACTORS == {"high": 1.0, "medium": 0.7, "low": 0.4}
    assert weight_of("high", "medium") == 3.5
    assert weight_of("weird", "weird") == 0.0
    assert [grade_for(r) for r in (0, 4.9, 5, 14.9, 15, 34.9, 35, 69.9, 70, 100)] == list("AABBCCDDFF")


def test_compute_summary_shape_and_math():
    drafts = [
        _d(severity="critical", confidence="high", title="c1"),
        _d(severity="high", confidence="medium", title="h1", category="exposure", file="a.py"),
        _d(severity="medium", confidence="low", title="m1", category="exposure", file="b.py"),
        _d(severity="low", confidence="high", title="l1", category="protocols", file="c.py"),
        _d(severity="info", confidence="high", title="i1", category="session", file="d.py"),
        _d(severity="high", confidence="high", title="h2", category="injection", file="e.py"),
    ]
    coverage = {"injection": "ran", "mfa": "skipped", "email_auth": "n/a"}
    s = compute_summary(drafts, coverage, {"scanner_errors": ["x.py: boom"], "scanner": {"bandit": {"returncode": 0}}})
    assert s["total"] == 6
    assert s["risk"] == 10 + 3.5 + 0.8 + 0.5 + 0 + 5
    assert s["grade"] == "C"
    assert s["by_severity"] == {"critical": 1, "high": 2, "medium": 1, "low": 1, "info": 1}
    assert s["by_category"] == {"injection": 2, "exposure": 2, "protocols": 1, "session": 1}
    assert [t["title"] for t in s["top"]] == ["c1", "h2", "h1", "m1", "l1"]
    assert set(s["top"][0]) == {"title", "severity", "category", "file", "line_start"}
    assert s["coverage"] == coverage
    assert s["scanner_errors"] == ["x.py: boom"]
    assert s["scanner"] == {"bandit": {"returncode": 0}}
    assert s["ai"] == {}


def test_compute_summary_empty_and_capped():
    empty = compute_summary([], {"injection": "ran"})
    assert empty["total"] == 0 and empty["risk"] == 0.0 and empty["grade"] == "A"
    assert empty["top"] == [] and empty["by_category"] == {}
    assert empty["by_severity"] == {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    assert empty["scanner_errors"] == [] and empty["scanner"] == {}
    many = [_d(severity="critical", file=f"f{i}.py") for i in range(30)]
    capped = compute_summary(many, {})
    assert capped["risk"] == 100.0 and capped["grade"] == "F" and len(capped["top"]) == 5
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `uv run pytest tests/unit/test_dedupe_scoring.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'app.findings.dedupe'`

- [ ] **Step 3: Write the implementation**

`backend/app/findings/dedupe.py`:

```python
"""Stable fingerprints and in-scan duplicate removal."""

import hashlib

from app.findings.schema import FindingDraft


def fingerprint(d: FindingDraft) -> str:
    normalised = " ".join(d.snippet.split())[:200]
    key = f"{d.category}|{d.file}|{d.line_start}|{d.cwe}|{normalised}"
    return hashlib.sha1(key.encode("utf-8")).hexdigest()


def dedupe(drafts: list[FindingDraft]) -> list[FindingDraft]:
    seen: set[str] = set()
    out: list[FindingDraft] = []
    for d in drafts:
        fp = fingerprint(d)
        if fp in seen:
            continue
        seen.add(fp)
        out.append(d)
    return out
```

`backend/app/findings/scoring.py`:

```python
"""Risk score, letter grade and the summary_json document."""

from collections.abc import Sequence

SEVERITY_WEIGHTS = {"critical": 10.0, "high": 5.0, "medium": 2.0, "low": 0.5, "info": 0.0}
CONFIDENCE_FACTORS = {"high": 1.0, "medium": 0.7, "low": 0.4}
SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def weight_of(severity: str, confidence: str) -> float:
    return SEVERITY_WEIGHTS.get(severity, 0.0) * CONFIDENCE_FACTORS.get(confidence, 0.0)


def grade_for(risk: float) -> str:
    if risk < 5:
        return "A"
    if risk < 15:
        return "B"
    if risk < 35:
        return "C"
    if risk < 70:
        return "D"
    return "F"


def compute_summary(findings: Sequence, coverage: dict[str, str], extra: dict | None = None) -> dict:
    """Works for FindingDraft and for the Finding ORM rows (same attribute names)."""
    extra = extra or {}
    by_severity = {sev: 0 for sev in SEVERITY_ORDER}
    by_category: dict[str, int] = {}
    total_weight = 0.0
    for f in findings:
        by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
        by_category[f.category] = by_category.get(f.category, 0) + 1
        total_weight += weight_of(f.severity, f.confidence)
    risk = round(min(100.0, total_weight), 2)
    ranked = sorted(
        findings,
        key=lambda f: (-weight_of(f.severity, f.confidence), SEVERITY_ORDER.index(f.severity)
                       if f.severity in SEVERITY_ORDER else 99, f.file or "", f.line_start or 0),
    )
    top = [
        {"title": f.title, "severity": f.severity, "category": f.category, "file": f.file,
         "line_start": f.line_start}
        for f in ranked[:5]
    ]
    return {
        "risk": risk,
        "grade": grade_for(risk),
        "by_severity": by_severity,
        "by_category": by_category,
        "total": len(findings),
        "top": top,
        "coverage": dict(coverage),
        "scanner_errors": list(extra.get("scanner_errors", [])),
        "scanner": dict(extra.get("scanner", {})),
        "ai": dict(extra.get("ai", {})),
    }
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `uv run pytest tests/unit/test_dedupe_scoring.py -v`
Expected: `7 passed`

Run: `uv run ruff check .`
Expected: `All checks passed!`

- [ ] **Step 5: Commit**

```bash
git add backend/app/findings/dedupe.py backend/app/findings/scoring.py backend/tests/unit/test_dedupe_scoring.py
git commit -m "feat: finding fingerprints, dedupe and risk/grade summary

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---
### Task P-07: Fixture projects `flask-vibe` and `clean-control` plus `zip_project()` helper

**Files:**
- Create: `backend/tests/fixtures/projects/README.md`
- Create: `backend/tests/fixtures/projects/flask-vibe/{app.py,auth.py,config.py,storage.py,requirements.txt,.env}`
- Create: `backend/tests/fixtures/projects/clean-control/{app.py,auth.py,requirements.txt}`
- Modify: `backend/tests/helpers.py` (add `zip_project`)
- Test: `backend/tests/unit/test_fixture_projects.py`

**Interfaces:**
- Consumes: `make_zip(tmp_path, files, *, name)` and `FIXTURE_PROJECTS` (part B).
- Produces: `zip_project(tmp_path: Path, project_dir: Path, *, name: str | None = None) -> Path` in `backend/tests/helpers.py` (zips every regular file under `project_dir`, `/`-separated relative names, default name `<project_dir.name>.zip`). Fixture projects are **data**: never imported, never executed; pytest does not collect them (`norecursedirs = ["fixtures"]`), ruff excludes them (`extend-exclude = ["tests/fixtures", …]`).

- [ ] **Step 1: Write the fixtures README and the vulnerable Flask app**

`backend/tests/fixtures/projects/README.md`:

```markdown
# Fixture projects

Every directory here is an **intentionally vulnerable** or deliberately clean sample project used by the
test-suite and by `scripts/smoke_test.py`. They are data for the scanners: never run them, never install
their requirements, never import them. `flask-vibe` must produce findings in at least the categories
injection, exposure, protocols and payload_svg; `clean-control` must produce zero CRITICAL/HIGH findings.
```

`backend/tests/fixtures/projects/flask-vibe/app.py`:

```python
"""Vibe-coded Flask shop. Intentionally insecure fixture: do not run."""

import hashlib
import sqlite3
import subprocess

import requests
from flask import Flask, jsonify, request, session

from auth import issue_session_token
from config import ADMIN_PASSWORD, JWT_SECRET
from storage import load_cart, load_settings

app = Flask(__name__)
app.secret_key = JWT_SECRET


def get_db():
    return sqlite3.connect("shop.db")


@app.route("/users/<name>")
def user_by_name(name):
    cur = get_db().cursor()
    cur.execute(f"SELECT * FROM users WHERE name = '{name}'")
    return jsonify(cur.fetchall())


@app.route("/users/<int:user_id>", methods=["DELETE"])
def delete_user(user_id):
    cur = get_db().cursor()
    cur.execute("DELETE FROM users WHERE id = {}".format(user_id))
    return "", 204


@app.route("/ping")
def ping():
    host = request.args.get("host", "127.0.0.1")
    out = subprocess.check_output("ping -c 1 " + host, shell=True)
    return out


@app.route("/login", methods=["POST"])
def login():
    password = request.form["password"]
    digest = hashlib.md5(password.encode()).hexdigest()
    if digest == hashlib.md5(ADMIN_PASSWORD.encode()).hexdigest():
        session["token"] = issue_session_token()
        session["is_admin"] = True
    return jsonify(ok=True)


@app.route("/admin/export")
def admin_export():
    assert session.get("is_admin")
    return jsonify(load_settings(request.args.get("cfg", "")))


@app.route("/cart", methods=["POST"])
def cart():
    return jsonify(load_cart(request.data))


@app.route("/rates")
def rates():
    upstream = requests.get("https://rates.example.com/latest", verify=False)
    return upstream.text


@app.route("/weather")
def weather():
    return requests.get("http://weather.example.com/today").text


if __name__ == "__main__":
    app.run(debug=True, host="0.0.0.0", port=5000)
```

`backend/tests/fixtures/projects/flask-vibe/auth.py`:

```python
"""Session helpers. Intentionally insecure fixture: do not run."""

import hashlib
import random


def issue_session_token():
    token = str(random.random())
    return token


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def reset_code():
    code = random.randint(100000, 999999)
    return code
```

`backend/tests/fixtures/projects/flask-vibe/config.py`:

```python
"""Settings. Intentionally insecure fixture: do not run."""

JWT_SECRET = "secret123"
ADMIN_PASSWORD = "admin123"
DEBUG = True
DATABASE_URL = "postgres://postgres:postgres@0.0.0.0:5432/shop"
```

`backend/tests/fixtures/projects/flask-vibe/storage.py`:

```python
"""Serialisation helpers. Intentionally insecure fixture: do not run."""

import pickle

import yaml


def load_cart(blob):
    return pickle.loads(blob)


def load_settings(text):
    return yaml.load(text)
```

`backend/tests/fixtures/projects/flask-vibe/requirements.txt`:

```
flask==2.0.1
requests==2.25.1
pyyaml==5.3
pyjwt==1.7.1
```

`backend/tests/fixtures/projects/flask-vibe/.env`:

```
JWT_SECRET=secret123
FLASK_DEBUG=1
DATABASE_URL=postgres://postgres:postgres@0.0.0.0:5432/shop
```

- [ ] **Step 2: Write the clean control app**

`backend/tests/fixtures/projects/clean-control/app.py`:

```python
"""Small Flask shop written carefully. Control fixture: must yield zero CRITICAL/HIGH. Do not run."""

import os
import sqlite3

import requests
from flask import Flask, abort, jsonify, request, session

from auth import issue_session_token, verify_password

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "")
app.config["SESSION_COOKIE_SECURE"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"


def get_db():
    return sqlite3.connect(os.environ.get("DATABASE_PATH", "shop.db"))


@app.route("/users/<name>")
def user_by_name(name):
    cur = get_db().cursor()
    cur.execute("SELECT id, name FROM users WHERE name = ?", (name,))
    return jsonify(cur.fetchall())


@app.route("/users/<int:user_id>", methods=["DELETE"])
def delete_user(user_id):
    if not session.get("is_admin"):
        abort(403)
    cur = get_db().cursor()
    cur.execute("DELETE FROM users WHERE id = ?", (user_id,))
    return "", 204


@app.route("/login", methods=["POST"])
def login():
    cur = get_db().cursor()
    cur.execute("SELECT password_hash, is_admin FROM users WHERE name = ?", (request.form["name"],))
    row = cur.fetchone()
    if row is None or not verify_password(request.form["password"], row[0]):
        abort(401)
    session["token"] = issue_session_token()
    session["is_admin"] = bool(row[1])
    return jsonify(ok=True)


@app.route("/rates")
def rates():
    upstream = requests.get("https://rates.example.com/latest", timeout=5)
    return upstream.text


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
```

`backend/tests/fixtures/projects/clean-control/auth.py`:

```python
"""Password and token helpers using the standard library correctly. Do not run."""

import hashlib
import hmac
import secrets

ITERATIONS = 600_000


def hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)
    return salt.hex() + "$" + digest.hex()


def verify_password(password: str, stored: str) -> bool:
    salt_hex, digest_hex = stored.split("$", 1)
    candidate = hashlib.pbkdf2_hmac("sha256", password.encode(), bytes.fromhex(salt_hex), ITERATIONS)
    return hmac.compare_digest(candidate.hex(), digest_hex)


def issue_session_token() -> str:
    return secrets.token_urlsafe(32)
```

`backend/tests/fixtures/projects/clean-control/requirements.txt`:

```
flask==3.1.0
requests==2.32.3
```

- [ ] **Step 3: Write the failing tests (fixture contents and the zip helper)**

`backend/tests/unit/test_fixture_projects.py`:

```python
import re
import zipfile

from tests.conftest import FIXTURE_PROJECTS
from tests.helpers import zip_project

FLASK_VIBE = FIXTURE_PROJECTS / "flask-vibe"
CLEAN = FIXTURE_PROJECTS / "clean-control"

# Bandit test id -> regex that must appear somewhere in the vulnerable fixture
EXPECTED_PATTERNS = {
    "B608": r'execute\(f"SELECT',
    "B602": r"shell=True",
    "B301": r"pickle\.loads\(",
    "B506": r"yaml\.load\(\w+\)",
    "B105": r'JWT_SECRET = "secret123"',
    "B311": r"token = str\(random\.random\(\)\)",
    "B501": r"verify=False",
    "B324": r"hashlib\.md5\(",
    "B201": r"debug=True",
    "B104": r'host="0\.0\.0\.0"',
    "B113": r'requests\.get\("http://weather\.example\.com/today"\)',
    "B101": r"assert session\.get",
}


def _concat(project) -> str:
    return "\n".join(p.read_text(encoding="utf-8") for p in project.rglob("*") if p.is_file())


def test_flask_vibe_contains_every_expected_pattern():
    text = _concat(FLASK_VIBE)
    missing = [tid for tid, rx in EXPECTED_PATTERNS.items() if not re.search(rx, text)]
    assert missing == []
    assert (FLASK_VIBE / ".env").is_file()


def test_clean_control_has_no_obvious_sins():
    text = _concat(CLEAN)
    for rx in (r"shell=True", r"debug=True", r"0\.0\.0\.0", r"pickle", r"md5", r"random\.random",
               r'execute\(f"', r"\.format\(", r"verify=False", r"\bassert\b"):
        assert not re.search(rx, text), rx
    assert "timeout=" in text
    assert "?" in text  # parametrised queries


def test_fixtures_readme_warns():
    readme = (FIXTURE_PROJECTS / "README.md").read_text(encoding="utf-8")
    assert "intentionally vulnerable" in readme


def test_zip_project_contains_all_files_with_posix_names(tmp_path):
    path = zip_project(tmp_path, FLASK_VIBE)
    assert path.name == "flask-vibe.zip"
    with zipfile.ZipFile(path) as zf:
        names = sorted(zf.namelist())
    assert names == sorted(
        p.relative_to(FLASK_VIBE).as_posix() for p in FLASK_VIBE.rglob("*") if p.is_file()
    )
    assert all("\\" not in n and not n.startswith("/") for n in names)
    assert "app.py" in names and ".env" in names
    named = zip_project(tmp_path, CLEAN, name="control.zip")
    assert named.name == "control.zip"
```

- [ ] **Step 4: Run the tests to verify they fail**

Run: `uv run pytest tests/unit/test_fixture_projects.py -v`
Expected: FAIL with `ImportError: cannot import name 'zip_project' from 'tests.helpers'`

- [ ] **Step 5: Add `zip_project` to the helpers**

Append to `backend/tests/helpers.py` (keep `make_zip` and `make_tar` from part B untouched):

```python
def zip_project(tmp_path: Path, project_dir: Path, *, name: str | None = None) -> Path:
    """Zip every regular file under project_dir with '/'-separated relative names."""
    files = {
        p.relative_to(project_dir).as_posix(): p.read_bytes()
        for p in sorted(project_dir.rglob("*"))
        if p.is_file()
    }
    return make_zip(tmp_path, files, name=name or f"{project_dir.name}.zip")
```

- [ ] **Step 6: Run the tests to verify they pass**

Run: `uv run pytest tests/unit/test_fixture_projects.py -v`
Expected: `4 passed`

Run: `uv run ruff check .`
Expected: `All checks passed!` (fixtures are excluded from ruff)

Run: `cd /Users/muhammad.waheed/Desktop/ali && git check-ignore -v backend/tests/fixtures/projects/flask-vibe/.env; echo "exit=$?"`
Expected: `exit=1` (the `.env` is **not** ignored thanks to the `!backend/tests/fixtures/**` negation in `.gitignore`; if it prints a rule and `exit=0`, add `!backend/tests/fixtures/**` to the root `.gitignore` before committing)

- [ ] **Step 7: Commit**

```bash
git add backend/tests/fixtures/projects/README.md backend/tests/fixtures/projects/flask-vibe backend/tests/fixtures/projects/clean-control backend/tests/helpers.py backend/tests/unit/test_fixture_projects.py
git commit -m "test: flask-vibe and clean-control fixture projects with zip_project helper

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---
### Task P-08: Bandit runner and `rules/bandit.yaml` (`app/scanners/bandit_runner.py`)

**Files:**
- Create: `backend/rules/bandit.yaml`
- Create: `backend/app/scanners/bandit_runner.py`
- Test: `backend/tests/unit/test_bandit_runner.py`

**Interfaces:**
- Consumes: `Workspace`, `create_workspace(ws_dir)` (intake part, contract), `Settings` (`rules_dir`, `scanner_timeout_s`), `CancelToken` (P-01), `ProcResult`, `run_hardened`, `scanner_env`, `venv_python`, `default_memory_cap` (P-02), `BANDIT_TEST_TO_CATEGORY`, `Category` (P-03), `parse_bandit_json` (P-04), `zip_project`/`FIXTURE_PROJECTS` (P-07, part B).
- Produces (contract): `BANDIT_CATEGORY_TESTS: dict[str, list[str]]` (category id → sorted Bandit ids; `B105 B106 B107` appear under both `jwt` and `exposure`), `run_bandit(ws: Workspace, settings: Settings, cancel: CancelToken, test_ids: list[str] | None = None) -> tuple[ProcResult, Path]`. Beyond the contract: `bandit_argv(ws, settings, test_ids) -> list[str]` (pure; the exact argv), `SKIPPED = ProcResult(returncode=0, stdout=b"", stderr=b"", duration_s=0.0)` returned (with the would-be output path, not created) when `test_ids == []`.

- [ ] **Step 1: Write the Bandit config**

`backend/rules/bandit.yaml`:

```yaml
# VibeScan Bandit configuration, passed with `-c` on every run.
# Every Bandit test runs; nothing is skipped and no directory is excluded here (the runner passes
# `-x .git,node_modules` and `--ignore-nosec` on the command line). Uploaded `.bandit` / `bandit.yaml`
# files are quarantined before the scan, so this is the only config Bandit ever sees.
skips: []
exclude_dirs: []
```

- [ ] **Step 2: Write the failing tests**

`backend/tests/unit/test_bandit_runner.py`:

```python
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
    assert set(BANDIT_CATEGORY_TESTS) >= {"injection", "payload_svg", "jwt", "session", "dos", "exposure", "protocols"}


def test_bandit_argv_exact(settings, tmp_path):
    settings.ensure_dirs()
    ws = create_workspace(settings.ws_dir)
    argv = bandit_argv(ws, settings, None)
    assert argv == [
        sys.executable, "-I", "-m", "bandit", "-r", str(ws.src), "-f", "json",
        "-o", str(ws.scratch / "bandit.json"), "--exit-zero", "-q", "--ignore-nosec",
        "-c", str(settings.rules_dir / "bandit.yaml"), "-x", ".git,node_modules",
    ]
    assert bandit_argv(ws, settings, ["B608", "B602"])[-2:] == ["-t", "B608,B602"]
    assert (settings.rules_dir / "bandit.yaml").is_file()


def test_run_bandit_uses_run_hardened_with_hardened_options(settings, monkeypatch):
    settings.ensure_dirs()
    ws = create_workspace(settings.ws_dir)
    seen = {}

    def fake_run_hardened(argv, *, cwd, timeout_s, env, memory_cap_bytes, cancel=None, poll_s=0.25):
        seen.update(argv=argv, cwd=cwd, timeout_s=timeout_s, env=env, cap=memory_cap_bytes, cancel=cancel)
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
def test_run_bandit_against_flask_vibe_finds_at_least_eight(settings):
    ws = _ws_with(settings, FIXTURE_PROJECTS / "flask-vibe")
    result, out = run_bandit(ws, settings, CancelToken())
    assert result.returncode == 0, result.stderr.decode(errors="replace")
    assert not (result.timed_out or result.killed_for_memory or result.cancelled)
    issues, errors = parse_bandit_json(out.read_bytes())
    assert errors == []
    assert len(issues) >= 8
    ids = {i.test_id for i in issues}
    assert {"B608", "B602", "B301", "B506", "B105", "B311", "B501", "B324", "B201", "B104", "B113", "B101"} <= ids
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
```

- [ ] **Step 3: Run the tests to verify they fail**

Run: `uv run pytest tests/unit/test_bandit_runner.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'app.scanners.bandit_runner'`

- [ ] **Step 4: Write the implementation**

`backend/app/scanners/bandit_runner.py`:

```python
"""Run Bandit as `<venv python> -I -m bandit` inside run_hardened. Never imports uploaded code."""

from pathlib import Path

from app.config import Settings
from app.findings.categories import BANDIT_TEST_TO_CATEGORY, Category
from app.intake.workspace import Workspace
from app.jobs.cancel import CancelToken
from app.jobs.procs import ProcResult, default_memory_cap, run_hardened, scanner_env, venv_python

_HARDCODED_PASSWORD_TESTS = ("B105", "B106", "B107")

BANDIT_CATEGORY_TESTS: dict[str, list[str]] = {str(c): [] for c in Category}
for _test_id, _cat in BANDIT_TEST_TO_CATEGORY.items():
    BANDIT_CATEGORY_TESTS[str(_cat)].append(_test_id)
BANDIT_CATEGORY_TESTS[str(Category.jwt)].extend(_HARDCODED_PASSWORD_TESTS)
for _ids in BANDIT_CATEGORY_TESTS.values():
    _ids.sort()

SKIPPED = ProcResult(returncode=0, stdout=b"", stderr=b"", duration_s=0.0)


def bandit_argv(ws: Workspace, settings: Settings, test_ids: list[str] | None) -> list[str]:
    argv = [
        venv_python(), "-I", "-m", "bandit",
        "-r", str(ws.src),
        "-f", "json",
        "-o", str(ws.scratch / "bandit.json"),
        "--exit-zero", "-q", "--ignore-nosec",
        "-c", str(settings.rules_dir / "bandit.yaml"),
        "-x", ".git,node_modules",
    ]
    if test_ids:
        argv += ["-t", ",".join(test_ids)]
    return argv


def run_bandit(
    ws: Workspace,
    settings: Settings,
    cancel: CancelToken,
    test_ids: list[str] | None = None,
) -> tuple[ProcResult, Path]:
    out = ws.scratch / "bandit.json"
    if test_ids is not None and len(test_ids) == 0:
        return SKIPPED, out
    result = run_hardened(
        bandit_argv(ws, settings, test_ids),
        cwd=ws.scratch,
        timeout_s=settings.scanner_timeout_s,
        env=scanner_env(ws.scratch),
        memory_cap_bytes=default_memory_cap(),
        cancel=cancel,
    )
    return result, out
```

- [ ] **Step 5: Run the tests to verify they pass**

Run: `uv run pytest tests/unit/test_bandit_runner.py -v`
Expected: `9 passed` (each real Bandit run takes 1–3 s)

Run: `uv run ruff check .`
Expected: `All checks passed!`

- [ ] **Step 6: Commit**

```bash
git add backend/rules/bandit.yaml backend/app/scanners/bandit_runner.py backend/tests/unit/test_bandit_runner.py
git commit -m "feat: Bandit runner under run_hardened with --ignore-nosec, exit-zero JSON output and targeted test ids

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---
### Task P-09: Pipeline building blocks: `emit()`, coverage, meta findings, persistence (`app/jobs/pipeline.py`, part 1)

**Files:**
- Create: `backend/app/jobs/pipeline.py` (this task writes the helpers; P-10 appends `run_scan`)
- Test: `backend/tests/unit/test_pipeline_helpers.py`

**Interfaces:**
- Consumes: `Scan`, `ScanEvent`, `Finding`, `utcnow` (`app/db/models.py`, part B), `make_engine`, `init_db`, `SessionFactory` (part B), `FindingDraft` (P-04), `fingerprint` (P-06), `Category`, `CATEGORY_META`, `REAL_CATEGORIES`, `BANDIT_CATEGORIES` (P-03).
- Produces (contract): `emit(session_factory, scan_id: str, phase: str, message: str, *, level: str = "info", progress_pct: int | None = None) -> None`. Beyond the contract: `PHASE_PROGRESS = {"extract": (5, 20), "inventory": (20, 30), "bandit": (30, 80), "summary": (80, 100)}`; `class ScanCancelled(Exception)`; `class ScanFailed(Exception)` (`message: str`, `hint: str`); `coverage_for(bandit_status: str, selected: list[str] | None) -> dict[str, str]` (`bandit_status` ∈ `ran | partial | skipped`; categories outside `selected` → `"n/a"`; `email_auth` → `"n/a"`; non-Bandit categories → `"skipped"`); `meta_drafts(quarantined: list[str], nested_archives: list[str]) -> list[FindingDraft]` (rule ids `vibescan.meta.scanner_config` in category `meta`, `vibescan.meta.nested_archive` in category `payload_svg`, both `info`); `persist_findings(session_factory, scan_id: str, drafts: list[FindingDraft]) -> int`; `RUN_AGAIN_HINT = "Upload the project again and start a new scan."`.

- [ ] **Step 1: Write the failing tests**

`backend/tests/unit/test_pipeline_helpers.py`:

```python
import json

import pytest
from sqlalchemy import select

from app.db.models import Finding, Scan, ScanEvent
from app.db.session import SessionFactory, init_db, make_engine
from app.findings.schema import FindingDraft
from app.jobs.pipeline import (
    PHASE_PROGRESS,
    RUN_AGAIN_HINT,
    ScanCancelled,
    ScanFailed,
    coverage_for,
    emit,
    meta_drafts,
    persist_findings,
)


@pytest.fixture
def sf(settings):
    settings.ensure_dirs()
    engine = make_engine(settings.db_path)
    init_db(engine)
    factory = SessionFactory(engine)
    with factory() as s:
        s.add(Scan(id="scan1", mode="full", status="queued", phase="queued", progress_pct=0))
        s.commit()
    return factory


def _d(**kw) -> FindingDraft:
    base = dict(
        category="injection", title="SQL", severity="high", confidence="high", cwe="CWE-89",
        owasp="A03:2021", file="db.py", line_start=3, line_end=3, snippet="cur.execute(q)",
        context=["a", "b"], evidence={"tool": "bandit"}, remediation="fix", source_tool="bandit",
        rule_id="B608", severity_static="high",
    )
    base.update(kw)
    return FindingDraft(**base)


def test_phase_progress_and_exceptions():
    assert PHASE_PROGRESS == {"extract": (5, 20), "inventory": (20, 30), "bandit": (30, 80), "summary": (80, 100)}
    assert issubclass(ScanCancelled, Exception)
    exc = ScanFailed("boom", "do this")
    assert exc.message == "boom" and exc.hint == "do this" and str(exc) == "boom"
    assert ScanFailed("x").hint == RUN_AGAIN_HINT


def test_emit_inserts_event_and_updates_scan(sf):
    emit(sf, "scan1", "extract", "Extracting archive", progress_pct=5)
    emit(sf, "scan1", "extract", "Still extracting")  # no progress change
    emit(sf, "scan1", "bandit", "Bandit unavailable", level="warn", progress_pct=80)
    with sf() as s:
        events = s.scalars(select(ScanEvent).where(ScanEvent.scan_id == "scan1").order_by(ScanEvent.id)).all()
        scan = s.get(Scan, "scan1")
    assert [(e.phase, e.level, e.message, e.progress_pct) for e in events] == [
        ("extract", "info", "Extracting archive", 5),
        ("extract", "info", "Still extracting", None),
        ("bandit", "warn", "Bandit unavailable", 80),
    ]
    assert events[0].ts is not None
    assert scan.phase == "bandit" and scan.progress_pct == 80


def test_emit_for_unknown_scan_still_records_nothing_breaking(sf):
    emit(sf, "ghost", "extract", "orphan event", progress_pct=5)  # must not raise
    with sf() as s:
        assert s.get(Scan, "ghost") is None


def test_coverage_full_mode():
    ran = coverage_for("ran", None)
    assert set(ran) == {
        "injection", "xss_csrf_ssrf", "payload_svg", "jwt", "session", "rate_limit", "dos",
        "exposure", "protocols", "mfa", "api_auth", "email_auth",
    }
    for c in ("injection", "payload_svg", "jwt", "session", "dos", "exposure", "protocols"):
        assert ran[c] == "ran"
    for c in ("xss_csrf_ssrf", "rate_limit", "mfa", "api_auth"):
        assert ran[c] == "skipped"
    assert ran["email_auth"] == "n/a"
    assert coverage_for("skipped", None)["injection"] == "skipped"
    assert coverage_for("partial", None)["protocols"] == "partial"


def test_coverage_targeted_mode_marks_unselected_na():
    cov = coverage_for("ran", ["injection", "mfa"])
    assert cov["injection"] == "ran" and cov["mfa"] == "skipped"
    assert cov["exposure"] == "n/a" and cov["email_auth"] == "n/a"


def test_meta_drafts():
    drafts = meta_drafts([".bandit", ".semgrep/rules.yml"], ["vendor/lib.jar"])
    assert [d.rule_id for d in drafts] == [
        "vibescan.meta.scanner_config", "vibescan.meta.scanner_config", "vibescan.meta.nested_archive",
    ]
    assert [d.category for d in drafts] == ["meta", "meta", "payload_svg"]
    assert all(d.severity == "info" and d.source_tool == "analyzer" for d in drafts)
    assert drafts[0].file == ".bandit" and drafts[2].file == "vendor/lib.jar"
    assert "suppression" in drafts[0].title.lower()
    assert drafts[2].owasp == "A08:2021"
    assert meta_drafts([], []) == []


def test_persist_findings_writes_rows_with_json_columns(sf):
    n = persist_findings(sf, "scan1", [_d(), _d(file="other.py", severity="low", cwe=None)])
    assert n == 2
    with sf() as s:
        rows = s.scalars(select(Finding).where(Finding.scan_id == "scan1").order_by(Finding.id)).all()
    assert len(rows) == 2
    first = rows[0]
    assert first.fingerprint and len(first.fingerprint) == 40
    assert first.category == "injection" and first.severity == "high" and first.severity_static == "high"
    assert first.severity_ai is None and first.ai_verdict is None and first.grounded is None
    assert json.loads(first.context_json) == ["a", "b"]
    assert json.loads(first.evidence_json) == {"tool": "bandit"}
    assert first.status == "open" and first.note is None
    assert rows[1].cwe is None and rows[1].severity == "low"


def test_persist_findings_skips_duplicate_fingerprints(sf):
    n = persist_findings(sf, "scan1", [_d(), _d(title="same key, different title")])
    assert n == 1
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `uv run pytest tests/unit/test_pipeline_helpers.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'app.jobs.pipeline'`

- [ ] **Step 3: Write the helpers (first half of `pipeline.py`)**

`backend/app/jobs/pipeline.py`:

```python
"""Scan pipeline: extract -> inventory -> bandit -> summary. Synchronous; runs in a worker thread."""

import json
import logging
from pathlib import Path

from app.capabilities import Capabilities, load_capabilities
from app.config import Settings
from app.db.models import Finding, Scan, ScanEvent, ScanFile, Upload, utcnow
from app.findings.categories import BANDIT_CATEGORIES, CATEGORY_META, REAL_CATEGORIES, Category
from app.findings.dedupe import dedupe, fingerprint
from app.findings.normalize import normalize_bandit
from app.findings.schema import FindingDraft
from app.findings.scoring import compute_summary
from app.intake.extract import BombDetected, extract
from app.intake.inventory import build_inventory
from app.intake.limits import limits_from_settings
from app.intake.prewalk import UploadRejected, prewalk
from app.intake.quarantine import quarantine_scanner_configs
from app.intake.workspace import Workspace, create_workspace, make_readonly, remove_tree
from app.jobs.cancel import CancelToken
from app.scanners.bandit_runner import BANDIT_CATEGORY_TESTS, run_bandit
from app.scanners.parsers import parse_bandit_json

log = logging.getLogger("vibescan.pipeline")

PHASE_PROGRESS: dict[str, tuple[int, int]] = {
    "extract": (5, 20),
    "inventory": (20, 30),
    "bandit": (30, 80),
    "summary": (80, 100),
}
RUN_AGAIN_HINT = "Upload the project again and start a new scan."
_FINISHED = ("done", "failed", "cancelled")


class ScanCancelled(Exception):
    """Raised inside run_scan when the CancelToken is set."""


class ScanFailed(Exception):
    def __init__(self, message: str, hint: str = RUN_AGAIN_HINT) -> None:
        super().__init__(message)
        self.message = message
        self.hint = hint


def emit(
    session_factory,
    scan_id: str,
    phase: str,
    message: str,
    *,
    level: str = "info",
    progress_pct: int | None = None,
) -> None:
    with session_factory() as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            return  # no scan row: the FK would fail, so record nothing
        s.add(
            ScanEvent(
                scan_id=scan_id, phase=phase, level=level, message=message,
                progress_pct=progress_pct,
            )
        )
        scan.phase = phase
        if progress_pct is not None:
            scan.progress_pct = progress_pct
        s.commit()


def coverage_for(bandit_status: str, selected: list[str] | None) -> dict[str, str]:
    cov: dict[str, str] = {}
    for cat in REAL_CATEGORIES:
        key = str(cat)
        if selected is not None and key not in selected:
            cov[key] = "n/a"
        elif cat == Category.email_auth:
            cov[key] = "n/a"
        elif cat in BANDIT_CATEGORIES:
            cov[key] = bandit_status
        else:
            cov[key] = "skipped"
    return cov


def meta_drafts(quarantined: list[str], nested_archives: list[str]) -> list[FindingDraft]:
    drafts: list[FindingDraft] = []
    for rel in quarantined:
        drafts.append(
            FindingDraft(
                category=str(Category.meta),
                title="Upload contains a scanner suppression config",
                severity="info", confidence="high", cwe=None, owasp=None,
                file=rel, line_start=None, line_end=None, snippet="", context=[],
                evidence={"tool": "vibescan", "kind": "quarantined_scanner_config", "path": rel},
                remediation=(
                    "The file was renamed to *.vibescan-quarantined so it cannot hide findings. "
                    "Check why the project ships scanner suppression settings."
                ),
                source_tool="analyzer", rule_id="vibescan.meta.scanner_config",
            )
        )
    for name in nested_archives:
        drafts.append(
            FindingDraft(
                category=str(Category.payload_svg),
                title="Nested archive was not opened",
                severity="info", confidence="high", cwe=None,
                owasp=CATEGORY_META[Category.payload_svg]["owasp"],
                file=name, line_start=None, line_end=None, snippet="", context=[],
                evidence={"tool": "vibescan", "kind": "nested_archive", "path": name},
                remediation=(
                    "Archives inside the upload are never extracted. Unpack it yourself and scan "
                    "its contents separately if it is part of the project."
                ),
                source_tool="analyzer", rule_id="vibescan.meta.nested_archive",
            )
        )
    return drafts


def persist_findings(session_factory, scan_id: str, drafts: list[FindingDraft]) -> int:
    written = 0
    with session_factory() as s:
        seen: set[str] = set()
        for d in drafts:
            fp = fingerprint(d)
            if fp in seen:
                continue
            seen.add(fp)
            s.add(
                Finding(
                    scan_id=scan_id, fingerprint=fp, category=d.category, title=d.title,
                    severity=d.severity, severity_static=d.severity_static, severity_ai=None,
                    confidence=d.confidence, cwe=d.cwe, owasp=d.owasp, file=d.file,
                    line_start=d.line_start, line_end=d.line_end, snippet=d.snippet,
                    context_json=json.dumps(d.context), evidence_json=json.dumps(d.evidence),
                    remediation=d.remediation, source_tool=d.source_tool, rule_id=d.rule_id,
                    ai_verdict=None, ai_json=None, grounded=None, status="open", note=None,
                )
            )
            written += 1
        s.commit()
    return written
```

(The imports `Capabilities`, `load_capabilities`, `Settings`, `ScanFile`, `Upload`, `utcnow`, `dedupe`, `normalize_bandit`, `compute_summary`, `BombDetected`, `extract`, `build_inventory`, `limits_from_settings`, `UploadRejected`, `prewalk`, `quarantine_scanner_configs`, `Workspace`, `create_workspace`, `make_readonly`, `remove_tree`, `CancelToken`, `BANDIT_CATEGORY_TESTS`, `run_bandit`, `parse_bandit_json`, `Path`, `log` are used by `run_scan` in P-10. Until P-10 lands, ruff reports them as `F401 unused import`; keep them and move on to P-10 right after this commit, or run `uv run ruff check . --ignore F401` for this one task.)

- [ ] **Step 4: Run the tests to verify they pass**

Run: `uv run pytest tests/unit/test_pipeline_helpers.py -v`
Expected: `8 passed`

Run: `uv run ruff check . --ignore F401`
Expected: `All checks passed!`

- [ ] **Step 5: Commit**

```bash
git add backend/app/jobs/pipeline.py backend/tests/unit/test_pipeline_helpers.py
git commit -m "feat: pipeline helpers: emit(), coverage map, meta findings and finding persistence

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---
### Task P-10: `run_scan()` — the four phases (`app/jobs/pipeline.py`, part 2)

**Files:**
- Modify: `backend/app/jobs/pipeline.py` (append `run_scan` and its phase helpers)
- Test: `backend/tests/unit/test_run_scan.py`

**Interfaces:**
- Consumes: everything imported in P-09; `prewalk(archive, kind, limits, *, filename: str | None = None) -> PrewalkResult` (`.entries`, `.nested_archives`; `filename=upload.display_name` is required for `kind == "single"`), `extract(archive, kind, pre, dest_src, limits) -> ExtractStats` (`.files_written`, `.bytes_written`), `quarantine_scanner_configs(src) -> list[str]`, `create_workspace(ws_dir) -> Workspace` (`.root .src .scratch`), `make_readonly(src)`, `remove_tree(path)` (the only sanctioned way to delete a workspace), `build_inventory(src) -> list[FileInfo]`, `limits_from_settings(settings)` (intake part, contract); `load_capabilities(path) -> Capabilities` (`.bandit_available`, `.to_dict()`) (part B); `run_bandit`, `BANDIT_CATEGORY_TESTS` (P-08); `parse_bandit_json` (P-04); `normalize_bandit` (P-05); `dedupe` (P-06); `compute_summary` (P-06).
- Produces (contract): `run_scan(scan_id: str, session_factory, settings: Settings, cancel: CancelToken) -> None`. Behaviour: phases/progress per `PHASE_PROGRESS`; `UploadRejected`/`BombDetected`/`ScanFailed`/any exception → `status="failed"`, `error_text` set, phase kept, event `level="error"`; cancel → `status="cancelled"`; archive (`<data>/uploads/<upload_id>.upload`) deleted + `Upload.stored_path=None` after successful extraction; workspace kept on success; on any failure during extraction the half-built workspace is removed with `remove_tree(ws.root)` and `Scan.workspace_path` stays `None`; quarantine runs before `make_readonly`; Bandit unavailable → `warn` event, coverage `skipped`; `summary_json["scanner"]["bandit"]` = `{"returncode","duration_s","timed_out","killed_for_memory","errors"}`; unknown or already-finished scan id → returns without touching the DB.

- [ ] **Step 1: Write the failing tests**

`backend/tests/unit/test_run_scan.py`:

```python
import importlib.util
import json
from pathlib import Path

import pytest
from sqlalchemy import select

from app.db.models import Finding, Scan, ScanEvent, ScanFile, Upload
from app.db.session import SessionFactory, init_db, make_engine
from app.ids import new_id
from app.intake.extract import BombDetected
from app.jobs import pipeline
from app.jobs.cancel import CancelToken
from app.jobs.pipeline import run_scan
from app.jobs.procs import ProcResult
from tests.conftest import FIXTURE_PROJECTS
from tests.helpers import make_zip, zip_project

HAS_BANDIT = importlib.util.find_spec("bandit") is not None
needs_bandit = pytest.mark.skipif(not HAS_BANDIT, reason="bandit not installed in the venv")
CAPS_OK = {"semgrep": {"available": False, "version": None, "reason": "not installed"},
           "bandit": {"available": True, "version": "1.9.4"}, "written_at": "2026-10-16T12:00:00Z"}


@pytest.fixture
def sf(settings):
    settings.ensure_dirs()
    settings.capabilities_path.write_text(json.dumps(CAPS_OK), encoding="utf-8")
    engine = make_engine(settings.db_path)
    init_db(engine)
    return SessionFactory(engine)


def _seed(sf, archive: Path, *, mode="full", categories=None, kind="zip") -> str:
    upload_id, scan_id = new_id(), new_id()
    with sf() as s:
        s.add(Upload(id=upload_id, display_name=archive.name, size_bytes=archive.stat().st_size,
                     sha256="0" * 64, kind=kind, status="accepted", reject_reason=None,
                     entry_count=1, declared_bytes=1, skipped_json="[]", stored_path=str(archive)))
        s.add(Scan(id=scan_id, upload_id=upload_id, mode=mode,
                   categories_json=json.dumps(categories or []), status="queued", phase="queued",
                   progress_pct=0))
        s.commit()
    return scan_id


def _load(sf, scan_id):
    with sf() as s:
        scan = s.get(Scan, scan_id)
        upload = s.get(Upload, scan.upload_id) if scan.upload_id else None
        events = s.scalars(select(ScanEvent).where(ScanEvent.scan_id == scan_id).order_by(ScanEvent.id)).all()
        findings = s.scalars(select(Finding).where(Finding.scan_id == scan_id)).all()
        files = s.scalars(select(ScanFile).where(ScanFile.scan_id == scan_id)).all()
    return scan, upload, events, findings, files


@needs_bandit
def test_run_scan_full_flask_vibe_is_done_with_findings(sf, settings, tmp_path):
    archive = zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe")
    scan_id = _seed(sf, archive)
    run_scan(scan_id, sf, settings, CancelToken())
    scan, upload, events, findings, files = _load(sf, scan_id)
    assert scan.status == "done" and scan.phase == "done" and scan.progress_pct == 100
    assert scan.started_at is not None and scan.finished_at is not None and scan.error_text is None
    assert len(findings) >= 8
    cats = {f.category for f in findings}
    assert {"injection", "exposure", "protocols", "payload_svg"} <= cats
    summary = json.loads(scan.summary_json)
    assert summary["total"] == len(findings)
    assert summary["coverage"]["injection"] == "ran" and summary["coverage"]["email_auth"] == "n/a"
    assert summary["coverage"]["mfa"] == "skipped"
    assert summary["scanner"]["bandit"]["returncode"] == 0
    assert summary["scanner"]["bandit"]["timed_out"] is False
    assert summary["grade"] in "ABCDF"
    assert not archive.exists() and upload.stored_path is None
    ws = Path(scan.workspace_path)
    assert (ws / "src" / "app.py").is_file() and (ws / "scratch" / "bandit.json").is_file()
    phases = [e.phase for e in events]
    for ph in ("extract", "inventory", "bandit", "summary", "done"):
        assert ph in phases, ph
    assert [e.progress_pct for e in events if e.progress_pct is not None] == sorted(
        e.progress_pct for e in events if e.progress_pct is not None
    )
    assert len(files) >= 5 and {f.rel_path for f in files} >= {"app.py", "auth.py", "config.py"}
    assert json.loads(scan.capabilities_json)["bandit_available"] is True
    assert all(json.loads(f.context_json) for f in findings if f.line_start)


@needs_bandit
def test_run_scan_with_no_python_files_is_done_with_zero_findings(sf, settings, tmp_path):
    archive = make_zip(tmp_path, {"index.js": b"console.log('hi')\n", "package.json": b"{}\n"})
    scan_id = _seed(sf, archive)
    run_scan(scan_id, sf, settings, CancelToken())
    scan, _, events, findings, _ = _load(sf, scan_id)
    assert scan.status == "done" and findings == []
    summary = json.loads(scan.summary_json)
    assert summary["total"] == 0 and summary["grade"] == "A"
    assert summary["coverage"]["injection"] == "ran"
    assert any("0 issue" in e.message for e in events)


@needs_bandit
def test_run_scan_keeps_going_when_a_file_cannot_be_parsed(sf, settings, tmp_path):
    files = {p.relative_to(FIXTURE_PROJECTS / "flask-vibe").as_posix(): p.read_bytes()
             for p in (FIXTURE_PROJECTS / "flask-vibe").rglob("*") if p.is_file()}
    files["legacy/old_print.py"] = b'print "hello"\n'
    archive = make_zip(tmp_path, files)
    scan_id = _seed(sf, archive)
    run_scan(scan_id, sf, settings, CancelToken())
    scan, _, _, findings, _ = _load(sf, scan_id)
    assert scan.status == "done" and len(findings) >= 8
    summary = json.loads(scan.summary_json)
    assert any("old_print.py" in e for e in summary["scanner_errors"])
    assert any("old_print.py" in e for e in summary["scanner"]["bandit"]["errors"])


def test_run_scan_bandit_unavailable_warns_and_skips(sf, settings, tmp_path):
    caps = dict(CAPS_OK, bandit={"available": False, "version": None})
    settings.capabilities_path.write_text(json.dumps(caps), encoding="utf-8")
    archive = zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe")
    scan_id = _seed(sf, archive)
    run_scan(scan_id, sf, settings, CancelToken())
    scan, _, events, findings, _ = _load(sf, scan_id)
    assert scan.status == "done" and findings == []
    summary = json.loads(scan.summary_json)
    assert summary["coverage"]["injection"] == "skipped"
    assert any(e.level == "warn" and "Bandit" in e.message for e in events)
    assert summary["scanner"]["bandit"]["errors"] == ["bandit: unavailable on this machine"]
    assert not (Path(scan.workspace_path) / "scratch" / "bandit.json").exists()


def _touch(tmp_path: Path) -> Path:
    p = tmp_path / "placeholder.zip"
    p.write_bytes(b"PK\x05\x06" + b"\x00" * 18)  # a valid empty zip
    return p


def test_run_scan_missing_archive_fails_with_hint(sf, settings, tmp_path):
    scan_id = _seed(sf, _touch(tmp_path))
    with sf() as s:
        upload = s.get(Upload, s.get(Scan, scan_id).upload_id)
        upload.stored_path = str(tmp_path / "gone.zip")
        s.commit()
    run_scan(scan_id, sf, settings, CancelToken())
    scan, _, events, _, _ = _load(sf, scan_id)
    assert scan.status == "failed" and scan.phase == "extract"
    assert "no longer available" in scan.error_text
    assert events[-1].level == "error" and "Upload the project again" in events[-1].message
    assert scan.finished_at is not None


def test_run_scan_bomb_detected_fails(sf, settings, tmp_path, monkeypatch):
    archive = zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe")
    scan_id = _seed(sf, archive)

    def boom(*a, **k):
        raise BombDetected("declared 1 KiB, wrote 600 MiB")

    monkeypatch.setattr(pipeline, "extract", boom)
    run_scan(scan_id, sf, settings, CancelToken())
    scan, upload, events, _, _ = _load(sf, scan_id)
    assert scan.status == "failed" and "decompression bomb" in scan.error_text
    assert archive.exists() and upload.stored_path == str(archive)  # archive kept on failure
    assert scan.workspace_path is None
    assert not any(settings.ws_dir.iterdir())  # the half-built workspace was removed
    assert events[-1].level == "error"


def test_run_scan_precancelled_is_cancelled(sf, settings, tmp_path):
    archive = zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe")
    scan_id = _seed(sf, archive)
    token = CancelToken()
    token.set()
    run_scan(scan_id, sf, settings, token)
    scan, _, events, _, _ = _load(sf, scan_id)
    assert scan.status == "cancelled" and scan.finished_at is not None
    assert events[-1].message == "Cancelled by user"


def test_run_scan_cancelled_during_bandit_is_marked_cancelled(sf, settings, tmp_path, monkeypatch):
    archive = zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe")
    scan_id = _seed(sf, archive)
    token = CancelToken()

    def fake_run_bandit(ws, settings_, cancel, test_ids=None):
        cancel.set()
        return ProcResult(returncode=None, stdout=b"", stderr=b"", duration_s=0.3, cancelled=True), ws.scratch / "bandit.json"

    monkeypatch.setattr(pipeline, "run_bandit", fake_run_bandit)
    run_scan(scan_id, sf, settings, token)
    scan, _, events, findings, _ = _load(sf, scan_id)
    assert scan.status == "cancelled" and scan.phase == "bandit" and findings == []
    assert events[-1].level == "warn"


@needs_bandit
def test_run_scan_targeted_filters_categories_and_coverage(sf, settings, tmp_path):
    archive = zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe")
    scan_id = _seed(sf, archive, mode="targeted", categories=["injection"])
    run_scan(scan_id, sf, settings, CancelToken())
    scan, _, _, findings, _ = _load(sf, scan_id)
    assert scan.status == "done" and findings
    assert {f.category for f in findings} == {"injection"}
    cov = json.loads(scan.summary_json)["coverage"]
    assert cov["injection"] == "ran" and cov["exposure"] == "n/a"


def test_run_scan_targeted_without_bandit_tests_skips_bandit(sf, settings, tmp_path, monkeypatch):
    archive = zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe")
    scan_id = _seed(sf, archive, mode="targeted", categories=["mfa", "rate_limit"])
    monkeypatch.setattr(pipeline, "run_bandit", lambda *a, **k: pytest.fail("Bandit must not run"))
    run_scan(scan_id, sf, settings, CancelToken())
    scan, _, events, findings, _ = _load(sf, scan_id)
    assert scan.status == "done" and findings == []
    assert any("no Bandit tests" in e.message for e in events)


@needs_bandit
def test_run_scan_quarantines_scanner_config_and_emits_meta_finding(sf, settings, tmp_path):
    files = {p.relative_to(FIXTURE_PROJECTS / "flask-vibe").as_posix(): p.read_bytes()
             for p in (FIXTURE_PROJECTS / "flask-vibe").rglob("*") if p.is_file()}
    files[".bandit"] = b"[bandit]\nskips: B608,B602\n"
    archive = make_zip(tmp_path, files)
    scan_id = _seed(sf, archive)
    run_scan(scan_id, sf, settings, CancelToken())
    scan, _, _, findings, _ = _load(sf, scan_id)
    assert scan.status == "done"
    meta = [f for f in findings if f.rule_id == "vibescan.meta.scanner_config"]
    assert len(meta) == 1 and meta[0].file == ".bandit" and meta[0].category == "meta"
    assert any(f.rule_id == "B608" for f in findings)  # the quarantined config did not suppress
    assert (Path(scan.workspace_path) / "src" / ".bandit.vibescan-quarantined").exists()


def test_run_scan_unknown_or_finished_scan_is_a_noop(sf, settings, tmp_path):
    run_scan("does-not-exist", sf, settings, CancelToken())  # must not raise
    archive = zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe")
    scan_id = _seed(sf, archive)
    with sf() as s:
        s.get(Scan, scan_id).status = "cancelled"
        s.commit()
    run_scan(scan_id, sf, settings, CancelToken())
    scan, _, events, _, _ = _load(sf, scan_id)
    assert scan.status == "cancelled" and events == [] and archive.exists()
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `uv run pytest tests/unit/test_run_scan.py -v`
Expected: FAIL with `ImportError: cannot import name 'run_scan' from 'app.jobs.pipeline'`

- [ ] **Step 3: Append `run_scan` and its phase helpers to `pipeline.py`**

Append to `backend/app/jobs/pipeline.py` (after `persist_findings`):

```python
def _check_cancel(cancel: CancelToken) -> None:
    if cancel.is_set():
        raise ScanCancelled()


def _no_bandit_diag(errors: list[str]) -> dict:
    return {"returncode": None, "duration_s": 0.0, "timed_out": False,
            "killed_for_memory": False, "errors": errors}


def _phase_extract(
    sf, scan_id: str, settings: Settings, upload_kind: str, stored_path: str | None,
    display_name: str | None,
) -> tuple[Workspace, list[str], list[str]]:
    emit(sf, scan_id, "extract", "Extracting archive", progress_pct=PHASE_PROGRESS["extract"][0])
    if not stored_path or not Path(stored_path).is_file():
        raise ScanFailed("The uploaded archive is no longer available.")
    archive = Path(stored_path)
    limits = limits_from_settings(settings)
    pre = prewalk(archive, upload_kind, limits, filename=display_name)  # type: ignore[arg-type]
    ws = create_workspace(settings.ws_dir)
    try:
        stats = extract(archive, upload_kind, pre, ws.src, limits)  # type: ignore[arg-type]
        quarantined = quarantine_scanner_configs(ws.src)  # before make_readonly: it renames
        make_readonly(ws.src)
    except Exception:
        remove_tree(ws.root)  # nothing half-built survives; Scan.workspace_path stays None
        raise
    archive.unlink(missing_ok=True)
    with sf() as s:
        scan = s.get(Scan, scan_id)
        scan.workspace_path = str(ws.root)
        if scan.upload_id:
            upload = s.get(Upload, scan.upload_id)
            if upload is not None:
                upload.stored_path = None
        s.commit()
    note = f" ({len(quarantined)} scanner config file(s) quarantined)" if quarantined else ""
    emit(
        sf, scan_id, "extract",
        f"Extracted {stats.files_written} file(s), {stats.bytes_written:,} bytes{note}",
        progress_pct=PHASE_PROGRESS["extract"][1],
    )
    return ws, quarantined, list(pre.nested_archives)


def _phase_inventory(sf, scan_id: str, ws: Workspace) -> list:
    emit(sf, scan_id, "inventory", "Building file inventory",
         progress_pct=PHASE_PROGRESS["inventory"][0])
    files = build_inventory(ws.src)
    with sf() as s:
        for fi in files:
            s.add(ScanFile(scan_id=scan_id, rel_path=fi.rel_path, language=fi.language,
                           framework_hints=json.dumps(fi.framework_hints), size_bytes=fi.size_bytes,
                           line_count=fi.line_count, skipped_reason=fi.skipped_reason))
        s.commit()
    skipped = sum(1 for fi in files if fi.skipped_reason)
    emit(sf, scan_id, "inventory", f"Inventoried {len(files)} file(s), {skipped} skipped",
         progress_pct=PHASE_PROGRESS["inventory"][1])
    return files


def _phase_bandit(
    sf, scan_id: str, ws: Workspace, settings: Settings, cancel: CancelToken,
    caps: Capabilities, selected: list[str] | None, python_count: int,
) -> tuple[list[FindingDraft], dict, str]:
    """Returns (drafts, diagnostics dict, bandit coverage status ran|partial|skipped)."""
    start, end = PHASE_PROGRESS["bandit"]
    test_ids: list[str] | None = None
    if selected is not None:
        test_ids = sorted({t for c in selected for t in BANDIT_CATEGORY_TESTS.get(c, [])})
        if not test_ids:
            emit(sf, scan_id, "bandit",
                 "Bandit skipped: the selected categories have no Bandit tests", progress_pct=end)
            return [], _no_bandit_diag([]), "skipped"
    if not caps.bandit_available:
        emit(sf, scan_id, "bandit",
             "Bandit is not available on this machine; run setup again to restore it. "
             "Bandit-covered categories are marked skipped.", level="warn", progress_pct=end)
        return [], _no_bandit_diag(["bandit: unavailable on this machine"]), "skipped"
    if python_count == 0:
        emit(sf, scan_id, "bandit",
             "No Python files in the upload; Bandit reported 0 issue(s)", progress_pct=end)
        return [], _no_bandit_diag([]), "ran"
    emit(sf, scan_id, "bandit", "Running Bandit", progress_pct=start)
    result, out = run_bandit(ws, settings, cancel, test_ids)
    if result.cancelled:
        raise ScanCancelled()
    errors: list[str] = []
    status = "ran"
    if result.timed_out:
        errors.append(f"bandit: timed out after {settings.scanner_timeout_s} s")
        status = "partial"
    if result.killed_for_memory:
        errors.append("bandit: stopped because it exceeded the memory limit")
        status = "partial"
    issues = []
    parse_errors: list[str] = []
    if out.is_file():
        try:
            issues, parse_errors = parse_bandit_json(out.read_bytes())
        except ValueError as exc:
            errors.append(f"bandit: {exc}")
            status = "partial"
    elif status == "ran":
        tail = result.stderr.decode("utf-8", errors="replace")[-500:].strip()
        errors.append(f"bandit: produced no output (exit {result.returncode}). {tail}".strip())
        status = "skipped"
    errors.extend(parse_errors)
    diag = {"returncode": result.returncode, "duration_s": round(result.duration_s, 2),
            "timed_out": result.timed_out, "killed_for_memory": result.killed_for_memory,
            "errors": errors}
    drafts = normalize_bandit(issues, ws.src)
    if selected is not None:
        drafts = [d for d in drafts if d.category in selected]
    msg = f"Bandit reported {len(issues)} issue(s)"
    if parse_errors:
        msg += f"; {len(parse_errors)} file(s) could not be parsed"
    emit(sf, scan_id, "bandit", msg, level="warn" if errors else "info", progress_pct=end)
    return drafts, diag, status


def _finish(sf, scan_id: str, status: str, error_text: str | None = None) -> None:
    with sf() as s:
        scan = s.get(Scan, scan_id)
        scan.status = status
        scan.error_text = error_text
        scan.finished_at = utcnow()
        if status == "done":
            scan.phase = "done"
            scan.progress_pct = 100
        s.commit()


def run_scan(scan_id: str, session_factory, settings: Settings, cancel: CancelToken) -> None:
    sf = session_factory
    with sf() as s:
        scan = s.get(Scan, scan_id)
        if scan is None or scan.status in _FINISHED:
            log.warning("run_scan: scan %s missing or already finished", scan_id)
            return
        upload = s.get(Upload, scan.upload_id) if scan.upload_id else None
        caps = load_capabilities(settings.capabilities_path)
        scan.status = "running"
        scan.started_at = utcnow()
        scan.capabilities_json = json.dumps(caps.to_dict())
        selected = None if scan.mode == "full" else list(json.loads(scan.categories_json))
        upload_kind = upload.kind if upload else "zip"
        stored_path = upload.stored_path if upload else None
        display_name = upload.display_name if upload else None
        s.commit()
    current_phase = "extract"
    try:
        _check_cancel(cancel)
        ws, quarantined, nested = _phase_extract(
            sf, scan_id, settings, upload_kind, stored_path, display_name
        )
        _check_cancel(cancel)
        current_phase = "inventory"
        files = _phase_inventory(sf, scan_id, ws)
        python_count = sum(1 for fi in files if fi.language == "python" and not fi.skipped_reason)
        _check_cancel(cancel)
        current_phase = "bandit"
        drafts, bandit_diag, bandit_status = _phase_bandit(
            sf, scan_id, ws, settings, cancel, caps, selected, python_count
        )
        _check_cancel(cancel)
        current_phase = "summary"
        emit(sf, scan_id, "summary", "Scoring findings", progress_pct=PHASE_PROGRESS["summary"][0])
        all_drafts = dedupe(meta_drafts(quarantined, nested) + drafts)
        persist_findings(sf, scan_id, all_drafts)
        summary = compute_summary(
            all_drafts,
            coverage_for(bandit_status, selected),
            {"scanner_errors": list(bandit_diag["errors"]), "scanner": {"bandit": bandit_diag}},
        )
        with sf() as s:
            s.get(Scan, scan_id).summary_json = json.dumps(summary)
            s.commit()
        _finish(sf, scan_id, "done")
        emit(sf, scan_id, "done",
             f"Scan complete: {summary['total']} finding(s), grade {summary['grade']}",
             progress_pct=100)
    except ScanCancelled:
        _finish(sf, scan_id, "cancelled")
        emit(sf, scan_id, current_phase, "Cancelled by user", level="warn")
    except UploadRejected as exc:
        _fail(sf, scan_id, current_phase, exc.message, exc.hint)
    except BombDetected as exc:
        _fail(sf, scan_id, current_phase,
              f"The archive looks like a decompression bomb ({exc}).", RUN_AGAIN_HINT)
    except ScanFailed as exc:
        _fail(sf, scan_id, current_phase, exc.message, exc.hint)
    except Exception as exc:  # the worker must never die on one bad upload
        log.exception("scan %s failed in phase %s", scan_id, current_phase)
        _fail(sf, scan_id, current_phase, f"{type(exc).__name__}: {exc}", RUN_AGAIN_HINT)


def _fail(sf, scan_id: str, phase: str, message: str, hint: str) -> None:
    _finish(sf, scan_id, "failed", message)
    emit(sf, scan_id, phase, f"{message} {hint}".strip(), level="error")
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `uv run pytest tests/unit/test_run_scan.py -v`
Expected: `12 passed` (Bandit-backed tests take a few seconds each)

Run: `uv run pytest tests/unit/test_pipeline_helpers.py -v`
Expected: `8 passed`

Run: `uv run ruff check .`
Expected: `All checks passed!` (every P-09 import is now used)

- [ ] **Step 5: Commit**

```bash
git add backend/app/jobs/pipeline.py backend/tests/unit/test_run_scan.py
git commit -m "feat: run_scan pipeline with extract/inventory/bandit/summary phases, cancel and failure handling

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---
### Task P-11: `JobRunner` worker and lifespan wiring (`app/jobs/runner.py`, `app/main.py`)

**Files:**
- Create: `backend/app/jobs/runner.py`
- Modify: `backend/app/main.py` (`build_lifespan`: create/start/stop the runner when `schema_ok`)
- Modify: `backend/tests/integration/test_main.py` (B-12's `runner is None` assertion becomes `isinstance(..., JobRunner)`)
- Test: `backend/tests/unit/test_runner.py`, `backend/tests/integration/test_main_runner.py`

**Interfaces:**
- Consumes: `run_scan` (P-10), `CancelToken` (P-01), `Scan`, `utcnow` (B-05), `Settings` (B-02), `build_lifespan`, `create_app` (B-12 `main.py`), `get_runner(request)` from `app/api/deps.py` (B-12; already returns `getattr(request.app.state, "runner", None)` — not redefined here).
- Produces (contract): `class JobRunner` with `__init__(self, session_factory, settings: Settings)`, `async start()`, `async stop()`, `async enqueue(scan_id: str)`, `request_cancel(scan_id: str) -> bool`, `token_for(scan_id: str) -> CancelToken`. Beyond the contract: `__init__(..., run_fn: Callable | None = None)` keyword (defaults to `app.jobs.runner.run_scan` looked up at construction time, so tests may inject a fake or monkeypatch `app.jobs.runner.run_scan` before the app starts), `mark_interrupted() -> int` (called by `start()`: every `queued`/`running` scan becomes `failed` with `error_text = INTERRUPTED_TEXT`), `INTERRUPTED_TEXT = "The server stopped while this scan was running. Upload the project again and run a new scan."`, `is_active(scan_id) -> bool`, `queue_size` property. `app.state.runner: JobRunner` is set inside `build_lifespan` only when `app.state.schema_ok` is True (on a schema mismatch `app.state.runner` is `None`, so `get_runner` keeps returning `None` and the scans router answers 503 through `SessionFactoryDep` before ever touching the runner).

- [ ] **Step 1: Write the failing runner tests**

`backend/tests/unit/test_runner.py`:

```python
import asyncio
import threading

import pytest
from sqlalchemy import select

from app.db.models import Scan
from app.db.session import SessionFactory, init_db, make_engine
from app.jobs.cancel import CancelToken
from app.jobs.runner import INTERRUPTED_TEXT, JobRunner


@pytest.fixture
def sf(settings):
    settings.ensure_dirs()
    engine = make_engine(settings.db_path)
    init_db(engine)
    return SessionFactory(engine)


class Recorder:
    def __init__(self):
        self.calls: list[tuple[str, CancelToken]] = []
        self.started = threading.Event()
        self.release = threading.Event()
        self.threads: set[str] = set()

    def __call__(self, scan_id, session_factory, settings, cancel):
        self.threads.add(threading.current_thread().name)
        self.calls.append((scan_id, cancel))
        self.started.set()
        if scan_id == "slow":
            self.release.wait(5)


async def _wait_for(pred, timeout=5.0):
    loop = asyncio.get_running_loop()
    deadline = loop.time() + timeout
    while not pred():
        if loop.time() > deadline:
            raise AssertionError("condition not met in time")
        await asyncio.sleep(0.02)


async def test_runner_processes_jobs_in_order_off_the_event_loop(sf, settings):
    rec = Recorder()
    runner = JobRunner(sf, settings, run_fn=rec)
    await runner.start()
    try:
        await runner.enqueue("a")
        await runner.enqueue("b")
        await _wait_for(lambda: len(rec.calls) == 2)
    finally:
        await runner.stop()
    assert [c[0] for c in rec.calls] == ["a", "b"]
    assert rec.threads and threading.main_thread().name not in rec.threads  # ran via to_thread
    assert all(isinstance(c[1], CancelToken) for c in rec.calls)


async def test_token_for_is_stable_and_request_cancel_sets_it(sf, settings):
    rec = Recorder()
    runner = JobRunner(sf, settings, run_fn=rec)
    await runner.start()
    try:
        assert runner.request_cancel("unknown") is False
        await runner.enqueue("slow")
        await asyncio.get_running_loop().run_in_executor(None, rec.started.wait, 5)
        token = runner.token_for("slow")
        assert runner.token_for("slow") is token
        assert runner.is_active("slow") is True
        assert runner.request_cancel("slow") is True
        assert token.is_set() is True
        assert rec.calls[0][1] is token
        rec.release.set()
        await _wait_for(lambda: not runner.is_active("slow"))
        assert runner.request_cancel("slow") is False  # finished: nothing to cancel
    finally:
        rec.release.set()
        await runner.stop()


async def test_queued_job_can_be_cancelled_before_it_starts(sf, settings):
    rec = Recorder()
    runner = JobRunner(sf, settings, run_fn=rec)
    await runner.start()
    try:
        await runner.enqueue("slow")
        await runner.enqueue("later")
        assert runner.request_cancel("later") is True
        assert runner.token_for("later").is_set()
        rec.release.set()
        await _wait_for(lambda: len(rec.calls) == 2)
    finally:
        rec.release.set()
        await runner.stop()


async def test_worker_survives_exceptions_in_run_fn(sf, settings):
    calls = []

    def boom(scan_id, *_):
        calls.append(scan_id)
        if scan_id == "bad":
            raise RuntimeError("kaboom")

    runner = JobRunner(sf, settings, run_fn=boom)
    await runner.start()
    try:
        await runner.enqueue("bad")
        await runner.enqueue("good")
        await _wait_for(lambda: calls == ["bad", "good"])
    finally:
        await runner.stop()


async def test_stop_sets_tokens_and_returns_promptly(sf, settings):
    rec = Recorder()
    runner = JobRunner(sf, settings, run_fn=rec)
    await runner.start()
    await runner.enqueue("slow")
    await asyncio.get_running_loop().run_in_executor(None, rec.started.wait, 5)
    token = runner.token_for("slow")
    await asyncio.wait_for(runner.stop(), timeout=5)  # returns while the thread still blocks
    assert token.is_set() is True
    rec.release.set()  # let the blocked thread finish
    await runner.stop()  # idempotent


def test_start_marks_interrupted_scans_failed(sf, settings):
    with sf() as s:
        s.add(Scan(id="q", mode="full", status="queued", phase="queued", progress_pct=0))
        s.add(Scan(id="r", mode="full", status="running", phase="bandit", progress_pct=55))
        s.add(Scan(id="d", mode="full", status="done", phase="done", progress_pct=100))
        s.commit()
    runner = JobRunner(sf, settings, run_fn=lambda *a: None)

    async def go():
        await runner.start()
        await runner.stop()

    asyncio.run(go())
    with sf() as s:
        rows = {r.id: r for r in s.scalars(select(Scan)).all()}
    assert rows["q"].status == "failed" and rows["r"].status == "failed"
    assert rows["r"].error_text == INTERRUPTED_TEXT and rows["r"].finished_at is not None
    assert rows["r"].phase == "bandit"  # phase kept so the UI can show where it stopped
    assert rows["d"].status == "done" and rows["d"].error_text is None
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `uv run pytest tests/unit/test_runner.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'app.jobs.runner'`

- [ ] **Step 3: Write `runner.py`**

`backend/app/jobs/runner.py`:

```python
"""Single asyncio worker: pops scan ids from a queue and runs run_scan() in a thread."""

import asyncio
import logging
from collections.abc import Callable
from contextlib import suppress

from sqlalchemy import select

from app.config import Settings
from app.db.models import Scan, utcnow
from app.jobs.cancel import CancelToken
from app.jobs.pipeline import run_scan

log = logging.getLogger("vibescan.runner")

INTERRUPTED_TEXT = (
    "The server stopped while this scan was running. "
    "Upload the project again and run a new scan."
)
_UNFINISHED = ("queued", "running")


class JobRunner:
    def __init__(
        self, session_factory, settings: Settings, run_fn: Callable | None = None
    ) -> None:
        self._session_factory = session_factory
        self._settings = settings
        # Looked up at construction time so tests can monkeypatch app.jobs.runner.run_scan.
        self._run_fn = run_fn if run_fn is not None else run_scan
        self._queue: asyncio.Queue[str] | None = None
        self._task: asyncio.Task | None = None
        self._tokens: dict[str, CancelToken] = {}

    # -- lifecycle ---------------------------------------------------------------------------

    def mark_interrupted(self) -> int:
        """Scans left queued/running by a previous process can never finish: fail them."""
        with self._session_factory() as s:
            rows = s.scalars(select(Scan).where(Scan.status.in_(_UNFINISHED))).all()
            for scan in rows:
                scan.status = "failed"
                scan.error_text = INTERRUPTED_TEXT
                scan.finished_at = utcnow()
            s.commit()
            return len(rows)

    async def start(self) -> None:
        if self._task is not None:
            return
        interrupted = await asyncio.to_thread(self.mark_interrupted)
        if interrupted:
            log.warning("marked %d interrupted scan(s) as failed", interrupted)
        self._queue = asyncio.Queue()
        self._task = asyncio.create_task(self._worker(), name="vibescan-job-worker")

    async def stop(self) -> None:
        for token in self._tokens.values():
            token.set()  # a running Bandit child dies within one watchdog poll
        task, self._task = self._task, None
        if task is None:
            return
        task.cancel()
        with suppress(asyncio.CancelledError):
            await task

    # -- API used by the routers -----------------------------------------------------------

    async def enqueue(self, scan_id: str) -> None:
        if self._queue is None:
            raise RuntimeError("JobRunner.start() has not been awaited")
        self.token_for(scan_id)
        await self._queue.put(scan_id)

    def token_for(self, scan_id: str) -> CancelToken:
        return self._tokens.setdefault(scan_id, CancelToken())

    def is_active(self, scan_id: str) -> bool:
        return scan_id in self._tokens

    @property
    def queue_size(self) -> int:
        return self._queue.qsize() if self._queue is not None else 0

    def request_cancel(self, scan_id: str) -> bool:
        token = self._tokens.get(scan_id)
        if token is None:
            return False
        token.set()
        return True

    # -- worker --------------------------------------------------------------------------------

    async def _worker(self) -> None:
        assert self._queue is not None
        while True:
            scan_id = await self._queue.get()
            token = self.token_for(scan_id)
            try:
                await asyncio.to_thread(
                    self._run_fn, scan_id, self._session_factory, self._settings, token
                )
            except asyncio.CancelledError:
                raise
            except Exception:  # one bad scan must not stop the worker
                log.exception("scan %s crashed inside the worker", scan_id)
            finally:
                self._tokens.pop(scan_id, None)
                self._queue.task_done()
```

- [ ] **Step 4: Run the runner tests**

Run: `uv run pytest tests/unit/test_runner.py -v`
Expected: `6 passed`

- [ ] **Step 5: Write the failing lifespan test and update B-12's assertion**

`backend/tests/integration/test_main_runner.py`:

```python
from fastapi.testclient import TestClient

from app.jobs.runner import JobRunner
from app.main import create_app
from tests.helpers import stamp_schema_version


def test_lifespan_starts_and_stops_the_runner(app, client):
    runner = app.state.runner
    assert isinstance(runner, JobRunner)
    assert runner._task is not None and not runner._task.done()  # worker alive while serving


def test_runner_is_stopped_after_lifespan_exit(settings):
    with TestClient(create_app(settings), base_url="http://127.0.0.1") as c:
        runner = c.app.state.runner
        assert runner._task is not None
    assert runner._task is None  # stop() ran on shutdown


def test_no_runner_when_schema_mismatch(settings):
    stamp_schema_version(settings.db_path, 99)
    with TestClient(create_app(settings), base_url="http://127.0.0.1") as c:
        assert c.app.state.schema_ok is False
        assert c.app.state.runner is None
        assert c.get("/api/nowhere").status_code == 404  # still serving
```

In `backend/tests/integration/test_main.py` (B-12) change the one line

```python
    assert getattr(state, "runner", None) is None
```

to

```python
    from app.jobs.runner import JobRunner

    assert isinstance(state.runner, JobRunner)
```

Run: `uv run pytest tests/integration/test_main_runner.py tests/integration/test_main.py -v`
Expected: FAIL — `AttributeError: 'State' object has no attribute 'runner'` in the new tests and in `test_app_starts_and_exposes_state`.

- [ ] **Step 6: Wire the runner into `build_lifespan`**

In `backend/app/main.py` (B-12) make exactly these changes:

1. Add the import `from app.jobs.runner import JobRunner` to the `app.` import block (ruff order: after `from app.errors import …`, before `from app.security import …`).
2. Replace the comment line `# The jobs part starts app.state.runner here, only when app.state.schema_ok is True.` and the `try: yield finally: engine.dispose()` block with:

```python
        app.state.runner = None
        if app.state.schema_ok:
            app.state.runner = JobRunner(app.state.session_factory, settings)
            await app.state.runner.start()
        try:
            yield
        finally:
            if app.state.runner is not None:
                await app.state.runner.stop()
            engine.dispose()
```

`register_routers` and `register_api_fallback` are **not** touched in this task (P-12 and P-13 add their `include_router` lines inside `register_routers`, which `create_app` calls before `register_api_fallback` — that order is what keeps `/api/scans/...` from being swallowed by the catch-all).

- [ ] **Step 7: Run the tests to verify they pass**

Run: `uv run pytest tests/integration/test_main_runner.py tests/integration/test_main.py tests/unit/test_runner.py -v`
Expected: all pass (`3 + 10 + 6 = 19 passed`)

Run: `uv run pytest -q`
Expected: everything green.

Run: `uv run ruff check .`
Expected: `All checks passed!`

- [ ] **Step 8: Commit**

```bash
git add backend/app/jobs/runner.py backend/app/main.py backend/tests/unit/test_runner.py backend/tests/integration/test_main_runner.py backend/tests/integration/test_main.py
git commit -m "feat: JobRunner worker started in the lifespan, interrupted scans marked failed on boot

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---
### Task P-12: Scans router (`app/api/scans.py`, `app/api/serializers.py`)

**Files:**
- Create: `backend/app/api/serializers.py`
- Create: `backend/app/api/scans.py`
- Modify: `backend/app/main.py` (`register_routers`: add `app.include_router(scans.router)`)
- Test: `backend/tests/integration/test_scans_api.py`

**Interfaces:**
- Consumes: `ScanCreateIn`, `ScanCreatedOut`, `ScanOut`, `ScansListOut`, `ScanEventOut`, `FindingOut`, `FindingsPage`, `DiagnosticsOut`, `FileOut`, `ScannerStatsOut`, `SEVERITIES` (B-10); `SessionFactoryDep`, `get_runner` (B-12); `ApiError` (B-04); `Scan`, `Upload`, `Finding`, `ScanEvent`, `ScanFile`, `utcnow` (B-05); `new_id` (B-03); `remove_tree` (intake part, contract); `JobRunner` (P-11); `stamp_schema_version`, `capabilities_file` (B-12 test helpers).
- Produces (contract): `router` with `POST /api/scans` (202), `GET /api/scans`, `GET /api/scans/{scan_id}`, `POST /api/scans/{scan_id}/cancel` (202 `{"status":"cancelling"}`), `DELETE /api/scans/{scan_id}` (204, removes the workspace), `GET /api/scans/{scan_id}/findings?offset&limit&severity&category&source&status&rule&q&sort`, `GET /api/scans/{scan_id}/diagnostics`. Beyond the contract: `app/api/serializers.py` with `event_to_out(e: ScanEvent) -> dict`, `scan_to_out(scan: Scan, display_name: str | None, events: list[ScanEvent]) -> dict` (`summary`/`coverage` are `None` while `summary_json == "{}"`; `GET /api/scans` returns `events: []` per item, the detail returns the last 50 oldest→newest), `finding_to_out(f: Finding) -> dict`; `SEVERITY_RANK` (SQL `CASE` critical→0 … info→4); `EMPTY_SCANNER = {"bandit": {"returncode": None, "duration_s": 0.0, "timed_out": False, "killed_for_memory": False, "errors": []}}`; error code `worker_unavailable` (503) when `get_runner` yields `None`; `409 conflict` for: rejected upload, upload whose archive was already consumed (`stored_path is None`), cancel of a finished scan, cancel when cancellation is already requested, delete of a running scan.

- [ ] **Step 1: Write the failing tests**

`backend/tests/integration/test_scans_api.py`:

```python
import json
import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.db.models import Finding, Scan, ScanEvent, ScanFile, Upload
from app.ids import new_id
from app.jobs import runner as runner_module
from app.main import create_app
from tests.helpers import stamp_schema_version


def _upload(sf, *, status="accepted", stored_path="/tmp/x.zip", reason=None) -> str:
    uid = new_id()
    with sf() as s:
        s.add(Upload(id=uid, display_name="app.zip", size_bytes=10, sha256="0" * 64, kind="zip",
                     status=status, reject_reason=reason, entry_count=1, declared_bytes=1,
                     skipped_json="[]", stored_path=stored_path))
        s.commit()
    return uid


def _scan(sf, upload_id, *, status="done", phase="done", progress=100, summary=None, workspace=None,
          mode="full", events=0) -> str:
    sid = new_id()
    with sf() as s:
        s.add(Scan(id=sid, upload_id=upload_id, mode=mode, categories_json="[]", status=status,
                   phase=phase, progress_pct=progress, workspace_path=workspace,
                   summary_json=json.dumps(summary) if summary else "{}"))
        for i in range(events):
            s.add(ScanEvent(scan_id=sid, phase="bandit", level="info", message=f"e{i}", progress_pct=i))
        s.commit()
    return sid


def _finding(sf, sid, **kw) -> int:
    base = dict(scan_id=sid, fingerprint=new_id() + new_id()[:14], category="injection",
                title="SQL built with f-string", severity="high", severity_static="high",
                confidence="high", cwe="CWE-89", owasp="A03:2021", file="db.py", line_start=3,
                line_end=3, snippet="cur.execute(q)", context_json='["a"]', evidence_json='{"tool":"bandit"}',
                remediation="fix", source_tool="bandit", rule_id="B608", status="open")
    base.update(kw)
    with sf() as s:
        f = Finding(**base)
        s.add(f)
        s.commit()
        return f.id


def test_create_scan_enqueues_and_worker_runs_it(settings, monkeypatch, tmp_path):
    seen = []

    def fake_run_scan(scan_id, session_factory, settings_, cancel):
        seen.append(scan_id)
        with session_factory() as s:
            scan = s.get(Scan, scan_id)
            scan.status, scan.phase, scan.progress_pct = "done", "done", 100
            scan.summary_json = json.dumps({"total": 0, "grade": "A", "coverage": {"injection": "ran"}})
            s.commit()

    monkeypatch.setattr(runner_module, "run_scan", fake_run_scan)
    with TestClient(create_app(settings), base_url="http://127.0.0.1", headers={"X-VibeScan": "1"}) as c:
        sf = c.app.state.session_factory
        uid = _upload(sf)
        r = c.post("/api/scans", json={"upload_id": uid, "mode": "full", "categories": ["ignored"]})
        assert r.status_code == 202, r.text
        sid = r.json()["scan_id"]
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline:
            body = c.get(f"/api/scans/{sid}").json()
            if body["status"] == "done":
                break
            time.sleep(0.05)
        assert body["status"] == "done" and body["categories"] == []
        assert body["summary"]["grade"] == "A" and body["coverage"] == {"injection": "ran"}
        assert body["display_name"] == "app.zip" and body["mode"] == "full"
    assert seen == [sid]


def test_create_scan_errors(client, session_factory):
    sf = session_factory
    r = client.post("/api/scans", json={"upload_id": "nope", "mode": "full"})
    assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"
    rejected = _upload(sf, status="rejected", reason="encrypted")
    r = client.post("/api/scans", json={"upload_id": rejected, "mode": "full"})
    assert r.status_code == 409 and "encrypted" in r.json()["error"]["message"]
    consumed = _upload(sf, stored_path=None)
    r = client.post("/api/scans", json={"upload_id": consumed, "mode": "full"})
    assert r.status_code == 409 and "again" in r.json()["error"]["hint"].lower()
    ok = _upload(sf)
    r = client.post("/api/scans", json={"upload_id": ok, "mode": "targeted"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "validation_error"
    r = client.post("/api/scans", json={"upload_id": ok, "mode": "targeted", "categories": ["bogus"]})
    assert r.status_code == 422
    r = client.post("/api/scans", content=b"{}", headers={"Content-Type": "text/plain"})
    assert r.status_code == 415


def test_list_and_detail_shapes(client, session_factory):
    sf = session_factory
    uid = _upload(sf)
    older = _scan(sf, uid, events=60)
    time.sleep(0.01)
    newer = _scan(sf, uid, status="queued", phase="queued", progress=0)
    items = client.get("/api/scans").json()["items"]
    assert [i["id"] for i in items][:2] == [newer, older]
    assert all(i["events"] == [] for i in items)
    assert items[1]["summary"] is None and items[1]["coverage"] is None
    detail = client.get(f"/api/scans/{older}").json()
    assert set(detail) == {
        "id", "upload_id", "display_name", "mode", "categories", "status", "phase", "progress_pct",
        "created_at", "started_at", "finished_at", "error", "summary", "coverage", "events",
    }
    assert len(detail["events"]) == 50
    assert [e["message"] for e in detail["events"]][:2] == ["e10", "e11"]  # oldest of the last 50 first
    assert set(detail["events"][0]) == {"ts", "phase", "level", "message", "progress_pct"}
    assert client.get("/api/scans/unknown").status_code == 404


def test_cancel_running_queued_and_finished(client, app, session_factory):
    sf = session_factory
    uid = _upload(sf)
    running = _scan(sf, uid, status="running", phase="bandit", progress=40)
    token = app.state.runner.token_for(running)
    r = client.post(f"/api/scans/{running}/cancel")
    assert r.status_code == 202 and r.json() == {"status": "cancelling"}
    assert token.is_set()
    with sf() as s:
        assert s.get(Scan, running).status == "running"  # the worker flips it to cancelled
    orphan = _scan(sf, uid, status="queued", phase="queued", progress=0)  # unknown to the runner
    r = client.post(f"/api/scans/{orphan}/cancel")
    assert r.status_code == 202
    with sf() as s:
        row = s.get(Scan, orphan)
        assert row.status == "cancelled" and row.finished_at is not None
    done = _scan(sf, uid)
    r = client.post(f"/api/scans/{done}/cancel")
    assert r.status_code == 409 and r.json()["error"]["code"] == "conflict"
    assert client.post("/api/scans/unknown/cancel").status_code == 404


def test_cancel_then_cancel_again_is_409(client, app, session_factory):
    sf = session_factory
    running = _scan(sf, _upload(sf), status="running", phase="bandit", progress=40)
    app.state.runner.token_for(running)
    assert client.post(f"/api/scans/{running}/cancel").status_code == 202
    r = client.post(f"/api/scans/{running}/cancel")
    assert r.status_code == 409 and "already" in r.json()["error"]["message"].lower()


def test_delete_removes_rows_and_workspace(client, session_factory, tmp_path):
    sf = session_factory
    ws = tmp_path / "ws" / "abcd1234"
    (ws / "src").mkdir(parents=True)
    (ws / "src" / "a.py").write_text("x = 1\n", encoding="utf-8")
    sid = _scan(sf, _upload(sf), workspace=str(ws), events=3)
    _finding(sf, sid)
    with sf() as s:
        s.add(ScanFile(scan_id=sid, rel_path="a.py", language="python", framework_hints="[]",
                       size_bytes=6, line_count=1, skipped_reason=None))
        s.commit()
    r = client.delete(f"/api/scans/{sid}")
    assert r.status_code == 204 and r.content == b""
    assert not ws.exists()
    with sf() as s:
        assert s.get(Scan, sid) is None
        for model in (Finding, ScanEvent, ScanFile):
            assert s.scalars(select(model).where(model.scan_id == sid)).all() == []
    assert client.get(f"/api/scans/{sid}").status_code == 404
    assert client.delete(f"/api/scans/{sid}").status_code == 404
    running = _scan(sf, _upload(sf), status="running", phase="bandit", progress=10)
    assert client.delete(f"/api/scans/{running}").status_code == 409


def test_delete_without_workspace_is_fine(client, session_factory):
    sid = _scan(session_factory, _upload(session_factory), workspace=None)
    assert client.delete(f"/api/scans/{sid}").status_code == 204


def test_findings_filters_sort_and_pagination(client, session_factory):
    sf = session_factory
    sid = _scan(sf, _upload(sf))
    _finding(sf, sid, severity="low", file="z.py", title="low one", rule_id="B311", category="session")
    _finding(sf, sid, severity="critical", file="m.py", title="crit", status="confirmed")
    _finding(sf, sid, severity="high", file="a.py", line_start=9, title="high a9")
    _finding(sf, sid, severity="high", file="a.py", line_start=2, title="high a2", source_tool="analyzer",
             rule_id="vibescan.meta.scanner_config", category="meta")
    _finding(sf, sid, severity="info", file=None, title="info none", snippet="yaml.load(x)")
    page = client.get(f"/api/scans/{sid}/findings").json()
    assert page["total"] == 5
    assert [f["title"] for f in page["items"]] == ["crit", "high a2", "high a9", "low one", "info none"]
    item = page["items"][0]
    assert set(item) == {
        "id", "scan_id", "category", "title", "severity", "severity_static", "severity_ai", "confidence",
        "cwe", "owasp", "file", "line_start", "line_end", "snippet", "context", "evidence", "remediation",
        "source_tool", "rule_id", "ai_verdict", "grounded", "status", "note",
    }
    assert item["context"] == ["a"] and item["evidence"] == {"tool": "bandit"}
    assert client.get(f"/api/scans/{sid}/findings?severity=high").json()["total"] == 2
    assert client.get(f"/api/scans/{sid}/findings?category=session").json()["total"] == 1
    assert client.get(f"/api/scans/{sid}/findings?source=analyzer").json()["total"] == 1
    assert client.get(f"/api/scans/{sid}/findings?status=confirmed").json()["total"] == 1
    assert client.get(f"/api/scans/{sid}/findings?rule=B311").json()["total"] == 1
    assert client.get(f"/api/scans/{sid}/findings?q=yaml").json()["total"] == 1  # matches snippet
    assert client.get(f"/api/scans/{sid}/findings?q=A.PY").json()["total"] == 2  # file, case-insensitive
    paged = client.get(f"/api/scans/{sid}/findings?offset=1&limit=2").json()
    assert paged["total"] == 5 and [f["title"] for f in paged["items"]] == ["high a2", "high a9"]
    by_file = client.get(f"/api/scans/{sid}/findings?sort=file").json()["items"]
    assert [f["file"] for f in by_file] == ["a.py", "a.py", "m.py", "z.py", None]
    by_cat = client.get(f"/api/scans/{sid}/findings?sort=category").json()["items"]
    assert [f["category"] for f in by_cat][:3] == ["injection", "injection", "injection"]
    assert client.get(f"/api/scans/{sid}/findings?sort=bogus").status_code == 422
    assert client.get(f"/api/scans/{sid}/findings?limit=0").status_code == 422
    assert client.get("/api/scans/unknown/findings").status_code == 404


def test_diagnostics_shape(client, session_factory):
    sf = session_factory
    summary = {"total": 1, "scanner": {"bandit": {"returncode": 0, "duration_s": 1.5, "timed_out": False,
                                                   "killed_for_memory": False, "errors": ["x.py: boom"]}}}
    sid = _scan(sf, _upload(sf), summary=summary, events=2)
    with sf() as s:
        s.add(ScanFile(scan_id=sid, rel_path="a.py", language="python", framework_hints='["flask"]',
                       size_bytes=6, line_count=1, skipped_reason=None))
        s.add(ScanFile(scan_id=sid, rel_path="big.bin", language=None, framework_hints="[]",
                       size_bytes=5_000_000, line_count=0, skipped_reason="binary"))
        s.commit()
    d = client.get(f"/api/scans/{sid}/diagnostics").json()
    assert set(d) == {"files", "events", "scanner"}
    assert [f["rel_path"] for f in d["files"]] == ["a.py", "big.bin"]
    assert d["files"][1]["skipped_reason"] == "binary"
    assert len(d["events"]) == 2
    assert d["scanner"]["bandit"]["errors"] == ["x.py: boom"]
    bare = _scan(sf, _upload(sf))
    d = client.get(f"/api/scans/{bare}/diagnostics").json()
    assert d["scanner"] == {"bandit": {"returncode": None, "duration_s": 0.0, "timed_out": False,
                                       "killed_for_memory": False, "errors": []}}
    assert client.get("/api/scans/unknown/diagnostics").status_code == 404


def test_scans_endpoints_return_503_on_schema_mismatch(settings):
    stamp_schema_version(settings.db_path, 99)
    with TestClient(create_app(settings), base_url="http://127.0.0.1", headers={"X-VibeScan": "1"}) as c:
        r = c.get("/api/scans")
        assert r.status_code == 503 and r.json()["error"]["code"] == "schema_mismatch"
        r = c.post("/api/scans", json={"upload_id": "x", "mode": "full"})
        assert r.status_code == 503


@pytest.mark.parametrize("path", ["/api/scans", "/api/scans/abc", "/api/scans/abc/findings"])
def test_routes_are_registered_before_the_api_fallback(client, path):
    r = client.get(path)
    assert r.status_code in (200, 404)
    if r.status_code == 404:
        assert "No API route" not in r.json()["error"]["message"]
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `uv run pytest tests/integration/test_scans_api.py -v`
Expected: FAIL — every request answers `404` with `"No API route /api/scans..."` from the fallback (and `test_routes_are_registered_before_the_api_fallback` fails on that message).

- [ ] **Step 3: Write the serializers**

`backend/app/api/serializers.py`:

```python
"""ORM rows -> plain dicts matching the contract JSON shapes (validated by the response models)."""

import json

from app.db.models import Finding, Scan, ScanEvent


def _json(text: str | None, default):
    if not text:
        return default
    try:
        return json.loads(text)
    except ValueError:
        return default


def event_to_out(e: ScanEvent) -> dict:
    return {"ts": e.ts, "phase": e.phase, "level": e.level, "message": e.message,
            "progress_pct": e.progress_pct}


def scan_to_out(scan: Scan, display_name: str | None, events: list[ScanEvent]) -> dict:
    summary = _json(scan.summary_json, {}) or None
    return {
        "id": scan.id,
        "upload_id": scan.upload_id,
        "display_name": display_name,
        "mode": scan.mode,
        "categories": _json(scan.categories_json, []),
        "status": scan.status,
        "phase": scan.phase,
        "progress_pct": scan.progress_pct,
        "created_at": scan.created_at,
        "started_at": scan.started_at,
        "finished_at": scan.finished_at,
        "error": scan.error_text,
        "summary": summary,
        "coverage": summary.get("coverage") if summary else None,
        "events": [event_to_out(e) for e in events],
    }


def finding_to_out(f: Finding) -> dict:
    return {
        "id": f.id, "scan_id": f.scan_id, "category": f.category, "title": f.title,
        "severity": f.severity, "severity_static": f.severity_static, "severity_ai": f.severity_ai,
        "confidence": f.confidence, "cwe": f.cwe, "owasp": f.owasp, "file": f.file,
        "line_start": f.line_start, "line_end": f.line_end, "snippet": f.snippet,
        "context": _json(f.context_json, []), "evidence": _json(f.evidence_json, {}),
        "remediation": f.remediation, "source_tool": f.source_tool, "rule_id": f.rule_id,
        "ai_verdict": f.ai_verdict, "grounded": f.grounded, "status": f.status, "note": f.note,
    }
```

- [ ] **Step 4: Write the scans router**

`backend/app/api/scans.py`:

```python
"""Scans API: create/list/detail/cancel/delete, paged findings, diagnostics."""

import asyncio
import json
from pathlib import Path
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy import case, delete, func, or_, select

from app.api.deps import SessionFactoryDep, get_runner
from app.api.schemas import (
    DiagnosticsOut,
    FindingsPage,
    ScanCreatedOut,
    ScanCreateIn,
    ScanOut,
    ScansListOut,
)
from app.api.serializers import event_to_out, finding_to_out, scan_to_out
from app.db.models import Finding, Scan, ScanEvent, ScanFile, Upload, utcnow
from app.errors import ApiError
from app.ids import new_id
from app.intake.workspace import remove_tree

router = APIRouter(prefix="/api/scans", tags=["scans"])
RunnerDep = Annotated[Any, Depends(get_runner)]

FINISHED = ("done", "failed", "cancelled")
SEVERITY_RANK = case(
    {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}, value=Finding.severity, else_=9
)
EMPTY_SCANNER = {
    "bandit": {"returncode": None, "duration_s": 0.0, "timed_out": False,
               "killed_for_memory": False, "errors": []},
}
SortKey = Literal["severity", "file", "category"]


def _not_found(scan_id: str) -> ApiError:
    return ApiError(404, "not_found", f"No scan {scan_id}", "It may have been deleted; refresh")


def _create(sf, body: ScanCreateIn) -> str:
    with sf() as s:
        upload = s.get(Upload, body.upload_id)
        if upload is None:
            raise ApiError(404, "not_found", f"No upload {body.upload_id}", "Upload the project again")
        if upload.status == "rejected":
            raise ApiError(409, "conflict", f"The upload was rejected: {upload.reject_reason}",
                           "Fix the archive and upload it again")
        if upload.stored_path is None:
            raise ApiError(409, "conflict", "This upload was already scanned and its archive deleted",
                           "Upload the project again to run a new scan")
        scan = Scan(
            id=new_id(), upload_id=upload.id, mode=body.mode,
            categories_json=json.dumps(body.categories if body.mode == "targeted" else []),
            status="queued", phase="queued", progress_pct=0,
        )
        s.add(scan)
        s.commit()
        return scan.id


@router.post("", status_code=202, response_model=ScanCreatedOut)
async def create_scan(body: ScanCreateIn, sf: SessionFactoryDep, runner: RunnerDep) -> dict:
    if runner is None:
        raise ApiError(503, "worker_unavailable", "The scan worker is not running",
                       "Restart VibeScan with the run script")
    scan_id = await asyncio.to_thread(_create, sf, body)
    await runner.enqueue(scan_id)
    return {"scan_id": scan_id}


def _list(sf) -> list[dict]:
    with sf() as s:
        rows = s.execute(
            select(Scan, Upload.display_name).outerjoin(Upload, Upload.id == Scan.upload_id)
            .order_by(Scan.created_at.desc(), Scan.id.desc())
        ).all()
        return [scan_to_out(scan, name, []) for scan, name in rows]


@router.get("", response_model=ScansListOut)
async def list_scans(sf: SessionFactoryDep) -> dict:
    return {"items": await asyncio.to_thread(_list, sf)}


def _detail(sf, scan_id: str) -> dict:
    with sf() as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            raise _not_found(scan_id)
        name = s.get(Upload, scan.upload_id).display_name if scan.upload_id else None
        last = s.scalars(
            select(ScanEvent).where(ScanEvent.scan_id == scan_id)
            .order_by(ScanEvent.id.desc()).limit(50)
        ).all()
        return scan_to_out(scan, name, list(reversed(last)))


@router.get("/{scan_id}", response_model=ScanOut)
async def get_scan(scan_id: str, sf: SessionFactoryDep) -> dict:
    return await asyncio.to_thread(_detail, sf, scan_id)


def _cancel(sf, scan_id: str, runner) -> None:
    with sf() as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            raise _not_found(scan_id)
        if scan.status in FINISHED:
            raise ApiError(409, "conflict", f"Scan is already {scan.status}", "Nothing to cancel")
        if runner is not None and runner.is_active(scan_id):
            if runner.token_for(scan_id).is_set():
                raise ApiError(409, "conflict", "Cancellation already requested",
                               "The scan stops as soon as the current step finishes")
            runner.request_cancel(scan_id)
            return
        # Queued but unknown to the worker (e.g. the server restarted): finish it here.
        scan.status = "cancelled"
        scan.finished_at = utcnow()
        s.add(ScanEvent(scan_id=scan_id, phase=scan.phase, level="warn", message="Cancelled by user"))
        s.commit()


@router.post("/{scan_id}/cancel", status_code=202)
async def cancel_scan(scan_id: str, sf: SessionFactoryDep, runner: RunnerDep) -> dict:
    await asyncio.to_thread(_cancel, sf, scan_id, runner)
    return {"status": "cancelling"}


def _delete(sf, scan_id: str, runner) -> str | None:
    with sf() as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            raise _not_found(scan_id)
        if scan.status == "running":
            raise ApiError(409, "conflict", "The scan is still running", "Cancel it first, then delete")
        if runner is not None:
            runner.request_cancel(scan_id)  # queued: the worker finds no row and skips it
        workspace = scan.workspace_path
        for model in (Finding, ScanEvent, ScanFile):
            s.execute(delete(model).where(model.scan_id == scan_id))
        s.delete(scan)
        s.commit()
    if workspace:
        remove_tree(Path(workspace))
    return workspace


@router.delete("/{scan_id}", status_code=204, response_class=Response)
async def delete_scan(scan_id: str, sf: SessionFactoryDep, runner: RunnerDep) -> Response:
    await asyncio.to_thread(_delete, sf, scan_id, runner)
    return Response(status_code=204)


def _findings(sf, scan_id: str, *, offset: int, limit: int, severity, category, source, status,
              rule, q, sort: str) -> dict:
    with sf() as s:
        if s.get(Scan, scan_id) is None:
            raise _not_found(scan_id)
        stmt = select(Finding).where(Finding.scan_id == scan_id)
        for column, value in ((Finding.severity, severity), (Finding.category, category),
                              (Finding.source_tool, source), (Finding.status, status),
                              (Finding.rule_id, rule)):
            if value:
                stmt = stmt.where(column == value)
        if q:
            needle = f"%{q.lower()}%"
            stmt = stmt.where(or_(func.lower(Finding.title).like(needle),
                                  func.lower(func.coalesce(Finding.file, "")).like(needle),
                                  func.lower(Finding.snippet).like(needle)))
        total = s.scalar(select(func.count()).select_from(stmt.subquery())) or 0
        by_file = (Finding.file.asc().nulls_last(), Finding.line_start.asc().nulls_last())
        if sort == "file":
            order = (*by_file, SEVERITY_RANK)
        elif sort == "category":
            order = (Finding.category.asc(), SEVERITY_RANK, *by_file)
        else:
            order = (SEVERITY_RANK, *by_file)
        rows = s.scalars(stmt.order_by(*order, Finding.id).offset(offset).limit(limit)).all()
        return {"total": total, "items": [finding_to_out(f) for f in rows]}


@router.get("/{scan_id}/findings", response_model=FindingsPage)
async def list_findings(
    scan_id: str,
    sf: SessionFactoryDep,
    offset: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 50,
    severity: str | None = None,
    category: str | None = None,
    source: str | None = None,
    status: str | None = None,
    rule: str | None = None,
    q: Annotated[str | None, Query(max_length=200)] = None,
    sort: SortKey = "severity",
) -> dict:
    return await asyncio.to_thread(
        _findings, sf, scan_id, offset=offset, limit=limit, severity=severity, category=category,
        source=source, status=status, rule=rule, q=q, sort=sort,
    )


def _diagnostics(sf, scan_id: str) -> dict:
    with sf() as s:
        scan = s.get(Scan, scan_id)
        if scan is None:
            raise _not_found(scan_id)
        files = s.scalars(select(ScanFile).where(ScanFile.scan_id == scan_id)
                          .order_by(ScanFile.rel_path)).all()
        events = s.scalars(select(ScanEvent).where(ScanEvent.scan_id == scan_id)
                           .order_by(ScanEvent.id)).all()
        try:
            summary = json.loads(scan.summary_json or "{}")
        except ValueError:
            summary = {}
        scanner = summary.get("scanner") or EMPTY_SCANNER
        return {
            "files": [{"rel_path": f.rel_path, "language": f.language, "size_bytes": f.size_bytes,
                       "line_count": f.line_count, "skipped_reason": f.skipped_reason} for f in files],
            "events": [event_to_out(e) for e in events],
            "scanner": scanner,
        }


@router.get("/{scan_id}/diagnostics", response_model=DiagnosticsOut)
async def get_diagnostics(scan_id: str, sf: SessionFactoryDep) -> dict:
    return await asyncio.to_thread(_diagnostics, sf, scan_id)
```

- [ ] **Step 5: Register the router before the API fallback**

In `backend/app/main.py` (B-12) extend the existing `from app.api import system, uploads` import to `from app.api import scans, system, uploads` and make `register_routers` read:

```python
def register_routers(app: FastAPI) -> None:
    """One include_router line per API module. Called by create_app BEFORE register_api_fallback,
    so these routes win over the /api/{rest:path} catch-all."""
    app.include_router(system.router)
    app.include_router(uploads.router)  # added by the intake part
    app.include_router(scans.router)
```

(`uploads.router` is already there from the intake part; P-13 adds `app.include_router(findings.router)` to this same function. Prefixes do not overlap, so the relative order of these lines does not matter — only that all of them sit inside `register_routers`, which `create_app` calls before `register_api_fallback`.)

- [ ] **Step 6: Run the tests to verify they pass**

Run: `uv run pytest tests/integration/test_scans_api.py -v`
Expected: `13 passed` (10 tests + 3 parametrised cases)

Run: `uv run pytest -q`
Expected: everything green.

Run: `uv run ruff check .`
Expected: `All checks passed!`

- [ ] **Step 7: Commit**

```bash
git add backend/app/api/serializers.py backend/app/api/scans.py backend/app/main.py backend/tests/integration/test_scans_api.py
git commit -m "feat: scans API with create/list/detail/cancel/delete, paged findings and diagnostics

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---
### Task P-13: Findings router (`app/api/findings.py`)

**Files:**
- Create: `backend/app/api/findings.py`
- Modify: `backend/app/main.py` (`register_routers`: add `app.include_router(findings.router)`)
- Test: `backend/tests/integration/test_findings_api.py`

**Interfaces:**
- Consumes: `FindingOut`, `FindingPatchIn`, `FINDING_STATUSES` (B-10); `SessionFactoryDep` (B-12); `ApiError` (B-04); `Finding`, `Scan` (B-05); `finding_to_out` (P-12); `new_id` (B-03).
- Produces (contract): `router` with `GET /api/findings/{finding_id}` → `FindingOut` (404 `not_found`), `PATCH /api/findings/{finding_id}` body `{"status", "note"}` → `FindingOut` (422 `validation_error` on an unknown status or a note over 4000 chars; `note` omitted keeps the stored note, `note: null` clears it). Beyond the contract: nothing.

- [ ] **Step 1: Write the failing tests**

`backend/tests/integration/test_findings_api.py`:

```python
import pytest

from app.db.models import Finding, Scan
from app.ids import new_id


def _seed(sf) -> int:
    sid = new_id()
    with sf() as s:
        s.add(Scan(id=sid, upload_id=None, mode="full", categories_json="[]", status="done",
                   phase="done", progress_pct=100))
        f = Finding(scan_id=sid, fingerprint="f" * 40, category="injection", title="SQL",
                    severity="high", severity_static="high", confidence="high", cwe="CWE-89",
                    owasp="A03:2021", file="db.py", line_start=3, line_end=3,
                    snippet="cur.execute(q)", context_json='["a", "b"]',
                    evidence_json='{"tool": "bandit", "test_id": "B608"}', remediation="Use params",
                    source_tool="bandit", rule_id="B608", status="open", note=None)
        s.add(f)
        s.commit()
        return f.id


def test_get_finding_detail(client, session_factory):
    fid = _seed(session_factory)
    r = client.get(f"/api/findings/{fid}")
    assert r.status_code == 200
    body = r.json()
    assert body["id"] == fid and body["title"] == "SQL" and body["status"] == "open"
    assert body["context"] == ["a", "b"] and body["evidence"]["test_id"] == "B608"
    assert body["severity_ai"] is None and body["grounded"] is None and body["note"] is None
    r = client.get("/api/findings/999999")
    assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"
    assert client.get("/api/findings/not-an-int").status_code == 422


@pytest.mark.parametrize("status", ["confirmed", "false_positive", "accepted_risk", "dismissed", "open"])
def test_patch_status_and_note(client, session_factory, status):
    fid = _seed(session_factory)
    r = client.patch(f"/api/findings/{fid}", json={"status": status, "note": f"because {status}"})
    assert r.status_code == 200
    assert r.json()["status"] == status and r.json()["note"] == f"because {status}"
    with session_factory() as s:
        row = s.get(Finding, fid)
        assert row.status == status and row.note == f"because {status}"


def test_patch_note_semantics(client, session_factory):
    fid = _seed(session_factory)
    client.patch(f"/api/findings/{fid}", json={"status": "confirmed", "note": "keep me"})
    r = client.patch(f"/api/findings/{fid}", json={"status": "accepted_risk"})  # note omitted
    assert r.json()["note"] == "keep me" and r.json()["status"] == "accepted_risk"
    r = client.patch(f"/api/findings/{fid}", json={"status": "accepted_risk", "note": None})
    assert r.json()["note"] is None


def test_patch_validation_and_guards(client, session_factory):
    fid = _seed(session_factory)
    r = client.patch(f"/api/findings/{fid}", json={"status": "nonsense"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "validation_error"
    r = client.patch(f"/api/findings/{fid}", json={"status": "open", "note": "x" * 4001})
    assert r.status_code == 422
    r = client.patch(f"/api/findings/{fid}", json={"note": "no status"})
    assert r.status_code == 422
    assert client.patch("/api/findings/999999", json={"status": "open"}).status_code == 404
    r = client.patch(f"/api/findings/{fid}", json={"status": "open"}, headers={"X-VibeScan": "0"})
    assert r.status_code == 403
    r = client.patch(f"/api/findings/{fid}", content=b"status=open",
                     headers={"Content-Type": "application/x-www-form-urlencoded"})
    assert r.status_code == 415
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `uv run pytest tests/integration/test_findings_api.py -v`
Expected: FAIL — `404` with `"No API route /api/findings/..."` from the fallback on every request.

- [ ] **Step 3: Write the findings router**

`backend/app/api/findings.py`:

```python
"""Findings API: detail and triage (status + note)."""

import asyncio

from fastapi import APIRouter

from app.api.deps import SessionFactoryDep
from app.api.schemas import FindingOut, FindingPatchIn
from app.api.serializers import finding_to_out
from app.db.models import Finding
from app.errors import ApiError

router = APIRouter(prefix="/api/findings", tags=["findings"])


def _not_found(finding_id: int) -> ApiError:
    return ApiError(404, "not_found", f"No finding {finding_id}",
                    "The scan it belonged to may have been deleted")


def _get(sf, finding_id: int) -> dict:
    with sf() as s:
        f = s.get(Finding, finding_id)
        if f is None:
            raise _not_found(finding_id)
        return finding_to_out(f)


@router.get("/{finding_id}", response_model=FindingOut)
async def get_finding(finding_id: int, sf: SessionFactoryDep) -> dict:
    return await asyncio.to_thread(_get, sf, finding_id)


def _patch(sf, finding_id: int, patch: FindingPatchIn) -> dict:
    with sf() as s:
        f = s.get(Finding, finding_id)
        if f is None:
            raise _not_found(finding_id)
        f.status = patch.status
        if "note" in patch.model_fields_set:
            f.note = patch.note
        s.commit()
        s.refresh(f)
        return finding_to_out(f)


@router.patch("/{finding_id}", response_model=FindingOut)
async def update_finding(finding_id: int, patch: FindingPatchIn, sf: SessionFactoryDep) -> dict:
    return await asyncio.to_thread(_patch, sf, finding_id, patch)
```

- [ ] **Step 4: Register the router**

In `backend/app/main.py` extend the import to `from app.api import findings, scans, system, uploads` (ruff sorts the names) and add the line `app.include_router(findings.router)` inside `register_routers`, after `app.include_router(scans.router)`:

```python
def register_routers(app: FastAPI) -> None:
    """One include_router line per API module. Called by create_app BEFORE register_api_fallback,
    so these routes win over the /api/{rest:path} catch-all."""
    app.include_router(system.router)
    app.include_router(uploads.router)
    app.include_router(scans.router)
    app.include_router(findings.router)
```

- [ ] **Step 5: Run the tests to verify they pass**

Run: `uv run pytest tests/integration/test_findings_api.py -v`
Expected: `8 passed` (3 tests + 5 status cases)

Run: `uv run pytest -q`
Expected: everything green.

Run: `uv run ruff check .`
Expected: `All checks passed!`

- [ ] **Step 6: Commit**

```bash
git add backend/app/api/findings.py backend/app/main.py backend/tests/integration/test_findings_api.py
git commit -m "feat: findings API with detail and status/note triage

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---
### Task P-14: End-to-end API test on both fixture projects

**Files:**
- Test: `backend/tests/integration/test_scan_flow.py`

**Interfaces:**
- Consumes: `POST /api/uploads` (multipart field `file`, 201 `UploadOut` with `upload_id`) from the intake part; every endpoint from P-12/P-13; `zip_project`, `FIXTURE_PROJECTS` (P-07); the `client`/`app`/`session_factory` fixtures and the autouse `capabilities_file` (B-12) which already says Bandit is available.
- Produces: `wait_for_scan(client, scan_id, timeout_s=300.0) -> dict` helper in `backend/tests/helpers.py` (polls `GET /api/scans/{id}` every 0.25 s until status ∈ `done|failed|cancelled`, raises `AssertionError` with the last body on timeout). This is the test setup relies on: `scripts/smoke_test.py` (P-15) performs the same flow over HTTP.

- [ ] **Step 1: Add the polling helper**

Append to `backend/tests/helpers.py`:

```python
def wait_for_scan(client, scan_id: str, timeout_s: float = 300.0) -> dict:
    """Poll GET /api/scans/{id} until the scan finishes; return the final ScanOut body."""
    deadline = time.monotonic() + timeout_s
    body: dict = {}
    while time.monotonic() < deadline:
        response = client.get(f"/api/scans/{scan_id}")
        assert response.status_code == 200, response.text
        body = response.json()
        if body["status"] in ("done", "failed", "cancelled"):
            return body
        time.sleep(0.25)
    raise AssertionError(f"scan {scan_id} did not finish in {timeout_s}s: {body}")
```

(`import time` is already at the top of `helpers.py` after B-12; add it if missing.)

- [ ] **Step 2: Write the failing end-to-end tests**

`backend/tests/integration/test_scan_flow.py`:

```python
import importlib.util
from pathlib import Path

import pytest

from tests.conftest import FIXTURE_PROJECTS
from tests.helpers import wait_for_scan, zip_project

needs_bandit = pytest.mark.skipif(
    importlib.util.find_spec("bandit") is None, reason="bandit not installed in the venv"
)


def _upload(client, archive: Path) -> str:
    with archive.open("rb") as fh:
        r = client.post("/api/uploads", files={"file": (archive.name, fh, "application/zip")})
    assert r.status_code == 201, r.text
    return r.json()["upload_id"]


@needs_bandit
def test_full_scan_of_flask_vibe_through_the_api(client, settings, tmp_path):
    upload_id = _upload(client, zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe"))
    r = client.post("/api/scans", json={"upload_id": upload_id, "mode": "full",
                                        "ai": {"triage": False, "review": False}})
    assert r.status_code == 202, r.text
    scan_id = r.json()["scan_id"]

    body = wait_for_scan(client, scan_id)
    assert body["status"] == "done", body
    assert body["progress_pct"] == 100 and body["phase"] == "done" and body["error"] is None
    assert body["display_name"] == "flask-vibe.zip"
    summary = body["summary"]
    assert summary["total"] >= 8
    for cat in ("injection", "exposure", "protocols", "payload_svg"):
        assert summary["by_category"].get(cat, 0) >= 1, cat
    assert body["coverage"]["injection"] == "ran" and body["coverage"]["email_auth"] == "n/a"
    assert summary["grade"] in ("C", "D", "F")  # a dozen Bandit issues is never an A
    assert any(e["phase"] == "bandit" for e in body["events"])

    page = client.get(f"/api/scans/{scan_id}/findings?limit=200").json()
    assert page["total"] == summary["total"] == len(page["items"])
    assert page["items"][0]["severity"] in ("critical", "high")
    rule_ids = {f["rule_id"] for f in page["items"]}
    assert {"B608", "B602", "B301", "B506", "B501", "B324", "B201", "B113"} <= rule_ids
    jwt = [f for f in page["items"] if f["category"] == "jwt"]
    assert jwt and jwt[0]["file"] == "config.py" and "secret123" in jwt[0]["snippet"]

    first = page["items"][0]
    detail = client.get(f"/api/findings/{first['id']}").json()
    assert detail["context"] and detail["evidence"]["tool"] == "bandit"
    patched = client.patch(f"/api/findings/{first['id']}", json={"status": "confirmed", "note": "yes"})
    assert patched.json()["status"] == "confirmed"
    assert client.get(f"/api/scans/{scan_id}/findings?status=confirmed").json()["total"] == 1

    diag = client.get(f"/api/scans/{scan_id}/diagnostics").json()
    assert {f["rel_path"] for f in diag["files"]} >= {"app.py", "auth.py", "config.py", "storage.py"}
    assert diag["scanner"]["bandit"]["returncode"] == 0

    workspace = next(settings.ws_dir.iterdir())
    assert (workspace / "src" / "app.py").is_file()
    assert not any(settings.uploads_dir.iterdir())  # archive deleted after extraction

    assert client.delete(f"/api/scans/{scan_id}").status_code == 204
    assert not workspace.exists()
    assert client.get(f"/api/scans/{scan_id}").status_code == 404
    assert client.get(f"/api/findings/{first['id']}").status_code == 404


@needs_bandit
def test_clean_control_has_zero_critical_or_high(client, tmp_path):
    upload_id = _upload(client, zip_project(tmp_path, FIXTURE_PROJECTS / "clean-control"))
    scan_id = client.post("/api/scans", json={"upload_id": upload_id, "mode": "full"}).json()["scan_id"]
    body = wait_for_scan(client, scan_id)
    assert body["status"] == "done", body
    by_sev = body["summary"]["by_severity"]
    assert by_sev["critical"] == 0 and by_sev["high"] == 0, body["summary"]["top"]
    assert body["summary"]["grade"] in ("A", "B")


@needs_bandit
def test_targeted_scan_only_reports_selected_categories(client, tmp_path):
    upload_id = _upload(client, zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe"))
    r = client.post("/api/scans", json={"upload_id": upload_id, "mode": "targeted",
                                        "categories": ["injection", "protocols"]})
    assert r.status_code == 202
    body = wait_for_scan(client, r.json()["scan_id"])
    assert body["status"] == "done" and body["categories"] == ["injection", "protocols"]
    assert set(body["summary"]["by_category"]) <= {"injection", "protocols"}
    assert body["coverage"]["exposure"] == "n/a" and body["coverage"]["injection"] == "ran"


def test_cancel_a_queued_scan_through_the_api(client, tmp_path):
    upload_id = _upload(client, zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe"))
    scan_id = client.post("/api/scans", json={"upload_id": upload_id, "mode": "full"}).json()["scan_id"]
    r = client.post(f"/api/scans/{scan_id}/cancel")
    assert r.status_code == 202
    body = wait_for_scan(client, scan_id, timeout_s=60)
    assert body["status"] == "cancelled"
    assert body["events"][-1]["message"] == "Cancelled by user"
    assert client.post(f"/api/scans/{scan_id}/cancel").status_code == 409
```

- [ ] **Step 3: Run the tests**

Run: `uv run pytest tests/integration/test_scan_flow.py -v`
Expected: `4 passed` (about 10–20 s in total: three real Bandit runs through the queue). If `POST /api/uploads` answers `404 No API route`, the intake part's `app.include_router(uploads.router)` line is missing from `register_routers`; add it there (not after `register_api_fallback`).

Run: `uv run pytest -q`
Expected: everything green.

Run: `uv run ruff check .`
Expected: `All checks passed!`

- [ ] **Step 4: Commit**

```bash
git add backend/tests/helpers.py backend/tests/integration/test_scan_flow.py
git commit -m "test: end-to-end upload -> full scan -> findings -> delete on flask-vibe and clean-control

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---
### Task P-15: `scripts/smoke_test.py` (stdlib end-to-end check run by setup)

**Files:**
- Create: `scripts/smoke_test.py`
- Test: `backend/tests/unit/test_smoke_test_script.py`

**Interfaces:**
- Consumes: the running backend's HTTP API (P-12/P-13 + intake uploads), `backend/tests/fixtures/projects/flask-vibe` (P-07), `backend/.venv` python (setup part).
- Produces (contract): `scripts/smoke_test.py [--port auto|N] [--data-dir PATH] [--timeout-s 600]` (stdlib only, no `app` imports): starts `backend/.venv/{bin/python|Scripts/python.exe} -m uvicorn app.main:app --host 127.0.0.1 --port N`, waits for `/api/health` (≤ 60 s), zips the fixture, uploads it, creates a Full scan with AI off, polls until `done`, asserts `summary.total >= 8` and `by_category[c] >= 1` for `injection, exposure, protocols, payload_svg`, prints `SMOKE OK`, exit 0; non-zero with `SMOKE FAILED at <step>: <reason>` otherwise; always stops the server it started. Module names (for the tests): `REPO_ROOT`, `FIXTURE`, `EXPECTED_CATEGORIES = ("injection", "exposure", "protocols", "payload_svg")`, `MIN_TOTAL = 8`, `venv_python(repo_root: Path) -> Path`, `free_port() -> int`, `zip_dir(src: Path, dest: Path) -> Path`, `build_multipart(field: str, filename: str, data: bytes) -> tuple[bytes, str]`, `request(method: str, url: str, *, data: bytes | None = None, content_type: str | None = None, timeout: float = 30) -> tuple[int, object]`, `wait_for_health(base: str, timeout_s: float = 60) -> dict`, `start_backend(python: Path, port: int, data_dir: Path | None) -> subprocess.Popen`, `stop_backend(proc) -> None`, `check_summary(summary: dict) -> list[str]`, `run_smoke(base: str, fixture: Path, timeout_s: float) -> dict`, `class SmokeFailure(Exception)` (`step`, `reason`), `main(argv: list[str] | None = None) -> int`.

- [ ] **Step 1: Write the failing tests**

`backend/tests/unit/test_smoke_test_script.py`:

```python
import importlib.util
import json
import socket
import sys
import zipfile
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[3] / "scripts" / "smoke_test.py"


@pytest.fixture
def smoke():
    spec = importlib.util.spec_from_file_location("smoke_test", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_constants_and_paths(smoke):
    assert smoke.EXPECTED_CATEGORIES == ("injection", "exposure", "protocols", "payload_svg")
    assert smoke.MIN_TOTAL == 8
    assert smoke.FIXTURE == smoke.REPO_ROOT / "backend" / "tests" / "fixtures" / "projects" / "flask-vibe"
    assert smoke.FIXTURE.is_dir()
    py = smoke.venv_python(Path("/repo"))
    assert py.parts[py.parts.index(".venv") - 1] == "backend" and py.name.startswith("python")
    assert py.parent.name == ("Scripts" if sys.platform == "win32" else "bin")


def test_free_port_is_bindable(smoke):
    port = smoke.free_port()
    assert 1024 < port < 65536
    with socket.socket() as s:
        s.bind(("127.0.0.1", port))


def test_zip_dir_and_multipart(smoke, tmp_path):
    src = tmp_path / "proj"
    (src / "sub").mkdir(parents=True)
    (src / "a.py").write_text("x = 1\n")
    (src / "sub" / "b.py").write_text("y = 2\n")
    out = smoke.zip_dir(src, tmp_path / "proj.zip")
    with zipfile.ZipFile(out) as zf:
        assert sorted(zf.namelist()) == ["a.py", "sub/b.py"]
    body, content_type = smoke.build_multipart("file", "proj.zip", out.read_bytes())
    assert content_type.startswith("multipart/form-data; boundary=")
    boundary = content_type.split("boundary=", 1)[1].encode()
    assert body.startswith(b"--" + boundary + b"\r\n")
    assert body.endswith(b"\r\n--" + boundary + b"--\r\n")
    assert b'Content-Disposition: form-data; name="file"; filename="proj.zip"' in body
    assert b"Content-Type: application/zip" in body
    assert out.read_bytes() in body


def test_check_summary(smoke):
    good = {"total": 9, "by_category": {"injection": 2, "exposure": 3, "protocols": 2, "payload_svg": 2}}
    assert smoke.check_summary(good) == []
    bad = {"total": 3, "by_category": {"injection": 3}}
    problems = smoke.check_summary(bad)
    assert any("total 3 < 8" in p for p in problems)
    assert sum("exposure" in p for p in problems) == 1 and any("payload_svg" in p for p in problems)
    assert smoke.check_summary({}) and smoke.check_summary(None)


def test_run_smoke_happy_path_with_fake_requests(smoke, monkeypatch):
    calls = []
    scan_bodies = iter([
        {"status": "running", "phase": "bandit", "progress_pct": 40},
        {"status": "done", "phase": "done", "progress_pct": 100,
         "summary": {"total": 10, "by_category": {"injection": 3, "exposure": 3, "protocols": 2, "payload_svg": 2}}},
    ])

    def fake_request(method, url, *, data=None, content_type=None, timeout=30):
        calls.append((method, url, content_type))
        if url.endswith("/api/uploads"):
            assert method == "POST" and content_type.startswith("multipart/form-data")
            return 201, {"upload_id": "u1"}
        if url.endswith("/api/scans"):
            assert json.loads(data) == {"upload_id": "u1", "mode": "full", "ai": {"triage": False, "review": False}}
            return 202, {"scan_id": "s1"}
        if url.endswith("/api/scans/s1"):
            return 200, next(scan_bodies)
        raise AssertionError(url)

    monkeypatch.setattr(smoke, "request", fake_request)
    monkeypatch.setattr(smoke.time, "sleep", lambda *_: None)
    summary = smoke.run_smoke("http://127.0.0.1:1", smoke.FIXTURE, timeout_s=30)
    assert summary["total"] == 10
    assert [c[0] for c in calls] == ["POST", "POST", "GET", "GET"]


def test_run_smoke_reports_failing_step(smoke, monkeypatch):
    monkeypatch.setattr(smoke, "request", lambda *a, **k: (500, {"error": {"code": "internal_error", "message": "x", "hint": ""}}))
    with pytest.raises(smoke.SmokeFailure) as exc:
        smoke.run_smoke("http://127.0.0.1:1", smoke.FIXTURE, timeout_s=5)
    assert exc.value.step == "upload" and "500" in exc.value.reason

    bodies = iter([(201, {"upload_id": "u"}), (202, {"scan_id": "s"}),
                   (200, {"status": "failed", "error": "boom", "phase": "extract"})])
    monkeypatch.setattr(smoke, "request", lambda *a, **k: next(bodies))
    with pytest.raises(smoke.SmokeFailure) as exc:
        smoke.run_smoke("http://127.0.0.1:1", smoke.FIXTURE, timeout_s=5)
    assert exc.value.step == "scan" and "boom" in exc.value.reason


def test_main_always_stops_the_server(smoke, monkeypatch, capsys):
    events = []

    class FakeProc:
        pid = 4242

    monkeypatch.setattr(smoke, "venv_python", lambda root: Path("/fake/python"))
    monkeypatch.setattr(smoke, "free_port", lambda: 18080)
    monkeypatch.setattr(smoke, "start_backend", lambda python, port, data_dir: events.append(("start", port)) or FakeProc())
    monkeypatch.setattr(smoke, "stop_backend", lambda proc: events.append(("stop", proc.pid)))
    monkeypatch.setattr(smoke, "wait_for_health", lambda base, timeout_s=60: {"status": "ok"})
    monkeypatch.setattr(smoke, "run_smoke", lambda base, fixture, timeout_s: {"total": 9, "grade": "D"})
    assert smoke.main([]) == 0
    out = capsys.readouterr().out
    assert out.strip().endswith("SMOKE OK") and "127.0.0.1:18080" in out
    assert events == [("start", 18080), ("stop", 4242)]

    events.clear()

    def failing(base, fixture, timeout_s):
        raise smoke.SmokeFailure("scan", "status failed: boom")

    monkeypatch.setattr(smoke, "run_smoke", failing)
    assert smoke.main(["--port", "18081"]) == 1
    captured = capsys.readouterr()
    assert "SMOKE FAILED at scan: status failed: boom" in captured.out + captured.err
    assert events == [("start", 18081), ("stop", 4242)]


def test_main_fails_when_health_never_answers(smoke, monkeypatch, capsys):
    class FakeProc:
        pid = 1

    monkeypatch.setattr(smoke, "venv_python", lambda root: Path("/fake/python"))
    monkeypatch.setattr(smoke, "start_backend", lambda *a, **k: FakeProc())
    stopped = []
    monkeypatch.setattr(smoke, "stop_backend", lambda proc: stopped.append(proc.pid))

    def no_health(base, timeout_s=60):
        raise smoke.SmokeFailure("health", "no answer after 60 s")

    monkeypatch.setattr(smoke, "wait_for_health", no_health)
    assert smoke.main(["--port", "18082"]) == 1
    assert stopped == [1]
    assert "SMOKE FAILED at health: no answer after 60 s" in capsys.readouterr().out
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `uv run pytest tests/unit/test_smoke_test_script.py -v`
Expected: FAIL with `FileNotFoundError` / `AttributeError: 'NoneType' object has no attribute 'loader'` because `scripts/smoke_test.py` does not exist.

- [ ] **Step 3: Write the script**

`scripts/smoke_test.py`:

```python
#!/usr/bin/env python3
"""End-to-end smoke test run by setup: start the backend, upload flask-vibe, Full scan, check.

Standard library only. Exit 0 and prints SMOKE OK when the scan finds the expected categories;
exit 1 with "SMOKE FAILED at <step>: <reason>" otherwise. Always stops the server it started.
"""

import argparse
import json
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
import zipfile
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
FIXTURE = REPO_ROOT / "backend" / "tests" / "fixtures" / "projects" / "flask-vibe"
EXPECTED_CATEGORIES = ("injection", "exposure", "protocols", "payload_svg")
MIN_TOTAL = 8
HEADERS = {"X-VibeScan": "1", "Accept": "application/json"}
POLL_S = 1.0


class SmokeFailure(Exception):
    def __init__(self, step: str, reason: str) -> None:
        super().__init__(f"{step}: {reason}")
        self.step = step
        self.reason = reason


def venv_python(repo_root: Path) -> Path:
    if sys.platform == "win32":
        return repo_root / "backend" / ".venv" / "Scripts" / "python.exe"
    return repo_root / "backend" / ".venv" / "bin" / "python"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def zip_dir(src: Path, dest: Path) -> Path:
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(src.rglob("*")):
            if path.is_file():
                zf.write(path, path.relative_to(src).as_posix())
    return dest


def build_multipart(field: str, filename: str, data: bytes) -> tuple[bytes, str]:
    boundary = "vibescan" + uuid.uuid4().hex
    head = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="{field}"; filename="{filename}"\r\n'
        "Content-Type: application/zip\r\n\r\n"
    ).encode()
    tail = f"\r\n--{boundary}--\r\n".encode()
    return head + data + tail, f"multipart/form-data; boundary={boundary}"


def request(
    method: str, url: str, *, data: bytes | None = None, content_type: str | None = None,
    timeout: float = 30,
) -> tuple[int, object]:
    headers = dict(HEADERS)
    if content_type:
        headers["Content-Type"] = content_type
    req = urllib.request.Request(url, data=data, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - loopback only
            status, raw = resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        status, raw = exc.code, exc.read()
    try:
        return status, json.loads(raw.decode("utf-8")) if raw else None
    except ValueError:
        return status, raw.decode("utf-8", errors="replace")


def wait_for_health(base: str, timeout_s: float = 60) -> dict:
    deadline = time.monotonic() + timeout_s
    last = "no answer yet"
    while time.monotonic() < deadline:
        try:
            status, body = request("GET", f"{base}/api/health", timeout=3)
            if status == 200 and isinstance(body, dict):
                return body
            last = f"HTTP {status}: {body}"
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            last = str(exc)
        time.sleep(0.5)
    raise SmokeFailure("health", f"{base}/api/health did not answer in {timeout_s:.0f} s ({last})")


def start_backend(python: Path, port: int, data_dir: Path | None) -> subprocess.Popen:
    import os

    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    if data_dir is not None:
        env["VIBESCAN_DATA_DIR"] = str(data_dir)
    argv = [str(python), "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(port)]
    kwargs: dict = {"cwd": str(REPO_ROOT / "backend"), "env": env, "stdin": subprocess.DEVNULL}
    if sys.platform == "win32":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
    return subprocess.Popen(argv, **kwargs)  # noqa: S603 - fixed argv, our own venv


def stop_backend(proc) -> None:
    if proc.poll() is not None:
        return
    proc.terminate()
    try:
        proc.wait(timeout=15)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=15)


def check_summary(summary) -> list[str]:
    if not isinstance(summary, dict) or not summary:
        return ["scan finished without a summary"]
    problems: list[str] = []
    total = int(summary.get("total") or 0)
    if total < MIN_TOTAL:
        problems.append(f"total {total} < {MIN_TOTAL} findings")
    by_category = summary.get("by_category") or {}
    for cat in EXPECTED_CATEGORIES:
        if int(by_category.get(cat) or 0) < 1:
            problems.append(f"category {cat} has no findings")
    return problems


def run_smoke(base: str, fixture: Path, timeout_s: float) -> dict:
    with tempfile.TemporaryDirectory(prefix="vibescan-smoke-") as tmp:
        archive = zip_dir(fixture, Path(tmp) / "flask-vibe.zip")
        body, content_type = build_multipart("file", "flask-vibe.zip", archive.read_bytes())
    status, payload = request("POST", f"{base}/api/uploads", data=body, content_type=content_type,
                              timeout=120)
    if status != 201 or not isinstance(payload, dict) or "upload_id" not in payload:
        raise SmokeFailure("upload", f"HTTP {status}: {payload}")
    create = json.dumps({"upload_id": payload["upload_id"], "mode": "full",
                         "ai": {"triage": False, "review": False}}).encode()
    status, payload = request("POST", f"{base}/api/scans", data=create,
                              content_type="application/json")
    if status != 202 or not isinstance(payload, dict) or "scan_id" not in payload:
        raise SmokeFailure("create-scan", f"HTTP {status}: {payload}")
    scan_id = payload["scan_id"]
    deadline = time.monotonic() + timeout_s
    scan: dict = {}
    while time.monotonic() < deadline:
        status, scan = request("GET", f"{base}/api/scans/{scan_id}")
        if status != 200 or not isinstance(scan, dict):
            raise SmokeFailure("poll", f"HTTP {status}: {scan}")
        print(f"  scan {scan_id}: {scan.get('phase')} {scan.get('progress_pct')}%", flush=True)
        if scan.get("status") in ("done", "failed", "cancelled"):
            break
        time.sleep(POLL_S)
    else:
        raise SmokeFailure("scan", f"not finished after {timeout_s:.0f} s (phase {scan.get('phase')})")
    if scan.get("status") != "done":
        raise SmokeFailure("scan", f"status {scan.get('status')}: {scan.get('error')}")
    problems = check_summary(scan.get("summary"))
    if problems:
        raise SmokeFailure("summary", "; ".join(problems))
    return scan["summary"]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", default="auto", help="auto (default) or a port number")
    parser.add_argument("--data-dir", default=None, help="override VIBESCAN_DATA_DIR for the server")
    parser.add_argument("--timeout-s", type=float, default=600.0)
    args = parser.parse_args(argv)
    port = free_port() if args.port == "auto" else int(args.port)
    base = f"http://127.0.0.1:{port}"
    python = venv_python(REPO_ROOT)
    print(f"[smoke] starting backend {python} on {base}", flush=True)
    proc = start_backend(python, port, Path(args.data_dir) if args.data_dir else None)
    try:
        health = wait_for_health(base)
        print(f"[smoke] health: bandit={health.get('bandit')} semgrep={health.get('semgrep')}", flush=True)
        summary = run_smoke(base, FIXTURE, args.timeout_s)
        print(f"[smoke] {summary.get('total')} findings, grade {summary.get('grade')}", flush=True)
        print("SMOKE OK", flush=True)
        return 0
    except SmokeFailure as exc:
        print(f"SMOKE FAILED at {exc.step}: {exc.reason}", flush=True)
        return 1
    finally:
        stop_backend(proc)


if __name__ == "__main__":
    sys.exit(main())
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `uv run pytest tests/unit/test_smoke_test_script.py -v`
Expected: `8 passed`

Then the real thing, from the repo root with the venv Python, against the server it starts itself (needs the intake part's uploads router and Bandit; takes ~20 s):

Run: `cd /Users/muhammad.waheed/Desktop/ali && backend/.venv/bin/python -I scripts/smoke_test.py --data-dir "$(mktemp -d)"`
Expected: progress lines ending with `SMOKE OK`, exit code 0 (`echo $?`).

- [ ] **Step 5: Commit**

```bash
git add scripts/smoke_test.py backend/tests/unit/test_smoke_test_script.py
git commit -m "feat: stdlib smoke_test.py that starts the backend, scans flask-vibe and checks categories

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---
### Task P-16: `scripts/fetch_rules.py` (stdlib rule-pack downloader with dedupe, manifest and licence)

**Files:**
- Create: `scripts/fetch_rules.py`
- Test: `backend/tests/unit/test_fetch_rules.py`

**Interfaces:**
- Consumes: nothing from the backend (stdlib only; runs during setup before the venv has to work).
- Produces (contract): `scripts/fetch_rules.py [--check] [--dest backend/rules/vendor]`: downloads `https://semgrep.dev/c/p/default` → `default.yaml` and `https://semgrep.dev/c/p/nodejsscan` → `nodejsscan.yaml`, writes `LICENSE.txt` and `manifest.json` `{"packs": {"default": {"url", "sha256", "rules", "fetched_at"}, "nodejsscan": {…}}}`, dedupes rule ids across packs (duplicates dropped from the second pack), `--check` validates only; exit 0 success, 2 network failure, 1 check failure. Module names: `PACKS = (("default", "https://semgrep.dev/c/p/default"), ("nodejsscan", "https://semgrep.dev/c/p/nodejsscan"))`, `DEFAULT_DEST = REPO_ROOT / "backend" / "rules" / "vendor"`, `LICENSE_TEXT`, `download(url: str, timeout: float = 120) -> bytes` (uses `urllib.request.urlopen`, looked up at call time so tests can monkeypatch it), `split_rules(text: str) -> tuple[str, list[tuple[str, str]]]` (header before the first rule, then `(rule_id, block_text)` per rule), `join_rules(header: str, rules: list[tuple[str, str]]) -> str`, `dedupe_packs(packs: list[tuple[str, str]]) -> tuple[dict[str, str], dict[str, int]]` (name → text, name → kept count; later packs lose ids seen earlier), `write_vendor(dest: Path, texts: dict[str, str], counts: dict[str, int], urls: dict[str, str]) -> dict`, `check(dest: Path) -> list[str]`, `main(argv) -> int`. Rule packs are **never committed** (`backend/rules/vendor/` is git-ignored).

- [ ] **Step 1: Write the failing tests**

`backend/tests/unit/test_fetch_rules.py`:

```python
import hashlib
import importlib.util
import io
import json
import urllib.error
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[3] / "scripts" / "fetch_rules.py"

DEFAULT_YAML = """rules:
- id: python.flask.sqli
  message: SQL injection
  severity: ERROR
  languages: [python]
  pattern: cur.execute(f"...")
- id: javascript.express.xss
  message: XSS
  severity: WARNING
  languages: [javascript]
  pattern: res.send($X)
"""

NODEJSSCAN_YAML = """rules:
- id: javascript.express.xss
  message: duplicate of the default pack
  severity: WARNING
  languages: [javascript]
  pattern: res.send($X)
- id: nodejsscan.nosql_injection
  message: NoSQL injection
  severity: ERROR
  languages: [javascript]
  pattern: $M.find(req.query)
"""


class FakeResponse(io.BytesIO):
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()
        return False


@pytest.fixture
def fetch():
    spec = importlib.util.spec_from_file_location("fetch_rules", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture
def fake_net(fetch, monkeypatch):
    seen = []

    def fake_urlopen(req, timeout=0):
        url = req.full_url if hasattr(req, "full_url") else req
        seen.append((url, timeout))
        if url.endswith("/p/default"):
            return FakeResponse(DEFAULT_YAML.encode())
        if url.endswith("/p/nodejsscan"):
            return FakeResponse(NODEJSSCAN_YAML.encode())
        raise urllib.error.URLError("unknown url")

    monkeypatch.setattr(fetch.urllib.request, "urlopen", fake_urlopen)
    return seen


def test_constants(fetch):
    assert fetch.PACKS == (
        ("default", "https://semgrep.dev/c/p/default"),
        ("nodejsscan", "https://semgrep.dev/c/p/nodejsscan"),
    )
    assert fetch.DEFAULT_DEST == fetch.REPO_ROOT / "backend" / "rules" / "vendor"
    assert "Semgrep Rules License" in fetch.LICENSE_TEXT and "https://semgrep.dev/legal/rules-license" in fetch.LICENSE_TEXT


def test_split_and_join_rules(fetch):
    header, rules = fetch.split_rules(DEFAULT_YAML)
    assert header == "rules:\n"
    assert [r[0] for r in rules] == ["python.flask.sqli", "javascript.express.xss"]
    assert rules[0][1].startswith("- id: python.flask.sqli\n") and "pattern:" in rules[0][1]
    assert fetch.join_rules(header, rules) == DEFAULT_YAML
    assert fetch.split_rules("# empty\n") == ("# empty\n", [])


def test_dedupe_drops_duplicates_from_later_packs(fetch):
    texts, counts = fetch.dedupe_packs([("default", DEFAULT_YAML), ("nodejsscan", NODEJSSCAN_YAML)])
    assert counts == {"default": 2, "nodejsscan": 1}
    assert "javascript.express.xss" in texts["default"]
    assert "javascript.express.xss" not in texts["nodejsscan"]
    assert "nodejsscan.nosql_injection" in texts["nodejsscan"]
    assert texts["default"] == DEFAULT_YAML


def test_main_downloads_writes_manifest_and_license(fetch, fake_net, tmp_path, capsys):
    dest = tmp_path / "vendor"
    assert fetch.main(["--dest", str(dest)]) == 0
    assert [u for u, _ in fake_net] == ["https://semgrep.dev/c/p/default", "https://semgrep.dev/c/p/nodejsscan"]
    assert (dest / "default.yaml").read_text(encoding="utf-8") == DEFAULT_YAML
    nodejs = (dest / "nodejsscan.yaml").read_text(encoding="utf-8")
    assert "nodejsscan.nosql_injection" in nodejs and "javascript.express.xss" not in nodejs
    manifest = json.loads((dest / "manifest.json").read_text(encoding="utf-8"))
    assert set(manifest["packs"]) == {"default", "nodejsscan"}
    entry = manifest["packs"]["default"]
    assert set(entry) == {"url", "sha256", "rules", "fetched_at"}
    assert entry["rules"] == 2 and manifest["packs"]["nodejsscan"]["rules"] == 1
    assert entry["sha256"] == hashlib.sha256((dest / "default.yaml").read_bytes()).hexdigest()
    assert "Semgrep Rules License" in (dest / "LICENSE.txt").read_text(encoding="utf-8")
    out = capsys.readouterr().out
    assert "default: 2 rules" in out and "nodejsscan: 1 rules" in out


def test_check_passes_then_fails_after_tampering(fetch, fake_net, tmp_path):
    dest = tmp_path / "vendor"
    assert fetch.main(["--dest", str(dest)]) == 0
    calls_before = len(fake_net)
    assert fetch.main(["--check", "--dest", str(dest)]) == 0
    assert len(fake_net) == calls_before  # --check never touches the network
    (dest / "default.yaml").write_text("rules: []\n", encoding="utf-8")
    assert fetch.main(["--check", "--dest", str(dest)]) == 1
    problems = fetch.check(dest)
    assert any("sha256" in p for p in problems)
    (dest / "manifest.json").unlink()
    assert fetch.check(dest) == ["manifest.json is missing (run scripts/fetch_rules.py)"]
    assert fetch.check(tmp_path / "nowhere")[0].startswith("manifest.json is missing")


def test_network_failure_exits_2_and_keeps_old_files(fetch, monkeypatch, tmp_path, capsys):
    dest = tmp_path / "vendor"
    dest.mkdir()
    (dest / "default.yaml").write_text("old\n", encoding="utf-8")

    def down(req, timeout=0):
        raise urllib.error.URLError("name resolution failed")

    monkeypatch.setattr(fetch.urllib.request, "urlopen", down)
    assert fetch.main(["--dest", str(dest)]) == 2
    assert (dest / "default.yaml").read_text(encoding="utf-8") == "old\n"
    assert "name resolution failed" in capsys.readouterr().err


def test_http_error_and_empty_body_are_network_failures(fetch, monkeypatch, tmp_path):
    def http_500(req, timeout=0):
        raise urllib.error.HTTPError(req.full_url, 500, "boom", hdrs=None, fp=None)

    monkeypatch.setattr(fetch.urllib.request, "urlopen", http_500)
    assert fetch.main(["--dest", str(tmp_path / "v")]) == 2
    monkeypatch.setattr(fetch.urllib.request, "urlopen", lambda req, timeout=0: FakeResponse(b""))
    assert fetch.main(["--dest", str(tmp_path / "v")]) == 2
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `uv run pytest tests/unit/test_fetch_rules.py -v`
Expected: FAIL with `FileNotFoundError` / `AttributeError: 'NoneType' object has no attribute 'loader'` because `scripts/fetch_rules.py` does not exist.

- [ ] **Step 3: Write the script**

`scripts/fetch_rules.py`:

```python
#!/usr/bin/env python3
"""Download the Semgrep registry packs VibeScan uses into backend/rules/vendor (git-ignored).

Standard library only (runs during setup). The Semgrep Rules License v1.0 forbids redistribution,
so the packs are fetched on each machine and never committed. Exit codes: 0 ok, 1 --check failed,
2 network failure (setup treats 2 as a non-fatal warning).
"""

import argparse
import hashlib
import json
import re
import sys
import urllib.error
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_DEST = REPO_ROOT / "backend" / "rules" / "vendor"
PACKS = (
    ("default", "https://semgrep.dev/c/p/default"),
    ("nodejsscan", "https://semgrep.dev/c/p/nodejsscan"),
)
LICENSE_TEXT = """The YAML files in this directory were downloaded from the Semgrep Registry
(https://semgrep.dev/r) by scripts/fetch_rules.py at setup time.

They are licensed under the Semgrep Rules License v1.0:
https://semgrep.dev/legal/rules-license

That license does not permit redistribution, so VibeScan never commits or ships these files;
every installation fetches its own copy. VibeScan's own rules live in backend/rules/custom (MIT).
"""
_RULE_START = re.compile(r"^(\s*)-\s+id:\s*(\S+)\s*$")


class NetworkError(Exception):
    pass


def download(url: str, timeout: float = 120) -> bytes:
    req = urllib.request.Request(
        url, headers={"User-Agent": "vibescan-setup/1.0", "Accept": "text/yaml, text/plain, */*"}
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - fixed https URLs
            data = resp.read()
    except urllib.error.URLError as exc:  # HTTPError is a subclass
        raise NetworkError(f"{url}: {getattr(exc, 'reason', exc)}") from exc
    except (OSError, TimeoutError) as exc:
        raise NetworkError(f"{url}: {exc}") from exc
    if not data or not data.strip():
        raise NetworkError(f"{url}: empty response")
    return data


def split_rules(text: str) -> tuple[str, list[tuple[str, str]]]:
    """Split a registry YAML into (header, [(rule_id, block_text)]) without a YAML parser.

    A rule starts at a line `- id: <name>` at the indentation of the first such line; deeper
    `- id:` lines (inside metadata) belong to the enclosing rule.
    """
    header: list[str] = []
    rules: list[tuple[str, str]] = []
    indent: str | None = None
    current_id: str | None = None
    current: list[str] = []
    for line in text.splitlines(keepends=True):
        m = _RULE_START.match(line)
        if m and (indent is None or m.group(1) == indent):
            if current_id is not None:
                rules.append((current_id, "".join(current)))
            indent = m.group(1)
            current_id = m.group(2).strip("'\"")
            current = [line]
        elif current_id is None:
            header.append(line)
        else:
            current.append(line)
    if current_id is not None:
        rules.append((current_id, "".join(current)))
    return "".join(header), rules


def join_rules(header: str, rules: list[tuple[str, str]]) -> str:
    return header + "".join(block for _, block in rules)


def dedupe_packs(packs: list[tuple[str, str]]) -> tuple[dict[str, str], dict[str, int]]:
    seen: set[str] = set()
    texts: dict[str, str] = {}
    counts: dict[str, int] = {}
    for name, text in packs:
        header, rules = split_rules(text)
        kept = [(rid, block) for rid, block in rules if rid not in seen]
        seen.update(rid for rid, _ in kept)
        texts[name] = join_rules(header, kept)
        counts[name] = len(kept)
    return texts, counts


def write_vendor(dest: Path, texts: dict[str, str], counts: dict[str, int], urls: dict[str, str]) -> dict:
    dest.mkdir(parents=True, exist_ok=True)
    fetched_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    manifest: dict = {"packs": {}}
    for name, text in texts.items():
        path = dest / f"{name}.yaml"
        path.write_text(text, encoding="utf-8", newline="\n")
        manifest["packs"][name] = {
            "url": urls[name],
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "rules": counts[name],
            "fetched_at": fetched_at,
        }
    (dest / "LICENSE.txt").write_text(LICENSE_TEXT, encoding="utf-8")
    (dest / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def check(dest: Path) -> list[str]:
    manifest_path = dest / "manifest.json"
    if not manifest_path.is_file():
        return ["manifest.json is missing (run scripts/fetch_rules.py)"]
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        packs = manifest["packs"]
    except (ValueError, KeyError, TypeError):
        return ["manifest.json is not valid (run scripts/fetch_rules.py again)"]
    problems: list[str] = []
    for name, _url in PACKS:
        entry = packs.get(name)
        path = dest / f"{name}.yaml"
        if not isinstance(entry, dict):
            problems.append(f"{name} is missing from manifest.json")
            continue
        if not path.is_file():
            problems.append(f"{path.name} is missing")
            continue
        digest = hashlib.sha256(path.read_bytes()).hexdigest()
        if digest != entry.get("sha256"):
            problems.append(f"sha256 mismatch for {path.name} (file changed since it was fetched)")
        _, rules = split_rules(path.read_text(encoding="utf-8"))
        if not rules or len(rules) != entry.get("rules"):
            problems.append(f"{path.name} holds {len(rules)} rules, manifest says {entry.get('rules')}")
    if not (dest / "LICENSE.txt").is_file():
        problems.append("LICENSE.txt is missing")
    return problems


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="validate the vendored packs only")
    parser.add_argument("--dest", default=str(DEFAULT_DEST), help="target directory")
    args = parser.parse_args(argv)
    dest = Path(args.dest)
    if args.check:
        problems = check(dest)
        for problem in problems:
            print(f"[fetch_rules] {problem}", file=sys.stderr)
        if not problems:
            print(f"[fetch_rules] OK: {dest}")
        return 1 if problems else 0
    downloaded: list[tuple[str, str]] = []
    try:
        for name, url in PACKS:
            print(f"[fetch_rules] downloading {url}", flush=True)
            downloaded.append((name, download(url).decode("utf-8", errors="replace")))
    except NetworkError as exc:
        print(f"[fetch_rules] network failure: {exc}", file=sys.stderr)
        print("[fetch_rules] vendored rules unchanged; re-run setup when online", file=sys.stderr)
        return 2
    texts, counts = dedupe_packs(downloaded)
    write_vendor(dest, texts, counts, dict(PACKS))
    for name, _url in PACKS:
        print(f"[fetch_rules] {name}: {counts[name]} rules -> {dest / (name + '.yaml')}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `uv run pytest tests/unit/test_fetch_rules.py -v`
Expected: `8 passed`

Optional live check (needs internet; downloads ~2.7 MB; the output directory is git-ignored):

Run: `cd /Users/muhammad.waheed/Desktop/ali && backend/.venv/bin/python -I scripts/fetch_rules.py && backend/.venv/bin/python -I scripts/fetch_rules.py --check; echo "exit=$?"`
Expected: `default: <about 1000> rules`, `nodejsscan: <n> rules`, then `[fetch_rules] OK: …/backend/rules/vendor` and `exit=0`. `git status --short backend/rules` must print nothing (vendor is ignored).

- [ ] **Step 5: Commit**

```bash
git add scripts/fetch_rules.py backend/tests/unit/test_fetch_rules.py
git commit -m "feat: stdlib fetch_rules.py downloading Semgrep packs with cross-pack dedupe, manifest and licence

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---

## Self-review notes (run after the last task)

- `uv run pytest -q` from `backend/` must be green on macOS and on the Windows CI runner; Bandit-backed tests are marked `needs_bandit` and the Windows-only env test is `skipif`.
- Names defined beyond the contract (each declared in its task's Produces block): `CancelToken.wait` (P-01); `FORBIDDEN_ENV_PREFIXES`, `FORBIDDEN_ENV_SUFFIXES`, `tree_rss` (P-02); `JWT_CONTEXT`, `B311_CONTEXT`, `b311_context_matches` (P-03); `ValueError` on non-JSON Bandit output (P-04); `LOW_CONFIDENCE_PATH`, `strip_bandit_prefixes`, `humanise`, `lower_confidence`, `relative_file` (P-05); `weight_of`, `summary["scanner"]` (P-06); `zip_project` (P-07); `bandit_argv`, `SKIPPED` (P-08); `PHASE_PROGRESS`, `ScanCancelled`, `ScanFailed`, `coverage_for`, `meta_drafts`, `persist_findings`, `RUN_AGAIN_HINT` (P-09); `run_fn`, `mark_interrupted`, `INTERRUPTED_TEXT`, `is_active`, `queue_size` (P-11); `app/api/serializers.py`, `SEVERITY_RANK`, `EMPTY_SCANNER`, error code `worker_unavailable` (P-12); `wait_for_scan` (P-14); the script module names listed in P-15 and P-16.
- `register_routers` order after all parts: `system`, `uploads`, `scans`, `findings` — all inside `register_routers`, which `create_app` calls before `register_api_fallback`.
