# M2 Semgrep, Progress and Finding Events Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Run Semgrep (vendored `p/default` + `p/nodejsscan`) beside Bandit on every upload scan, merge and fingerprint findings line-insensitively, store and announce findings per scanner phase, drive one monotonic cost-weighted progress value, and show Semgrep coverage on the waiting screen, results footer and Settings card.

**Architecture:** New scanner modules (`semgrep_rules`, `semgrep_runner`, `parse_semgrep_json`) produce a `SemgrepOutput`; `semgrep_map` + `normalize_semgrep` turn it into `FindingDraft`s; `store.persist_drafts` (the foundation seam, real body here) dedupes, merges across tools and assigns v2 fingerprints after **each** phase, and the pipeline announces the inserted rows through the foundation's `ScanEvents.findings`. Coverage, per-language coverage and progress bands become pure functions (`findings/coverage.py`, `jobs/progress_plan.py`) that the pipeline calls. Hooks, schema v3, `ScanEvents`, typed event fields and the contract-level API fields already exist (foundation FN-01..FN-05); this plan consumes them by name and never re-implements them.

**Tech Stack:** Python 3.13 (uv), FastAPI 0.141, SQLAlchemy 2.1 (SQLite WAL), pydantic 2.14, psutil 7, `ctypes` (Windows Job Object), Semgrep 1.181.0 OSS (optional extra), Bandit 1.9.4, PyYAML (already installed as a Bandit dependency), pytest 9.1 + pytest-asyncio, ruff 0.17; Flutter 3.47.7 in GitHub CI only.

**Spec:** `docs/superpowers/specs/2026-10-30-vibescan-m2-semgrep-progress-design.md`. **Binding contract:** `docs/superpowers/plans/2026-10-30-00-m2-m4-contract.md` (R1-R32 win over the spec; R32 "results first, AI fills in" removes the spec's 90-99 % hook band, `ctx.progress`, `enqueue_hooks` and `run_hooks_only`). **Foundation (already on `plan/m2-m4` when these tasks run):** `docs/superpowers/plans/2026-10-30-01-m2-m4-foundation.md`. **Rulings:** `docs/superpowers/plans/REVIEW-NOTES.md`; **carried items:** `docs/superpowers/BACKLOG.md` "Carried into M2". Read all of them before the first task.

## Lane mechanics

- Lane branch `feat/m2-lane`; every task runs on its own branch `feat/m2-lane-<ID>` cut from the lane head (`feat/m2-lane-B07`, `feat/m2-lane-F02`, ...) and merges back into `feat/m2-lane` (contract R35/R38). Backend tasks (`M2-B..`) gate locally. Frontend tasks (`M2-F..`) gate only in GitHub CI on push of their branch; the `feat/m2-**` push glob comes from the pre-lane task M2-B02 (R35), which runs on `plan/m2-m4` before the lane branches and is not part of the lane WAVES.
- Frontend CI loop, RED/GREEN and bundle rule are exactly those of `2026-10-29-02-design-pass-frontend.md` "Global Constraints" (push, `gh run list --branch feat/m2-lane-<ID> --event push`, `gh run watch <id> --exit-status`, `gh run view <id> --log-failed`, `gh run download <id> -n web-build -D <new empty dir>`). RED = the Test step fails on the new tests (stubs compile); GREEN = every frontend step passes. **Bundle rule (R37):** no lane task commits `backend/static/web/**` or `.build-stamp`; M2-F05 only verifies a green push run of the lane.
- Foundation names used here, never redefined: `app.jobs.events.{ScanEvents, ProgressBand, FINDING_EVENTS_PER_BATCH, FINDING_EVENTS_PER_SCAN, ANNOUNCED_SEVERITIES, PROGRESS_MIN_INTERVAL_S}`; `app.findings.store.{StoredFinding, PersistResult, persist_drafts}` (signature fixed, R25); `app.findings.rescore.rescore_summary`; `app.jobs.cancel.ScanCancelled` (re-exported by `pipeline`); `pipeline._done_message`, the done-then-`run_after_summary_sync` tail of `run_scan`; ORM `ScanEvent.type/finding_id/severity/file/line`, `Scan.diagnostics_json`; schema fields `ScannerStatsOut.status/skip_code/files_scanned` (`extra="allow"`), `SemgrepStatusOut.rules_available/rule_count/rules_fetched_at`, `DiagnosticsOut.hooks`; `serializers.event_to_out` typed fields.

## Global Constraints

- Gates after every backend task, all clean: `cd backend && uv run pytest -q`, `uv run ruff check .`, `uv run ruff check ../scripts`, `uv run ruff format --check .` (run `uv run ruff format .` first; code blocks fix names and assertions, not layout).
- Ruff `line-length = 100`, rules `E F I B UP`; `tests/**` exempt from E501 only; `app/` and `scripts/` wrap at 100.
- Semgrep is always `[<venv python>, "-I", "-c", "from semgrep.console_scripts.entrypoint import main; main()", *args]` (REVIEW-NOTES B-08: `python -m semgrep` exits 2 on 1.181). Every Semgrep argv carries `--metrics=off --disable-version-check --oss-only --no-secrets-validation --no-git-ignore --disable-nosem`; no `--config` value starts with `p/`, `r/` or `http`.
- No outbound connection at scan time: children get only `scanner_env()` (adds `SEMGREP_SEND_METRICS=off`, `SEMGREP_ENABLE_VERSION_CHECK=0`); proxy keys only from the test-only `child_proxy_for_tests`.
- Upstream Semgrep rules are never committed, logged in full or copied into fixtures. Tests use our MIT rules in `backend/tests/fixtures/semgrep/rules/`. `backend/rules/semgrep_overrides.yaml` holds rule ids and our category names only.
- Stored `rule_id`, fingerprints and evidence never contain machine paths (`Users.<name>.`, `rules.vendor.`, drive letters).
- A Semgrep failure never fails a scan: it degrades coverage with a reason code.
- Windows first: new process code is `ctypes` only (no pywin32); `.ps1` files stay Windows PowerShell 5.1, ASCII-only, CRLF; `.sh` stays LF.
- API changes additive only; timestamps ISO-8601 UTC `Z`; `SCHEMA_VERSION`, `db/migrations.py`, `db/models.py`, `app/main.py` are not edited.
- Ownership (contract): never edit `app/ai/**`, `app/api/ai.py`, AI UI (`features/ai/**`, `core/ai_*.dart`, AI parts of shared widgets); contract signatures stay as written; `app/jobs/**` never imports `app/api/**`.
- No new runtime or dev dependency, Python or Dart (PyYAML ships with Bandit; `pubspec.lock` unchanged).
- Frontend: every backend string through `escapeControlChars`; colour never the only signal; no network hosts.
- Health and diagnostics tests (backend and frontend) assert individual keys and their types/values, never a whole body or block (contract R43: M2 tests the `semgrep` block, M4 the `ollama` one).
- Commits: conventional prefix, subject only (the controller adds trailers); never `git add -A`.

## Review Focus

1. **Semgrep missing on Windows ARM64** (`capabilities.json` `semgrep.available=false`, reason "the semgrep extra did not resolve") on a mixed Python + JavaScript + PHP upload: the scan ends `done` with a grade from Bandit, the JS/PHP languages read "not scanned (Semgrep isn't available on this PC)", and one plain-language warn event names only the languages present. Test: `test_semgrep_unavailable_mixed_upload_keeps_the_python_grade_and_names_languages` (M2-B15).
2. **Semgrep crashes mid-run on Windows with `-j 4`** (access violation exit `3221225477`, no JSON) and the single-job retry crashes too: exactly one retry with `-j 1`, then the phase is `skipped`/`no_output`, Bandit's findings stay and the scan is `done`. Tests: `test_parallel_crash_retries_once_with_one_job_then_reports_no_output` (M2-B11), `test_semgrep_crash_keeps_bandit_findings_and_skips_with_no_output` (M2-B15).
3. **A 2,000-finding scan**: at most 40 finding events in total and 12 per batch, an "...and N more findings (shown on the results page)" line, findings capped at 5,000 with the limit note, and the phase log still visible in the detail window. Tests: `test_two_thousand_findings_cap_events_and_keep_the_phase_log` (M2-B15), `test_detail_window_keeps_50_log_events_beside_20_finding_events` and `test_ai_events_have_their_own_bucket_and_never_push_out_the_phase_log` (M2-B16).
4. **A file renamed between rescans** (`utils.py` -> `helpers.py`, same code): triage ("Not an issue") follows the finding and the old row is not counted as fixed. Test: `test_renamed_file_keeps_triage_through_the_content_tier` (M2-B07).
5. **The vendored rules folder deleted after setup** (`backend/rules/vendor/` gone or a pack edited): scans end `done` with Semgrep `skipped`/`rules_missing` and the setup hint, health says `rules_available: false`, `/api/categories` stops listing Semgrep, the smoke gate warns and exits 0. Tests: `test_vendor_rules_deleted_after_setup_skip_semgrep_with_rules_missing` (M2-B15), `test_health_reports_missing_rules_when_the_vendor_dir_is_gone` (M2-B17), `test_check_semgrep_matrix` (M2-B19).

---

## Plan decisions (where the spec or contract leaves a choice)

- **Progress** follows contract R13/R32, not spec §8.2/§12.3: `extract` 0-8, `inventory` 8-12, scanners 12-80 cost-weighted, `analyzers` 80-84 reserved, `summary` 84 -> 90 -> 96, then `ScanEvents.done()` writes 100. Hooks run after `done` (foundation) and never write progress.
- **Merge primary:** a stored row always stays primary when a new draft merges into it (stored fingerprints never change); among new drafts the primary is the first by (tool order `bandit < semgrep < analyzer < ai`, `rule_id`, `line_start`).
- **`PersistResult.merged`** = every draft that did not become a new row (exact duplicates and merge members), so `len(inserted) + merged == len(drafts)`, as in the foundation stub.
- **Carry-forward:** tier 2 groups any still-unmatched old row (not only triaged ones), so resolution and carrying agree; a tier 3 "content" match (same tool, rule key and matched text, different file, non-empty text, exactly one on each side) is added for renames (Review Focus 4). v1 means exactly 40 lowercase hex; any other non-`2:` string is compared as stored.
- **Coverage step 4, second bullet** reads "Bandit is the only covering detector that is *available*", so an ARM64 Python project whose files were all skipped still says `all_files_skipped`. A detector absent from `outcomes` covers nothing (M2-B14 passes Bandit only, M2-B15 adds Semgrep).
- **Invalid Semgrep JSON** -> `skipped` / `no_output` (nothing parsed can be trusted), unlike Bandit's `partial`.
- **`vendor_ok`** calls `scripts/fetch_rules.py::check` loaded by path (stdlib-only module), cached by the `st_mtime_ns` of the manifest and both packs.
- **`ConnectSink`** lives in `scripts/smoke_test.py` (stdlib, needed by `--check-egress`); pytest loads it with `tests.script_helpers.load_script("smoke_test")` instead of a copy in `tests/helpers.py`.
- **Weekly mapping job** is its own workflow file (`.github/workflows/rules-mapping.yml`): adding `schedule:` to `ci.yml` would run every `ci.yml` job weekly.
- **Spec §8.2 last bullet** (moving the bar inside normalise/persist loops above 500 rows) is dropped: the bar jumps to the band end after persist.
- **Copy** not fixed by the spec: Settings card with Semgrep and rules present reads "Installed. Semgrep scans alongside Bandit on every upload."; a done scan without `summary.scanner.semgrep` (pre-M2) shows the Semgrep step as skipped "not part of this scan"; a `partial` scanner step shows done with "partial results".
- **CI push globs:** pre-lane M2-B02 adds `feat/m2-**` **and** `feat/m4-**` (R35).

## File map

| Path | Task | Responsibility |
|---|---|---|
| `backend/app/jobs/winjob.py` (new), `jobs/procs.py` | B01 | Job Object, `on_tick`, test proxy env |
| `.github/workflows/ci.yml`, `rules-mapping.yml` (new), `setup.sh`, `setup.ps1` | B02 (pre-lane) | push globs, userns step, weekly mapping, probe `--no-git-ignore` |
| `backend/app/config.py`, `app/scanners/semgrep_rules.py` (new) | B03 | Semgrep settings, rule set, rules status, id prefix strip |
| `backend/app/findings/fingerprint.py` (new) | B04 | fingerprints v2 |
| `backend/app/findings/dedupe.py` | B05, B14 | exact dedupe, cross-tool merge (B14 drops v1 helpers) |
| `backend/app/findings/store.py` | B06 | `persist_drafts` body |
| `backend/app/findings/carry_forward.py` | B07 | tiered matching |
| `backend/app/scanners/parsers.py` | B08 | `parse_semgrep_json` |
| `backend/app/findings/semgrep_map.py` (new), `findings/categories.py`, `backend/rules/semgrep_overrides.yaml` (new) | B09, B18 | category mapping, CWE table, overrides |
| `backend/app/findings/normalize.py` | B10 | `normalize_semgrep`, shared cap |
| `backend/app/scanners/semgrep_runner.py` (new), `scanners/bandit_runner.py`, `tests/fakes/fake_semgrep.py`, `tests/fixtures/semgrep/**` | B11 | argv, ignore file, jobs, retry, fake |
| `backend/app/findings/coverage.py` (new), `findings/scoring.py` | B12 | coverage, languages, `by_tool` |
| `backend/app/jobs/progress_plan.py` (new) | B13 | bands and tick curve |
| `backend/app/jobs/pipeline.py` | B14, B15 | per-phase persistence, bands, cleanup; Semgrep phase |
| `backend/app/api/scans.py` | B16 | event window, diagnostics |
| `backend/app/api/system.py` | B17 | health rules fields, categories |
| `scripts/fetch_rules.py` | B18 | `--check --mapping`, `--emit-overrides` |
| `scripts/smoke_test.py`, `scripts/doctor.py`, `docs/superpowers/BACKLOG.md` | B19 | Semgrep gate, egress proof |
| `frontend/lib/core/models.dart`, `core/status.dart` | F01 | M2 fields, reason copy |
| `frontend/lib/features/scan_progress/{scan_page,step_log}.dart` | F02 | Semgrep step, log filter |
| `frontend/lib/features/results/language_footer.dart` (new), `results_page.dart` | F03 | per-language footer |
| `frontend/lib/features/settings/settings_page.dart` (Semgrep case only) | F04 | card copy |
| (none; CI only) | F05 | verify a green push run of the lane (R37) |

---

### Task M2-B01: Process hardening (Windows Job Object, `on_tick`, test proxy env, flaky test)

**Files:**
- Create: `backend/app/jobs/winjob.py`, `backend/tests/unit/test_winjob.py`
- Modify: `backend/app/jobs/procs.py` (`scanner_env`, `kill_tree`, `run_hardened`)
- Test: `backend/tests/unit/test_procs.py` (`_wait_dead` at :41-50, the flaky test at :363-381, new tests)

**Interfaces:**
- Consumes: nothing new.
- Produces: `winjob.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000`, `JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION = 0x400`, `JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9`, `PROCESS_SET_QUOTA = 0x0100`, `PROCESS_TERMINATE = 0x0001`; `create_job() -> int | None`, `assign(job: int, pid: int) -> bool`, `terminate(job: int) -> None`, `close(job: int) -> None` (all never raise; `None`/`False` off Windows or on any ctypes failure, one warning per process via `_JOB_WARNED`). `procs.PROXY_ENV_KEYS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")`; `scanner_env(scratch: Path, proxy: str | None = None) -> dict[str, str]`; `kill_tree(proc, known=(), job: int | None = None) -> None`; `run_hardened(..., on_tick: Callable[[float], None] | None = None) -> ProcResult`.

- [ ] **Step 1: Rewrite the flaky test and `_wait_dead` in `tests/unit/test_procs.py`**

```python
import uuid


def _marked(code: str) -> tuple[str, str]:
    mark = f"vs-{uuid.uuid4()}"
    return f"import time; MARK='{mark}'; {code}", mark


def _snapshot(mark: str) -> list[psutil.Process]:
    found: list[psutil.Process] = []
    for child in psutil.Process().children(recursive=True):
        with suppress(psutil.Error):
            if any(mark in part for part in child.cmdline()):
                found.append(child)
    return found


def _wait_dead(procs: list[psutil.Process], within: float = 15.0) -> bool:
    _gone, alive = psutil.wait_procs(procs, timeout=within)
    return not alive


def test_unexpected_exception_kills_the_child_and_propagates(scratch):
    code, mark = _marked("time.sleep(30)")
    token, seen, calls = CancelToken(), [], 0

    def exploding_is_set() -> bool:
        nonlocal calls
        calls += 1
        if calls == 1:  # the pre-start check
            return False
        seen.extend(_snapshot(mark))
        raise RuntimeError("boom")

    token.is_set = exploding_is_set  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="boom"):
        _run(code, scratch=scratch, timeout_s=60, cancel=token)
    assert seen, "the child should have been running when the exception hit"
    assert _wait_dead(seen), [p.pid for p in seen]
```

Add the acceptance-11 repetition (Windows only; about 25 s on `windows-latest`):

```python
@pytest.mark.skipif(sys.platform != "win32", reason="the race was Windows-only")
def test_the_exception_kill_path_holds_50_times_in_a_row(scratch):
    for _ in range(50):
        test_unexpected_exception_kills_the_child_and_propagates(scratch)
```

Every other caller of `_wait_dead` in the file snapshots `psutil.Process` objects with `_snapshot(mark)` while the child runs (children started with `_marked(...)` code) and passes the list; no test uses `psutil.pid_exists` any more.

- [ ] **Step 2: Add the `on_tick` and proxy tests to `tests/unit/test_procs.py`**

```python
def test_on_tick_reports_growing_elapsed_seconds(scratch):
    ticks: list[float] = []
    result = _run("import time; time.sleep(1.2)", scratch=scratch, on_tick=ticks.append)
    assert result.returncode == 0
    assert len(ticks) >= 3 and ticks == sorted(ticks) and ticks[0] >= 0.0


def test_a_raising_on_tick_is_logged_once_and_never_breaks_the_watchdog(scratch, caplog):
    def bad(_elapsed: float) -> None:
        raise ValueError("tick")

    result = _run("import time; time.sleep(0.8)", scratch=scratch, on_tick=bad)
    assert result.returncode == 0 and not result.timed_out
    assert sum("on_tick" in r.getMessage() for r in caplog.records) == 1


def test_scanner_env_adds_the_test_proxy_after_the_scrub(scratch):
    env = scanner_env(scratch, proxy="http://127.0.0.1:9")
    assert {k: env[k] for k in PROXY_ENV_KEYS} == dict.fromkeys(PROXY_ENV_KEYS, "http://127.0.0.1:9")
    assert not [k for k in scanner_env(scratch) if k.upper().endswith("_PROXY")]
```

- [ ] **Step 3: Write `tests/unit/test_winjob.py`**

```python
import subprocess
import sys
from pathlib import Path

import psutil
import pytest

from app.jobs import procs, winjob

BACKEND = Path(__file__).resolve().parents[2]
windows = pytest.mark.skipif(sys.platform != "win32", reason="Job Objects are Windows-only")
SLEEPER = "import time; time.sleep(60)"
# waits for a line on stdin, so the test can assign it to the job before the grandchild exists
PARENT = ("import subprocess, sys, time; sys.stdin.readline(); "
          f"c = subprocess.Popen([sys.executable, '-c', {SLEEPER!r}]); print(c.pid, flush=True); time.sleep(60)")
HELPER = ("import subprocess, sys, time; sys.path.insert(0, sys.argv[1]); from app.jobs import winjob; "
          f"j = winjob.create_job(); c = subprocess.Popen([sys.executable, '-c', {SLEEPER!r}]); "
          "winjob.assign(j, c.pid); print(c.pid, flush=True); time.sleep(60)")


def test_constants():
    assert (winjob.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, winjob.JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
            winjob.JOB_OBJECT_EXTENDED_LIMIT_INFORMATION) == (0x2000, 0x400, 9)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX behaviour")
def test_create_job_is_none_off_windows():
    assert winjob.create_job() is None


def test_kill_tree_terminates_the_job_first(tmp_path, monkeypatch):
    calls: list[int] = []
    monkeypatch.setattr(winjob, "terminate", calls.append)
    proc = subprocess.Popen([sys.executable, "-I", "-c", SLEEPER], cwd=tmp_path,
                            start_new_session=sys.platform != "win32")
    procs.kill_tree(proc, job=7)
    proc.wait(timeout=15)
    assert calls == [7]


@windows
def test_closing_the_job_handle_kills_child_and_grandchild():
    job = winjob.create_job()
    assert job is not None
    p = subprocess.Popen([sys.executable, "-I", "-c", PARENT], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, text=True)
    try:
        assert winjob.assign(job, p.pid)
        p.stdin.write("\n")
        p.stdin.flush()
        tree = [psutil.Process(p.pid), psutil.Process(int(p.stdout.readline()))]
        winjob.close(job)
        assert not psutil.wait_procs(tree, timeout=5)[1]
    finally:
        p.kill()


@windows
def test_a_hard_killed_owner_takes_its_job_children_down():
    helper = subprocess.Popen([sys.executable, "-c", HELPER, str(BACKEND)], stdout=subprocess.PIPE, text=True)
    child = psutil.Process(int(helper.stdout.readline()))
    helper.kill()  # TerminateProcess: like taskkill /F on the backend, no cleanup runs
    assert not psutil.wait_procs([child], timeout=5)[1]


@windows
def test_run_hardened_still_kills_the_tree_when_create_job_fails(tmp_path, monkeypatch):
    monkeypatch.setattr(winjob, "create_job", lambda: None)
    code = ("import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', "
            f"{SLEEPER!r}]); time.sleep(60)")
    result = procs.run_hardened([sys.executable, "-I", "-c", code], cwd=tmp_path, timeout_s=2,
                                env=procs.scanner_env(tmp_path), memory_cap_bytes=2 * 1024**3)
    assert result.timed_out
    leftovers = [c for c in psutil.Process().children(recursive=True) if SLEEPER in " ".join(c.cmdline())]
    assert not psutil.wait_procs(leftovers, timeout=5)[1]
```

- [ ] **Step 4: Run to verify they fail**

Run: `cd backend && uv run pytest -q tests/unit/test_winjob.py tests/unit/test_procs.py`
Expected: FAIL — `ModuleNotFoundError: No module named 'app.jobs.winjob'`, then `TypeError: ... unexpected keyword argument 'on_tick'` / `'proxy'` / `'job'`.

- [ ] **Step 5: Implement `winjob.py` and the `procs.py` changes**

- `winjob.py`: `ctypes.WinDLL("kernel32", use_last_error=True)` loaded lazily inside each function (never at import, so POSIX imports work). Structs per Win32: `JOBOBJECT_BASIC_LIMIT_INFORMATION` (`PerProcessUserTimeLimit`, `PerJobUserTimeLimit`: `c_int64`; `LimitFlags`: `DWORD`; `MinimumWorkingSetSize`, `MaximumWorkingSetSize`: `c_size_t`; `ActiveProcessLimit`: `DWORD`; `Affinity`: `c_size_t`; `PriorityClass`, `SchedulingClass`: `DWORD`), `IO_COUNTERS` (six `c_uint64`), `JOBOBJECT_EXTENDED_LIMIT_INFORMATION` (basic, io, then `ProcessMemoryLimit`, `JobMemoryLimit`, `PeakProcessMemoryUsed`, `PeakJobMemoryUsed`: `c_size_t`). `create_job`: `CreateJobObjectW(None, None)`, `LimitFlags = 0x2000 | 0x400`, `SetInformationJobObject(job, 9, byref(info), sizeof(info))`; no memory limit (the watchdog owns memory). `assign`: `OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, False, pid)`, `AssignProcessToJobObject`, `CloseHandle(process)`. `terminate`: `TerminateJobObject(job, 1)`. `close`: `CloseHandle(job)`. Every failure path calls `_warn_once(msg)` (logger `vibescan.winjob`) and returns the fallback.
- `scanner_env`: after the forbidden-key scrub, `if proxy: env.update(dict.fromkeys(PROXY_ENV_KEYS, proxy))`.
- `kill_tree`: when `job is not None`, `winjob.terminate(job)` first, then the existing `taskkill /T /F` + psutil sweep unchanged.
- `run_hardened`: on win32 `job = winjob.create_job()` before `Popen`, `winjob.assign(job, proc.pid)` right after it; every `kill_tree` call passes `job=job`; a `finally:` calls `winjob.close(job)` when it is not None. In the watchdog loop, after the breach checks and before `time.sleep(poll_s)`: `on_tick(elapsed)` inside `try/except Exception` that logs `"run_hardened: on_tick failed"` once per call of `run_hardened` and stops calling it.

- [ ] **Step 6: Run the tests and the gates**

Run: `cd backend && uv run pytest -q tests/unit/test_winjob.py tests/unit/test_procs.py` then the four gates.
Expected: PASS (Windows-only tests skip on macOS/Linux and run on `windows-latest` in CI).

- [ ] **Step 7: Commit**

```bash
git add backend/app/jobs/winjob.py backend/app/jobs/procs.py backend/tests/unit/test_winjob.py backend/tests/unit/test_procs.py
git commit -m "feat: kill-on-close Job Object, on_tick and test proxy env for scanner children"
```

### Task M2-B02 (PRE-LANE): CI triggers, userns step, weekly mapping workflow, setup probe parity

Runs once on `plan/m2-m4` **before** `feat/m2-lane` and `feat/m4-lane` branch (contract R35); not in the lane WAVES. The controller may cut this task into the pre-lane plan unchanged.

**Files:**
- Create: `.github/workflows/rules-mapping.yml`
- Modify: `.github/workflows/ci.yml` (`on.push.branches` L10; `backend` job: one step before `run: uv run pytest -q`), `setup.sh:442`, `setup.ps1:444` (probe argv only; keep CRLF, ASCII)
- Test: `backend/tests/unit/test_ci_workflow.py`, `backend/tests/unit/test_setup_sh.py:111`, `backend/tests/unit/test_setup_ps1.py:320`

**Interfaces:**
- Consumes: nothing. Produces: push runs for `feat/m2-**` and `feat/m4-**` branches (frontend job only, as today); the M2-B18 `--check --mapping` gate on a weekly schedule.

- [ ] **Step 1: Write the failing tests** (append to `test_ci_workflow.py`; replace the branches assertion in `test_ci_workflow_pushes_of_the_design_pass_branches_run_ci`)

```python
BRANCHES = ("branches: [main, feat/frontend, feat/m0-m1-foundation, feat/design-pass-**, "
            "feat/m2-**, feat/m4-**]")
RULES_YML = REPO_ROOT / ".github" / "workflows" / "rules-mapping.yml"
USERNS = "sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0"


def test_ci_workflow_pushes_of_the_lane_branches_run_ci():
    assert BRANCHES in text()


def test_backend_job_allows_user_namespaces_on_linux_before_pytest():
    body = text()
    backend = body[body.index("  backend:\n") : body.index("  frontend:\n")]
    step = backend[backend.rindex("- name:", 0, backend.index(USERNS)) : backend.index(USERNS)]
    assert "if: runner.os == 'Linux'" in step
    assert backend.index(USERNS) < backend.index("run: uv run pytest -q")


def test_rules_mapping_workflow_is_weekly_and_manual_only():
    body = RULES_YML.read_text(encoding="utf-8")
    for snippet in ("schedule:", "workflow_dispatch:", "runs-on: ubuntu-24.04",
                    "uses: actions/checkout@v7", "uses: astral-sh/setup-uv@v10.3.0",
                    "run: uv sync --frozen --extra semgrep",
                    "run: uv run python ../scripts/fetch_rules.py\n",
                    "run: uv run python ../scripts/fetch_rules.py --check --mapping"):
        assert snippet in body, snippet
    assert "pull_request" not in body and "push:" not in body
    assert "schedule:" not in text()  # ci.yml itself never runs on a schedule
```

In `test_setup_sh.py` next to the `--project-root` assertion add `assert "--no-git-ignore" in out`; same in `test_setup_ps1.py` next to its `--metrics=off --disable-version-check` assertion.

- [ ] **Step 2: Run to verify they fail**

Run: `cd backend && uv run pytest -q tests/unit/test_ci_workflow.py tests/unit/test_setup_sh.py tests/unit/test_setup_ps1.py`
Expected: FAIL on the four new assertions.

- [ ] **Step 3: Implement**

- `ci.yml`: the branches line becomes `BRANCHES` (update the comment above it to name the lane globs); in `backend`, before `- run: uv run pytest -q`, add step `- name: allow unprivileged user namespaces (egress test)` with `if: runner.os == 'Linux'` and `run: sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0`.
- `rules-mapping.yml`: `name: rules mapping`; `on: schedule: - cron: "17 4 * * 1"` and `workflow_dispatch:`; `permissions: contents: read`; env `SEMGREP_SEND_METRICS: "off"`, `SEMGREP_ENABLE_VERSION_CHECK: "0"`; one job `mapping` on `ubuntu-24.04`, `defaults.run.working-directory: backend`, steps checkout@v7, setup-uv@v10.3.0 (cache as in `ci.yml`), the three `run:` lines in the test, in that order.
- `setup.sh:442` / `setup.ps1:444`: insert `--no-git-ignore` right after `--disable-version-check` in the Semgrep probe argv (PowerShell: one more `'--no-git-ignore',` array element; ASCII; CRLF preserved).

- [ ] **Step 4: Run the tests and the gates.** Expected: PASS; `bash -n setup.sh` clean.

- [ ] **Step 5: Commit**

```bash
git add .github/workflows/ci.yml .github/workflows/rules-mapping.yml setup.sh setup.ps1 backend/tests/unit/test_ci_workflow.py backend/tests/unit/test_setup_sh.py backend/tests/unit/test_setup_ps1.py
git commit -m "ci: M2/M4 lane push runs, userns for the egress test, weekly rules mapping"
```

### Task M2-B03: Semgrep settings, rule set loader, rules status, rule-id prefix strip

**Files:**
- Create: `backend/app/scanners/semgrep_rules.py`, `backend/tests/unit/test_semgrep_rules.py`
- Modify: `backend/app/config.py`
- Test: `backend/tests/unit/test_config.py`

**Interfaces:**
- Consumes: `scripts/fetch_rules.py` `check(dest) -> list[str]`, `write_vendor(...)` (tests), `config.REPO_ROOT`.
- Produces: `Settings.semgrep_jobs: int = 0`, `Settings.semgrep_max_memory_mib: int = 0`, `Settings.child_proxy_for_tests: str | None = None`, `config.CHILD_PROXY_ERROR = "VIBESCAN_CHILD_PROXY_FOR_TESTS must be http://127.0.0.1:<port>"`; in `semgrep_rules`: `VENDOR_PACKS = ("default", "nodejsscan")`, `SMOKE_RULES = "smoke.yaml"`, `RULE_ID = re.compile(r"^(\s*)-\s+id:\s*(\S+)")`,

```python
@dataclass(frozen=True)
class RuleSet:
    configs: tuple[Path, ...]          # vendor default, vendor nodejsscan (if present), sorted custom *.yaml/*.yml minus smoke
    known_ids: frozenset[str]
    pack_of: dict[str, str]            # rule id -> "default" | "nodejsscan" | "custom"
    counts: dict[str, int]             # {"default": n, "nodejsscan": n, "custom": n}
    vendor_ok: bool
    @property
    def rule_count(self) -> int        # sum(counts.values())
    @property
    def has_custom(self) -> bool       # counts["custom"] > 0
    @property
    def config_dirs(self) -> tuple[Path, ...]   # distinct parents of configs, in order

def load_ruleset(rules_dir: Path) -> RuleSet
def vendor_problems(vendor_dir: Path) -> list[str]     # fetch_rules.check, cached by file mtimes
def semgrep_rules_status(rules_dir: Path) -> dict      # {available, rule_count, fetched_at, problems}
def strip_config_prefix(check_id: str, known_ids: frozenset[str],
                        config_dirs: Sequence[PurePath] = ()) -> tuple[str, bool]   # (id, unresolved)
```

- [ ] **Step 1: Write the failing config tests** (append to `tests/unit/test_config.py`)

```python
def test_semgrep_settings_default_to_auto(tmp_data_dir):
    s = Settings()
    assert (s.semgrep_jobs, s.semgrep_max_memory_mib, s.child_proxy_for_tests) == (0, 0, None)


@pytest.mark.parametrize("value", ["http://127.0.0.1:8899", "http://127.0.0.1:1", "http://127.0.0.1:65535"])
def test_child_proxy_accepts_loopback_ip_and_port(monkeypatch, tmp_data_dir, value):
    monkeypatch.setenv("VIBESCAN_CHILD_PROXY_FOR_TESTS", value)
    assert Settings().child_proxy_for_tests == value


@pytest.mark.parametrize("value", ["http://localhost:8899", "https://127.0.0.1:8899", "http://127.0.0.1",
                                   "http://10.0.0.1:80", "http://127.0.0.1:0", "http://127.0.0.1:70000",
                                   "http://127.0.0.1:80/x", "socks5://127.0.0.1:1080"])
def test_child_proxy_rejects_everything_else(monkeypatch, tmp_data_dir, value):
    monkeypatch.setenv("VIBESCAN_CHILD_PROXY_FOR_TESTS", value)
    with pytest.raises(ValidationError, match=r"127\.0\.0\.1:<port>"):
        Settings()
```

- [ ] **Step 2: Write the failing rule-set tests** (`tests/unit/test_semgrep_rules.py`)

```python
import os
from pathlib import Path, PureWindowsPath

import pytest

from app.scanners import semgrep_rules
from app.scanners.semgrep_rules import load_ruleset, semgrep_rules_status, strip_config_prefix
from tests.script_helpers import load_script

EVAL = "python.lang.security.audit.eval-detected.eval-detected"
DEFAULT = f"rules:\n  - id: {EVAL}\n    languages: [python]\n  - id: generic.secrets.security.detected-aws-key.detected-aws-key\n    languages: [regex]\n"
NJS = "rules:\n  - id: ajinabraham.njsscan.xss.xss_mustache\n    languages: [javascript]\n"
KNOWN = frozenset({EVAL, "vibescan-test-eval"})


def make_rules(tmp_path: Path, *, vendor: bool = True, custom: dict[str, str] | None = None) -> Path:
    rules = tmp_path / "rules"
    (rules / "custom").mkdir(parents=True)
    (rules / "custom" / "smoke.yaml").write_text("rules:\n  - id: vibescan-smoke-eval\n", encoding="utf-8")
    for name, text in (custom or {}).items():
        (rules / "custom" / name).write_text(text, encoding="utf-8")
    if vendor:
        fr = load_script("fetch_rules")
        fr.write_vendor(rules / "vendor", {"default": DEFAULT, "nodejsscan": NJS},
                        {"default": 2, "nodejsscan": 1}, dict(fr.PACKS))
    return rules


def test_vendor_packs_only(tmp_path):
    rules = make_rules(tmp_path)
    rs = load_ruleset(rules)
    assert rs.configs == (rules / "vendor" / "default.yaml", rules / "vendor" / "nodejsscan.yaml")
    assert rs.known_ids == {EVAL, "generic.secrets.security.detected-aws-key.detected-aws-key",
                            "ajinabraham.njsscan.xss.xss_mustache"}
    assert rs.pack_of["ajinabraham.njsscan.xss.xss_mustache"] == "nodejsscan"
    assert (rs.counts, rs.vendor_ok, rs.rule_count, rs.has_custom) == (
        {"default": 2, "nodejsscan": 1, "custom": 0}, True, 3, False)


def test_custom_rules_are_sorted_and_smoke_is_excluded(tmp_path):
    rules = make_rules(tmp_path, custom={"b.yml": "rules:\n  - id: b-rule\n", "a.yaml": "rules:\n  - id: a-rule\n"})
    rs = load_ruleset(rules)
    assert rs.configs[2:] == (rules / "custom" / "a.yaml", rules / "custom" / "b.yml")
    assert rs.pack_of["a-rule"] == "custom" and "vibescan-smoke-eval" not in rs.known_ids


def test_missing_or_edited_packs_are_not_ok(tmp_path):
    assert load_ruleset(make_rules(tmp_path / "a", vendor=False)).vendor_ok is False
    rules = make_rules(tmp_path / "b")
    with (rules / "vendor" / "default.yaml").open("a", encoding="utf-8") as fh:
        fh.write("# edited\n")
    st = (rules / "vendor" / "default.yaml").stat()  # a later mtime: the cache must re-check
    os.utime(rules / "vendor" / "default.yaml", ns=(st.st_atime_ns, st.st_mtime_ns + 10**9))
    assert load_ruleset(rules).vendor_ok is False
    assert "sha256 mismatch for default.yaml (file changed since it was fetched)" in semgrep_rules_status(rules)["problems"]


def test_rules_status(tmp_path):
    status = semgrep_rules_status(make_rules(tmp_path))
    assert (status["available"], status["rule_count"], status["problems"]) == (True, 3, [])
    assert status["fetched_at"].endswith("Z")
    gone = semgrep_rules_status(make_rules(tmp_path / "x", vendor=False))
    assert gone == {"available": False, "rule_count": None, "fetched_at": None,
                    "problems": ["manifest.json is missing (run scripts/fetch_rules.py)"]}


def test_vendor_check_is_cached_by_file_mtimes(tmp_path, monkeypatch):
    rules = make_rules(tmp_path)
    calls = []
    real = semgrep_rules._fetch_rules().check
    monkeypatch.setattr(semgrep_rules._fetch_rules(), "check", lambda d: calls.append(d) or real(d))
    semgrep_rules.vendor_problems.cache_clear()
    load_ruleset(rules), load_ruleset(rules)
    assert len(calls) == 1


@pytest.mark.parametrize("raw,expected", [
    (f"Users.x.ali.backend.rules.vendor.{EVAL}", EVAL),
    (f"C:.Users.x.ali.backend.rules.vendor.{EVAL}", EVAL),
    (f"rules.vendor.{EVAL}", EVAL),
    ("tmp.pytest-1.rules.vibescan-test-eval", "vibescan-test-eval"),
    (EVAL, EVAL),
])
def test_strip_config_prefix_finds_the_known_suffix(raw, expected):
    assert strip_config_prefix(raw, KNOWN) == (expected, False)


def test_strip_config_prefix_falls_back_to_a_config_directory():
    assert strip_config_prefix("Users.x.rules.custom.new-rule", KNOWN, [Path("/Users/x/rules/custom")]) == ("new-rule", False)
    assert strip_config_prefix("C:.Users.x.rules.custom.new-rule", KNOWN,
                               [PureWindowsPath(r"C:\Users\x\rules\custom")]) == ("new-rule", False)


def test_an_unknown_id_is_kept_and_flagged():
    assert strip_config_prefix("foo.bar", KNOWN) == ("foo.bar", True)
```

- [ ] **Step 3: Run to verify they fail**

Run: `cd backend && uv run pytest -q tests/unit/test_config.py tests/unit/test_semgrep_rules.py`
Expected: FAIL — `ModuleNotFoundError: No module named 'app.scanners.semgrep_rules'`; config tests fail on the missing fields.

- [ ] **Step 4: Implement**

- `config.py`: the three fields; `@field_validator("child_proxy_for_tests")` that passes `None` and otherwise requires `re.fullmatch(r"http://127\.0\.0\.1:(\d{1,5})", v)` with port 1..65535, else `ValueError(CHILD_PROXY_ERROR)`.
- `semgrep_rules._fetch_rules()`: `functools.cache`d `importlib.util.spec_from_file_location("vibescan_fetch_rules", REPO_ROOT / "scripts" / "fetch_rules.py")` module.
- `vendor_problems(vendor_dir)`: cached on `(vendor_dir, st_mtime_ns or None of manifest.json, default.yaml, nodejsscan.yaml)` through an inner `functools.lru_cache(maxsize=8)` helper (expose `vendor_problems.cache_clear`); returns `_fetch_rules().check(vendor_dir)`.
- `load_ruleset`: ids by `RULE_ID` per line (no YAML parse); `vendor_ok = both packs exist and not vendor_problems(rules_dir / "vendor")`.
- `semgrep_rules_status`: `available = not problems`; `rule_count` = sum of manifest `packs.*.rules` when the manifest parses, else `None`; `fetched_at` = the `default` pack's `fetched_at` string or `None`.
- `strip_config_prefix`: split on `.`; return the first suffix `parts[i:]` (left to right) whose join is in `known_ids`; else, for each config dir, `prefix = ".".join(p for p in dir.parts if p not in (dir.anchor, "/", "\\"))`, compare after dropping a leading `<letter>:.` from `check_id`, strip the longest matching `prefix + "."`; else `(check_id, True)`.

- [ ] **Step 5: Run the tests and the gates.** Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add backend/app/config.py backend/app/scanners/semgrep_rules.py backend/tests/unit/test_config.py backend/tests/unit/test_semgrep_rules.py
git commit -m "feat: Semgrep settings, rule set loader, rules status and config-prefix strip"
```

### Task M2-B04: Fingerprints v2

**Files:**
- Create: `backend/app/findings/fingerprint.py`, `backend/tests/unit/test_fingerprint.py`

**Interfaces:**
- Consumes: `FindingDraft` (`findings/schema.py`), ORM `Finding` columns (`source_tool, rule_id, file, line_start, line_end, context_json, snippet, evidence_json, fingerprint, id`).
- Produces:

```python
FP_PREFIX = "2:"
NORM_MAX_CHARS = 2000
RADIUS = 10

@dataclass(frozen=True)
class FpItem:
    source_tool: str
    rule_id: str
    file: str | None
    line_start: int | None
    line_end: int | None
    context: tuple[str, ...]
    snippet: str
    kind: str | None = None     # evidence.kind, analyzer meta rows only
    path: str | None = None     # evidence.path, analyzer meta rows only

def item_from_draft(d: FindingDraft) -> FpItem
def item_from_row(row) -> FpItem                     # Finding ORM row (or any object with its columns)
def norm_lines(lines: Iterable[str]) -> str          # " ".join(l.split()), drop empty, "\n"-joined, [:2000]
def matched_lines(item: FpItem) -> list[str]         # spec §7.2 slice; snippet.splitlines() fallback
def assign_fingerprints(items: Sequence[FpItem]) -> list[str]
def content_key(item: FpItem) -> str | None          # sha256(tool \x1f rule_key \x1f norm(matched))[:32]; None if file is None or text empty
def is_v1(fp: str) -> bool                           # re.fullmatch(r"[0-9a-f]{40}", fp)
def is_v2(fp: str) -> bool                           # fp.startswith("2:")
def base_key(fp: str) -> str                         # fp.split(".", 1)[0]
def row_fingerprints(rows: Sequence) -> dict[int, str]   # v2 stored; v1 recomputed over all v1 rows given; other strings as stored
```

`base = sha256("v2\x1f" + source_tool + "\x1f" + rule_key + "\x1f" + (file or "") + "\x1f" + norm(matched)).hexdigest()[:32]`, `rule_key = rule_id`, plus `"|" + (kind or "") + "|" + (path or "")` when `source_tool == "analyzer"`. Groups of >= 2 equal bases all get `"." + nb[:8]`, `nb = sha256(norm([prev_nonblank]) + "\x1f" + norm([next_nonblank])).hexdigest()` over the nearest non-blank context lines just outside the matched range; still-equal subgroups sorted by `line_start` keep no ordinal for the first and get `"." + str(k)` (k = 1, 2, ...) after.

- [ ] **Step 1: Write the failing tests**

```python
import json
import re
from types import SimpleNamespace

from app.findings.fingerprint import (FpItem, assign_fingerprints, base_key, content_key, is_v1, is_v2,
                                      item_from_row, row_fingerprints)

FP_RE = re.compile(r"^2:[0-9a-f]{32}(\.[0-9a-f]{8}(\.\d+)?)?$")


def at(line: int, code: str = "cur.execute(q)", *, before: str = "def f():", after: str = "return rows",
       tool: str = "bandit", rule: str = "B608", file: str | None = "app.py", **kw) -> FpItem:
    first = max(1, line - 10)
    ctx = ("# pad",) * (line - first - 1) + (before, code, after)
    return FpItem(tool, rule, file, line, line, ctx, code, **kw)


def test_moving_code_keeps_the_fingerprint():
    assert assign_fingerprints([at(30)]) == assign_fingerprints([at(80)])


def test_indentation_only_changes_keep_it_and_edits_change_it():
    assert assign_fingerprints([at(30)]) == assign_fingerprints([at(30, "    cur.execute(q)")])
    assert assign_fingerprints([at(30)]) != assign_fingerprints([at(30, "cur.execute(q2)")])


def test_two_identical_matches_get_distinct_neighbour_suffixes():
    a, b = assign_fingerprints([at(10, before="a = 1"), at(40, before="b = 2")])
    assert a != b and base_key(a) == base_key(b) and a.count(".") == b.count(".") == 1


def test_identical_neighbours_fall_back_to_ordinals_by_line():
    late, early = assign_fingerprints([at(40), at(10)])
    assert early.count(".") == 1 and late == early + ".1"


def test_format_and_length():
    fps = assign_fingerprints([at(12), at(20), at(33), at(9, tool="semgrep", rule="x.y")])
    assert all(FP_RE.match(fp) and len(fp) <= 46 and fp.count(":") == 1 and is_v2(fp) for fp in fps)
    assert is_v1("a" * 40) and not is_v1("fp1") and not is_v2("a" * 40)


def test_tool_rule_and_file_are_in_the_key():
    base = assign_fingerprints([at(5)])
    assert base != assign_fingerprints([at(5, tool="semgrep")])
    assert base != assign_fingerprints([at(5, rule="B102")])
    assert base != assign_fingerprints([at(5, file="other.py")])


def test_analyzer_meta_rows_key_on_kind_and_path():
    one = FpItem("analyzer", "vibescan.meta.x", "a.zip", None, None, (), "", "nested_archive", "a.zip")
    two = FpItem("analyzer", "vibescan.meta.x", "a.zip", None, None, (), "", "quarantined_scanner_config", "a.zip")
    assert assign_fingerprints([one]) != assign_fingerprints([two])


def test_snippet_is_used_without_context_and_content_key_ignores_file_and_lines():
    no_ctx = FpItem("bandit", "B608", "app.py", 30, 30, (), "cur.execute(q)")
    assert assign_fingerprints([no_ctx]) == assign_fingerprints([at(30)])  # same matched text
    assert content_key(no_ctx) == content_key(at(77, file="moved.py"))
    assert content_key(at(5, file=None)) is None


def test_a_v1_row_is_recomputed_from_its_stored_context_and_v2_rows_are_kept():
    item = at(30)
    row = SimpleNamespace(id=1, fingerprint="b" * 40, source_tool="bandit", rule_id="B608", file="app.py",
                          line_start=30, line_end=30, context_json=json.dumps(list(item.context)),
                          snippet=item.snippet, evidence_json="{}")
    kept = SimpleNamespace(**{**vars(row), "id": 2, "fingerprint": "2:" + "c" * 32})
    opaque = SimpleNamespace(**{**vars(row), "id": 3, "fingerprint": "fp1"})
    assert item_from_row(row) == item
    assert row_fingerprints([row, kept, opaque]) == {1: assign_fingerprints([item])[0],
                                                     2: "2:" + "c" * 32, 3: "fp1"}
```

- [ ] **Step 2: Run to verify they fail**

Run: `cd backend && uv run pytest -q tests/unit/test_fingerprint.py`
Expected: FAIL — `ModuleNotFoundError: No module named 'app.findings.fingerprint'`.

- [ ] **Step 3: Implement `fingerprint.py`** per the Interfaces block. `item_from_row` reads `context_json`/`evidence_json` with `json.loads` (unreadable -> `()` / `{}`). Matched lines use the stored, already 400-char-truncated context, so the fresh path and the row path give the same string.

- [ ] **Step 4: Run the tests and the gates.** Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/app/findings/fingerprint.py backend/tests/unit/test_fingerprint.py
git commit -m "feat: line-insensitive v2 finding fingerprints"
```

### Task M2-B05: Exact dedupe and cross-tool merge

**Files:**
- Modify: `backend/app/findings/dedupe.py` (add below the v1 helpers; `fingerprint`/`dedupe` stay until M2-B14)
- Test: `backend/tests/unit/test_merge.py` (new)

**Interfaces:**
- Consumes: `FindingDraft`; `scoring.SEVERITY_ORDER`.
- Produces:

```python
TOOL_ORDER = ("bandit", "semgrep", "analyzer", "ai")
CONFIDENCE_ORDER = ("low", "medium", "high")

@dataclass(frozen=True)
class ExistingRow:            # a stored finding, loaded by store.persist_drafts
    id: int; source_tool: str; rule_id: str; file: str | None; category: str
    line_start: int | None; line_end: int | None; severity: str; severity_static: str | None
    confidence: str; cwe: str | None; title: str; evidence: dict; fingerprint: str

@dataclass(frozen=True)
class MergeGroup:
    primary: FindingDraft | ExistingRow
    members: list[FindingDraft]          # non-primary new drafts folded in (may be empty)

@dataclass(frozen=True)
class MergePlan:
    groups: list[MergeGroup]             # existing primaries only when they gained members; then new
                                         # primaries in the order of their first draft

@dataclass(frozen=True)
class Combined:
    severity: str; severity_static: str; confidence: str; cwe: str | None; evidence: dict

def dedupe_exact(drafts: list[FindingDraft]) -> list[FindingDraft]   # key (tool, rule, file, ls, le); keep first
def same_issue(a, b) -> bool                                          # spec §6.4 rule
def merge_drafts(existing: Sequence[ExistingRow], incoming: Sequence[FindingDraft]) -> MergePlan
def combine(primary: FindingDraft | ExistingRow, members: Sequence[FindingDraft],
            member_fps: Sequence[str]) -> Combined
```

`same_issue`: both `file` not None and equal, same `category`, category not `meta`; then different tools with overlapping `[line_start, line_end]` (end None -> start), or same tool, different `rule_id`, same `line_start`. Grouping is transitive (union-find over existing + incoming); a group with an existing row keeps the lowest `(TOOL_ORDER, rule_id, line_start, id)` existing row as primary; otherwise the lowest `(TOOL_ORDER index, rule_id, line_start)` draft.

- [ ] **Step 1: Write the failing tests**

```python
import itertools

from app.findings.dedupe import ExistingRow, combine, dedupe_exact, merge_drafts
from app.findings.schema import FindingDraft


def d(tool="bandit", rule="B608", ls=25, le=25, *, category="injection", file="app.py",
      severity="medium", confidence="medium", cwe="CWE-89", title="SQL") -> FindingDraft:
    return FindingDraft(category=category, title=title, severity=severity, confidence=confidence, cwe=cwe,
                        owasp="A03:2021", file=file, line_start=ls, line_end=le, snippet="q",
                        source_tool=tool, rule_id=rule, severity_static=severity, evidence={"tool": tool})


def test_dedupe_exact_keeps_the_first():
    first, other = d(title="first"), d(ls=26, le=26)
    assert dedupe_exact([first, d(title="second"), other]) == [first, other]


def test_cross_tool_overlap_merges_without_cwe_equality():
    plan = merge_drafts([], [d(), d("semgrep", "python.x.tainted-sql-string", 24, 26, cwe="CWE-704")])
    assert len(plan.groups) == 1 and plan.groups[0].primary.source_tool == "bandit"
    assert [m.rule_id for m in plan.groups[0].members] == ["python.x.tainted-sql-string"]


def test_same_tool_needs_the_same_line_start():
    assert len(merge_drafts([], [d("semgrep", "r.a", 25, 27), d("semgrep", "r.b", 26, 26)]).groups) == 2
    plan = merge_drafts([], [d("semgrep", "r.b"), d("semgrep", "r.a"), d("semgrep", "r.c")])
    assert len(plan.groups) == 1 and plan.groups[0].primary.rule_id == "r.a"


def test_other_category_file_meta_or_fileless_never_merge():
    for b in (d("semgrep", "s", category="exposure"), d("semgrep", "s", file="b.py")):
        assert len(merge_drafts([], [d(), b]).groups) == 2
    meta = [d(category="meta", rule="m1"), d("analyzer", "m2", category="meta")]
    assert len(merge_drafts([], meta).groups) == 2
    assert len(merge_drafts([], [d(file=None), d("semgrep", "s", file=None)]).groups) == 2


def test_primary_does_not_depend_on_input_order():
    drafts = [d("semgrep", "s.z"), d(rule="B608"), d(rule="B102")]
    for perm in itertools.permutations(drafts):
        (group,) = merge_drafts([], list(perm)).groups
        assert (group.primary.source_tool, group.primary.rule_id) == ("bandit", "B102")


def test_an_existing_row_stays_primary():
    row = ExistingRow(7, "bandit", "B608", "app.py", "injection", 25, 25, "medium", "medium", "medium",
                      "CWE-89", "SQL", {"tool": "bandit"}, "2:" + "a" * 32)
    (group,) = merge_drafts([row], [d("semgrep", "s.a")]).groups
    assert group.primary is row and [m.rule_id for m in group.members] == ["s.a"]
    assert merge_drafts([row], [d(file="b.py")]).groups[0].primary.file == "b.py"


def test_combine_takes_the_max_and_corroborates_across_tools():
    out = combine(d(severity="medium", confidence="medium"),
                  [d("semgrep", "s.a", severity="high", confidence="low", title="Tainted SQL string")],
                  ["2:" + "b" * 32])
    assert (out.severity, out.severity_static, out.confidence, out.cwe) == ("high", "high", "high", "CWE-89")
    assert out.evidence["tools"] == ["bandit", "semgrep"]
    assert out.evidence["merged"] == [{"tool": "semgrep", "rule_id": "s.a", "fingerprint": "2:" + "b" * 32,
                                       "severity": "high", "title": "Tainted SQL string"}]


def test_same_tool_merge_does_not_corroborate_and_cwe_falls_back():
    out = combine(d("semgrep", "r.a", cwe=None, confidence="medium"), [d("semgrep", "r.b", cwe="CWE-95")], ["2:x"])
    assert (out.confidence, out.cwe, out.evidence["tools"]) == ("medium", "CWE-95", ["semgrep"])


def test_combine_into_an_existing_row_appends_to_its_merged_list():
    row = ExistingRow(7, "bandit", "B608", "app.py", "injection", 25, 25, "high", "high", "high", "CWE-89",
                      "SQL", {"tool": "bandit", "tools": ["bandit"], "merged": [{"tool": "bandit", "rule_id": "B102",
                      "fingerprint": "2:y", "severity": "low", "title": "Exec"}]}, "2:" + "a" * 32)
    out = combine(row, [d("semgrep", "s.a")], ["2:z"])
    assert [m["fingerprint"] for m in out.evidence["merged"]] == ["2:y", "2:z"] and out.confidence == "high"
```

- [ ] **Step 2: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/test_merge.py`. Expected: FAIL — `ImportError: cannot import name 'ExistingRow'`.

- [ ] **Step 3: Implement** per the Interfaces block. `combine`: severity/severity_static = max by `SEVERITY_ORDER` (`severity_static or severity`); confidence = max, then one step up (cap `high`) when the distinct tools of primary + members are >= 2; `evidence = {**primary.evidence, "tools": sorted(distinct tools incl. any already in evidence.tools), "merged": [*existing merged, *{tool, rule_id, fingerprint, severity, title} per member]}`.

- [ ] **Step 4: Run the tests and the gates.** Expected: PASS (`test_dedupe_scoring.py` untouched and green).

- [ ] **Step 5: Commit**

```bash
git add backend/app/findings/dedupe.py backend/tests/unit/test_merge.py
git commit -m "feat: exact dedupe and cross-tool merge of finding drafts"
```

### Task M2-B06: `persist_drafts` body (dedupe, merge, v2 fingerprints, one transaction)

**Files:**
- Modify: `backend/app/findings/store.py` (body of the foundation's `persist_drafts`; dataclasses and signature unchanged, R25)
- Test: `backend/tests/unit/test_store.py` (new)

**Interfaces:**
- Consumes: M2-B04 `item_from_draft`, `assign_fingerprints`; M2-B05 `ExistingRow`, `dedupe_exact`, `merge_drafts`, `combine`; foundation `StoredFinding`, `PersistResult`.
- Produces: `persist_drafts(sf, scan_id, drafts, *, check=None) -> PersistResult` with: `inserted` = new rows in the order of their first draft; `len(inserted) + merged == len(drafts)`; `store.CHECK_EVERY = 200`; `store.COLLISION_SUFFIX = ".x"`.

- [ ] **Step 1: Write the failing tests**

```python
import json

import pytest
from sqlalchemy import select

from app.db.models import Finding, Scan
from app.db.session import SessionFactory, init_db, make_engine
from app.findings.fingerprint import assign_fingerprints, item_from_draft
from app.findings.store import persist_drafts
from app.jobs.cancel import ScanCancelled
from tests.unit.test_merge import d


@pytest.fixture
def sf(settings):
    settings.ensure_dirs()
    engine = make_engine(settings.db_path)
    init_db(engine)
    factory = SessionFactory(engine)
    with factory() as s:
        s.add(Scan(id="s1", mode="full", status="running", phase="bandit", progress_pct=20))
        s.commit()
    yield factory
    engine.dispose()


def rows(sf) -> list[Finding]:
    with sf() as s:
        return list(s.scalars(select(Finding).where(Finding.scan_id == "s1").order_by(Finding.id)))


def test_inserts_new_rows_with_v2_fingerprints_in_draft_order(sf):
    result = persist_drafts(sf, "s1", [d(ls=9, le=9, title="A"), d(rule="B102", ls=40, le=40, title="B")])
    assert [f.title for f in result.inserted] == ["A", "B"] and result.merged == 0
    stored = rows(sf)
    assert [r.id for r in stored] == [f.id for f in result.inserted]
    assert all(r.fingerprint.startswith("2:") and r.status == "open" for r in stored)
    assert json.loads(stored[0].evidence_json)["tool"] == "bandit" and stored[0].severity_static == "medium"


def test_a_later_semgrep_phase_merges_into_the_bandit_row(sf):
    (bandit,) = persist_drafts(sf, "s1", [d()]).inserted
    before = rows(sf)[0].fingerprint
    result = persist_drafts(sf, "s1", [d("semgrep", "s.sqli", 24, 26, severity="high")])
    assert (result.inserted, result.merged) == ([], 1)
    (row,) = rows(sf)
    ev = json.loads(row.evidence_json)
    assert (row.id, row.fingerprint, row.severity, ev["tools"]) == (bandit.id, before, "high", ["bandit", "semgrep"])
    assert ev["merged"][0]["rule_id"] == "s.sqli" and ev["merged"][0]["fingerprint"].startswith("2:")


def test_counts_always_add_up(sf):
    drafts = [d(), d(title="dup"), d("semgrep", "s.a"), d("semgrep", "s.b"), d(file="b.py")]
    result = persist_drafts(sf, "s1", drafts)
    assert len(result.inserted) + result.merged == len(drafts) == 5 and len(result.inserted) == 2


def test_check_runs_every_200_drafts_and_a_cancel_writes_nothing(sf):
    calls = []
    persist_drafts(sf, "s1", [d(ls=n, le=n) for n in range(1, 451)], check=lambda: calls.append(1))
    assert len(calls) == 3

    def cancel():
        raise ScanCancelled()

    with sf() as s:
        s.query(Finding).delete()
        s.commit()
    with pytest.raises(ScanCancelled):
        persist_drafts(sf, "s1", [d()], check=cancel)
    assert rows(sf) == []


def test_a_fingerprint_collision_gets_a_suffix_instead_of_failing(sf, caplog):
    draft = d()
    taken = assign_fingerprints([item_from_draft(draft)])[0]
    with sf() as s:  # same fingerprint, different file: no merge, but the UNIQUE key would clash
        s.add(Finding(scan_id="s1", fingerprint=taken, category="exposure", title="x", severity="low",
                      confidence="low", source_tool="bandit", rule_id="B105", status="open", file="z.py"))
        s.commit()
    assert len(persist_drafts(sf, "s1", [draft]).inserted) == 1
    assert rows(sf)[-1].fingerprint == taken + ".x1" and "collision" in caplog.text
```

- [ ] **Step 2: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/test_store.py`. Expected: FAIL — the stub writes v1 (40-hex) fingerprints and does not merge across tools.

- [ ] **Step 3: Implement the body**

One session, one commit: load the scan's rows into `ExistingRow`s (evidence via `json.loads`, bad JSON -> `{}`); `dedupe_exact`, then drop drafts whose `(tool, rule, file, ls, le)` equals an existing row (counted as merged); `merge_drafts`; `fps = assign_fingerprints([item_from_draft(x) for x in kept])`; for each group, `combine(primary, members, member_fps)`; existing primary -> update `severity`, `severity_static`, `confidence`, `cwe`, `evidence_json` only (never AI mirror columns, R24); new primary -> insert with the columns the stub writes plus the combined fields; a fingerprint already used in the scan (or this batch) gets `".x" + str(n)` (n = 1, 2, ...) and one `log.warning("fingerprint collision ...")`; `flush()` then build `StoredFinding`s; `check()` before items 0, 200, 400, ... of the incoming list.

- [ ] **Step 4: Run the tests and the gates.** Expected: PASS, including the foundation's `test_hooks.py` persist test and `test_run_scan.py`.

- [ ] **Step 5: Commit**

```bash
git add backend/app/findings/store.py backend/tests/unit/test_store.py
git commit -m "feat: persist_drafts merges across tools and stores v2 fingerprints"
```

### Task M2-B07: Tiered carry-forward (exact, alias, base, content)

**Files:**
- Modify: `backend/app/findings/carry_forward.py`, `backend/tests/seed.py` (`seed_finding` gains optional `file`, `line_start`, `line_end`, `snippet`, `context`, `evidence` keywords; additive)
- Test: `backend/tests/unit/test_carry_forward.py`

**Interfaces:**
- Consumes: M2-B04 `row_fingerprints`, `base_key`, `content_key`, `item_from_row`.
- Produces: `CarryResult(previous_scan_id, carried, resolved, matched_exact: int = 0, matched_base: int = 0, matched_content: int = 0)`; `carry_forward(s, scan_id, now, coverage) -> CarryResult` (signature unchanged); `match_previous(previous_rows: Sequence, new_rows: Sequence) -> dict[int, int]` (contract R41: pure, no session; rows are `Finding` objects or anything with their columns; returns `{new_id: old_id}`; `carry_forward` calls it and does nothing else to match; M4 reuses it for AI carry-forward, so it must accept rows of any `source_tool`); `match_previous_counted(previous_rows, new_rows) -> tuple[dict[int, int], dict[str, int]]` (the same mapping plus `{"exact": n, "base": n, "content": n}`; `match_previous` returns its first element).

Matching, over the previous done scan's rows (old) and this scan's rows (new), each row used at most once, old rows tried in id order: tier 1 — a new key set `{fp} ∪ evidence.merged[].fingerprint` intersects an old key set; tier 2 — among unmatched rows, a `base_key` shared by exactly one old and one new row; tier 3 — among still unmatched, a non-None `content_key` shared by exactly one old and one new row whose `file` differs. A matched old row in `CARRY_STATUSES` copies `status` + `status_changed_at`; an old `OPEN_STATUSES` row with no match and `coverage[category] == "ran"` gets `resolved_at = now`, **except** AI suggestion rows (`source_tool == "ai"`), which are never resolved (contract R33).

- [ ] **Step 1: Write the failing tests** (append to `tests/unit/test_carry_forward.py`; the existing opaque-fingerprint tests stay as they are and must stay green)

```python
import json
from types import SimpleNamespace

from app.findings import carry_forward as carry_forward_mod
from app.findings.carry_forward import match_previous
from app.findings.fingerprint import FpItem, assign_fingerprints

CTX = ["def f(q):", "cur.execute(q)", "return rows"]


def fp(line=2, file="app.py", before="def f(q):", code="cur.execute(q)") -> str:
    first = max(1, line - 10)
    ctx = ("# pad",) * (line - first - 1) + (before, code, "return rows")
    return assign_fingerprints([FpItem("bandit", "B608", file, line, line, ctx, code)])[0]


def seed_at(sf, scan_id, *, line=2, file="app.py", status="open", fingerprint=None, evidence=None):
    first = max(1, line - 10)
    ctx = ["# pad"] * (line - first - 1) + CTX
    return seed_finding(sf, scan_id, fingerprint=fingerprint or fp(line, file), status=status, file=file,
                        line_start=line, line_end=line, snippet="cur.execute(q)", context=ctx,
                        evidence=evidence or {"tool": "bandit"})


def scans(sf):
    pid = seed_project(sf, "p")
    return (seed_scan(sf, pid, created_at=NOW - timedelta(days=3)),
            seed_scan(sf, pid, status="running", created_at=NOW))


def status_of(sf, finding_id):
    with sf() as s:
        return s.get(Finding, finding_id).status, s.get(Finding, finding_id).resolved_at


def test_moved_code_carries_through_the_exact_tier(sf):
    old, new = scans(sf)
    seed_at(sf, old, line=2, status="false_positive")
    moved = seed_at(sf, new, line=12)
    result = _run(sf, new)
    assert status_of(sf, moved)[0] == "false_positive" and (result.carried, result.matched_exact) == (1, 1)


def test_a_v1_old_row_matches_its_recomputed_v2_value(sf):
    old, new = scans(sf)
    seed_at(sf, old, status="accepted_risk", fingerprint="e" * 40)
    row = seed_at(sf, new)
    assert _run(sf, new).matched_exact == 1 and status_of(sf, row)[0] == "accepted_risk"


def test_the_base_tier_matches_when_a_lone_duplicate_disappears(sf):
    old, new = scans(sf)
    seed_at(sf, old, status="false_positive", fingerprint=fp() + ".1a2b3c4d")
    row = seed_at(sf, new)
    result = _run(sf, new)
    assert status_of(sf, row)[0] == "false_positive" and result.matched_base == 1


def test_an_alias_from_evidence_merged_matches(sf):
    old, new = scans(sf)
    seed_at(sf, old, status="dismissed", fingerprint="2:" + "9" * 32)
    row = seed_at(sf, new, evidence={"tool": "bandit", "tools": ["bandit", "semgrep"],
                                     "merged": [{"tool": "semgrep", "fingerprint": "2:" + "9" * 32}]})
    _run(sf, new)
    assert status_of(sf, row)[0] == "dismissed"


def test_an_old_row_matches_at_most_one_new_row(sf):
    old, new = scans(sf)
    seed_at(sf, old, status="false_positive")
    a, b = seed_at(sf, new), seed_at(sf, new, fingerprint=fp() + ".x1")
    _run(sf, new)
    assert sorted([status_of(sf, a)[0], status_of(sf, b)[0]]) == ["false_positive", "open"]


def test_unmatched_old_rows_resolve_only_when_their_category_ran(sf):
    old, new = scans(sf)
    gone = seed_at(sf, old, line=5, fingerprint="2:" + "1" * 32)
    _run(sf, new, coverage={"injection": "partial"})
    assert status_of(sf, gone)[1] is None
    _run(sf, new, coverage={"injection": "ran"})
    assert status_of(sf, gone)[1] is not None


def test_ai_suggestions_are_never_resolved(sf):  # R33
    old, new = scans(sf)
    ai = seed_finding(sf, old, fingerprint="2:" + "7" * 32, source_tool="ai", rule_id="ai.review")
    assert _run(sf, new, coverage={"injection": "ran"}).resolved == 0
    assert status_of(sf, ai)[1] is None


def row(id_, line=2, file="app.py", *, fingerprint=None, evidence=None):
    first = max(1, line - 10)
    ctx = ["# pad"] * (line - first - 1) + CTX
    return SimpleNamespace(id=id_, fingerprint=fingerprint or fp(line, file), source_tool="bandit",
                           rule_id="B608", file=file, line_start=line, line_end=line, snippet="cur.execute(q)",
                           context_json=json.dumps(ctx), evidence_json=json.dumps(evidence or {}), category="injection")


def test_match_previous_is_pure_and_maps_new_ids_to_old_ids():  # R41
    old = [row(1), row(3, file="utils.py")]
    new = [row(10, line=12), row(12, file="helpers.py")]
    assert match_previous(old, new) == {10: 1, 12: 3}  # exact tier, then content tier
    twins = [row(4, file="a.py"), row(5, file="b.py")]
    assert match_previous(twins, [row(13, file="c.py"), row(14, file="d.py")]) == {}  # content key not unique
    assert match_previous([], new) == {} and match_previous(old, []) == {}


def test_carry_forward_matches_only_through_match_previous(sf, monkeypatch):  # R41
    old, new = scans(sf)
    seed_at(sf, old, status="false_positive")
    moved = seed_at(sf, new, line=12)
    monkeypatch.setattr(carry_forward_mod, "match_previous_counted", lambda o, n: ({}, {}))
    assert _run(sf, new).carried == 0 and status_of(sf, moved)[0] == "open"


def test_renamed_file_keeps_triage_through_the_content_tier(sf):  # Review Focus 4
    old, new = scans(sf)
    before = seed_at(sf, old, file="utils.py", status="false_positive")
    after = seed_at(sf, new, file="helpers.py")
    result = _run(sf, new)
    assert status_of(sf, after)[0] == "false_positive" and status_of(sf, before)[1] is None
    assert (result.matched_content, result.resolved) == (1, 0)
```

(`_run`, `NOW`, `seed_scan`, `seed_project`, `seed_finding` are the file's existing helpers; a `running` new scan is what the pipeline has at carry-forward time.)

- [ ] **Step 2: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/test_carry_forward.py`. Expected: FAIL — `TypeError: seed_finding() got an unexpected keyword argument 'file'`, then the tier assertions.

- [ ] **Step 3: Implement** the tiers per the Interfaces block inside `match_previous_counted` (pure: it reads only the row attributes), then rewrite `carry_forward` to load both scans' rows, call it, and apply statuses/resolution from its result (`seed_finding` writes `context_json=json.dumps(context or [])`, `evidence_json=json.dumps(evidence or {})`). Keep the previous-scan selection and statuses exactly as today.

- [ ] **Step 4: Run the tests and the gates.** Expected: PASS (old tests included).

- [ ] **Step 5: Commit**

```bash
git add backend/app/findings/carry_forward.py backend/tests/seed.py backend/tests/unit/test_carry_forward.py
git commit -m "feat: tiered carry-forward that survives moved code, merges and renames"
```

### Task M2-B08: `parse_semgrep_json`

**Files:**
- Modify: `backend/app/scanners/parsers.py`
- Test: `backend/tests/unit/test_parsers_semgrep.py` (new)

**Interfaces:**
- Consumes: nothing.
- Produces:

```python
@dataclass(frozen=True)
class SemgrepResult:
    check_id: str; path: str; start_line: int; start_col: int; end_line: int; end_col: int
    severity: str; message: str; metadata: dict        # metadata: a dict, else {}

@dataclass(frozen=True)
class SemgrepError:
    code: int | None; level: str; types: tuple[str, ...]; message: str; path: str | None

@dataclass(frozen=True)
class SemgrepOutput:
    results: list[SemgrepResult]; errors: list[SemgrepError]; scanned: list[str]
    version: str | None; skipped_results: int          # malformed results that were skipped

def parse_semgrep_json(data: bytes) -> SemgrepOutput  # ValueError("semgrep output is not valid JSON") only
```

`extra.lines` and `extra.fingerprint` are never read (OSS writes `"requires login"` there). `severity` = `extra.severity`, else `metadata.severity`, else `""`. `types` = `(type,)` for a string, the string items for a list.

- [ ] **Step 1: Write the failing tests**

```python
import json

import pytest

from app.scanners.parsers import SemgrepError, parse_semgrep_json

RESULT = {"check_id": "Users.x.rules.vendor.python.lang.security.audit.eval-detected.eval-detected",
          "path": "/ws/src/app.py", "start": {"line": 25, "col": 5}, "end": {"line": 25, "col": 19},
          "extra": {"severity": "WARNING", "message": "eval", "lines": "requires login",
                    "fingerprint": "requires login", "metadata": {"cwe": ["CWE-95"], "category": "security"}}}


def doc(**kw) -> bytes:
    base = {"version": "1.181.0", "results": [RESULT], "errors": [], "paths": {"scanned": ["/ws/src/app.py"]}}
    return json.dumps({**base, **kw}).encode()


def test_reads_results_paths_and_version():
    out = parse_semgrep_json(doc())
    (r,) = out.results
    assert (r.path, r.start_line, r.start_col, r.end_line, r.end_col, r.severity, r.message) == (
        "/ws/src/app.py", 25, 5, 25, 19, "WARNING", "eval")
    assert r.metadata["cwe"] == ["CWE-95"] and "requires login" not in repr(r)
    assert (out.scanned, out.version, out.skipped_results) == (["/ws/src/app.py"], "1.181.0", 0)


def test_malformed_results_are_skipped_and_counted():
    bad = [{"check_id": 3}, {"path": "x"}, "nope", {**RESULT, "start": {"line": "x"}}]
    out = parse_semgrep_json(doc(results=[*bad, RESULT]))
    assert len(out.results) == 1 and out.skipped_results == 4


def test_non_dict_metadata_becomes_empty_and_severity_falls_back():
    extra = {"message": "m", "metadata": {"severity": "ERROR"}}
    assert parse_semgrep_json(doc(results=[{**RESULT, "extra": extra}])).results[0].severity == "ERROR"
    assert parse_semgrep_json(doc(results=[{**RESULT, "extra": {"metadata": []}}])).results[0].metadata == {}


def test_errors_accept_a_string_or_a_list_type():
    errors = [{"code": 3, "level": "warn", "type": ["PartialParsing", [{"path": "a.py"}]], "message": "m",
               "path": "/ws/src/a.py"}, {"code": 7, "level": "error", "type": "MissingConfig", "message": "no"}]
    assert parse_semgrep_json(doc(errors=errors)).errors == [
        SemgrepError(3, "warn", ("PartialParsing",), "m", "/ws/src/a.py"),
        SemgrepError(7, "error", ("MissingConfig",), "no", None)]


@pytest.mark.parametrize("data", [b"not json", b"[1, 2]", b"\xff\xfe", b""])
def test_non_json_or_non_object_raises_value_error(data):
    with pytest.raises(ValueError, match="semgrep output is not valid JSON"):
        parse_semgrep_json(data)
```

- [ ] **Step 2: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/test_parsers_semgrep.py`. Expected: FAIL — `ImportError: cannot import name 'SemgrepError'`.

- [ ] **Step 3: Implement** in the style of `parse_bandit_json` (`utf-8-sig`, `errors="replace"`, `RecursionError` caught; `_int` reused; a result needs a str `check_id`, str `path` and int `start.line`, else it is skipped).

- [ ] **Step 4: Run the tests and the gates.** Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/app/scanners/parsers.py backend/tests/unit/test_parsers_semgrep.py
git commit -m "feat: defensive parser for Semgrep JSON output"
```

### Task M2-B09: Semgrep category mapping, CWE table extension, override file

**Files:**
- Create: `backend/app/findings/semgrep_map.py`, `backend/rules/semgrep_overrides.yaml`, `backend/tests/unit/test_semgrep_map.py`
- Modify: `backend/app/findings/categories.py` (`_CWE_TABLE` :167-179 only)
- Test: `backend/tests/unit/test_categories.py`

**Interfaces:**
- Consumes: `Category`, `CWE_TO_CATEGORY`.
- Produces:

```python
OVERRIDES_FILE = "semgrep_overrides.yaml"          # under Settings.rules_dir
POSITIVE_MARKER_PREFIX = "ajinabraham.njsscan.good."
MAPPED_BY = ("override", "vibescan", "prefix", "cwe", "keyword", "none")
KEYWORDS: tuple[tuple[Category, str], ...]         # spec §6.2 step 4, in order, as regex alternations

@dataclass(frozen=True)
class Overrides:
    exact: dict[str, Category]
    prefixes: dict[str, Category]

EMPTY_OVERRIDES = Overrides({}, {})
def load_overrides(path: Path) -> Overrides            # yaml.safe_load; cached by (path, st_mtime_ns); missing -> EMPTY
def parse_cwes(raw: object) -> list[int]               # list or string; case-insensitive CWE-(\d+)
def drop_reason(rule_id: str, metadata: dict) -> str | None   # "non_security" | "positive_marker" | None
def category_for_semgrep(rule_id: str, metadata: dict,
                         overrides: Overrides = EMPTY_OVERRIDES) -> tuple[Category, str]
```

`load_overrides` raises `ValueError(f"semgrep_overrides.yaml: unknown category {name!r} for {key!r}")` for a category that is not a `Category` value; only the top-level keys `overrides` and `prefixes` are allowed.

- [ ] **Step 1: Write the failing tests** (`tests/unit/test_semgrep_map.py`; in `test_categories.py` add the CWE assertions at the end)

```python
import pytest

from app.config import get_settings
from app.findings.categories import CWE_TO_CATEGORY, Category as C
from app.findings.semgrep_map import (OVERRIDES_FILE, Overrides, category_for_semgrep, drop_reason,
                                      load_overrides, parse_cwes)

SEC = {"category": "security"}


@pytest.mark.parametrize("rule_id,meta,expected", [
    ("javascript.jsonwebtoken.security.jwt-hardcode.hardcoded-jwt-secret", SEC, (C.jwt, "prefix")),
    ("go.jwt-go.security.jwt.jwt-none-alg", SEC, (C.jwt, "prefix")),
    ("problem-based-packs.insecure-transport.js-node.bypass-tls", SEC, (C.protocols, "prefix")),
    ("generic.secrets.security.detected-aws-key.detected-aws-key", SEC, (C.exposure, "prefix")),
    ("javascript.express.security.audit.express-cookie-settings.express-cookie-session-no-secure", SEC, (C.session, "prefix")),
    ("python.flask.security.audit.debug-enabled.debug-enabled", SEC, (C.exposure, "prefix")),
    ("dockerfile.security.missing-user.missing-user", SEC, (C.exposure, "prefix")),
    ("python.lang.security.audit.eval-detected.eval-detected", {**SEC, "cwe": "CWE-95: Eval"}, (C.injection, "cwe")),
    ("ajinabraham.njsscan.deserialization.node_deserialize", {"cwe": ["cwe-502: Deserialization"]}, (C.payload_svg, "cwe")),
    ("python.x.tainted-sql-string", {**SEC, "cwe": ["CWE-704: Incorrect Type Conversion"]}, (C.injection, "keyword")),
    ("javascript.browser.security.insecure-document-method.insecure-innerhtml", SEC, (C.xss_csrf_ssrf, "keyword")),
    ("javascript.lang.security.audit.detect-redos.detect-redos", SEC, (C.dos, "keyword")),
    ("solidity.security.compound-borrowfresh-reentrancy", SEC, (C.uncategorised, "none")),
])
def test_mapping_steps(rule_id, meta, expected):
    assert category_for_semgrep(rule_id, meta) == expected


def test_mapping_order_override_then_vibescan_then_prefix():
    rid = "javascript.jsonwebtoken.security.audit.jwt-exposed-data"
    ov = Overrides({rid: C.exposure}, {"javascript.jsonwebtoken.": C.api_auth})
    assert category_for_semgrep(rid, SEC, ov) == (C.exposure, "override")
    assert category_for_semgrep(rid + "-2", SEC, ov) == (C.api_auth, "override")
    assert category_for_semgrep(rid, {**SEC, "vibescan": {"category": "dos"}}) == (C.dos, "vibescan")


def test_longest_override_prefix_wins():
    ov = Overrides({}, {"c.": C.exposure, "c.lang.security.": C.injection})
    assert category_for_semgrep("c.lang.security.insecure-use-gets-fn", SEC, ov) == (C.injection, "override")


def test_parse_cwes_accepts_lists_strings_and_lowercase():
    assert parse_cwes(["CWE-89: SQLi", "cwe-704"]) == [89, 704]
    assert parse_cwes("CWE-95: Eval") == [95] and parse_cwes(None) == [] and parse_cwes(7) == []


def test_drop_reasons():
    assert drop_reason("python.x.y", {"category": "performance"}) == "non_security"
    assert drop_reason("ajinabraham.njsscan.good.good_helmet_xss", {}) == "positive_marker"
    assert drop_reason("python.x.y", SEC) is None and drop_reason("python.x.y", {}) is None


def test_the_committed_override_file_is_ids_and_categories_only():
    path = get_settings().rules_dir / OVERRIDES_FILE
    ov = load_overrides(path)
    assert all(isinstance(v, C) for v in [*ov.exact.values(), *ov.prefixes.values()])
    text = path.read_text(encoding="utf-8")
    for forbidden in ("pattern", "message:", "languages:"):
        assert forbidden not in text


def test_an_unknown_override_category_is_rejected(tmp_path):
    bad = tmp_path / OVERRIDES_FILE
    bad.write_text("overrides:\n  a.b: nonsense\nprefixes: {}\n", encoding="utf-8")
    with pytest.raises(ValueError, match="unknown category 'nonsense' for 'a.b'"):
        load_overrides(bad)
```

`test_categories.py` additions:

```python
def test_m2_cwe_additions():
    added = {C.injection: (20, 74, 93, 96, 113, 117, 134, 470), C.payload_svg: (73, 706, 829, 913),
             C.protocols: (320, 322, 323, 325, 329, 780, 1204),
             C.exposure: (219, 250, 269, 276, 522, 538, 668, 778, 1104),
             C.xss_csrf_ssrf: (346, 1021, 1385), C.api_auth: (345, 841, 1220), C.session: (521,),
             C.dos: (362, 667)}
    for cat, cwes in added.items():
        assert all(CWE_TO_CATEGORY[c] is cat for c in cwes), cat
    assert 704 not in CWE_TO_CATEGORY
```

- [ ] **Step 2: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/test_semgrep_map.py tests/unit/test_categories.py`. Expected: FAIL — `ModuleNotFoundError: No module named 'app.findings.semgrep_map'`.

- [ ] **Step 3: Implement**

- `categories.py`: append the listed CWEs to each tuple of `_CWE_TABLE` (704 stays unmapped).
- `semgrep_map.py`: the spec §6.2 steps, first match wins: (0) exact override, then longest prefix override; (1) `metadata["vibescan"]["category"]` when it is a real `Category` value; (2) prefix rules on the lowercased dot-split segments, in the spec's order (jwt set or `"jwt" in seg`; `insecure-transport`; `generic.secrets.`; `cookie`/`session`; `cors`/`debug`/`bind`/`actuator`, first segment `dockerfile`, segment `docker-compose`); (3) first `parse_cwes` value in `CWE_TO_CATEGORY`; (4) keywords searched in the **last** segment, categories in the spec's order (injection, xss_csrf_ssrf, payload_svg, dos, protocols, exposure, api_auth); (5) `uncategorised`, `"none"`. `drop_reason`: `metadata.get("category")` present and not `"security"` -> `non_security`; id starts with `POSITIVE_MARKER_PREFIX` -> `positive_marker`.
- `backend/rules/semgrep_overrides.yaml`: header comment (MIT, ids only, filled by `fetch_rules.py --emit-overrides`, M2-B18) and `overrides: {}` / `prefixes: {}`.

- [ ] **Step 4: Run the tests and the gates.** Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/app/findings/semgrep_map.py backend/app/findings/categories.py backend/rules/semgrep_overrides.yaml backend/tests/unit/test_semgrep_map.py backend/tests/unit/test_categories.py
git commit -m "feat: Semgrep category mapping with id-only overrides and wider CWE table"
```

### Task M2-B10: `normalize_semgrep` and the shared finding cap

**Files:**
- Modify: `backend/app/findings/normalize.py` (`_cap_issues` -> `cap_by_rule_file`, `_ACRONYMS` gains `ldap nosql ssti redos cors cwe xpath`, new Semgrep section)
- Test: `backend/tests/unit/test_normalize_semgrep.py` (new); `tests/unit/test_normalize.py` stays unchanged and green

**Interfaces:**
- Consumes: M2-B03 `RuleSet`, `strip_config_prefix`; M2-B08 `SemgrepOutput`, `SemgrepResult`; M2-B09 `Overrides`, `category_for_semgrep`, `drop_reason`, `parse_cwes`; existing `read_contexts`, `_relativise`, `LOW_CONFIDENCE_PATH`, `lower_confidence`, `humanise`, `_truncate`, `_limit_note`, `MAX_FINDINGS_PER_RULE_FILE`, `MAX_FINDINGS_PER_SCAN`.
- Produces:

```python
SEMGREP_SEVERITY = {"ERROR": "high", "WARNING": "medium", "INFO": "low", "CRITICAL": "critical",
                    "HIGH": "high", "MEDIUM": "medium", "LOW": "low"}          # anything else -> "low"
EVIDENCE_STR_MAX = 300
REMEDIATION_MAX = 2000

@dataclass
class SemgrepNormalized:
    drafts: list[FindingDraft]
    results_raw: int
    results_kept: int                 # drafts excluding the limit note
    dropped: dict[str, int]           # {"non_security", "positive_marker", "targeted", "capped"}
    unresolved: list[str]             # rule ids strip_config_prefix could not resolve (diagnostics)

def cap_by_rule_file(keys: Sequence[tuple[str, str]], severities: Sequence[str], *, budget: int,
                     check: Callable[[], None] | None = None) -> tuple[list[int], dict[tuple[str, str], int]]
def semgrep_title(rule_id: str) -> str
def normalize_semgrep(output: SemgrepOutput, src: Path, ruleset: RuleSet, *, overrides: Overrides,
                      selected: list[str] | None = None, budget: int = MAX_FINDINGS_PER_SCAN,
                      check: Callable[[], None] | None = None) -> SemgrepNormalized
```

- [ ] **Step 1: Write the failing tests**

```python
import json
from pathlib import Path

import pytest

from app.findings import normalize
from app.findings.normalize import normalize_semgrep, semgrep_title
from app.findings.semgrep_map import EMPTY_OVERRIDES
from app.scanners.parsers import SemgrepOutput, SemgrepResult
from app.scanners.semgrep_rules import RuleSet

EVAL = "python.lang.security.audit.eval-detected.eval-detected"
RS = RuleSet(configs=(Path("/Users/x/ali/backend/rules/vendor/default.yaml"),),
             known_ids=frozenset({EVAL}), pack_of={EVAL: "default"},
             counts={"default": 1, "nodejsscan": 0, "custom": 0}, vendor_ok=True)


def res(src, rel="app.py", line=3, rule=EVAL, severity="WARNING", prefix="Users.x.ali.backend.rules.vendor.", **meta):
    md = {"category": "security", "cwe": ["CWE-95: Eval"], "confidence": "HIGH",
          "owasp": ["A01:2017 - Injection", "A03:2021 - Injection"],
          "references": ["javascript:alert(1)", "https://example.org/eval"], **meta}
    return SemgrepResult(prefix + rule, str(src / rel), line, 5, line, 20, severity, "Detected  eval\n usage.", md)


@pytest.fixture
def src(tmp_path):
    root = tmp_path / "src"
    (root / "tests").mkdir(parents=True)
    tail = "\n".join(f"x{n} = {n}" for n in range(30))
    (root / "app.py").write_text(f"import os\n\nresult = eval(data)\n{tail}\n", encoding="utf-8")
    (root / "tests" / "t.py").write_text("eval(x)\n", encoding="utf-8")
    return root


def run(src, results, **kw):
    return normalize_semgrep(SemgrepOutput(results, [], [], "1.181.0", 0), src, RS, overrides=EMPTY_OVERRIDES, **kw)


def test_a_result_becomes_a_draft(src):
    (d,) = run(src, [res(src)]).drafts
    assert (d.rule_id, d.category, d.severity, d.severity_static, d.confidence, d.cwe, d.owasp) == (
        EVAL, "injection", "medium", "medium", "high", "CWE-95", "A03:2021")
    assert (d.file, d.line_start, d.line_end, d.title, d.source_tool) == ("app.py", 3, 3, "Eval detected", "semgrep")
    assert d.snippet == "result = eval(data)" and d.context[2] == "result = eval(data)"
    assert d.remediation == "Detected eval usage.\n\nSee: https://example.org/eval"
    ev = d.evidence
    assert (ev["tool"], ev["rule_id"], ev["pack"], ev["mapped_by"], ev["start_col"], ev["end_col"]) == (
        "semgrep", EVAL, "default", "cwe", 5, 20)
    assert ev["metadata"]["references"] == ["https://example.org/eval"]
    assert "Users." not in json.dumps(ev) and "rules.vendor" not in d.rule_id


@pytest.mark.parametrize("sev,expected", [("ERROR", "high"), ("WARNING", "medium"), ("INFO", "low"),
                                          ("CRITICAL", "critical"), ("LOW", "low"), ("weird", "low"), ("", "low")])
def test_severity_mapping(src, sev, expected):
    assert run(src, [res(src, severity=sev)]).drafts[0].severity == expected


def test_confidence_steps_down_for_audit_rules_and_test_paths(src):
    (audit,) = run(src, [res(src, subcategory=["audit"])]).drafts
    (both,) = run(src, [res(src, rel="tests/t.py", line=1, subcategory=["audit"])]).drafts
    (missing,) = run(src, [res(src, confidence=None)]).drafts
    assert (audit.confidence, both.confidence, missing.confidence) == ("medium", "low", "medium")


@pytest.mark.parametrize("rule,title", [(EVAL, "Eval detected"), ("python.x.tainted-sql-string", "Tainted SQL string"),
                                        ("ajinabraham.njsscan.xss.xss_mustache", "XSS mustache"),
                                        ("js.x.nosql-injection", "NOSQL injection")])
def test_titles(rule, title):
    assert semgrep_title(rule) == title


def test_an_unresolved_id_is_kept_and_flagged(src):
    out = run(src, [res(src, rule="weird.unknown-rule", prefix="")])
    assert out.drafts[0].rule_id == "weird.unknown-rule" and out.drafts[0].evidence["rule_id_unresolved"] is True
    assert out.unresolved == ["weird.unknown-rule"]


def test_a_path_outside_src_keeps_only_the_basename(src, tmp_path):
    (d,) = run(src, [SemgrepResult(EVAL, str(tmp_path / "elsewhere" / "x.py"), 1, 1, 1, 2, "INFO", "m", {})]).drafts
    assert (d.file, d.evidence["path_outside_src"], d.context) == ("x.py", True, [])


def test_drops_are_counted(src):
    results = [res(src), res(src, line=4, category="performance"),
               res(src, line=5, rule="ajinabraham.njsscan.good.good_helmet_xss"), res(src, line=6)]
    out = run(src, results, selected=["xss_csrf_ssrf"])
    assert out.drafts == [] and out.results_raw == 4
    assert out.dropped == {"non_security": 1, "positive_marker": 1, "targeted": 2, "capped": 0}


def test_the_shared_budget_keeps_the_most_severe(src):
    out = run(src, [res(src, line=3, severity="INFO"), res(src, line=4, severity="ERROR"),
                    res(src, line=5, severity="WARNING")], budget=2)
    kept = [d for d in out.drafts if d.category != "meta"]
    assert sorted(d.severity for d in kept) == ["high", "medium"] and out.dropped["capped"] == 1
    assert out.drafts[-1].rule_id == "vibescan.meta.findings_limit"


def test_the_per_rule_file_cap(src, monkeypatch):
    monkeypatch.setattr(normalize, "MAX_FINDINGS_PER_RULE_FILE", 3)
    out = run(src, [res(src, line=n) for n in range(3, 8)])
    assert out.results_kept == 3 and out.dropped["capped"] == 2
```

- [ ] **Step 2: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/test_normalize_semgrep.py`. Expected: FAIL — `ImportError: cannot import name 'normalize_semgrep'`.

- [ ] **Step 3: Implement** per spec §6.3 table. Filters (§6.1) run before the cap; targeted drops are categories not in `selected` (meta never dropped). `cap_by_rule_file` is `_cap_issues` generalised (keys + severity ranks; the module constants are read at call time so the monkeypatch works); `normalize_bandit` calls it with `budget=MAX_FINDINGS_PER_SCAN` and keeps its behaviour. Severity: `SEMGREP_SEVERITY.get(result.severity.upper(), "low")`. Confidence: `metadata.confidence` lowercased if in high/medium/low else `medium`; `lower_confidence` once when `"audit"` is in `metadata.subcategory` (str or list), once more on `LOW_CONFIDENCE_PATH`. `owasp`: first `A\d\d:2021` token in `metadata.owasp` (str or list), else the first `A\d\d:\d{4}`, else `CATEGORY_META[category]["owasp"] or None`. `semgrep_title`: last dot segment (a repeated final segment is the same text), `-` -> `_`, then `humanise`. Remediation: `" ".join(message.split())[:2000]` plus `"\n\nSee: " + url` for the first `http(s)://` reference. Evidence strings capped at `EVIDENCE_STR_MAX`; `metadata` keeps `cwe, owasp, confidence, likelihood, impact, subcategory, technology[:5], references[:3], source`.

- [ ] **Step 4: Run the tests and the gates.** Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/app/findings/normalize.py backend/tests/unit/test_normalize_semgrep.py
git commit -m "feat: normalise Semgrep results into drafts with a shared finding cap"
```

### Task M2-B11: Semgrep runner, our `.semgrepignore`, single-job retry, fake Semgrep

**Files:**
- Create: `backend/app/scanners/semgrep_runner.py`, `backend/tests/fakes/fake_semgrep.py` (a script; no `__init__.py`), `backend/tests/fixtures/semgrep/scenarios/{ok_small,ok_requires_login,slow_ok,partial_parsing,fatal_config,crash_no_json,crash_parallel,sleep,hog,invalid_json,fails_unless_j1,many,non_security_and_markers,targeted_mix}.json`, `backend/tests/fixtures/semgrep/rules/vibescan-test.yaml` (MIT: `vibescan-test-eval` python `eval(...)`, `vibescan-test-sql-fstring` python `$C.execute(f"...")`, `vibescan-test-innerhtml` javascript `$E.innerHTML = $X`; each `metadata: {category: security, cwe: [...], license: MIT}`), `backend/tests/unit/test_semgrep_runner.py`, `backend/tests/integration/test_semgrep_real.py`
- Modify: `backend/app/scanners/bandit_runner.py` (`run_bandit` gains `on_tick`, passes `proxy`), `backend/pyproject.toml` (`[tool.pytest.ini_options] markers = ["semgrep: needs the semgrep extra"]`)

**Interfaces:**
- Consumes: M2-B01 `run_hardened(on_tick=)`, `scanner_env(proxy=)`; M2-B03 `RuleSet`, `Settings.semgrep_jobs/semgrep_max_memory_mib/child_proxy_for_tests`; M2-B08 `parse_semgrep_json`, `SemgrepOutput`.
- Produces:

```python
SEMGREP_ENTRY: list[str] = ["-I", "-c", "from semgrep.console_scripts.entrypoint import main; main()"]
OFFLINE_FLAGS = ("--metrics=off", "--disable-version-check", "--oss-only", "--no-secrets-validation")
OUTPUT_NAME = "semgrep.json"
IGNORE_MAX_PATHS = 2000
MAX_SEMGREP_JSON_BYTES = 64 * 1024 * 1024
MAX_CAPTURE_BYTES = 1024 * 1024
_SHIPPED_RETRY_PLATFORMS = frozenset({"win32"})
_retry_platforms: frozenset[str] = _SHIPPED_RETRY_PLATFORMS   # tests patch this one

@dataclass
class SemgrepRun:
    result: ProcResult            # the final attempt
    output: Path                  # <ws.scratch>/semgrep.json
    jobs: int                     # -j of the final attempt
    max_memory_mib: int
    retried_single_job: bool

@dataclass(frozen=True)
class LoadedOutput:
    output: SemgrepOutput | None
    problem: str | None           # None | "missing" | "oversize" | "invalid"
    size: int

def semgrep_jobs(settings: Settings) -> int          # setting if 1..8, else max(2, min(4, phys // 2, ram_gib // 4))
def semgrep_max_memory_mib(settings: Settings) -> int    # setting if > 0, else max(512, int(cap / 2**20 * 0.75))
def escape_ignore_path(rel: str) -> str
def write_semgrepignore(ws: Workspace, skipped: Sequence[str]) -> Path
def semgrep_argv(ruleset: RuleSet, ws: Workspace, jobs: int, max_memory_mib: int) -> list[str]
def needs_single_job_retry(result: ProcResult, output: Path, jobs: int) -> bool
def run_semgrep(ws, settings, cancel, ruleset, *, on_tick=None, on_retry: Callable[[], None] | None = None) -> SemgrepRun
def load_output(path: Path) -> LoadedOutput
# bandit_runner
def run_bandit(ws, settings, cancel, test_ids=None, *, on_tick=None) -> tuple[ProcResult, Path]
```

**Fake Semgrep** (`tests/fakes/fake_semgrep.py`, stdlib only). Tests set `semgrep_runner.SEMGREP_ENTRY = ["-I", str(FAKE), "--fake-scenario", str(SCENARIOS / f"{name}.json")]`. The fake parses the real argv with `argparse.parse_known_args` (it requires `scan`, `--json`, `--output`, `--project-root`, `-j`, one target), writes `<cwd>/fake_semgrep_argv.json` = `{"argv": sys.argv[1:], "https_proxy": os.environ.get("HTTPS_PROXY")}`, then follows the scenario keys: `sleep_s`, `hog_mib` (allocate and hold), `stderr`, `fail_unless_j1` (exit 2 unless `-j 1`), `exit`, `write` (`"json"` | `"invalid"` | `"none"`), `results` / `errors` / `scanned` with `{src}` replaced by the target and `{prefix}` by the dotted directory of the first `--config`, and `generate: {"count": 2000, "files": 50}` (results `{src}/f{n % 50}.js`, rule `vibescan-test-innerhtml`, line `n // 50 + 1`, severities cycling ERROR/WARNING/INFO). `write_first: true` writes the JSON before sleeping. Scenarios: `ok_small` — two results with `{prefix}.`-prefixed ids (`python.lang.security.audit.subprocess-shell-true.subprocess-shell-true` at `{src}/app.py:2`, ERROR, `cwe: ["CWE-78: OS Command Injection"]`; `javascript.browser.security.insecure-document-method.insecure-innerhtml` at `{src}/web/x.js:1`, WARNING, `cwe: ["CWE-79: XSS"]`; both `category: security`), `scanned` = both paths; `ok_requires_login` — the same plus `extra.lines`/`extra.fingerprint` = `"requires login"`; `slow_ok` — `sleep_s: 2.5`, then `ok_small`'s output; `sleep` — `write_first`, `ok_small`'s first result, `sleep_s: 60`; `partial_parsing` — exit 0, `ok_small` plus two `level: warn`, `type: ["PartialParsing", ...]` errors; `fatal_config` — exit 7, one `level: error` `MissingConfig` entry, no results; `crash_no_json` — exit 2, stderr `boom`, no JSON; `crash_parallel` — exit `3221225477`, no JSON, whatever `-j` is; `hog` — `hog_mib: 256`, `sleep_s: 30`; `invalid_json` — writes `{not json`; `fails_unless_j1` — exit 2 and no JSON unless `-j 1`, then `ok_small`; `many` — `generate: {"count": 2000, "files": 50}`; `non_security_and_markers` — one `category: performance` and one `ajinabraham.njsscan.good.` result; `targeted_mix` — one injection (CWE-78), one XSS (CWE-79) and one exposure (CWE-798) result in `app.py`/`web/x.js`.

- [ ] **Step 1: Write the failing unit tests** (`tests/unit/test_semgrep_runner.py`)

```python
import json
import sys
from pathlib import Path

import pytest

from app.intake.workspace import create_workspace
from app.jobs.cancel import CancelToken
from app.jobs.procs import ProcResult
from app.scanners import bandit_runner, semgrep_runner as sr
from app.scanners.semgrep_rules import RuleSet

TESTS = Path(__file__).resolve().parents[1]
FAKE = TESTS / "fakes" / "fake_semgrep.py"
SCEN = TESTS / "fixtures" / "semgrep" / "scenarios"
GIB = 1024**3


@pytest.fixture
def ws(tmp_path):
    w = create_workspace(tmp_path / "ws")
    (w.src / "app.py").write_text("eval(x)\n", encoding="utf-8")
    return w


@pytest.fixture
def rules(tmp_path):
    v = tmp_path / "rules" / "vendor"
    v.mkdir(parents=True)
    for name in ("default", "nodejsscan"):
        (v / f"{name}.yaml").write_text("rules: []\n", encoding="utf-8")
    return RuleSet((v / "default.yaml", v / "nodejsscan.yaml"), frozenset(), {}, {"default": 1, "nodejsscan": 1, "custom": 0}, True)


def fake(monkeypatch, scenario: str) -> None:
    monkeypatch.setattr(sr, "SEMGREP_ENTRY", ["-I", str(FAKE), "--fake-scenario", str(SCEN / f"{scenario}.json")])


def seen(ws) -> dict:
    return json.loads((ws.scratch / "fake_semgrep_argv.json").read_text(encoding="utf-8"))


def test_argv_is_exact(ws, rules):
    argv = sr.semgrep_argv(rules, ws, 3, 1536)
    assert argv == [sys.executable, "-I", "-c", "from semgrep.console_scripts.entrypoint import main; main()",
                    "scan", "--config", str(rules.configs[0]), "--config", str(rules.configs[1]),
                    "--metrics=off", "--disable-version-check", "--oss-only", "--no-secrets-validation",
                    "--no-git-ignore", "--disable-nosem", "--project-root", str(ws.root),
                    "--json", "--output", str(ws.scratch / "semgrep.json"), "--quiet", "-j", "3",
                    "--max-memory", "1536", "--timeout", "5", "--timeout-threshold", "3",
                    "--max-target-bytes", "1048576", str(ws.src)]


@pytest.mark.parametrize("setting,phys,cores,ram,expected", [
    (3, 16, 32, 64, 3), (0, 16, 32, 64, 4), (0, None, 4, 64, 2), (9, 16, 32, 64, 4), (0, 8, 16, 8, 2)])
def test_semgrep_jobs(settings, monkeypatch, setting, phys, cores, ram, expected):
    monkeypatch.setattr(settings, "semgrep_jobs", setting)
    monkeypatch.setattr(sr.psutil, "cpu_count", lambda logical=True: cores if logical else phys)
    monkeypatch.setattr(sr.os, "cpu_count", lambda: cores)
    monkeypatch.setattr(sr.psutil, "virtual_memory", lambda: type("V", (), {"total": ram * GIB})())
    assert sr.semgrep_jobs(settings) == expected


@pytest.mark.parametrize("setting,cap,expected", [(0, 2 * GIB, 1536), (0, GIB // 2, 512), (1000, 2 * GIB, 1000)])
def test_semgrep_max_memory(settings, monkeypatch, setting, cap, expected):
    monkeypatch.setattr(settings, "semgrep_max_memory_mib", setting)
    monkeypatch.setattr(sr, "default_memory_cap", lambda: cap)
    assert sr.semgrep_max_memory_mib(settings) == expected


def test_our_ignore_file_replaces_the_builtin_list(ws):
    path = sr.write_semgrepignore(ws, ["big.min.bin", "a [x]#!.py", "trail ", "dir/*?.py"])
    text = path.read_bytes().decode("utf-8")
    assert path == ws.root / ".semgrepignore" and "\r" not in text
    lines = text.splitlines()
    assert lines[0].startswith("# VibeScan") and "*.vibescan-quarantined" in lines
    assert lines[-4:] == ["/src/big.min.bin", "/src/a \\[x\\]\\#\\!.py", "/src/trail\\ ", "/src/dir/\\*\\?.py"]


def test_the_ignore_list_is_capped(ws):
    text = sr.write_semgrepignore(ws, [f"f{n}.bin" for n in range(2500)]).read_text(encoding="utf-8")
    assert sum(line.startswith("/src/") for line in text.splitlines()) == 2000
```

```python
def run(ws, settings, rules, **kw):
    retries: list[int] = []
    out = sr.run_semgrep(ws, settings, CancelToken(), rules, on_retry=lambda: retries.append(1), **kw)
    return out, retries


def test_a_clean_run_writes_json_and_never_retries(ws, settings, rules, monkeypatch):
    fake(monkeypatch, "ok_small")
    monkeypatch.setattr(settings, "child_proxy_for_tests", "http://127.0.0.1:9")
    out, retries = run(ws, settings, rules)
    assert (out.result.returncode, out.retried_single_job, retries) == (0, False, [])
    assert out.output == ws.scratch / "semgrep.json" and out.output.is_file()
    assert seen(ws)["https_proxy"] == "http://127.0.0.1:9"


def test_parallel_failure_retries_once_with_one_job(ws, settings, rules, monkeypatch):
    fake(monkeypatch, "fails_unless_j1")
    monkeypatch.setattr(sr, "_retry_platforms", frozenset({sys.platform}))
    monkeypatch.setattr(settings, "semgrep_jobs", 4)
    out, retries = run(ws, settings, rules)
    assert (out.result.returncode, out.retried_single_job, out.jobs, retries) == (0, True, 1, [1])
    assert seen(ws)["argv"][seen(ws)["argv"].index("-j") + 1] == "1"


def test_parallel_crash_retries_once_with_one_job_then_reports_no_output(ws, settings, rules, monkeypatch):  # RF 2
    fake(monkeypatch, "crash_parallel")
    monkeypatch.setattr(sr, "_retry_platforms", frozenset({sys.platform}))
    monkeypatch.setattr(settings, "semgrep_jobs", 4)
    out, retries = run(ws, settings, rules)
    assert (out.result.returncode, out.retried_single_job, retries) == (3221225477, True, [1])
    assert sr.load_output(out.output).problem == "missing"


def test_no_retry_off_the_retry_platforms_or_with_one_job(ws, settings, rules, monkeypatch):
    fake(monkeypatch, "fails_unless_j1")
    monkeypatch.setattr(sr, "_retry_platforms", frozenset())
    monkeypatch.setattr(settings, "semgrep_jobs", 4)
    assert run(ws, settings, rules)[1] == []
    monkeypatch.setattr(sr, "_retry_platforms", frozenset({sys.platform}))
    monkeypatch.setattr(settings, "semgrep_jobs", 1)
    assert run(ws, settings, rules)[1] == []
    assert sr._SHIPPED_RETRY_PLATFORMS == frozenset({"win32"})


def test_an_error_entry_without_results_is_retried(ws, settings, rules, monkeypatch):
    fake(monkeypatch, "fatal_config")  # exit 7, one level=error entry, no results
    monkeypatch.setattr(sr, "_retry_platforms", frozenset({sys.platform}))
    monkeypatch.setattr(settings, "semgrep_jobs", 4)
    assert run(ws, settings, rules)[1] == [1]


def test_a_timeout_is_final(ws, settings, rules, monkeypatch):
    fake(monkeypatch, "sleep")
    monkeypatch.setattr(sr, "_retry_platforms", frozenset({sys.platform}))
    monkeypatch.setattr(settings, "scanner_timeout_s", 1)
    out, retries = run(ws, settings, rules)
    assert out.result.timed_out and retries == []


def test_a_memory_kill_is_retried_with_one_job(ws, settings, rules, monkeypatch):
    fake(monkeypatch, "hog")
    monkeypatch.setattr(sr, "_retry_platforms", frozenset({sys.platform}))
    monkeypatch.setattr(sr, "default_memory_cap", lambda: 64 * 1024**2)
    out, retries = run(ws, settings, rules)
    assert out.result.killed_for_memory and retries == [1]


@pytest.mark.parametrize("scenario,problem", [("ok_small", None), ("crash_no_json", "missing"), ("invalid_json", "invalid")])
def test_load_output(ws, settings, rules, monkeypatch, scenario, problem):
    fake(monkeypatch, scenario)
    assert sr.load_output(run(ws, settings, rules)[0].output).problem == problem


def test_an_oversized_output_is_not_read(tmp_path, monkeypatch):
    monkeypatch.setattr(sr, "MAX_SEMGREP_JSON_BYTES", 10)
    big = tmp_path / "semgrep.json"
    big.write_text(json.dumps({"results": []}) + " " * 20, encoding="utf-8")
    loaded = sr.load_output(big)
    assert (loaded.output, loaded.problem, loaded.size) == (None, "oversize", big.stat().st_size)


def test_run_bandit_passes_on_tick_and_the_test_proxy(ws, settings, monkeypatch):
    seen_kw = {}
    monkeypatch.setattr(bandit_runner, "run_hardened",
                        lambda argv, **kw: seen_kw.update(kw) or ProcResult(0, b"", b"", 0.1))
    monkeypatch.setattr(settings, "child_proxy_for_tests", "http://127.0.0.1:9")
    tick = lambda t: None  # noqa: E731
    bandit_runner.run_bandit(ws, settings, CancelToken(), on_tick=tick)
    assert seen_kw["on_tick"] is tick and seen_kw["env"]["HTTP_PROXY"] == "http://127.0.0.1:9"
```

- [ ] **Step 2: Write the real-Semgrep tests** (`tests/integration/test_semgrep_real.py`, `pytestmark = [pytest.mark.semgrep, pytest.mark.skipif(importlib.util.find_spec("semgrep") is None, reason="semgrep extra not installed")]`)

```python
def test_real_semgrep_scans_tests_and_vendor_honours_our_ignore_and_reports_nosemgrep(tmp_path, settings):
    ws = create_workspace(tmp_path / "ws")
    files = {"app.py": "eval(a)  # nosemgrep\n", "tests/t.py": "eval(b)\n", "vendor/v.py": "eval(c)\n",
             "build/b.py": "eval(d)\n", "weird [x].py": "eval(e)\n", "web/x.js": "el.innerHTML = q;\n"}
    for rel, text in files.items():
        (ws.src / rel).parent.mkdir(parents=True, exist_ok=True)
        (ws.src / rel).write_text(text, encoding="utf-8")
    rules = tmp_path / "rules"
    shutil.copytree(FIXTURE_RULES, rules / "custom")
    rs = load_ruleset(rules)
    sr.write_semgrepignore(ws, ["weird [x].py"])
    out = sr.run_semgrep(ws, settings, CancelToken(), rs)
    data = sr.load_output(out.output).output
    scanned = {relative_file(p, ws.src) for p in data.scanned}
    assert {"app.py", "tests/t.py", "vendor/v.py", "build/b.py", "web/x.js"} <= scanned
    assert "weird [x].py" not in scanned
    hits = {(relative_file(r.path, ws.src), strip_config_prefix(r.check_id, rs.known_ids, rs.config_dirs)[0])
            for r in data.results}
    assert ("app.py", "vibescan-test-eval") in hits and ("web/x.js", "vibescan-test-innerhtml") in hits
    assert all("Users." not in rid and "rules." not in rid for _, rid in hits)
```

(`FIXTURE_RULES = TESTS / "fixtures" / "semgrep" / "rules"`; imports: `importlib.util`, `shutil`, `create_workspace`, `CancelToken`, `semgrep_runner as sr`, `load_ruleset`, `strip_config_prefix`, `relative_file`.)

- [ ] **Step 3: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/test_semgrep_runner.py tests/integration/test_semgrep_real.py`. Expected: FAIL — `ModuleNotFoundError: No module named 'app.scanners.semgrep_runner'`.

- [ ] **Step 4: Implement**

- `semgrep_argv`: exactly the list in `test_argv_is_exact` (configs in `ruleset.configs` order); `cwd = ws.scratch`, env `scanner_env(ws.scratch, proxy=settings.child_proxy_for_tests)`, `max_output_bytes=MAX_CAPTURE_BYTES`, `memory_cap_bytes=default_memory_cap()`, `timeout_s=settings.scanner_timeout_s`.
- `write_semgrepignore`: UTF-8, `newline="\n"`; header (2 comment lines of spec §5.3), `*.vibescan-quarantined`, then `"/src/" + escape_ignore_path(rel)` for the first `IGNORE_MAX_PATHS` paths. `escape_ignore_path`: backslash before each of `\ # ! * ? [ ]` and before every trailing space.
- `needs_single_job_retry`: `sys.platform in _retry_platforms and jobs > 1 and not (cancelled or timed_out)` and (`killed_for_memory` or (`returncode not in (0, 1)` and (`load_output(output).output is None` or it has a `level == "error"` entry and no results))).
- `run_semgrep`: first attempt with `semgrep_jobs(settings)`; on retry: delete the old output, `on_retry()`, second attempt with `-j 1` and `timeout_s = max(60, settings.scanner_timeout_s - int(first.duration_s))`; the second result is final; `on_tick` is passed to both attempts.
- `load_output`: missing file -> `"missing"`; size over `MAX_SEMGREP_JSON_BYTES` -> `"oversize"` (nothing read); `ValueError` from the parser -> `"invalid"`.
- `bandit_runner.run_bandit`: `on_tick=on_tick` and `scanner_env(ws.scratch, proxy=settings.child_proxy_for_tests)`.

- [ ] **Step 5: Run the tests and the gates.** Expected: PASS; real tests run when the `semgrep` extra is installed (dev Mac, both CI OSes).

- [ ] **Step 6: Commit**

```bash
git add backend/app/scanners backend/pyproject.toml backend/tests/fakes backend/tests/fixtures/semgrep backend/tests/unit/test_semgrep_runner.py backend/tests/integration/test_semgrep_real.py
git commit -m "feat: hardened Semgrep runner with our ignore file and Windows single-job retry"
```

### Task M2-B12: Coverage with two scanners, per-language coverage, `by_tool`

**Files:**
- Create: `backend/app/findings/coverage.py`, `backend/tests/unit/test_coverage.py`, `backend/tests/unit/test_summary_by_tool.py`
- Modify: `backend/app/findings/scoring.py` (`compute_summary` adds two keys; signature unchanged)

**Interfaces:**
- Consumes: `REAL_CATEGORIES`, `BANDIT_CATEGORIES`, `NO_SEMGREP_RULES`, `Category`; foundation `rescore_summary` (test only).
- Produces:

```python
COVERAGE_REASON_CODES = ("no_detector", "scanner_unavailable", "no_python_files", "all_files_skipped",
                         "no_output", "not_applicable", "targeted_excluded", "semgrep_unavailable",
                         "rules_missing", "no_supported_files")
FOOTER_LANGUAGES = ("python", "javascript", "typescript", "php", "ruby", "go", "java", "kotlin", "dart",
                    "shell", "html", "yaml", "json", "dockerfile", "sql")
SEMGREP_LANGUAGES = frozenset(FOOTER_LANGUAGES) - {"dart"}

@dataclass(frozen=True)
class ScannerOutcome:
    status: Literal["ran", "partial", "skipped"]
    skip_code: str | None
    applicable: bool
    available: bool

def covers(tool: str, category: Category) -> bool          # bandit: BANDIT_CATEGORIES; semgrep: not NO_SEMGREP_RULES
def compute_coverage(selected: list[str] | None, outcomes: dict[str, ScannerOutcome]
                     ) -> tuple[dict[str, str], dict[str, str]]   # coverage, coverage_reasons
def compute_languages(files: Sequence, bandit_scanned: set[str], semgrep_scanned: set[str],
                      semgrep_reason: str | None) -> dict[str, dict]
# scoring.compute_summary also returns "by_tool": {"bandit": n, "semgrep": n, "analyzer": n, ...other tools},
# "corroborated": n (rows whose evidence.tools has >= 2 entries); works for drafts and ORM rows.
```

`compute_coverage` is spec §6.7 steps 1-5 over the tools present in `outcomes` (iteration order `bandit`, `semgrep`); step 4's second bullet is "Bandit is the only covering detector that is available". `compute_languages(files, ...)`: `files` are inventory items (`rel_path`, `language`, `skipped_reason`); spec §6.7 per-language block; `scanners` lists the tools that scanned at least one file of the language; `reason` when not fully scanned: `no_detector` for `dart`, else `semgrep_reason`; `other` counts Semgrep-scanned files whose language is `None`; a language with no readable file (all skipped) is left out.

- [ ] **Step 1: Write the failing tests** (`tests/unit/test_coverage.py`)

```python
from types import SimpleNamespace as F

import pytest

from app.findings.coverage import COVERAGE_REASON_CODES, ScannerOutcome as O, compute_coverage, compute_languages

RAN = O("ran", None, True, True)
NO_SEMGREP = O("skipped", "semgrep_unavailable", True, False)


@pytest.mark.parametrize("selected,outcomes,cat,expected", [
    (None, {"bandit": RAN, "semgrep": NO_SEMGREP}, "injection", ("ran", None)),                  # ARM64 Python
    (None, {"bandit": RAN, "semgrep": NO_SEMGREP}, "api_auth", ("skipped", "semgrep_unavailable")),
    (None, {"bandit": O("skipped", "no_python_files", False, True), "semgrep": NO_SEMGREP}, "injection",
     ("skipped", "semgrep_unavailable")),                                                       # JS-only, no Semgrep
    (None, {"bandit": RAN, "semgrep": O("skipped", "rules_missing", True, False)}, "api_auth",
     ("skipped", "rules_missing")),
    (["injection"], {"bandit": RAN, "semgrep": RAN}, "exposure", ("n/a", "targeted_excluded")),
    (None, {"bandit": RAN, "semgrep": RAN}, "email_auth", ("n/a", "not_applicable")),
    (None, {"bandit": RAN, "semgrep": RAN}, "rate_limit", ("skipped", "no_detector")),
    (None, {"bandit": RAN, "semgrep": O("partial", None, True, True)}, "injection", ("partial", None)),
    (None, {"bandit": O("skipped", "scanner_unavailable", True, False), "semgrep": RAN}, "injection", ("ran", None)),
    (None, {"bandit": O("skipped", "all_files_skipped", False, True), "semgrep": O("skipped", "semgrep_unavailable", False, False)},
     "injection", ("skipped", "all_files_skipped")),
    (None, {"bandit": O("skipped", "no_python_files", False, True), "semgrep": O("skipped", "no_supported_files", False, True)},
     "injection", ("skipped", "no_supported_files")),
    (None, {"bandit": O("skipped", "no_output", True, True), "semgrep": O("skipped", "no_output", True, True)},
     "injection", ("skipped", "no_output")),
    (None, {"bandit": RAN}, "api_auth", ("skipped", "no_detector")),                            # Bandit-only (M2-B14)
])
def test_coverage_matrix(selected, outcomes, cat, expected):
    coverage, reasons = compute_coverage(selected, outcomes)
    assert (coverage[cat], reasons.get(cat)) == expected
    assert set(reasons.values()) <= set(COVERAGE_REASON_CODES)


def test_reason_codes_are_m1s_seven_then_m2s_three():
    assert COVERAGE_REASON_CODES[7:] == ("semgrep_unavailable", "rules_missing", "no_supported_files")


def test_languages():
    files = [F(rel_path="a.py", language="python", skipped_reason=None),
             F(rel_path="big.py", language="python", skipped_reason="too_large"),
             *[F(rel_path=f"w{n}.js", language="javascript", skipped_reason=None) for n in range(3)],
             F(rel_path="m.dart", language="dart", skipped_reason=None),
             F(rel_path="README.md", language="markdown", skipped_reason=None),
             F(rel_path="main.tf", language=None, skipped_reason=None),
             F(rel_path="huge.go", language="go", skipped_reason="too_large")]
    langs = compute_languages(files, {"a.py"}, {"a.py", "w0.js", "w1.js", "main.tf", "README.md"}, "no_output")
    assert langs["python"] == {"files": 1, "skipped": 1, "scanned": 1, "scanners": ["bandit", "semgrep"],
                               "status": "ran", "reason": None}
    assert langs["javascript"] == {"files": 3, "skipped": 0, "scanned": 2, "scanners": ["semgrep"],
                                   "status": "partial", "reason": "no_output"}
    assert langs["dart"]["status"] == "not_scanned" and langs["dart"]["reason"] == "no_detector"
    assert langs["other"]["scanned"] == 1 and "markdown" not in langs and "go" not in langs
```

- [ ] **Step 2: Write the failing summary tests** (`tests/unit/test_summary_by_tool.py`)

```python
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
    s = compute_summary([merged, d("semgrep", "s.x"), d("analyzer", "m", category="meta")], {"injection": "ran"})
    assert (s["by_tool"], s["corroborated"]) == ({"bandit": 1, "semgrep": 1, "analyzer": 1}, 1)


def test_rescore_recomputes_by_tool_from_rows(sf):
    with sf() as s:
        row = s.get(Scan, "s1")
        row.summary_json = json.dumps({"coverage": {"injection": "ran"}, "languages": {"python": {}}})
        s.add(Finding(scan_id="s1", fingerprint="2:a", category="injection", title="t", severity="high",
                      confidence="high", source_tool="semgrep", rule_id="r", status="open",
                      evidence_json=json.dumps({"tools": ["bandit", "semgrep"]})))
        s.commit()
    out = rescore_summary(sf, "s1")
    assert out["by_tool"]["semgrep"] == 1 and out["corroborated"] == 1 and out["languages"] == {"python": {}}
```

- [ ] **Step 3: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/test_coverage.py tests/unit/test_summary_by_tool.py`. Expected: FAIL — `ModuleNotFoundError: No module named 'app.findings.coverage'`; `KeyError: 'by_tool'`.

- [ ] **Step 4: Implement** per the Interfaces block. `compute_summary` reads evidence as `f.evidence` when it is a dict, else `json.loads(f.evidence_json or "{}")` (bad JSON -> `{}`); `by_tool` always has the three keys.

- [ ] **Step 5: Run the tests and the gates.** Expected: PASS (existing scoring tests unchanged).

- [ ] **Step 6: Commit**

```bash
git add backend/app/findings/coverage.py backend/app/findings/scoring.py backend/tests/unit/test_coverage.py backend/tests/unit/test_summary_by_tool.py
git commit -m "feat: two-scanner coverage, per-language coverage and by_tool summary counts"
```

### Task M2-B13: Progress plan (bands and tick curve)

**Files:**
- Create: `backend/app/jobs/progress_plan.py`, `backend/tests/unit/test_progress_plan.py`

**Interfaces:**
- Consumes: nothing (pure).
- Produces:

```python
EXTRACT_BAND = (0, 8)
INVENTORY_BAND = (8, 12)
SCANNER_SPAN = (12, 80)
ANALYZERS_RESERVED = (80, 84)          # M3; M2 jumps over it
SUMMARY_STEPS = (84, 90, 96)           # scoring, persisted coverage/summary, carry-forward
BANDIT_BASE_S, BANDIT_BYTES_PER_S = 2.0, 400_000
SEMGREP_BASE_S, SEMGREP_BYTES_PER_S = 12.0, 60_000
MIN_BANDIT_POINTS = 4
TICK_CEILING = 0.95

@dataclass(frozen=True)
class ScannerBands:
    bandit: tuple[int, int] | None
    semgrep: tuple[int, int] | None
    est_bandit_s: float
    est_semgrep_s: float

def plan_scanner_bands(py_bytes: int, semgrep_bytes: int, *, bandit_runs: bool,
                       semgrep_runs: bool) -> ScannerBands
def tick_fraction(elapsed_s: float, est_s: float) -> float    # min(0.95, 1 - exp(-t / est)); est <= 0 -> 0.95
```

`wb = max(MIN_BANDIT_POINTS, round(68 * est_bandit / (est_bandit + est_semgrep)))` when both run; a scanner that does not run has estimate 0 and no band; the one that runs alone gets `(12, 80)`.

- [ ] **Step 1: Write the failing tests**

```python
import math

import pytest

from app.jobs.progress_plan import ScannerBands, plan_scanner_bands, tick_fraction


def test_both_scanners_split_the_span_by_estimated_seconds():
    assert plan_scanner_bands(0, 0, bandit_runs=True, semgrep_runs=True) == ScannerBands((12, 22), (22, 80), 2.0, 12.0)


def test_bandit_keeps_at_least_four_points():
    bands = plan_scanner_bands(0, 60_000_000, bandit_runs=True, semgrep_runs=True)
    assert (bands.bandit, bands.semgrep) == ((12, 16), (16, 80))


@pytest.mark.parametrize("bandit,semgrep,expected", [
    (True, False, ((12, 80), None)), (False, True, (None, (12, 80))), (False, False, (None, None))])
def test_a_scanner_that_does_not_run_gets_no_band(bandit, semgrep, expected):
    bands = plan_scanner_bands(800_000, 600_000, bandit_runs=bandit, semgrep_runs=semgrep)
    assert (bands.bandit, bands.semgrep) == expected


def test_tick_fraction_rises_and_never_claims_completion():
    assert tick_fraction(0, 10) == 0.0
    assert tick_fraction(10, 10) == pytest.approx(1 - math.exp(-1))
    assert tick_fraction(1000, 10) == 0.95 and tick_fraction(5, 0) == 0.95
```

- [ ] **Step 2: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/test_progress_plan.py`. Expected: FAIL — `ModuleNotFoundError`.

- [ ] **Step 3: Implement** per the Interfaces block (`round` is Python's banker's rounding; the expectations above hold with it).

- [ ] **Step 4: Run the tests and the gates.** Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/app/jobs/progress_plan.py backend/tests/unit/test_progress_plan.py
git commit -m "feat: cost-weighted scanner progress bands"
```

### Task M2-B14: Pipeline — per-phase persistence, progress bands, cancel/failure cleanup (Bandit only)

**Files:**
- Modify: `backend/app/jobs/pipeline.py`, `backend/app/findings/dedupe.py` (delete v1 `fingerprint` and `dedupe` once unused), `backend/app/jobs/runner.py` (`mark_interrupted`, `_mark_crashed` only; R42)
- Test: `backend/tests/unit/test_run_scan.py`, `backend/tests/unit/test_pipeline_helpers.py`, `backend/tests/unit/test_dedupe_scoring.py` (drop the v1 dedupe/fingerprint tests), `backend/tests/unit/test_runner.py`

**Interfaces:**
- Consumes: foundation `ScanEvents`, `persist_drafts`, done-then-hooks tail; M2-B06 `persist_drafts` body; M2-B07 `carry_forward` (`CarryResult`); M2-B12 `compute_coverage`, `ScannerOutcome`, `compute_languages`, `COVERAGE_REASON_CODES`; M2-B13 bands; M2-B11 `run_bandit(on_tick=)`.
- Produces: `pipeline.COVERAGE_REASON_CODES` (re-export of `coverage.COVERAGE_REASON_CODES`); `pipeline.persist_drafts` (module attribute, so tests patch it); `_phase_bandit(...) -> BanditPhase` with

```python
@dataclass
class BanditPhase:
    drafts: list[FindingDraft]
    diag: dict              # spec §5.7 Bandit keys: returncode, duration_s, timed_out, killed_for_memory,
                            # errors, status, skip_code, files_scanned
    outcome: ScannerOutcome
    scanned: set[str]       # rel paths handed to Bandit (readable *.py) when it started, else set()
```

`JobRunner.mark_interrupted()` and `JobRunner._mark_crashed(scan_id)` delete the `Finding` rows of every scan they turn `failed`, in the same transaction (contract R42: a failed scan has no findings, whichever path failed it); return values and events unchanged.

Removed: `PHASE_PROGRESS`, `coverage_for`, `coverage_reasons_for`, `persist_findings`; their tests in `test_pipeline_helpers.py` are deleted (covered by M2-B06/B12). Any foundation test that calls `pipeline.persist_findings` is switched to `store.persist_drafts`.

Pipeline flow after this task: `extract` logs at 0 and 8; meta drafts -> `persist_drafts` -> `events.findings(result.inserted)`; `inventory` logs at 8 and 12; `plan_scanner_bands(py_bytes, 0, bandit_runs=<Bandit will start>, semgrep_runs=False)`; `bandit` logs at its band start, `run_bandit(..., on_tick=lambda t: band.at(tick_fraction(t, est)))`, `events.diagnostic("bandit", diag)`, `persist_drafts` -> `events.findings`, log at band end; `summary` at 84: coverage from `compute_coverage(selected, {"bandit": outcome})`, summary from the scan's **stored rows** (`compute_summary(rows, coverage, {"scanner_errors": ..., "scanner": {"bandit": diag}})`), `coverage_reasons`, `languages`, `files_scanned = len(bandit.scanned)`; progress 90; summary transaction with `carry_forward` -> `summary["carry"] = {"previous_scan_id", "carried", "resolved"}` and `by_status`; progress 96; plain info `"Carried triage for {n} finding(s) from the previous scan"` when `carried > 0`, and `log.debug` of `matched_exact`/`matched_base`/`matched_content`; then the foundation tail (`events.done`, hooks). `_finish(..., "cancelled" | "failed")` deletes the scan's `Finding` rows in the same transaction as the status change.

- [ ] **Step 1: Write the failing tests** (append to `tests/unit/test_run_scan.py`, which has `sf`, `_seed`, `_load`, `make_zip`, `zip_project`, `needs_bandit`)

```python
from app.db.models import Finding
from app.jobs import events as events_mod
from app.findings.statuses import CARRY_STATUSES

VULN = b"import subprocess\nsubprocess.call(cmd, shell=True)\npassword = 'hunter2'\n"


def _record_progress(monkeypatch) -> list[tuple[str | None, int]]:
    seen: list[tuple[str | None, int]] = []
    real = events_mod.ScanEvents.progress

    def spy(self, pct, *, phase=None, force=False):
        real(self, pct, phase=phase, force=force)
        seen.append((self.phase, self.pct))

    monkeypatch.setattr(events_mod.ScanEvents, "progress", spy)
    return seen


@needs_bandit
def test_meta_rows_are_stored_before_bandit_rows_and_all_are_v2(sf, settings, tmp_path):
    archive = make_zip(tmp_path, {".semgrepignore": b"*\n", "app.py": VULN})
    scan_id = _seed(sf, archive)
    run_scan(scan_id, sf, settings, CancelToken())
    _, _, _, findings, _ = _load(sf, scan_id)
    meta = [f.id for f in findings if f.source_tool == "analyzer"]
    bandit = [f.id for f in findings if f.source_tool == "bandit"]
    assert meta and bandit and max(meta) < min(bandit)
    assert all(f.fingerprint.startswith("2:") for f in findings)


@needs_bandit
def test_finding_events_point_at_rows_that_exist(sf, settings, tmp_path):
    scan_id = _seed(sf, make_zip(tmp_path, {"app.py": VULN}))
    run_scan(scan_id, sf, settings, CancelToken())
    _, _, events, findings, _ = _load(sf, scan_id)
    announced = [e for e in events if e.type == "finding"]
    assert announced and {e.finding_id for e in announced} <= {f.id for f in findings}
    assert all(e.severity in ("critical", "high", "medium") and e.phase == "scan" for e in announced)


@needs_bandit
def test_progress_never_decreases_and_stays_in_its_bands(sf, settings, tmp_path, monkeypatch):
    seen = _record_progress(monkeypatch)
    scan_id = _seed(sf, make_zip(tmp_path, {"app.py": VULN}))
    run_scan(scan_id, sf, settings, CancelToken())
    scan, _, events, _, _ = _load(sf, scan_id)
    pcts = [e.progress_pct for e in events if e.progress_pct is not None]
    assert pcts == sorted(pcts) and pcts[-1] == 100 and max(pcts[:-1]) <= 99
    assert all(12 <= e.progress_pct <= 80 for e in events if e.phase == "bandit" and e.progress_pct is not None)
    assert all(e.progress_pct >= 84 for e in events if e.phase == "summary" and e.progress_pct is not None)
    assert [p for _, p in seen] == sorted(p for _, p in seen) and scan.progress_pct == 100


@needs_bandit
def test_cancel_during_bandit_deletes_the_meta_rows_already_stored(sf, settings, tmp_path, monkeypatch):
    archive = make_zip(tmp_path, {".semgrepignore": b"*\n", "app.py": VULN})
    scan_id = _seed(sf, archive)
    token = CancelToken()
    real = pipeline.run_bandit

    def cancel_then_run(*a, **kw):
        token.set()
        return real(*a, **kw)

    monkeypatch.setattr(pipeline, "run_bandit", cancel_then_run)
    run_scan(scan_id, sf, settings, token)
    scan, _, _, findings, _ = _load(sf, scan_id)
    assert scan.status == "cancelled" and findings == []


@needs_bandit
def test_a_failure_after_rows_were_stored_deletes_them_and_keeps_bandit_diagnostics(sf, settings, tmp_path, monkeypatch):
    def boom(*_a, **_k):
        raise RuntimeError("boom")

    monkeypatch.setattr(pipeline, "carry_forward", boom)
    scan_id = _seed(sf, make_zip(tmp_path, {"app.py": VULN}))
    run_scan(scan_id, sf, settings, CancelToken())
    scan, _, _, findings, _ = _load(sf, scan_id)
    diag = json.loads(scan.diagnostics_json)["bandit"]
    assert scan.status == "failed" and findings == []
    assert diag["status"] == "ran" and diag["skip_code"] is None and diag["files_scanned"] == 1


@needs_bandit
def test_summary_has_languages_by_tool_and_carry(sf, settings, tmp_path):
    scan_id = _seed(sf, make_zip(tmp_path, {"app.py": VULN, "web/x.js": b"x = 1\n"}))
    run_scan(scan_id, sf, settings, CancelToken())
    summary = json.loads(_load(sf, scan_id)[0].summary_json)
    assert summary["languages"]["python"]["status"] == "ran"
    assert summary["languages"]["javascript"]["status"] == "not_scanned"
    assert summary["by_tool"]["bandit"] >= 1 and summary["carry"]["previous_scan_id"] is None
    assert summary["coverage_reasons"]["api_auth"] == "no_detector"  # Semgrep is wired in M2-B15


@needs_bandit
def test_rescan_after_inserting_blank_lines_keeps_triage(sf, settings, tmp_path):  # spec acceptance 5
    pid = seed_project(sf, "flask-vibe")
    first = _seed(sf, zip_project(tmp_path / "a", FIXTURE_PROJECTS / "flask-vibe"), project_id=pid)
    run_scan(first, sf, settings, CancelToken())
    with sf() as s:
        for f in s.scalars(select(Finding).where(Finding.scan_id == first)):
            f.status = "false_positive"
        s.commit()
    moved = tmp_path / "moved"
    shutil.copytree(FIXTURE_PROJECTS / "flask-vibe", moved)
    app_py = moved / "app.py"
    app_py.write_text("\n" * 10 + app_py.read_text(encoding="utf-8"), encoding="utf-8")
    second = _seed(sf, zip_project(tmp_path / "b", moved), project_id=pid)
    run_scan(second, sf, settings, CancelToken())
    _, _, _, findings, _ = _load(sf, second)
    assert findings and all(f.status in CARRY_STATUSES for f in findings if f.category != "meta")
    assert json.loads(_load(sf, second)[0].summary_json)["carry"]["resolved"] == 0
```

(Add `import shutil` at the top.) Append to `tests/unit/test_runner.py` (it has `sf`, `settings`; import `Finding`):

```python
def _running_with_a_finding(sf, scan_id: str) -> None:
    with sf() as s:
        s.add(Scan(id=scan_id, mode="full", status="running", phase="semgrep", progress_pct=50))
        s.flush()
        s.add(Finding(scan_id=scan_id, fingerprint=f"2:{scan_id}", category="injection", title="t",
                      severity="high", confidence="high", source_tool="bandit", rule_id="B608", status="open"))
        s.commit()


def _findings(sf, scan_id: str) -> list[Finding]:
    with sf() as s:
        return list(s.scalars(select(Finding).where(Finding.scan_id == scan_id)))


def test_mark_interrupted_deletes_partial_findings(sf, settings):  # R42
    _running_with_a_finding(sf, "a")
    assert JobRunner(sf, settings).mark_interrupted() == 1
    with sf() as s:
        assert s.get(Scan, "a").status == "failed"
    assert _findings(sf, "a") == []


def test_a_crashed_run_deletes_partial_findings_but_not_a_done_scans(sf, settings):  # R42
    _running_with_a_finding(sf, "b")
    _running_with_a_finding(sf, "c")
    with sf() as s:
        s.get(Scan, "c").status = "done"
        s.commit()
    runner = JobRunner(sf, settings)
    runner._mark_crashed("b")
    runner._mark_crashed("c")  # finished: untouched
    assert _findings(sf, "b") == [] and len(_findings(sf, "c")) == 1
```

Update the existing tests: `test_run_scan_cancel_during_normalise_ends_cancelled` patches `pipeline.persist_drafts` instead of `persist_findings`; `test_run_scan_cancel_during_persist_ends_cancelled_with_nothing_written` wraps `pipeline.persist_drafts` (set the token, then call the real one; expected `phase == "bandit"`, `findings == []`); the row-vanishes test at :609-621 wraps `pipeline.persist_drafts`. Delete `test_pipeline_helpers.py`'s `PHASE_PROGRESS`, `coverage_for`, `coverage_reasons_for` and `persist_findings` tests; keep its `COVERAGE_REASON_CODES` test, now asserting the 10-tuple from `pipeline`.

- [ ] **Step 2: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/test_run_scan.py`. Expected: FAIL — meta rows are not stored first, `diagnostics_json` has no `bandit`, `summary` has no `languages`.

- [ ] **Step 3: Implement** the flow in the Interfaces block. Thread one `events: ScanEvents` (the foundation's instance) through the phase helpers; `emit` stays as the foundation's wrapper for anything else. Bandit `applicable = python_count > 0`, `available = caps.bandit_available`; its outcome keeps today's skip codes. The meta persist runs right after `_phase_extract` returns. `_finish` for `cancelled`/`failed` runs `delete(Finding).where(Finding.scan_id == scan_id)` before the status change, same session, one commit; `mark_interrupted` and `_mark_crashed` do the same for the scans they fail (R42).

- [ ] **Step 4: Run the tests and the gates.** Expected: PASS, including every untouched `test_run_scan.py` test and the foundation's done/hook tests.

- [ ] **Step 5: Commit**

```bash
git add backend/app/jobs/pipeline.py backend/app/jobs/runner.py backend/app/findings/dedupe.py backend/tests/unit/test_run_scan.py backend/tests/unit/test_pipeline_helpers.py backend/tests/unit/test_dedupe_scoring.py backend/tests/unit/test_runner.py
git commit -m "feat: per-phase finding persistence, finding events and cost-weighted progress"
```

### Task M2-B15: Pipeline — the Semgrep phase

**Files:**
- Modify: `backend/app/jobs/pipeline.py`, `backend/tests/fakes/fake_semgrep.py` (only if a scenario key below is missing), `backend/tests/fixtures/semgrep/scenarios/*.json` (additive), this plan's "Calibration record" section; `backend/app/jobs/progress_plan.py` and `backend/tests/unit/test_progress_plan.py` only if Step 4's calibration changes a constant
- Test: `backend/tests/unit/test_run_scan_semgrep.py` (new), `backend/tests/unit/test_run_scan.py` (one assertion of M2-B14's `test_summary_has_languages_by_tool_and_carry`: `api_auth` is now `semgrep_unavailable`)

**Interfaces:**
- Consumes: M2-B03 `load_ruleset`; M2-B09 `load_overrides`, `OVERRIDES_FILE`; M2-B10 `normalize_semgrep`; M2-B11 `write_semgrepignore`, `run_semgrep`, `load_output`, `semgrep_jobs`, `semgrep_max_memory_mib`; M2-B12 `compute_coverage`, `compute_languages`; M2-B13 bands; M2-B14 flow.
- Produces:

```python
RULES_MISSING_MESSAGE = "Semgrep's rule packs are missing. Run setup again while online to download them."
RULES_MISSING_ERROR = "semgrep: rule packs are missing; run setup again while online"
SEMGREP_LANGUAGE_NAMES = (("javascript", "JavaScript"), ("typescript", "TypeScript"), ("php", "PHP"),
                          ("go", "Go"), ("ruby", "Ruby"), ("java", "Java"))
FILES_TIMED_OUT_MIN, FILES_TIMED_OUT_SHARE = 3, 0.02
WARNINGS_MAX = 50

def semgrep_unavailable_message(reason: str | None, languages: set[str]) -> str
@dataclass
class SemgrepPhase:
    drafts: list[FindingDraft]
    diag: dict               # spec §5.7 shape, all keys present
    outcome: ScannerOutcome
    scanned: set[str]        # paths.scanned relativised and intersected with the inventory
    errors: list[str]        # user-facing: level=error entries, wall-clock timeout, memory kill, no output
def _phase_semgrep(sf, events: ScanEvents, scan_id: str, ws: Workspace, settings: Settings,
                   cancel: CancelToken, caps: Capabilities, files: list, selected: list[str] | None,
                   band: tuple[int, int] | None, est_s: float, budget: int) -> SemgrepPhase
```

`semgrep_unavailable_message("not installed", {"python", "javascript", "php"})` == `"Semgrep isn't available on this PC (not installed). JavaScript and PHP files were not scanned; Python is still checked by Bandit."`; with no named language present: `"Semgrep isn't available on this PC (not installed); Python is still checked by Bandit."`; names join as `A`, `A and B`, `A, B and C`.

Decision order (spec §5.6.1, plus Targeted): `caps.semgrep_available` false -> skipped `semgrep_unavailable` (warn = the message above; diag error `semgrep: unavailable on this machine (<reason>)`); `not vendor_ok and not has_custom` -> skipped `rules_missing` (warn `RULES_MISSING_MESSAGE`, diag error `RULES_MISSING_ERROR`); Targeted selection with no category `covers("semgrep", c)` -> skipped `no_detector`; no readable inventory file -> skipped `no_supported_files`; else write the ignore file (inventory `skipped_reason` paths), log `Running Semgrep ({rule_count:,} rules, {jobs} jobs)` at the band start, run with `on_tick` and `on_retry` (warn `Semgrep stopped with parallel jobs; retrying with one job`); cancelled -> `ScanCancelled`; output `missing`/`invalid` -> skipped `no_output` (error `semgrep: produced no output (exit {rc}). {stderr tail 500, relativised}` / `semgrep: output is not valid JSON`); `oversize` -> partial; JSON with `timed_out` (warn `Semgrep timed out after {s} s; results so far were kept`), `killed_for_memory` or any `level == "error"` entry -> partial; per-file `Timeout`/`OutOfMemory` warn entries for more than `max(3, 2 % of scanned)` files -> partial with `diag.files_timed_out`; else ran. `PartialParsing` entries -> warn event `Semgrep could not parse {n} file(s)` and `diag.warnings`/`warning_counts`. Then `normalize_semgrep(..., budget=MAX_FINDINGS_PER_SCAN - <Bandit drafts kept>)`, `events.diagnostic("semgrep", diag)`, `persist_drafts`, `events.findings(inserted)`, log `Semgrep reported {raw} issue(s); {len(inserted)} kept after merging` at the band end. In `summary`: plain info `Merged {n} duplicate finding(s) across scanners` when Semgrep's `PersistResult.merged > 0`; `summary.scanner = {"bandit": ..., "semgrep": ...}`; `scanner_errors` = Bandit's then Semgrep's; `files_scanned = len(bandit.scanned | semgrep.scanned)`; languages get `semgrep_reason` = the skip code when it is `semgrep_unavailable`/`rules_missing`/`no_output`, else None. Semgrep `applicable` = any readable inventory file; `available` = `caps.semgrep_available and (vendor_ok or has_custom)`. Scanner bands: `plan_scanner_bands(py_bytes, readable_bytes, bandit_runs=..., semgrep_runs=<the first four checks pass>)`.

- [ ] **Step 1: Write the failing tests** (`tests/unit/test_run_scan_semgrep.py`)

```python
import json
import shutil
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

from app.config import Settings
from app.jobs import events as events_mod, pipeline
from app.jobs import progress_plan
from app.jobs.cancel import CancelToken
from app.jobs.pipeline import run_scan
from app.scanners import semgrep_runner
from tests.helpers import make_zip
from tests.script_helpers import load_script
from tests.unit.test_run_scan import CAPS_OK, _load, _seed, needs_bandit, sf, tmp_data_dir  # noqa: F401

TESTS = Path(__file__).resolve().parents[1]
SHELL = "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true"
INNER = "javascript.browser.security.insecure-document-method.insecure-innerhtml"
VULN = b"import subprocess\nsubprocess.call(cmd, shell=True)\n"
JS = b"el.innerHTML = q;\n"
pytestmark = needs_bandit


@pytest.fixture
def semgrep_on(sf, settings, tmp_path, monkeypatch):  # noqa: F811
    rules = tmp_path / "rules"
    shutil.copytree(settings.rules_dir, rules, ignore=shutil.ignore_patterns("vendor"))
    fr = load_script("fetch_rules")
    fr.write_vendor(rules / "vendor", {"default": f"rules:\n  - id: {SHELL}\n", "nodejsscan": f"rules:\n  - id: {INNER}\n"},
                    {"default": 1, "nodejsscan": 1}, dict(fr.PACKS))
    monkeypatch.setattr(Settings, "rules_dir", property(lambda self: rules))
    caps = {**CAPS_OK, "semgrep": {"available": True, "version": "1.181.0", "reason": None}}
    settings.capabilities_path.write_text(json.dumps(caps), encoding="utf-8")

    def use(scenario: str) -> None:
        monkeypatch.setattr(semgrep_runner, "SEMGREP_ENTRY", ["-I", str(TESTS / "fakes" / "fake_semgrep.py"),
                            "--fake-scenario", str(TESTS / "fixtures" / "semgrep" / "scenarios" / f"{scenario}.json")])

    return SimpleNamespace(rules=rules, use=use, caps=caps)


def scan(sf, settings, tmp_path, files, token=None, name="upload.zip", **seed):  # noqa: F811
    scan_id = _seed(sf, make_zip(tmp_path, files, name=name), **seed)
    run_scan(scan_id, sf, settings, token or CancelToken())
    return _load(sf, scan_id)


def summary_of(row):
    return json.loads(row.summary_json)
```

```python
def test_both_tools_merge_and_rows_are_stored_per_phase(sf, settings, tmp_path, semgrep_on):  # noqa: F811
    semgrep_on.use("ok_small")  # shell=True at app.py:2 (CWE-78) and innerHTML at web/x.js:1
    row, _, events, findings, _ = scan(sf, settings, tmp_path, {".semgrepignore": b"*\n", "app.py": VULN, "web/x.js": JS})
    by_tool = {f.source_tool: [x.id for x in findings if x.source_tool == f.source_tool] for f in findings}
    assert max(by_tool["analyzer"]) < min(by_tool["bandit"]) < min(by_tool["semgrep"])
    merged = [f for f in findings if json.loads(f.evidence_json).get("tools") == ["bandit", "semgrep"]]
    assert len(merged) == 1 and merged[0].source_tool == "bandit"
    s = summary_of(row)
    assert s["by_tool"]["semgrep"] == 1 and s["corroborated"] == 1 and s["scanner"]["semgrep"]["status"] == "ran"
    assert not [f for f in findings if "Users." in f.rule_id or "rules.vendor" in f.rule_id]
    assert "Merged 1 duplicate finding(s) across scanners" in [e.message for e in events]
    assert set(s["scanner"]["semgrep"]) >= {"returncode", "duration_s", "timed_out", "killed_for_memory", "errors",
        "status", "skip_code", "version", "jobs", "max_memory_mib", "retried_single_job", "rules", "files_scanned",
        "results_raw", "results_kept", "dropped", "warnings", "warning_counts", "files_timed_out"}


def test_progress_passes_four_values_during_semgrep(sf, settings, tmp_path, semgrep_on, monkeypatch):  # noqa: F811
    semgrep_on.use("slow_ok")  # sleeps 2.5 s, then writes ok_small's results
    monkeypatch.setattr(progress_plan, "SEMGREP_BASE_S", 1.0)
    monkeypatch.setattr(events_mod, "PROGRESS_MIN_INTERVAL_S", 0.05)
    seen: list[int] = []
    real = events_mod.ScanEvents.progress

    def spy(self, pct, **kw):
        real(self, pct, **kw)
        if self.phase == "semgrep":
            seen.append(self.pct)

    monkeypatch.setattr(events_mod.ScanEvents, "progress", spy)
    scan(sf, settings, tmp_path, {"app.py": VULN, "web/x.js": JS})
    assert len(set(seen)) >= 4 and seen == sorted(seen)


def test_cancel_mid_semgrep_ends_cancelled_with_no_findings(sf, settings, tmp_path, semgrep_on, monkeypatch):  # noqa: F811
    semgrep_on.use("sleep")
    token = CancelToken()
    real = pipeline.run_semgrep

    def run_then_cancel(*a, **kw):
        threading.Timer(1.0, token.set).start()
        return real(*a, **kw)

    monkeypatch.setattr(pipeline, "run_semgrep", run_then_cancel)
    row, _, events, findings, _ = scan(sf, settings, tmp_path, {"app.py": VULN}, token=token)
    assert (row.status, row.phase, findings, events[-1].message) == ("cancelled", "semgrep", [], "Cancelled by user")
    assert not [e for e in events if "retrying with one job" in e.message]


def test_semgrep_crash_keeps_bandit_findings_and_skips_with_no_output(sf, settings, tmp_path, semgrep_on):  # noqa: F811
    semgrep_on.use("crash_no_json")
    row, _, _, findings, _ = scan(sf, settings, tmp_path, {"app.py": VULN})
    s = summary_of(row)
    assert row.status == "done" and {f.source_tool for f in findings} == {"bandit"}
    assert (s["scanner"]["semgrep"]["status"], s["scanner"]["semgrep"]["skip_code"]) == ("skipped", "no_output")
    assert any(e.startswith("semgrep: produced no output (exit 2)") for e in s["scanner_errors"])
    assert (s["coverage"]["injection"], s["coverage_reasons"]["api_auth"]) == ("partial", "no_output")


def test_semgrep_unavailable_mixed_upload_keeps_the_python_grade_and_names_languages(sf, settings, tmp_path, semgrep_on):  # noqa: F811  RF 1
    caps = {**semgrep_on.caps, "semgrep": {"available": False, "version": None,
                                           "reason": "the semgrep extra did not resolve on this platform"}}
    settings.capabilities_path.write_text(json.dumps(caps), encoding="utf-8")
    row, _, events, _, _ = scan(sf, settings, tmp_path, {"app.py": VULN, "web/app.js": JS, "api/index.php": b"<?php echo 1;\n"})
    s = summary_of(row)
    assert row.status == "done" and s["grade"] is not None and s["coverage"]["injection"] == "ran"
    assert {k: s["languages"][k]["reason"] for k in ("javascript", "php")} == {"javascript": "semgrep_unavailable", "php": "semgrep_unavailable"}
    assert ("Semgrep isn't available on this PC (the semgrep extra did not resolve on this platform). JavaScript and "
            "PHP files were not scanned; Python is still checked by Bandit.") in [e.message for e in events if e.level == "warn"]


def test_vendor_rules_deleted_after_setup_skip_semgrep_with_rules_missing(sf, settings, tmp_path, semgrep_on):  # noqa: F811  RF 5
    shutil.rmtree(semgrep_on.rules / "vendor")
    row, _, events, _, _ = scan(sf, settings, tmp_path, {"app.py": VULN, "web/x.js": JS})
    s = summary_of(row)
    assert row.status == "done" and s["scanner"]["semgrep"]["skip_code"] == "rules_missing"
    assert s["coverage_reasons"]["api_auth"] == "rules_missing" and s["languages"]["javascript"]["reason"] == "rules_missing"
    assert pipeline.RULES_MISSING_MESSAGE in [e.message for e in events]
    assert pipeline.RULES_MISSING_ERROR in s["scanner"]["semgrep"]["errors"]


def test_two_thousand_findings_cap_events_and_keep_the_phase_log(sf, settings, tmp_path, semgrep_on):  # noqa: F811  RF 3
    semgrep_on.use("many")  # 2,000 innerHTML results across f0.js..f49.js
    files = {f"f{n}.js": "".join(f"el.innerHTML = q{i};\n" for i in range(41)).encode() for n in range(50)}
    row, _, events, findings, _ = scan(sf, settings, tmp_path, files)
    announced = [e for e in events if e.type == "finding"]
    more = [e for e in events if e.type is None and e.message.endswith("more findings (shown on the results page)")]
    assert len([f for f in findings if f.source_tool == "semgrep"]) == 2000
    assert len(announced) == 12 and [e.message for e in more] == ["…and 1,988 more findings (shown on the results page)"]
    assert "Running Semgrep (2 rules, " in " ".join(e.message for e in events)


def test_targeted_scans(sf, settings, tmp_path, semgrep_on):  # noqa: F811
    semgrep_on.use("targeted_mix")  # one injection, one xss and one exposure result
    row, _, _, findings, _ = scan(sf, settings, tmp_path, {"app.py": VULN, "web/x.js": JS},
                                  mode="targeted", categories=["injection"])
    assert {f.category for f in findings if f.source_tool == "semgrep"} <= {"injection"}
    assert summary_of(row)["scanner"]["semgrep"]["dropped"]["targeted"] == 2
    row, *_ = scan(sf, settings, tmp_path, {"app.py": VULN}, name="b.zip", mode="targeted", categories=["rate_limit"])
    assert summary_of(row)["scanner"]["semgrep"]["skip_code"] == "no_detector"


def test_a_timeout_with_json_is_partial_and_keeps_results(sf, settings, tmp_path, semgrep_on, monkeypatch):  # noqa: F811
    semgrep_on.use("sleep")  # writes one result first, then sleeps 60 s
    monkeypatch.setattr(settings, "scanner_timeout_s", 2)
    row, _, events, _, _ = scan(sf, settings, tmp_path, {"app.py": VULN})
    diag = summary_of(row)["scanner"]["semgrep"]
    assert (diag["status"], diag["timed_out"], diag["results_kept"]) == ("partial", True, 1)  # merged into Bandit's row
    assert "Semgrep timed out after 2 s; results so far were kept" in [e.message for e in events]


def test_partial_parsing_is_a_warning_not_an_error(sf, settings, tmp_path, semgrep_on):  # noqa: F811
    semgrep_on.use("partial_parsing")  # exit 0, two PartialParsing warn entries
    row, _, events, _, _ = scan(sf, settings, tmp_path, {"app.py": VULN})
    diag = summary_of(row)["scanner"]["semgrep"]
    assert (diag["status"], diag["warning_counts"], diag["errors"]) == ("ran", {"PartialParsing": 2}, [])
    assert "Semgrep could not parse 2 file(s)" in [e.message for e in events]


VENDOR = Path(__file__).resolve().parents[2] / "rules" / "vendor"


@pytest.mark.semgrep
@pytest.mark.skipif(not (VENDOR / "manifest.json").is_file(), reason="needs the vendored packs (dev machine)")
def test_clean_control_has_no_critical_or_high_with_the_vendored_packs(sf, settings, tmp_path):  # noqa: F811  acceptance 7
    settings.capabilities_path.write_text(json.dumps(
        {**CAPS_OK, "semgrep": {"available": True, "version": "1.181.0", "reason": None}}), encoding="utf-8")
    scan_id = _seed(sf, zip_project(tmp_path, FIXTURE_PROJECTS / "clean-control"))
    run_scan(scan_id, sf, settings, CancelToken())
    row, _, _, findings, _ = _load(sf, scan_id)
    assert summary_of(row)["scanner"]["semgrep"]["status"] == "ran"
    assert not [f for f in findings if f.severity in ("critical", "high")]
```

(This one uses the real repo `rules_dir` and real Semgrep; add `zip_project` and `FIXTURE_PROJECTS` to the imports.)

- [ ] **Step 2: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/test_run_scan_semgrep.py`. Expected: FAIL — `AttributeError: module 'app.jobs.pipeline' has no attribute 'RULES_MISSING_MESSAGE'`; no `semgrep` scanner entry.

- [ ] **Step 3: Implement** `_phase_semgrep` and the summary changes per the Interfaces block (if FN-02's `ScanEvents` captured `PROGRESS_MIN_INTERVAL_S` at import, make it read the module constant at call time; M2 owns `jobs/**`); `_check_cancel(cancel)` runs before the phase; `normalize_semgrep` and `persist_drafts` get `check=lambda: _check_cancel(cancel)`; overrides from `load_overrides(settings.rules_dir / OVERRIDES_FILE)`.

- [ ] **Step 4: Calibrate.** Run Full scans of `flask-vibe`, `clean-control` and a synthetic 2,000-file tree (`python -c` writing 2,000 small `.js`/`.py` files) on the dev Mac with real Semgrep; record `est_*` vs measured `duration_s` per phase in "Calibration record" below. Change `BANDIT_*`/`SEMGREP_*` in `progress_plan.py` only if an estimate is off by more than 2x; then re-run M2-B13's tests and update their expected bands in the same commit.

- [ ] **Step 5: Run the tests and the gates.** Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add backend/app/jobs/pipeline.py backend/app/jobs/progress_plan.py backend/tests docs/superpowers/plans/2026-10-30-02-m2-semgrep-progress.md
git commit -m "feat: Semgrep phase in the scan pipeline with explicit degradation"
```

### Task M2-B16: Scans API — event window and per-scanner diagnostics

**Files:**
- Modify: `backend/app/api/scans.py` (`EMPTY_SCANNER`, the events query in `_detail`, the `scanner` block of `_diagnostics`; nothing else)
- Test: `backend/tests/integration/test_scan_event_window.py` (new), `backend/tests/integration/test_scans_api.py` (the diagnostics test at :398-413: the bare scan's `d["scanner"]` now has `bandit` **and** `semgrep`; assert `set(d["scanner"]) == {"bandit", "semgrep"}` and each entry's `returncode is None`, `errors == []`, instead of the one-key dict)

**Interfaces:**
- Consumes: foundation typed `ScanEvent` columns, `Scan.diagnostics_json`, `event_to_out`, `DiagnosticsOut.hooks`.
- Produces (contract R39): `scans.LOG_EVENTS_WINDOW = 50`, `scans.FINDING_EVENTS_WINDOW = 20`, `scans.AI_EVENTS_WINDOW = 20`, `scans.AI_PHASE_PREFIX = "ai_"`; `scans.recent_events(s, scan_id) -> list[ScanEvent]` = last 50 plain non-AI events (`type IS NULL` and `phase` not starting with `ai_`) ∪ last 20 finding events (`type == 'finding'`) ∪ last 20 AI events (`phase` starting with `ai_`), ordered by id (in SQL: `ScanEvent.phase.startswith("ai_", autoescape=True)`, so `_` is literal); `EMPTY_SCANNER` gains `"semgrep"` (same shape as `"bandit"`); `/diagnostics` `scanner[tool]` = `diagnostics_json[tool]` else `summary.scanner[tool]` else `EMPTY_SCANNER[tool]`, for `tool in ("bandit", "semgrep")`.

- [ ] **Step 1: Write the failing tests**

```python
import json

from app.db.models import Scan, ScanEvent
from tests.seed import seed_scan


def _events(session_factory, scan_id, plain: int, finding: int, ai: int = 0) -> None:
    with session_factory() as s:
        for n in range(plain):
            s.add(ScanEvent(scan_id=scan_id, phase="bandit", level="info", message=f"log {n}"))
            if n < finding:
                s.add(ScanEvent(scan_id=scan_id, phase="scan", level="info", message=f"Finding {n}",
                                type="finding", finding_id=n + 1, severity="high", file="app.py", line=n + 1))
        for n in range(ai):  # after the scan: the AI job's log-only events
            s.add(ScanEvent(scan_id=scan_id, phase="ai_triage", level="info", message=f"ai {n}"))
        s.commit()


def test_detail_window_keeps_50_log_events_beside_20_finding_events(client, session_factory):  # RF 3
    scan_id = seed_scan(session_factory, None, status="running")
    _events(session_factory, scan_id, plain=60, finding=30)
    events = client.get(f"/api/scans/{scan_id}").json()["events"]
    plain = [e for e in events if e["type"] is None]
    found = [e for e in events if e["type"] == "finding"]
    assert (len(plain), len(found)) == (50, 20)
    assert plain[0]["message"] == "log 10" and found[0]["title"] == "Finding 10"
    assert found[-1] == {**found[-1], "finding_id": 30, "severity": "high", "file": "app.py", "line": 30}
    assert [e["title"] or e["message"] for e in events][:3] == ["log 10", "Finding 10", "log 11"]  # by id


def test_ai_events_have_their_own_bucket_and_never_push_out_the_phase_log(client, session_factory):  # R39
    scan_id = seed_scan(session_factory, None)
    _events(session_factory, scan_id, plain=60, finding=30, ai=45)
    events = client.get(f"/api/scans/{scan_id}").json()["events"]
    ai = [e for e in events if e["phase"] == "ai_triage"]
    plain = [e for e in events if e["type"] is None and e["phase"] != "ai_triage"]
    assert (len(plain), len([e for e in events if e["type"] == "finding"]), len(ai)) == (50, 20, 20)
    assert ai[0]["message"] == "ai 25" and ai[-1]["message"] == "ai 44" and plain[0]["message"] == "log 10"


def test_diagnostics_prefers_the_per_scanner_record_and_always_has_semgrep(client, session_factory):
    scan_id = seed_scan(session_factory, None)
    diag = {"returncode": 0, "duration_s": 1.5, "timed_out": False, "killed_for_memory": False, "errors": [],
            "status": "ran", "skip_code": None, "files_scanned": 3, "jobs": 2}
    with session_factory() as s:
        row = s.get(Scan, scan_id)
        row.diagnostics_json = json.dumps({"bandit": diag, "hooks": {}})
        row.summary_json = json.dumps({**json.loads(row.summary_json), "scanner": {"bandit": {**diag, "jobs": 9}}})
        s.commit()
    body = client.get(f"/api/scans/{scan_id}/diagnostics").json()
    assert body["scanner"]["bandit"]["jobs"] == 2 and body["scanner"]["bandit"]["files_scanned"] == 3
    semgrep = body["scanner"]["semgrep"]  # R43: keys and types, not an exact dict
    assert {"returncode", "duration_s", "timed_out", "killed_for_memory", "errors", "status"} <= set(semgrep)
    assert semgrep["returncode"] is None and semgrep["errors"] == [] and semgrep["timed_out"] is False
```

- [ ] **Step 2: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/integration/test_scan_event_window.py`. Expected: FAIL — 50 events total, AI events crowd out the log; no `semgrep` key.

- [ ] **Step 3: Implement** with three `select(ScanEvent)` queries (the three buckets above, each `order_by(id.desc()).limit(n)`), merged and sorted by `id`; they use the v3 index `ix_scan_events_scan_type_id`. Update the `test_scans_api.py` diagnostics assertion as listed under Files. Unreadable `diagnostics_json` counts as `{}` (as the foundation's `hooks` read does).

- [ ] **Step 4: Run the tests and the gates.** Expected: PASS (foundation's `test_m2_m4_seams_api.py` included).

- [ ] **Step 5: Commit**

```bash
git add backend/app/api/scans.py backend/tests/integration/test_scan_event_window.py backend/tests/integration/test_scans_api.py
git commit -m "feat: scan detail event buckets for log, finding and AI events; Semgrep diagnostics"
```

### Task M2-B17: System API — Semgrep rules status in health, detectors in categories

**Files:**
- Modify: `backend/app/api/system.py` (the `semgrep=SemgrepStatusOut(...)` block and `list_categories` only, R27)
- Test: `backend/tests/integration/test_system_health.py`

**Interfaces:**
- Consumes: M2-B03 `semgrep_rules_status(rules_dir)`; foundation `SemgrepStatusOut.rules_available/rule_count/rules_fetched_at`.
- Produces: health `semgrep.rules_available = status["available"]`, `rule_count`, `rules_fetched_at = status["fetched_at"]` (computed in a thread, cached by B03); `list_categories(caps, settings)` uses `semgrep = caps.semgrep_available and status["available"]`.

- [ ] **Step 1: Write the failing tests** (append; the file's `start(settings)` and `SEMGREP_CAPS` are reused, and `make_rules` from `tests.unit.test_semgrep_rules`)

```python
from tests.unit.test_semgrep_rules import make_rules


def test_health_reports_rules_from_the_manifest(client, tmp_path, monkeypatch):
    rules = make_rules(tmp_path)
    monkeypatch.setattr(Settings, "rules_dir", property(lambda self: rules))
    semgrep = client.get("/api/health").json()["semgrep"]
    assert {"rules_available", "rule_count", "rules_fetched_at"} <= set(semgrep)  # R43: keys, not whole blocks
    assert semgrep["rules_available"] is True and semgrep["rule_count"] == 3
    assert isinstance(semgrep["rules_fetched_at"], str) and semgrep["rules_fetched_at"].endswith("Z")


def test_health_reports_missing_rules_when_the_vendor_dir_is_gone(client, tmp_path, monkeypatch):  # RF 5
    rules = make_rules(tmp_path, vendor=False)
    monkeypatch.setattr(Settings, "rules_dir", property(lambda self: rules))
    semgrep = client.get("/api/health").json()["semgrep"]
    assert semgrep["rules_available"] is False
    assert semgrep["rule_count"] is None and semgrep["rules_fetched_at"] is None


def test_categories_count_semgrep_only_with_its_rules(settings, capabilities_file, tmp_path, monkeypatch):
    capabilities_file.write_text(json.dumps(SEMGREP_CAPS), encoding="utf-8")
    ok, gone = make_rules(tmp_path / "ok"), make_rules(tmp_path / "gone", vendor=False)
    monkeypatch.setattr(Settings, "rules_dir", property(lambda self: ok))
    with start(settings) as c:
        api_auth = {i["id"]: i for i in c.get("/api/categories").json()}["api_auth"]
    assert api_auth["detectors"] == ["semgrep"] and api_auth["available"] is True
    monkeypatch.setattr(Settings, "rules_dir", property(lambda self: gone))
    with start(settings) as c:
        api_auth = {i["id"]: i for i in c.get("/api/categories").json()}["api_auth"]
    assert (api_auth["detectors"], api_auth["available"]) == ([], False)
```

Contract R43: no health test compares a whole block or the whole body (M2 owns the `semgrep` block's test, M4 the `ollama` one); if pre-lane PL-01 has not already done so, the exact-dict assertion on `body["semgrep"]` (:106) becomes key presence plus `available is True`, `version == "1.181.0"`, `reason is None`. `test_categories_add_semgrep_when_available` (:141) gains `rules = make_rules(tmp_path)` and `monkeypatch.setattr(Settings, "rules_dir", property(lambda self: rules))` before `start(settings)`: CI has no vendored packs, so without it Semgrep would no longer count.

- [ ] **Step 2: Run to verify they fail.** Expected: FAIL — `rules_available` is null.

- [ ] **Step 3: Implement**; `await run_in_threadpool(semgrep_rules_status, settings.rules_dir)`; `list_categories` gains the `SettingsDep` parameter.

- [ ] **Step 4: Run the tests and the gates.** Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/app/api/system.py backend/tests/integration/test_system_health.py
git commit -m "feat: health reports Semgrep rule packs; categories need rules for Semgrep"
```

### Task M2-B18: `fetch_rules.py --check --mapping` / `--emit-overrides`, committed overrides

**Files:**
- Modify: `scripts/fetch_rules.py`, `backend/rules/semgrep_overrides.yaml` (filled from the dev Mac's packs)
- Create: `backend/tests/fixtures/semgrep/mapping_pack.yaml` (our own synthetic ids and metadata, MIT)
- Test: `backend/tests/unit/test_fetch_rules.py`

**Interfaces:**
- Consumes: M2-B09 `category_for_semgrep`, `drop_reason`, `load_overrides`, `parse_cwes`; PyYAML (`CSafeLoader`, fallback `SafeLoader`), imported only inside the mapping code path.
- Produces: `SUPPORTED_LANGUAGES = frozenset({"python", "javascript", "typescript", "js", "ts", "php", "ruby", "go", "java", "kotlin", "kt", "generic", "regex", "yaml", "json", "dockerfile", "html", "bash", "sh"})`; `DEFAULT_OVERRIDES = REPO_ROOT / "backend" / "rules" / "semgrep_overrides.yaml"`;

```python
@dataclass
class MappingReport:
    steps: dict[str, int]                       # every MAPPED_BY step, 0 when unused
    residual: list[tuple[str, list[str], str]]  # (rule id, languages, first CWE text or "") supported languages
    info: list[tuple[str, list[str], str]]      # uncategorised, other languages

def mapping_report(dest: Path, overrides: Path = DEFAULT_OVERRIDES) -> MappingReport
def emit_overrides(report: MappingReport) -> str  # "<id>: uncategorised  # <CWE text>\n" per residual rule
# main: --check [--mapping] [--overrides PATH]; --emit-overrides [--overrides PATH]; plain --check unchanged
```

Rules considered: `metadata.category` is `security` or absent, and `drop_reason(...)` is None.

- [ ] **Step 1: Write the fixture and the failing tests**

`mapping_pack.yaml` holds five rules: `vibescan.synthetic.python.eval-use` (`[python]`, `cwe: ["CWE-95: Eval"]`, security), `vibescan.synthetic.js.zz-unmapped-thing` (`[javascript]`, security, no CWE), `vibescan.synthetic.sol.zz-unmapped-thing` (`[solidity]`, security), `vibescan.synthetic.perf.slow-loop` (`[python]`, `category: performance`), `ajinabraham.njsscan.good.synthetic_marker` (`[javascript]`).

```python
import sys

from tests.script_helpers import load_script

PACK = Path(__file__).resolve().parents[1] / "fixtures" / "semgrep" / "mapping_pack.yaml"
JS_ID = "vibescan.synthetic.js.zz-unmapped-thing"


@pytest.fixture
def fr():
    return load_script("fetch_rules")


def _vendor(fr, tmp_path) -> Path:
    dest = tmp_path / "vendor"
    fr.write_vendor(dest, {"default": PACK.read_text(encoding="utf-8"), "nodejsscan": "rules:\n"},
                    {"default": 5, "nodejsscan": 0}, dict(fr.PACKS))
    return dest


def test_mapping_fails_on_a_supported_language_residual(fr, tmp_path, capsys):
    assert fr.main(["--check", "--mapping", "--dest", str(_vendor(fr, tmp_path))]) == 1
    out = capsys.readouterr().out
    assert "[fetch_rules] mapping: override=0 vibescan=0 prefix=0 cwe=1 keyword=0 none=2" in out
    assert f"[fetch_rules] uncategorised: {JS_ID} (javascript)" in out
    assert "[fetch_rules] info: uncategorised vibescan.synthetic.sol.zz-unmapped-thing (solidity)" in out
    assert "slow-loop" not in out and "synthetic_marker" not in out


def test_an_override_clears_the_residual(fr, tmp_path):
    ov = tmp_path / "ov.yaml"
    ov.write_text(f"overrides:\n  {JS_ID}: exposure\nprefixes: {{}}\n", encoding="utf-8")
    assert fr.main(["--check", "--mapping", "--dest", str(_vendor(fr, tmp_path)), "--overrides", str(ov)]) == 0


def test_emit_overrides_prints_ids_only(fr, tmp_path, capsys):
    assert fr.main(["--emit-overrides", "--dest", str(_vendor(fr, tmp_path))]) == 0
    assert capsys.readouterr().out == f"{JS_ID}: uncategorised  # \n"


def test_plain_check_never_imports_yaml(fr, tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "yaml", None)  # any import of yaml now raises
    assert fr.main(["--check", "--dest", str(_vendor(fr, tmp_path))]) == 0
```

- [ ] **Step 2: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/test_fetch_rules.py`. Expected: FAIL — `error: unrecognized arguments: --mapping`.

- [ ] **Step 3: Implement** in `fetch_rules.py`: `_mapping_imports()` inserts `str(REPO_ROOT / "backend")` at `sys.path[0]` and imports `yaml`, `app.findings.semgrep_map`; packs are read with `yaml.load(text, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))`; output lines exactly as in the tests; `--check --mapping` returns 1 when `check()` or the residual is non-empty. Nothing prints a rule body.

- [ ] **Step 4: Fill the committed overrides on the dev Mac** (packs present; never in CI)

```bash
cd /Users/muhammad.waheed/Desktop/ali/backend
uv run python ../scripts/fetch_rules.py --check --emit-overrides
```

For each printed id, add `<id>: <category>` under `overrides:` (or one `prefixes:` entry for a family) with a one-line `#` comment naming the reason (CWE or rule purpose, in our words). Re-run until `uv run python ../scripts/fetch_rules.py --check --mapping` prints `[fetch_rules] OK` and exits 0 (spec acceptance 12). `test_the_committed_override_file_is_ids_and_categories_only` (M2-B09) must still pass.

- [ ] **Step 5: Run the tests and the gates.** Expected: PASS.

- [ ] **Step 6: Commit**

```bash
git add scripts/fetch_rules.py backend/rules/semgrep_overrides.yaml backend/tests/fixtures/semgrep/mapping_pack.yaml backend/tests/unit/test_fetch_rules.py
git commit -m "feat: fetch_rules mapping gate and id-only Semgrep overrides"
```

### Task M2-B19: Smoke gate for Semgrep, egress proof, doctor flag, backlog

**Files:**
- Modify: `scripts/smoke_test.py`, `scripts/doctor.py`, `docs/superpowers/BACKLOG.md`
- Create: `backend/tests/integration/test_egress.py`
- Test: `backend/tests/unit/test_smoke_test_script.py` (`_caps_main` also patches `rules_present` to `False`, so a dev box with packs keeps the old expectations), `backend/tests/unit/test_doctor.py`

**Interfaces:**
- Consumes: M2-B01 `scanner_env(proxy=)`; M2-B03 `Settings.child_proxy_for_tests`, `load_ruleset`; M2-B11 `semgrep_argv`; M2-B15 the full pipeline.
- Produces (`smoke_test.py`, stdlib only): `SEMGREP_MIN = 5`; `RULES_WARN = "SMOKE WARN: Semgrep rules are missing; run setup again while online"`; `rules_present(repo_root: Path) -> bool` (manifest exists and lists `default` and `nodejsscan`); `check_semgrep(summary: dict, expected: bool, rules_present: bool) -> tuple[list[str], list[str]]`; `class ConnectSink` (context manager; threaded listener on `127.0.0.1:0`; `.port`, `.url`, `.connections: list[tuple[str, bytes]]` = (peer, first 256 bytes), `.targets() -> list[str]` from the first request line: `CONNECT host:port` -> `host:port`, an absolute URL -> its netloc, else the peer; answers `HTTP/1.1 403 Forbidden`); `start_backend(python, port, data_dir, extra_env: dict[str, str] | None = None)`; `main` flag `--check-egress`. `doctor.py`: `--check-egress` returns the exit code of `[<venv python>, "-I", <repo>/scripts/smoke_test.py, "--check-egress"]`.

Output after a passing scan: `[smoke] bandit={by_tool.bandit} semgrep={by_tool.semgrep} corroborated={corroborated}`, then `SMOKE OK`; Semgrep problems raise `SmokeFailure("semgrep", "; ".join(problems))`; each warning line is printed before `SMOKE OK`. With `--check-egress` the backend gets `extra_env={"VIBESCAN_CHILD_PROXY_FOR_TESTS": sink.url}` and, after the smoke result, prints `EGRESS OK (0 connections)` or `EGRESS FAILED: {n} connection(s) to {", ".join(sorted(set(targets)))}` and exits 1.

- [ ] **Step 1: Write the failing script tests** (append to `test_smoke_test_script.py`)

```python
import socket

RAN = {"scanner": {"semgrep": {"status": "ran", "skip_code": None}}, "by_tool": {"semgrep": 5}}


def test_check_semgrep_matrix(smoke):  # RF 5 (rules missing -> warn, exit 0)
    assert smoke.check_semgrep(RAN, True, True) == ([], [])
    low = {**RAN, "by_tool": {"semgrep": 4}}
    assert smoke.check_semgrep(low, True, True) == (["semgrep produced 4 finding(s), expected at least 5"], [])
    skipped = {"scanner": {"semgrep": {"status": "skipped", "skip_code": "no_output"}}, "by_tool": {}}
    assert smoke.check_semgrep(skipped, True, True) == (["semgrep status skipped (no_output), expected ran"], [])
    assert smoke.check_semgrep(skipped, True, False) == ([], [smoke.RULES_WARN])
    assert smoke.check_semgrep({}, False, True) == ([], [])


def test_rules_present(smoke, tmp_path):
    vendor = tmp_path / "backend" / "rules" / "vendor"
    vendor.mkdir(parents=True)
    assert smoke.rules_present(tmp_path) is False
    (vendor / "manifest.json").write_text(json.dumps({"packs": {"default": {}, "nodejsscan": {}}}))
    assert smoke.rules_present(tmp_path) is True


def test_connect_sink_records_and_refuses(smoke):
    with smoke.ConnectSink() as sink:
        with socket.create_connection(("127.0.0.1", sink.port), timeout=5) as c:
            c.sendall(b"CONNECT semgrep.dev:443 HTTP/1.1\r\n\r\n")
            assert c.recv(64).startswith(b"HTTP/1.1 403")
        time.sleep(0.2)
        assert sink.targets() == ["semgrep.dev:443"] and sink.url == f"http://127.0.0.1:{sink.port}"


@pytest.mark.parametrize("leak,code,line", [(False, 0, "EGRESS OK (0 connections)"),
                                            (True, 1, "EGRESS FAILED: 1 connection(s) to metrics.semgrep.dev:443")])
def test_check_egress(smoke, monkeypatch, capsys, leak, code, line):
    _stub_main(smoke, monkeypatch, data_dirs=[])
    seen = {}

    def start(python, port, data_dir, extra_env=None):
        seen.update(extra_env or {})
        if leak:
            proxy_port = int(extra_env["VIBESCAN_CHILD_PROXY_FOR_TESTS"].rsplit(":", 1)[1])
            with socket.create_connection(("127.0.0.1", proxy_port), timeout=5) as c:
                c.sendall(b"CONNECT metrics.semgrep.dev:443 HTTP/1.1\r\n\r\n")
                c.recv(64)
        return type("P", (), {"pid": 7})()

    monkeypatch.setattr(smoke, "start_backend", start)
    monkeypatch.setattr(smoke, "run_smoke", lambda *a: {"total": 9, "grade": "D", "by_tool": {"bandit": 9}})
    monkeypatch.setattr(smoke, "rules_present", lambda root: False)
    assert smoke.main(["--check-egress"]) == code
    out = capsys.readouterr().out
    assert line in out and seen["VIBESCAN_CHILD_PROXY_FOR_TESTS"].startswith("http://127.0.0.1:")
    assert "[smoke] bandit=9 semgrep=0 corroborated=0" in out
```

In `test_doctor.py`:

```python
def test_check_egress_delegates_to_the_smoke_script(monkeypatch):
    calls = []
    monkeypatch.setattr(doctor.subprocess, "run", lambda argv, **kw: calls.append(argv) or
                        doctor.subprocess.CompletedProcess(argv, 0))
    assert doctor.main(["--check-egress"]) == 0
    assert calls[0][1:] == ["-I", str(REPO_ROOT / "scripts" / "smoke_test.py"), "--check-egress"]
```

- [ ] **Step 2: Write the egress tests** (`tests/integration/test_egress.py`)

```python
"""Egress proof for the static pipeline (spec §10.4).

The proxy sink proves that the Python layers of Semgrep and Bandit made no connection. It cannot
prove that semgrep-core ignores proxy variables: test (c) runs Semgrep with no network at all
(`unshare -rn` on Linux, `sandbox-exec` deny-network on macOS) and must still succeed."""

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
    settings.capabilities_path.write_text(json.dumps(
        {**CAPS_OK, "semgrep": {"available": True, "version": "1.181.0", "reason": None}}), encoding="utf-8")
    with load_script("smoke_test").ConnectSink() as sink:
        monkeypatch.setattr(settings, "child_proxy_for_tests", sink.url)
        scan_id = _seed(sf, zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe"))
        run_scan(scan_id, sf, settings, CancelToken())
        row = _load(sf, scan_id)[0]
        assert row.status == "done" and json.loads(row.summary_json)["scanner"]["semgrep"]["status"] == "ran"
        assert sink.connections == []


def test_argv_and_env_are_offline(settings, tmp_path, egress_rules):  # (b)
    ws = create_workspace(tmp_path / "ws")
    argv = semgrep_argv(load_ruleset(egress_rules), ws, 2, 1536)
    for flag in ("--metrics=off", "--disable-version-check", "--oss-only", "--no-secrets-validation",
                 "--no-git-ignore", "--disable-nosem", "--project-root"):
        assert flag in argv, flag
    configs = [argv[i + 1] for i, a in enumerate(argv) if a == "--config"]
    assert configs and not [c for c in configs if c.startswith(("p/", "r/", "http"))]
    env = scanner_env(ws.scratch)
    assert (env["SEMGREP_SEND_METRICS"], env["SEMGREP_ENABLE_VERSION_CHECK"]) == ("off", "0")
    assert not set(PROXY_ENV_KEYS) & set(env)


@needs_semgrep
@pytest.mark.semgrep
def test_semgrep_runs_with_no_network_at_all(settings, tmp_path, egress_rules):  # (c)
    if sys.platform.startswith("linux"):
        if not shutil.which("unshare") or subprocess.run(["unshare", "-rn", "true"]).returncode != 0:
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
```

(Imports: `importlib.util`, `json`, `shutil`, `subprocess`, `sys`, `Path`, `pytest`, `Settings`, `create_workspace`, `CancelToken`, `run_scan`, `PROXY_ENV_KEYS`, `scanner_env`, `semgrep_argv`, `load_ruleset`, `parse_semgrep_json`, `FIXTURE_PROJECTS`, `zip_project`, `load_script`, and `CAPS_OK, _load, _seed, sf, tmp_data_dir` from `tests.unit.test_run_scan` with `# noqa: F401`.)

- [ ] **Step 3: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/test_smoke_test_script.py tests/unit/test_doctor.py tests/integration/test_egress.py`. Expected: FAIL — `AttributeError: module 'smoke_test' has no attribute 'check_semgrep'` / `'ConnectSink'`; doctor rejects `--check-egress`.

- [ ] **Step 4: Implement** per the Interfaces block. `run_smoke` keeps its return value; `main` computes `expected = semgrep_expected(data_dir)` (existing) and `rules_present(REPO_ROOT)`, runs `check_semgrep`, prints the counts line. `ConnectSink` uses `socketserver.ThreadingTCPServer` with `daemon_threads = True` and a 2 s read timeout per connection.

- [ ] **Step 5: Update `docs/superpowers/BACKLOG.md`**: delete the five "Carried into M2" lines and that heading; add a section "Deferred from M2" with: trickle finding events during the next phase at most one per poll; the inline `nosemgrep`/`nosec` counter meta finding; frontend rule-family and explainer tables for Semgrep rule prefixes.

- [ ] **Step 6: Run the tests and the gates**, then on the dev Mac `cd backend && uv run python ../scripts/smoke_test.py --check-egress`. Expected: PASS; the script prints `[smoke] bandit=... semgrep=... corroborated=...`, `SMOKE OK`, `EGRESS OK (0 connections)` (spec acceptance 10).

- [ ] **Step 7: Commit**

```bash
git add scripts/smoke_test.py scripts/doctor.py docs/superpowers/BACKLOG.md backend/tests/unit/test_smoke_test_script.py backend/tests/unit/test_doctor.py backend/tests/integration/test_egress.py
git commit -m "feat: smoke gate checks Semgrep and proves scans make no outbound connection"
```

---

### Task M2-F01: M2 fields in the Dart models and the new coverage reason copy

Branch `feat/m2-lane-F01`; gate = GREEN push run (Lane mechanics). Needs pre-lane M2-B02 on the lane base.

**Files:**
- Modify: `frontend/lib/core/models.dart` (`ToolHealth`, `RiskSummary`; two new classes), `frontend/lib/core/status.dart` (`kCoverageReasonCodes`, `kCoverageReasonCopy`), `frontend/test/support/fakes.dart` (additive optional parameters)
- Test: `frontend/test/core/models_test.dart`, `frontend/test/core/status_test.dart`

**Interfaces:**
- Consumes: wire keys from the contract: `summary.languages`, `summary.by_tool`, `summary.corroborated`, `summary.scanner.<tool>.{status, skip_code}`, `health.semgrep.{rules_available, rule_count, rules_fetched_at}`.
- Produces:

```dart
@immutable
class LanguageCoverage {
  const LanguageCoverage({required this.files, required this.skipped, required this.scanned,
      this.scanners = const <String>[], required this.status, this.reason});
  final int files, skipped, scanned;
  final List<String> scanners;
  final String status;            // ran | partial | not_scanned
  final String? reason;           // a coverage reason code
  factory LanguageCoverage.fromJson(Map<String, Object?> json);
}

@immutable
class ScannerRun {
  const ScannerRun({this.status, this.skipCode});
  final String? status;           // ran | partial | skipped
  final String? skipCode;
  factory ScannerRun.fromJson(Map<String, Object?> json);
}
// RiskSummary gains: languages (Map<String, LanguageCoverage>, default {}), byTool (Map<String, int>,
// default {}), corroborated (int, default 0), scanners (Map<String, ScannerRun>, from `scanner`, default {}).
// ToolHealth gains: rulesAvailable (bool?), ruleCount (int?), rulesFetchedAt (String?).
// fakes.dart: fakeSummary({..., languages, byTool, scanners}), fakeHealth({..., semgrepRulesAvailable, semgrepReason}).
```

- [ ] **Step 1: Write the failing tests**

```dart
test('RiskSummary parses the M2 fields and defaults them for old scans', () {
  Map<String, Object?> base() => {'risk': 1.0, 'by_severity': {}, 'by_category': {}, 'total': 0,
      'top': [], 'scanner_errors': []};
  final s = RiskSummary.fromJson({
    ...base(),
    'by_tool': {'bandit': 3, 'semgrep': 9, 'analyzer': 1},
    'corroborated': 2,
    'scanner': {
      'bandit': {'status': 'ran', 'skip_code': null, 'jobs': 2},
      'semgrep': {'status': 'skipped', 'skip_code': 'rules_missing'},
    },
    'languages': {
      'javascript': {'files': 34, 'skipped': 1, 'scanned': 30, 'scanners': ['semgrep'],
          'status': 'partial', 'reason': 'no_output'},
    },
  });
  expect(s.byTool, {'bandit': 3, 'semgrep': 9, 'analyzer': 1});
  expect(s.corroborated, 2);
  expect(s.scanners['bandit']!.status, 'ran');
  expect(s.scanners['semgrep']!.skipCode, 'rules_missing');
  final js = s.languages['javascript']!;
  expect([js.files, js.skipped, js.scanned, js.status, js.reason], [34, 1, 30, 'partial', 'no_output']);
  expect(js.scanners, ['semgrep']);
  final old = RiskSummary.fromJson(base());
  expect([old.languages.isEmpty, old.byTool.isEmpty, old.scanners.isEmpty, old.corroborated], [true, true, true, 0]);
});

test('ToolHealth reads the rules fields leniently', () {
  final h = ToolHealth.fromJson({'available': true, 'rules_available': false, 'rule_count': null,
      'rules_fetched_at': '2026-10-29T10:00:00Z'});
  expect([h.rulesAvailable, h.ruleCount, h.rulesFetchedAt], [false, null, '2026-10-29T10:00:00Z']);
  expect(ToolHealth.fromJson({'available': true}).rulesAvailable, isNull);
});
```

`status_test.dart`:

```dart
test('M2 reason codes follow M1s seven, with their copy', () {
  expect(kCoverageReasonCodes.sublist(7), ['semgrep_unavailable', 'rules_missing', 'no_supported_files']);
  expect(coverageReasonCopy('semgrep_unavailable'), "Semgrep isn't available on this PC");
  expect(coverageReasonCopy('rules_missing'), 'Semgrep rules not downloaded — run setup again');
  expect(coverageReasonCopy('no_supported_files'), 'no files Semgrep or Bandit can read');
  expect(coverageReasonCopy('scanner_unavailable'), 'Bandit unavailable — run setup again');
});
```

- [ ] **Step 2: RED.** Commit the tests plus compiling stubs (`LanguageCoverage`/`ScannerRun` factories that `throw UnimplementedError('M2-F01')`, the new `RiskSummary`/`ToolHealth` fields always empty/null) as `test(frontend): M2-F01 model and coverage copy tests`, push, run the CI loop. Expected: format and analyze pass, the Test step fails on the new tests only.

- [ ] **Step 3: Implement** with the file's lenient helpers (`_int`, `_strOrNull`, `_strList`, `_map`, `_intMap`); a non-map entry in `languages`/`scanner` is skipped; codes appended after `targeted_excluded`, copy verbatim from the contract.

- [ ] **Step 4: GREEN.** CI loop; every frontend step passes. Record the run id and URL.

- [ ] **Step 5: Commit**

```bash
git add frontend/lib/core/models.dart frontend/lib/core/status.dart frontend/test/support/fakes.dart frontend/test/core/models_test.dart frontend/test/core/status_test.dart
git commit -m "feat(frontend): parse M2 summary and health fields; Semgrep coverage copy"
```

### Task M2-F02: Semgrep step, per-scanner skip reasons, step log without finding events

Branch `feat/m2-lane-F02`; CI gate. Needs M2-F01.

**Files:**
- Modify: `frontend/lib/features/scan_progress/scan_page.dart` (`kScanPagePhases` literal and its comment), `frontend/lib/features/scan_progress/step_log.dart` (`stepViews`, `EventList.build`; a few lines each)
- Test: `frontend/test/features/scan_progress/step_log_test.dart`, `frontend/test/features/scan_progress/waiting_screen_test.dart`, `frontend/test/features/scan_page_test.dart` (the test at :373 that pins `kScanPagePhases` and `phaseStepIndex`)

**Interfaces:**
- Consumes: M2-F01 `RiskSummary.scanners`, `ScannerRun`, `coverageReasonCopy`.
- Produces: `kScanPagePhases = ['queued', 'extract', 'inventory', 'bandit', 'semgrep', 'summary', 'done']` (`kPhaseOrder` untouched, R23); `const kScannerSteps = {'bandit', 'semgrep'}` in `step_log.dart`; `EventList` renders only events whose `type != 'finding'`.

Rule for a scanner step of a `done` scan: `summary.scanners[phase]` present -> `skipped` gives `StepState.skipped` + `skipped: <coverageReasonCopy(skipCode)>` (`skipCode` null -> `nothing could run`), `partial` gives `done` + `partial results`, `ran` gives `done`. Absent: `bandit` keeps today's rule; `semgrep` is `skipped` + `skipped: not part of this scan`.

- [ ] **Step 1: Write the failing tests** (`step_log_test.dart`)

```dart
ScanSummary doneWith(Map<String, ScannerRun> scanners, {bool incomplete = false}) => fakeScan(
    status: 'done', phase: 'done', progress: 100,
    summary: fakeSummary(incomplete: incomplete, scanners: scanners));

StepView step(ScanSummary s, String phase) => stepViews(s).firstWhere((v) => v.phase == phase);

test('Semgrep is its own step after Bandit', () {
  expect(kScanPagePhases, ['queued', 'extract', 'inventory', 'bandit', 'semgrep', 'summary', 'done']);
  expect(flow(fakeScan(status: 'running', phase: 'semgrep')), 'done done done done active pending pending');
});

for (final code in ['semgrep_unavailable', 'rules_missing', 'no_output', 'no_supported_files', 'no_detector']) {
  test('a skipped Semgrep step reads the $code copy', () {
    final s = doneWith({'bandit': const ScannerRun(status: 'ran'),
        'semgrep': ScannerRun(status: 'skipped', skipCode: code)});
    expect(step(s, 'bandit').state, StepState.done);
    expect(step(s, 'semgrep').state, StepState.skipped);
    expect(step(s, 'semgrep').reason, 'skipped: ${coverageReasonCopy(code)}');
  });
}

test('partial scanner steps are done with a note', () {
  final s = doneWith({'bandit': const ScannerRun(status: 'partial'), 'semgrep': const ScannerRun(status: 'ran')});
  expect([step(s, 'bandit').state, step(s, 'bandit').reason], [StepState.done, 'partial results']);
});

test('a pre-M2 scan keeps the Bandit rule and Semgrep is not part of it', () {
  final s = doneWith(const {}, incomplete: true);
  expect(step(s, 'bandit').state, StepState.skipped);
  expect([step(s, 'semgrep').state, step(s, 'semgrep').reason], [StepState.skipped, 'skipped: not part of this scan']);
});

testWidgets('the event log leaves finding events out', (tester) async {
  final scan = fakeScan(status: 'failed', phase: 'semgrep',
      events: [ev('Running Semgrep (1,188 rules, 2 jobs)', 1, 'info'),
               for (var i = 1; i <= 12; i++) findingEvent(i, title: 'Hit $i')]);
  await pumpHost(tester, StepLogPage(scan: scan), height: 1600);
  expect(find.text('Running Semgrep (1,188 rules, 2 jobs)'), findsOneWidget);
  expect(find.textContaining('Hit '), findsNothing);
});
```

`waiting_screen_test.dart`:

```dart
testWidgets('12 finding events: four toasts and +8 more, none in the log', (tester) async {
  final events = [for (var i = 1; i <= 12; i++) findingEvent(i, title: 'Hit $i')];
  await pumpScan(tester, running(60, events: events));
  await tester.pump(const Duration(milliseconds: 300));
  expect(find.byType(GlassToast), findsNWidgets(4));
  expect(find.text('+8 more'), findsOneWidget);
  expect(find.descendant(of: find.byType(EventList), matching: find.textContaining('Hit ')), findsNothing);
});
```

(`waiting_screen_test.dart` imports `step_log.dart` for `EventList`.)

`scan_page_test.dart` (:373): rename the test to `'phaseStepIndex maps every pipeline phase onto one of the seven steps'` and change its expectations to

```dart
expect(kScanPagePhases, ['queued', 'extract', 'inventory', 'bandit', 'semgrep', 'summary', 'done']);
expect(phaseStepIndex('queued', 'queued'), 0);
expect(phaseStepIndex('extract', 'running'), 1);
expect(phaseStepIndex('inventory', 'running'), 2);
expect(phaseStepIndex('bandit', 'running'), 3);
expect(phaseStepIndex('semgrep', 'running'), 4);
expect(phaseStepIndex('analyzers', 'running'), 4);
expect(phaseStepIndex('ai_review', 'running'), 4);
expect(phaseStepIndex('summary', 'running'), 5);
expect(phaseStepIndex('done', 'done'), 6);
expect(phaseStepIndex('bandit', 'done'), 6, reason: 'a finished scan is always on the last step');
```

- [ ] **Step 2: RED.** Commit the tests with `kScanPagePhases` unchanged as `test(frontend): M2-F02 Semgrep step and log filter tests`; CI loop. Expected: Test fails on the new tests only.

- [ ] **Step 3: Implement** the rule above inside the existing `scan.status == 'done'` branch of `stepViews`; `EventList` filters before `reversed.take(max)`. Update the `kScanPagePhases` doc comment (Semgrep has its own step; `analyzers` still maps onto the step before it).

- [ ] **Step 4: GREEN.** CI loop; all frontend steps pass; record the run.

- [ ] **Step 5: Commit**

```bash
git add frontend/lib/features/scan_progress/scan_page.dart frontend/lib/features/scan_progress/step_log.dart frontend/test/features/scan_progress/step_log_test.dart frontend/test/features/scan_progress/waiting_screen_test.dart frontend/test/features/scan_page_test.dart
git commit -m "feat(frontend): Semgrep step with its own skip reason; step log shows no finding events"
```

### Task M2-F03: Per-language results footer

Branch `feat/m2-lane-F03`; CI gate. Needs M2-F01.

**Files:**
- Create: `frontend/lib/features/results/language_footer.dart`, `frontend/test/features/results/language_footer_test.dart`
- Modify: `frontend/lib/features/results/results_page.dart` (`_body`, next to the `results-footer` Text at :329-354)
- Test: `frontend/test/features/results/results_page_test.dart`

**Interfaces:**
- Consumes: M2-F01 `RiskSummary.languages`, `LanguageCoverage`; `coverageReasonCopy`, `escapeControlChars`.
- Produces: `const Map<String, String> kLanguageNames` (`python` Python, `javascript` JavaScript, `typescript` TypeScript, `php` PHP, `ruby` Ruby, `go` Go, `java` Java, `kotlin` Kotlin, `dart` Dart, `shell` Shell, `html` HTML, `yaml` YAML, `json` JSON, `dockerfile` Dockerfile, `sql` SQL, `other` Other); `String? languageFooter(RiskSummary? summary)`; the page shows it under the existing footer as `Text(..., key: Key('results-language-footer'))` whenever the existing footer is shown.

Format: `Scanned: ` + `ran` entries as `Name N` and `partial` ones as `Name scanned/files`, then `Not scanned: ` + `Name N (reason copy)` (no parentheses when `reason` is null); entries inside each group by `files` descending, then name; groups joined and entries separated by ` · `; a group with no entries is left out; null when `languages` is empty. Unknown keys go through `escapeControlChars`.

- [ ] **Step 1: Write the failing tests**

```dart
const js = LanguageCoverage(files: 34, skipped: 1, scanned: 30, status: 'partial', reason: 'no_output');

test('scanned, then not scanned, each by file count', () {
  final s = fakeSummary(languages: const {
    'python': LanguageCoverage(files: 12, skipped: 0, scanned: 12, scanners: ['bandit'], status: 'ran'),
    'javascript': js,
    'php': LanguageCoverage(files: 3, skipped: 0, scanned: 0, status: 'not_scanned', reason: 'semgrep_unavailable'),
    'dart': LanguageCoverage(files: 2, skipped: 0, scanned: 0, status: 'not_scanned', reason: 'no_detector'),
  });
  expect(languageFooter(s), "Scanned: JavaScript 30/34 · Python 12 · Not scanned: "
      "PHP 3 (Semgrep isn't available on this PC) · Dart 2 (no detector yet)");
});

test('nothing for scans without languages; unknown names are escaped', () {
  expect(languageFooter(fakeSummary()), isNull);
  final odd = languageFooter(fakeSummary(languages: const {
    'cob‮ol': LanguageCoverage(files: 1, skipped: 0, scanned: 0, status: 'not_scanned')}));
  expect(odd, r'Not scanned: cob‮ol 1');
});
```

In `results_page_test.dart`, with the file's existing done-scan setup: a summary with `languages: {'javascript': js}` shows `find.byKey(const Key('results-language-footer'))` with text `Scanned: JavaScript 30/34`; a summary without languages finds no such key.

- [ ] **Step 2: RED.** Commit the tests plus a stub `languageFooter` returning `null` as `test(frontend): M2-F03 language footer tests`; CI loop. Expected: Test fails on the new tests only.

- [ ] **Step 3: Implement** per the Interfaces block.

- [ ] **Step 4: GREEN.** CI loop; record the run.

- [ ] **Step 5: Commit**

```bash
git add frontend/lib/features/results/language_footer.dart frontend/lib/features/results/results_page.dart frontend/test/features/results/language_footer_test.dart frontend/test/features/results/results_page_test.dart
git commit -m "feat(frontend): per-language coverage line in the results footer"
```

### Task M2-F04: Settings Semgrep card copy

Branch `feat/m2-lane-F04`; CI gate. Needs M2-F01.

**Files:**
- Modify: `frontend/lib/features/settings/settings_page.dart` (the `case 'semgrep':` branch of `capabilityHint`, :65-70, only; M4 owns the AI parts)
- Test: `frontend/test/features/settings_page_test.dart`

**Interfaces:**
- Consumes: M2-F01 `ToolHealth.rulesAvailable`; `fakeHealth(semgrepAvailable:, semgrepRulesAvailable:, semgrepReason:)`.
- Produces: `capabilityHint('semgrep', h)` returns, in order: unavailable and `reason` contains `did not resolve` -> `Semgrep doesn't run on ARM-based Windows. Bandit and the built-in checks still run.`; unavailable otherwise -> today's install hint (unchanged); available and `rulesAvailable == false` -> `Installed, but its rule packs are missing. Run setup again while online.`; else -> `Installed. Semgrep scans alongside Bandit on every upload.`

- [ ] **Step 1: Write the failing test**

```dart
test('Semgrep card copy', () {
  expect(capabilityHint('semgrep', fakeHealth(semgrepAvailable: true)),
      'Installed. Semgrep scans alongside Bandit on every upload.');
  expect(capabilityHint('semgrep', fakeHealth(semgrepAvailable: true, semgrepRulesAvailable: false)),
      'Installed, but its rule packs are missing. Run setup again while online.');
  expect(capabilityHint('semgrep', fakeHealth(semgrepReason: 'the semgrep extra did not resolve on ARM64')),
      "Semgrep doesn't run on ARM-based Windows. Bandit and the built-in checks still run.");
  expect(capabilityHint('semgrep', fakeHealth()), startsWith('Semgrep is optional. Install it with:'));
});
```

- [ ] **Step 2: RED** as `test(frontend): M2-F04 Semgrep card copy test`; CI loop; Test fails on this test only.

- [ ] **Step 3: Implement** the four branches.

- [ ] **Step 4: GREEN.** CI loop; record the run.

- [ ] **Step 5: Commit**

```bash
git add frontend/lib/features/settings/settings_page.dart frontend/test/features/settings_page_test.dart
git commit -m "feat(frontend): Settings Semgrep card says when rules are missing or ARM64"
```

### Task M2-F05: Verify the lane's frontend in CI (no bundle commit)

Branch `feat/m2-lane-F05` = the lane head after M2-F02..F04 are merged; CI gate. Contract R37: the committed bundle (`backend/static/web/**`, `.build-stamp`) is **not** touched by the lane; it is rebuilt once after both lanes merge.

**Files:** none.

**Interfaces:**
- Consumes: the merged frontend sources. Produces: the run id + URL of a green push run of the lane head, as evidence for the lane PR.

- [ ] **Step 1: Push the lane head to the task branch** (`git push origin feat/m2-lane:feat/m2-lane-F05`) and run the CI loop. Expected: Check formatting, Analyze, Test (`All tests passed!`), Build web and the `web-build` upload all succeed.

- [ ] **Step 2: Confirm nothing touched the bundle**

Run: `git diff --stat $(git merge-base feat/m2-lane plan/m2-m4) feat/m2-lane -- backend/static/web`
Expected: no output.

- [ ] **Step 3: Record** the run id and URL in the lane PR description. No commit.

---

## Dependency map

Foundation FN-01..FN-05 and the pre-lane tasks (M2-B02, PL-02; contract R34/R35) precede every lane task. M2-B02 is listed for reference only; it is not in the lane WAVES.

| Task | Needs | Needed by |
|---|---|---|
| B02 CI (pre-lane) | — | every F task (push runs), B18 (weekly job runs it) |
| B01 procs/winjob | — | B11, B14 |
| B03 settings/rule set | — | B10, B11, B15, B17, B19 |
| B04 fingerprint v2 | — | B06, B07 |
| B05 merge | — | B06 |
| B06 persist_drafts | B04, B05 | B14 |
| B07 carry-forward + `match_previous` | B04 | B14 |
| B08 Semgrep parser | — | B10, B11 |
| B09 mapping | — | B10, B18 |
| B10 normalize_semgrep | B03, B08, B09 | B15 |
| B11 runner + fake | B01, B03, B08 | B14 (`run_bandit(on_tick=)`), B15, B19 |
| B12 coverage/by_tool | — | B14 |
| B13 progress plan | — | B14 |
| B14 pipeline (Bandit) + runner cleanup | B01, B06, B07, B11, B12, B13 | B15 |
| B15 pipeline (Semgrep) | B10, B11, B14 | B19 |
| B16 scans API | — | — |
| B17 system API | B03 | — |
| B18 fetch_rules mapping | B09 | — |
| B19 smoke/egress | B03, B11, B15 | — |
| F01 models/copy | B02 (pre-lane) | F02, F03, F04 |
| F02 steps/log | F01 | F05 |
| F03 language footer | F01 | F05 |
| F04 Settings card | F01 | F05 |
| F05 CI verification | F02, F03, F04 | — |

## WAVES

Lane tasks only (M2-B02 is pre-lane). At most three tasks per wave; tasks in one wave touch disjoint files except additive test fixtures. A wave starts when every task of the previous wave is merged into `feat/m2-lane`.

| Wave | Tasks (parallel) | Shared files touched in this wave |
|---|---|---|
| W1 | M2-B01, M2-B03, M2-B04 | none |
| W2 | M2-B05, M2-B08, M2-F01 | additive only: `frontend/test/support/fakes.dart` (F01) |
| W3 | M2-B06, M2-B07, M2-B12 | additive only: `backend/tests/seed.py` (B07); B12 keeps its own `sf` fixture instead of importing B06's |
| W4 | M2-B09, M2-B11, M2-B13 | none; B11 alone edits `backend/pyproject.toml` and creates `backend/tests/fixtures/semgrep/**` |
| W5 | M2-B10, M2-B14, M2-F02 | none (`pipeline.py`, `runner.py`, `dedupe.py` only B14) |
| W6 | M2-B15, M2-B16, M2-F03 | additive only: `backend/tests/fixtures/semgrep/scenarios/*` (B15); `api/scans.py`, `test_scans_api.py` only B16 |
| W7 | M2-B17, M2-B18, M2-F04 | additive only: `backend/tests/fixtures/semgrep/mapping_pack.yaml` (B18) |
| W8 | M2-B19, M2-F05 | none (F05 commits nothing) |

Files edited by more than one task, always in different waves: `backend/app/findings/dedupe.py` (B05 W2, B14 W5), `backend/app/jobs/pipeline.py` (B14 W5, B15 W6), `backend/rules/semgrep_overrides.yaml` (B09 W4, B18 W7), `backend/app/jobs/progress_plan.py` (B13 W4, B15 W6 calibration), `backend/tests/unit/test_run_scan.py` (B14 W5, B15 W6), `backend/tests/fakes/fake_semgrep.py` (B11 W4, B15 W6), `backend/app/scanners/bandit_runner.py` (B11 W4 only), `backend/tests/integration/test_system_health.py` (B17 W7 only).

## Calibration record

Filled by M2-B15 Step 4 (spec §16): machine, scan, `est_bandit_s`/measured Bandit `duration_s`, `est_semgrep_s`/measured Semgrep `duration_s`, constants kept or changed.

| Machine | Upload | est Bandit s | Bandit s | est Semgrep s | Semgrep s | Decision |
|---|---|---|---|---|---|---|
| Apple M3 Pro, macOS 27.0, Semgrep 1.181.0 (4 jobs), 2026-10-29 | `flask-vibe` (6 files, 2.6 kB Python) | 2.0 | 0.28 | 12.0 | 9.56 | Semgrep within 2x; Bandit estimate 7x high (fast dev Mac) |
| same | `clean-control` (3 files) | 2.0 | 0.28 | 12.0 | 9.54 | same |
| same | synthetic 2,000 files (1,000 `.js` + 1,000 `.py`, 91 kB readable) | 2.1 | 0.28 | 13.5 | 11.94 | same |

Decision: constants kept (`BANDIT_BASE_S = 2.0`, `SEMGREP_BASE_S = 12.0`, bytes-per-second unchanged), so M2-B13's expected bands stand. Semgrep's wall time is dominated by loading the ~2.7k vendored rules (about 9.5 s at any project size), which the 12 s base models. Bandit is over-estimated by about 1.7 s on this Mac, a six-point difference in the Bandit band; Windows process start-up and antivirus scanning make Bandit several times slower there and no Windows machine was available, so the over-estimate was not tuned down from one fast outlier. Re-measure on the Windows PC before M2 ships and lower `BANDIT_BASE_S` only if Bandit still takes under 1 s there.
