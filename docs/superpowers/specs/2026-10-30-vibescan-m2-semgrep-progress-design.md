# VibeScan M2: Semgrep, progress and finding events (design)

Status: draft for owner review. The owner skipped the brainstorm ("skip n go ahead"), so this
spec comes from the approved product spec `2026-10-16-vibescan-design.md` (§2, §4, §6–§9,
§13–§14, §17–§21; M2 is defined in §18), the design-pass spec and contract addendum
(`2026-10-29-vibescan-design-pass-design.md`, `plans/2026-10-29-00-design-pass-contract.md`),
`plans/REVIEW-NOTES.md`, the "Carried into M2" list in `BACKLOG.md`, and the code on `main` at
`cf69ba0`. Semgrep behaviour quoted below was checked against the installed Semgrep 1.181.0 on
2026-10-29 (see §5.9). Milestone M4 (AI layer) is designed and built **in parallel**. §12 and
§13 are binding for both lanes.

## 1. Intent and why

M1 scans Python with Bandit only. Most vibe-coded apps are JavaScript/TypeScript (Express,
Next.js, Supabase), with some PHP, Go, Ruby and Java, so M1 sees about a third of a typical
upload. M2 adds the second scanner the product spec planned: **Semgrep with the vendored
`p/default` and `p/nodejsscan` packs** (1,188 rules after dedupe on this machine), mapped into
the same 12 categories, merged with Bandit, scored and carried forward like Bandit findings.

M2 also gives the waiting screen something to show. It shipped in the design pass with glass
notifications for live findings, but the backend never emits them, and `progress_pct` jumps
5 → 20 → 30 → 80 → 100 whatever the upload's size. M2 emits `finding` events as each scanner's
findings are stored, and drives one monotonic progress value from a per-scan cost plan.

M2 also fixes three things that bite once a second scanner exists:

- **Line-sensitive fingerprints.** `fingerprint()` hashes `line_start`
  (`backend/app/findings/dedupe.py:10`), so inserting one line at the top of a file breaks
  every "not an issue" triage in it on the next rescan.
- **Semgrep's silent default ignore list**, which skips `tests/`, `vendor/` and `build/`
  even with `--no-git-ignore` (BACKLOG; reproduced in §5.9).
- **Leaked scanner trees on Windows** when the backend dies hard. Windows has no process
  group, so a crashed backend leaves `semgrep-core.exe` running (BACKLOG).

## 2. Goals, non-goals, anti-goals

**Goals**

1. Semgrep runs on every Full and Targeted upload scan where setup proved it works. It is
   hardened like Bandit (`run_hardened`, scrubbed env, offline flags), uses our own
   `.semgrepignore`, `--disable-nosem`, `-j 2..4` and a memory cap, and retries once with
   `-j 1` on Windows (§20.4/§21.4).
2. Semgrep results are mapped to the 12 categories with the spec's mapping order (§14), plus a
   committed id-only override file, so no vendored security rule in a supported language
   lands in `uncategorised`.
3. Findings from both tools are merged: same issue, same place, one row with both tools in
   its evidence. Scoring gains corroboration and audit-rule confidence adjustments.
4. Fingerprints v2 ignore line numbers. Triage survives code moving within a file, and
   carry-forward works across the v1 → v2 transition without a data migration.
5. `finding` scan events (contract addendum) are emitted for Bandit and Semgrep results with
   caps, and the detail endpoint always returns the phase log too.
6. One progress helper: monotonic, 0–89 % for M2 phases, 90–99 % reserved for M4, 100 % at
   `done`, and it moves during long scanner runs.
7. A hook registry (`app/jobs/hooks.py`) that M4 plugs into without editing M2 files.
8. Capability degradation is explicit: if Semgrep is missing (ARM64, failed probe) or its rules
   are missing (offline setup), the scan still finishes and the coverage reasons and
   per-language footer say exactly what was not scanned.
9. Egress proof for the static pipeline (§17 of the product spec): a proxy sink plus argv/env
   assertions, with `unshare -rn` / `sandbox-exec` variants where available.
10. `smoke_test.py` keeps gating setup and also proves Semgrep produced findings when
    capabilities say it is available.
11. The BACKLOG "Carried into M2" items: flaky `test_procs` test, Windows Job Object, our own
    `.semgrepignore`, line-insensitive fingerprints, `finding` events.

**Non-goals (owned elsewhere)**

- Custom Semgrep rules, route inventory and analyzers (M3). M2 runs the vendored packs only.
  The runner already loads `rules/custom/*.yaml`, so M3 rules drop in.
- Anything AI: triage, review, budget, Re-run AI, prompts, AI UI (M4, in parallel).
- Network and email modules (M5, M6). Exports, SARIF and the diagnostics screen (M7).
- Frontend rule-family / explainer tables for Semgrep rule prefixes. The design pass listed
  these under M2, but the owner limited M2's frontend scope (§11), so they are in §17.

**Anti-goals (must not happen)**

- Committing or shipping any upstream Semgrep rule text. The override file holds rule **ids**
  and our category names only.
- Any outbound connection from a scan: metrics, version checks, registry fetches, secrets
  validation, Pro engine.
- Semgrep reading suppression config or inline `nosemgrep` comments from the upload.
- A Semgrep failure failing the scan. It degrades coverage; it never turns the scan `failed`.
- Machine paths in stored data. Semgrep prefixes rule ids with the config file's directory
  (§5.9). Stored rule ids, fingerprints and evidence must never contain
  `Users.<name>.Desktop…`.
- `SCHEMA_VERSION` changes inside M2 tasks (§13).

## 3. Constraints

- **Windows first.** The target is Windows 10 22H2+/11 x64 with Windows PowerShell 5.1
  scripts. Every subprocess detail is designed for Windows first, then POSIX. CI runs pytest on
  `ubuntu-24.04` and `windows-latest` with `uv sync --frozen --extra semgrep`
  (`.github/workflows/ci.yml:30-46`), so real Semgrep is available to tests on both.
- **Local only.** Children get the explicit env from `scanner_env()`
  (`backend/app/jobs/procs.py:58-89`), which already sets `SEMGREP_SEND_METRICS=off` and
  `SEMGREP_ENABLE_VERSION_CHECK=0`. Every Semgrep argv also carries `--metrics=off
  --disable-version-check --oss-only --no-secrets-validation` (§5.2).
- **Semgrep licence.** The Semgrep Rules License v1.0 forbids redistribution. Upstream packs
  are fetched at setup into git-ignored `backend/rules/vendor/` (`.gitignore:9-12`) and never
  committed, logged in full, or copied into test fixtures. Tests use our own MIT rules under
  `backend/tests/fixtures/semgrep/rules/`.
- **ARM64 has no Semgrep.** The `semgrep` extra resolves empty on Windows ARM64 (product spec
  §16 step 1/4), so capabilities say `available: false` and every code path must work without
  Semgrep.
- **`run_hardened` limits** (product spec §8.8, `procs.py:223-323`): 600 s wall clock per
  scanner (`Settings.scanner_timeout_s`, `backend/app/config.py:34`). A 250 ms watchdog kills
  the tree when the largest process RSS exceeds `min(2 GiB, total_ram/4)` or the tree sum
  exceeds `total_ram/2`. There is no `RLIMIT_AS`, because OCaml 5 breaks under it.
- **`-j` and memory.** `-j` is clamped to 2..4 (§5.4). `--max-memory` sits at 75 % of the
  per-process cap, so Semgrep's own per-file out-of-memory handling fires before our watchdog
  kills the whole run.
- **Timeouts inside Semgrep:** `--timeout 5 --timeout-threshold 3` (per rule per file, the
  1.181 defaults, pinned explicitly) and `--max-target-bytes 1048576` (matches the inventory's
  1 MiB skip).
- **Invocation** (REVIEW-NOTES, B-08): `python -m semgrep` exits 2 on 1.181, so it is always
  `[<venv python>, "-I", "-c", "from semgrep.console_scripts.entrypoint import main; main()",
  *args]`.
- **One scan at a time**, a single worker thread (`backend/app/jobs/runner.py:120-142`), and
  SQLite with WAL. The worker writes and the API reads.

## 4. What exists already (do not re-specify)

Backend, on `main`:

| Area | Where | State |
|---|---|---|
| Cancel | `jobs/cancel.py:8-30` `CancelToken` (set-once, `reason`); `jobs/runner.py:111-116` `request_cancel`; `api/scans.py:184-227` `POST /api/scans/{id}/cancel` (queued → cancelled at once; running → token set; 409 if already requested); `procs.py:281-290` watchdog honours the token; `pipeline.py:564-569` maps `ScanCancelled` → `cancelled` (or `failed` with `INTERRUPTED_TEXT` for `SHUTDOWN`) | **Done.** M2 only adds the Semgrep and hook-phase cases (§9). |
| Targeted vs Full | `api/schemas.py:162-179` validator; `api/scans.py:105-116` stores selected or all categories; `pipeline.py:504` `selected = None if full`; Bandit pre-filter `-t` (`pipeline.py:381-392`) + post-filter (`pipeline.py:469-470`); coverage `n/a` + `targeted_excluded` (`pipeline.py:90-132`) | **Done** for Bandit. M2 adds the Semgrep post-filter only. |
| Pipeline phases | `pipeline.py:32-37` `PHASE_PROGRESS` extract 5–20, inventory 20–30, bandit 30–80, summary 80–100; `emit()` `pipeline.py:62-87` writes one `ScanEvent` and sets `scan.phase`/`progress_pct` (not monotonic) | Replaced by §8. |
| Findings flow | Drafts are collected and only persisted in the summary phase: `pipeline.py:531-532` `dedupe(meta + bandit)` → `persist_findings` (`pipeline.py:186-232`) | Changed to per-phase persistence (§6.5). |
| Fingerprint v1 | `findings/dedupe.py:8-11` `sha1(category|file|line_start|cwe|snippet[:200])`; `UNIQUE(scan_id, fingerprint)` `db/models.py:119` | Replaced by v2 (§7). |
| Carry-forward | `findings/carry_forward.py:20-65`; called inside the summary transaction `pipeline.py:547`; resolves only categories with coverage `ran` | Matching extended (§7.4). |
| Scoring | `findings/scoring.py` weights, grade, `incomplete` = no category `ran` (`scoring.py:41`) | Unchanged formula; additions in §6.6. |
| Coverage reasons | `pipeline.py:105-132` codes `no_detector … targeted_excluded`; `summary.files_scanned` `pipeline.py:541` | Extended (§6.7). |
| Normaliser helpers | `findings/normalize.py` `read_contexts` (`:96-146`, one streamed read per file), `_relativise` (`:197-219`), `LOW_CONFIDENCE_PATH` (`:23-26`), caps `MAX_FINDINGS_PER_RULE_FILE=200`, `MAX_FINDINGS_PER_SCAN=5000` (`:39-40`), `_limit_note` (`:227-257`) | Reused by the Semgrep normaliser. |
| Categories | `findings/categories.py` CWE table `:167-182`, `NO_SEMGREP_RULES = {rate_limit, mfa, email_auth}` `:150-152`, `detectors_for` `:155-162` | CWE table extended (§6.2). |
| Capabilities | `capabilities.py:24-34` `Capabilities(semgrep_available, semgrep_version, semgrep_reason, …)`, read from `data/capabilities.json` written by setup; `probe_semgrep` `:82-90` | Unchanged. Semgrep rules status is added beside it (§5.8). |
| Health / categories API | `api/system.py:68-72` semgrep block; `:77-95` categories list `detectors` per capability | Additive field (§5.8). |
| Scan events API | `api/schemas.py:186-197` `ScanEventOut` **already has** `type, finding_id, title, severity, file, line` (all optional); `api/serializers.py:17-24` `event_to_out` never fills them; `db/models.py:154-163` `ScanEvent` has **no** typed columns; `api/scans.py:163-168` detail returns the last 50 events | Columns come from schema v3 (§13); serializer and detail query change in M2. |
| Diagnostics | `api/scans.py:369-398` reads `summary.scanner` (Bandit only, `EMPTY_SCANNER` `:40-48`) | Gains a `semgrep` entry (§5.7). |
| Process hardening | `procs.py` scrubbed env (`:58-89`), tree kill via `taskkill /T /F` + psutil sweep (`:117-166`), Windows `CREATE_NO_WINDOW|CREATE_NEW_PROCESS_GROUP` (`:249-252`) | Job Object added (§5.6). |
| Rule fetch | `scripts/fetch_rules.py` downloads both packs, validates, dedupes by id (`:118-128`), writes manifest with sha256 + counts (`:146-164`); `--check` verifies files/sha/counts (`:167-196`) | `--check --mapping` added (§10.1). |
| Smoke gate | `scripts/smoke_test.py` uploads `flask-vibe`, Full scan, requires `injection, exposure, protocols, payload_svg` and ≥ 8 findings (`:31-32`, `:153-164`); checks health agrees with `capabilities.json` about Semgrep (`:294-300`); run as setup step 9 (`setup.sh:598-662`, `setup.ps1:815`) | Semgrep expectations added (§10.2). |
| Setup Semgrep probe | `setup.sh:442`, `setup.ps1:444` run `rules/custom/smoke.yaml` over `tests/fixtures/smoke` with the sanctioned entrypoint | Add `--no-git-ignore` only (§10.3). |
| Vendored packs | `backend/rules/vendor/{default,nodejsscan}.yaml`, `manifest.json` (1,073 + 114 rules on this machine), `LICENSE.txt` | Present on dev box; absent in CI. |

Frontend, on `main`:

| Area | Where | State |
|---|---|---|
| Live finding toasts | `features/scan_progress/waiting_screen.dart:90-93` maps `scan.events` → `FindingEvent` → `ToastStack`; `core/models.dart:285-360` parses `type/finding_id/title/severity/file/line`; `glass_toast.dart:19` `kMaxVisibleToasts = 4`, "+N more", tap to expand (fetches `GET /api/findings/{id}`) | **Wired.** It needs only backend emission, plus the step-log filter in §11. |
| Phase captions | `sonar_loader.dart:50-62` already has `'semgrep' => 'Running Semgrep…'`; `core/format.dart:62-73` `kPhaseOrder` includes `semgrep` after `bandit` | Done. |
| Step list | `scan_page.dart:21-28` `kScanPagePhases` **lacks** `semgrep`; `step_log.dart:44-60` skipped logic is Bandit-only | Change (§11). |
| Coverage copy | `core/status.dart:77-85` `kCoverageReasonCopy`; `scanner_unavailable` copy is Bandit-specific ("Bandit unavailable — run setup again"); `coverageFooter` `:225-235` | New codes (§6.7, §11). |
| Settings Semgrep card | `features/settings/settings_page.dart:65-70, 468-473` | Copy for "rules missing" (§11). |

Tests on `main`: `tests/unit/test_procs.py:363-381` is the flaky test (§5.6.3). `tests/conftest.py:20`
gives the default test capabilities with Semgrep unavailable.

## 5. Semgrep runner

New module `backend/app/scanners/semgrep_runner.py`, a sibling of `bandit_runner.py`. Rule
discovery lives in `backend/app/scanners/semgrep_rules.py` and parsing in
`backend/app/scanners/parsers.py` (new `parse_semgrep_json`).

### 5.1 Rule set

`load_ruleset(rules_dir: Path) -> RuleSet` is called once per scan (cheap):

- `configs: list[Path]`: `rules/vendor/default.yaml`, `rules/vendor/nodejsscan.yaml` (each only
  if it exists), then `sorted(rules/custom/*.yaml, *.yml)` **excluding `smoke.yaml`**. That
  file is the setup probe's `eval()` rule and must not duplicate Bandit B307 in real scans.
- `known_ids: frozenset[str]`: every rule id in those files, collected with
  `fetch_rules.split_rules`-style line parsing (regex `^(\s*)-\s+id:\s*(\S+)`, no YAML parse,
  about 20 ms for 2.7 MB). Used to strip Semgrep's config-path prefix (§5.5).
- `pack_of: dict[str, str]`: rule id → `default | nodejsscan | custom`, for evidence.
- `vendor_ok: bool`: both vendored packs present and `fetch_rules.check()` reports no sha/count
  problem (cached by manifest mtime). `rule_count: int`.
- Missing or partial vendored packs mean `vendor_ok=False`. If there are no custom rules beyond
  smoke (true for all of M2), Semgrep is **not run** and the phase reports skip code
  `rules_missing` (§6.7). Running Semgrep with zero security rules would claim coverage it
  does not have.

No language filtering at load time. Semgrep only runs a rule on files of its languages, so
`hcl`, `solidity` and similar rules cost parse time but produce nothing on typical uploads.
Result-level filters are in §6.1.

### 5.2 Argv

```
[<venv python>, "-I", "-c", "from semgrep.console_scripts.entrypoint import main; main()",
 "scan",
 "--config", <abs vendor/default.yaml>, "--config", <abs vendor/nodejsscan.yaml>,
 ("--config", <abs custom/*.yaml>)...,
 "--metrics=off", "--disable-version-check", "--oss-only", "--no-secrets-validation",
 "--no-git-ignore", "--disable-nosem",
 "--project-root", <ws.root>,
 "--json", "--output", <ws.scratch>/semgrep.json,
 "--quiet",
 "-j", <J>, "--max-memory", <M>,
 "--timeout", "5", "--timeout-threshold", "3",
 "--max-target-bytes", "1048576",
 <ws.src>]
```

- `cwd = ws.scratch`. The env is `scanner_env(ws.scratch)`, which sets HOME, USERPROFILE and
  APPDATA to scratch, so `~/.semgrep` lands in scratch.
- `--json --output <file>` keeps stdout empty (verified). Use `max_output_bytes=1 MiB` for the
  captured streams; only stderr matters for diagnostics.
- `--project-root <ws.root>` makes Semgrep read **our** `<ws.root>/.semgrepignore` (§5.3) and
  not the built-in default list. The target `ws.src` is under it, and `ws.scratch` is never
  traversed because it is not a target.
- `semgrep_argv(ruleset, ws, jobs, max_memory_mib) -> list[str]` is a pure function, so the
  egress argv assertions (§10.4) and unit tests can inspect it.

### 5.3 Our `.semgrepignore`

`write_semgrepignore(ws, skipped: list[str]) -> Path` writes `<ws.root>/.semgrepignore` (UTF-8,
LF) **before** the Semgrep phase. `ws.root` is not made read-only; only `src` is
(`intake/workspace.py:64`).

```
# VibeScan: replaces Semgrep's built-in ignore list, which skips tests/, vendor/, build/ ...
# Intake already removed node_modules/, .git/, dist/, build output, *.min.js, *.map, *.d.ts.
*.vibescan-quarantined
/src/<rel path of each inventory file with skipped_reason>     (one line each, ≤ 2,000 lines)
```

- Inventory-skipped files (binary, too large, invalid encoding) are listed so Semgrep and
  `summary.files_scanned` agree with the inventory. Each path is escaped gitignore-style:
  backslash before `\ # ! * ? [ ]` and before trailing spaces. Lines start with `/src/`
  because patterns are relative to the project root (verified).
- Uploaded `.semgrepignore` / `.semgrep*` files are already renamed by quarantine
  (`intake/quarantine.py:8-9`), so no nested ignore file from the upload can apply.

### 5.4 Jobs, memory, timeouts

- `J = settings.semgrep_jobs` when 1..8, else auto:
  `max(2, min(4, physical_cores // 2, total_ram_gib // 4))`. With `psutil.cpu_count(logical=False)`
  as None, use `os.cpu_count() // 2`. New `Settings.semgrep_jobs: int = 0`
  (`VIBESCAN_SEMGREP_JOBS`).
- `M = max(512, int(default_memory_cap() / 2**20 * 0.75))` MiB, which is 1536 with the usual
  2 GiB cap. Override with `Settings.semgrep_max_memory_mib: int = 0`.
- Wall clock is `settings.scanner_timeout_s` (600). `run_hardened(..., memory_cap_bytes=
  default_memory_cap())` as for Bandit.
- **Windows `-j 1` retry** (product spec §20.4/§21.4). Only when `sys.platform == "win32"`, the
  first attempt used `J > 1`, it was **not** cancelled or timed out, and it failed. A failure
  is either `killed_for_memory`, or `returncode not in (0, 1)` with no parseable JSON or with
  a JSON `errors[]` entry of `level == "error"` and no results. Retry once with `-j 1` and
  timeout `max(60, scanner_timeout_s - first.duration_s)`. Record `diag.retried_single_job =
  True` and log a warn event: "Semgrep stopped with parallel jobs; retrying with one job". The
  retry's result is final. The same retry rule may be enabled on POSIX by the builder for
  tests (`_retry_platforms` module constant), but ships Windows-only.

### 5.5 Parsing and rule ids

`parse_semgrep_json(data: bytes) -> SemgrepOutput(results, errors, scanned, version)` is
defensive like `parse_bandit_json` (`parsers.py:43-97`). Only `ValueError` reaches the caller,
for non-JSON or a non-object top level. Per result it reads `check_id`, `path`,
`start.line/col`, `end.line/col`, `extra.severity`, `extra.message` and `extra.metadata`
(a dict, else `{}`). Malformed results are skipped and counted.
`MAX_SEMGREP_JSON_BYTES = 64 MiB`. Over that, nothing is read and status is `partial`.

Facts that drive normalisation (verified on 1.181.0):

- **`extra.lines` and `extra.fingerprint` contain the literal text `"requires login"`** in
  OSS. Never use them. Snippets come from the file via `read_contexts` (§6.3).
- **`check_id` is prefixed with the config file's directory**: absolute config path
  `/Users/x/ali/backend/rules/vendor/default.yaml` gives
  `Users.x.ali.backend.rules.vendor.python.lang…`, and a relative one gives `rules.…`.
  `strip_config_prefix(check_id, known_ids)` walks the dot-split suffixes left to right and
  returns the first suffix that is in `known_ids`. When none match, it removes the longest
  prefix equal to `".".join(parts)` of any config directory (drive letters and separators
  dropped). If that also fails, it keeps the id, sets `evidence.rule_id_unresolved = True` and
  adds one diagnostic line. The raw `check_id` is never stored.
- `paths.scanned` lists absolute paths. `files_scanned` and per-language coverage use it,
  relativised with `_relativise` (`normalize.py:197-219`).
- `errors[]`: `{code, level: "warn"|"error", type: str | [str, …], message, path?}`. A
  syntax error in an uploaded file is `level: "warn", type: ["PartialParsing", …]` with exit
  code 0. A missing config is `level: "error"` with exit 7.

### 5.6 Errors, status and Windows Job Object

**5.6.1 Phase status** (`ran | partial | skipped` + skip code), decided in this order:

| Condition | Status | Code / diag |
|---|---|---|
| `caps.semgrep_available` false | skipped | `semgrep_unavailable`; diag error `semgrep: unavailable on this machine (<caps.semgrep_reason>)` |
| `not ruleset.vendor_ok` and no custom rules | skipped | `rules_missing`; diag error `semgrep: rule packs are missing; run setup again while online` |
| no inventory file Semgrep could read (all files skipped or none) | skipped | `no_supported_files` |
| cancelled | (raise `ScanCancelled`) | |
| no JSON file after the run (crash, kill, timeout before output) | skipped | `no_output`; diag error with exit code + last 500 chars of stderr, relativised |
| JSON present, `timed_out` or `killed_for_memory` or any `level=="error"` entry | partial | diag errors |
| JSON present, file-level `Timeout`/`OutOfMemory` warn entries for more than `max(3, 2 % of scanned)` files | partial | diag `files_timed_out` |
| otherwise | ran | |

Only `level == "error"` entries, the wall-clock timeout and memory kills go into
`summary.scanner_errors`, which the UI shows as the incomplete reason. `PartialParsing`
and per-file timeouts go to diagnostics only: `diag.warnings` (at most 50 messages,
relativised) and `diag.warning_counts: {type: n}`.

**5.6.2 Kill-on-close Job Object (Windows).** New `backend/app/jobs/winjob.py` uses `ctypes`
only (no pywin32):

- `create_job() -> int | None`: `CreateJobObjectW(None, None)`, then
  `SetInformationJobObject(JobObjectExtendedLimitInformation=9)` with `LimitFlags =
  JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE (0x2000) | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION
  (0x400)`. Kill-on-close is what kills the tree when the backend itself dies. The
  unhandled-exception flag suppresses WER dialogs for crashing children. No job memory limit:
  the watchdog keeps sole ownership of memory semantics, so `killed_for_memory` stays
  meaningful.
- `assign(job, pid) -> bool`: `OpenProcess(PROCESS_SET_QUOTA|PROCESS_TERMINATE, False, pid)`,
  then `AssignProcessToJobObject`, then `CloseHandle(process)`. Nested jobs are fine on
  Windows 8+, even when `run.ps1` already runs the backend inside a job.
- `terminate(job)`: `TerminateJobObject(job, 1)`. `close(job)`: `CloseHandle`.
- `run_hardened` on win32: create the job before `Popen` and assign right after it. The race
  window is the first milliseconds of a `python -I -c …` child, which spawns nothing that
  early, and the psutil snapshot sweep stays as a second line. `kill_tree` gains an optional
  `job` and calls `terminate(job)` **first**, then the existing `taskkill /T /F` and psutil
  sweep, both unchanged. A `finally:` always calls `close(job)`. Any ctypes failure logs one
  warning per process lifetime (`_JOB_WARNED`) and falls back to today's behaviour. It never
  raises into the scan.
- POSIX is unchanged (`start_new_session` + `killpg`).

**5.6.3 Flaky test fix** (`test_procs.py:363-381`). The race: `seen` snapshots every
descendant of the pytest process by pid, and `psutil.pid_exists` stays True on Windows while
any handle to the dead process is open. `pytest.raises` keeps the frame alive, and with it the
`Popen` handle. Pids can also be recycled. The fix:

1. Snapshot `psutil.Process` objects, not pids, and keep only children whose `cmdline()`
   contains a per-test marker. The child code becomes
   `"import time; MARK='vs-<uuid4>'; time.sleep(30)"`.
2. Replace `pid_exists` with `gone, alive = psutil.wait_procs(snap, timeout=15)` and
   `assert not alive`. On Windows `wait_procs` waits on the process handle, which is signalled
   at termination whatever other handles exist. It is also immune to pid reuse because
   `Process` checks create time.
3. Change `_wait_dead` (`test_procs.py:41-50`) the same way, and use it in every test that
   asserts children died.
4. Add a Windows-only test: a child that spawns a grandchild, then the backend-side job handle
   is closed, and both are gone within 5 s (kill-on-close). Also a test that the
   `winjob.create_job` failure path still kills the tree (monkeypatch `create_job` to return
   None).

### 5.7 Diagnostics shape

`summary.scanner.semgrep` (and `scans.diagnostics_json.semgrep`, §13) is a superset of
`ScannerStatsOut` (`api/schemas.py:359-364`). The existing keys keep their meaning, and new keys
are optional so `DiagnosticsOut` keeps validating:

```
{returncode, duration_s, timed_out, killed_for_memory, errors: [str],
 status: "ran"|"partial"|"skipped", skip_code: str|null, version: str|null,
 jobs: int, max_memory_mib: int, retried_single_job: bool,
 rules: {default: n, nodejsscan: n, custom: n}, files_scanned: int,
 results_raw: int, results_kept: int, dropped: {non_security: n, positive_marker: n, capped: n},
 warnings: [str] (≤ 50), warning_counts: {type: n}, files_timed_out: int}
```

Bandit's diag gains `status`, `skip_code` and `files_scanned` the same way. `ScannerStatsOut` gets
these as optional fields (`model_config = ConfigDict(extra="allow")` is acceptable). Keep
`EMPTY_SCANNER` (`api/scans.py:40-48`) and add an equivalent `semgrep` entry.

### 5.8 Capabilities and degradation

- `capabilities.json` (setup) still decides whether the binary works. M2 adds **rules
  status** computed by the backend: `semgrep_rules_status(rules_dir) -> {available: bool,
  rule_count: int, fetched_at: str|null, problems: [str]}`, cached per manifest mtime.
- `GET /api/health` → `semgrep` gains optional `rules_available: bool`, `rule_count: int|null`,
  `rules_fetched_at: str|null` (`SemgrepStatusOut`, additive). `GET /api/categories` treats
  Semgrep as a detector only when `semgrep_available and rules_available`.
- At scan time a Semgrep that crashes despite `available: true` gives that scan coverage
  `skipped`/`partial` with a reason. `capabilities.json` is never rewritten by the backend.
- Warn events, one per scan, in plain language:
  - unavailable: "Semgrep isn't available on this PC (<reason>). JavaScript, TypeScript, PHP,
    Go, Ruby and Java files were not scanned; Python is still checked by Bandit." Only the
    languages actually present are named.
  - rules missing: "Semgrep's rule packs are missing. Run setup again while online to
    download them."
- ARM64: the setup reason string already says the extra did not resolve. The UI copy in §11
  covers it.

### 5.9 Verified behaviour (Semgrep 1.181.0, macOS, 2026-10-29)

1. Default run with `--no-git-ignore`: `tests/`, `vendor/` and `build/` files are skipped.
2. A `.semgrepignore` in **cwd** only: still skipped. **`--project-root <ws>` with
   `<ws>/.semgrepignore`**: all scanned. Anchored `/src/app/a.py` and escaped `\[x\]` patterns
   work relative to the project root.
3. `--disable-nosem` reports a `# nosemgrep` line.
4. `--json --output F`: stdout empty, exit 0. With only `--json-output F`, a text report still
   goes to stdout.
5. `extra.lines == extra.fingerprint == "requires login"`; `check_id` carries the config
   directory prefix.
6. `flask-vibe` with both packs: 17 raw results in 15.1 s wall (M3 Pro, `-j 2`), mostly rule
   parse time. Three rules hit `app.py:25`; that is the same-line merge case in §6.4.
7. `--oss-only`, `--no-secrets-validation`, `-j`, `--max-memory`, `--timeout-threshold` and
   `--max-target-bytes` are all accepted by OSS 1.181.

Windows behaviour of `-j > 1` and `--max-memory` is still unverified (product spec §21.4). The
Windows CI real-Semgrep tests (§14) are the check.

## 6. Mapping, dedupe and scoring

New module `backend/app/findings/semgrep_map.py` holds the mapping. The normaliser is
`normalize_semgrep()` in `backend/app/findings/normalize.py`, which is renamed into a package
only if the builder prefers: `normalize/bandit.py`, `normalize/semgrep.py`, `normalize/common.py`.

### 6.1 Result filters (before mapping)

Drop, and count in `diag.dropped`:

- `metadata.category` present and not `"security"`: `non_security`. On this machine that is
  30 rules: compatibility, portability, performance, correctness, caching.
- rule id starting with `ajinabraham.njsscan.good.`: `positive_marker`. These rules report the
  **presence** of good practice, such as helmet headers.
- Targeted post-filter: category not in `selected` and not `meta` (§9).

### 6.2 Category: mapping order

`category_for_semgrep(rule_id: str, metadata: dict) -> tuple[Category, str]` returns the category
and the step that decided it (`override | vibescan | prefix | cwe | keyword | none`; stored in
`evidence.mapped_by`). The first step that matches wins:

0. **Override file**: `backend/rules/semgrep_overrides.yaml` (ours, MIT, committed; ids only):
   `{overrides: {<rule id>: <category>}, prefixes: {<id prefix>: <category>}}`. Exact id first,
   then the longest matching prefix. This is how residual rules become categorised without
   touching vendor files.
1. `metadata.vibescan.category`, for custom rules (M3).
2. **Rule-id technology / path prefix** on the lowercased dot-split segments:
   - any segment in `{jwt, jsonwebtoken, jose, jwt-simple, passport-jwt, jwt-go, jjwt,
     java-jwt}` or containing `jwt` → `jwt`
   - a segment equal to `insecure-transport` → `protocols`
   - id starting with `generic.secrets.` → `exposure`
   - a segment containing `cookie` or `session` → `session`
   - a segment containing `cors`, `debug`, `bind` or `actuator`, first segment `dockerfile`,
     or a segment `docker-compose` → `exposure`
3. **CWE table.** Parse `metadata.cwe` (list **or** string), case-insensitive `CWE-(\d+)`,
   because njsscan uses `cwe-502`. The first CWE in the existing `CWE_TO_CATEGORY` wins. M2
   extends `_CWE_TABLE` (`categories.py:167-179`) with: injection +20, 74, 93, 96, 113, 117,
   134, 470; payload_svg +73, 706, 829, 913; protocols +320, 322, 323, 325, 329, 780, 1204;
   exposure +219, 250, 269, 276, 522, 538, 668, 778, 1104; xss_csrf_ssrf +346, 1021, 1385;
   api_auth +345, 841, 1220; session +521; dos +362, 667. CWE-704 is deliberately **not**
   mapped, because `tainted-sql-string` carries it, so the keyword step catches it.
4. **Keywords** on the last id segment, in order: injection
   `sqli|sql|inject|command|exec|eval|shell|ldap|xpath|template|ssti|nosql|spawn|subprocess`;
   xss_csrf_ssrf `xss|csrf|ssrf|redirect|innerhtml|html|escape|postmessage`; payload_svg
   `deserial|pickle|marshal|yaml|xxe|xml|traversal|prototype|upload|zip|tar|mass-assign`;
   dos `redos|regex|dos|timeout|exhaust`; protocols
   `ssl|tls|cert|md5|sha1|crypto|cipher|hash|des|rc4|ecb|random|http`; exposure
   `secret|password|key|token|hardcoded|credential|permission|chmod|tmp|log`; api_auth
   `auth|access`.
5. else `uncategorised`, which is visible by default.

A dry run of steps 2–4 over this machine's packs (1,158 security-or-unlabelled rules): prefix
206, CWE 783, keyword 94, unmapped 75. The unmapped ones are mostly `c.*`, `solidity.*`,
`ocaml.*`, `trailofbits.go.*` and njsscan electron/helmet rules. The builder writes the override
file from `fetch_rules.py --check --mapping` output (§10.1) until the supported-language residual
is 0.

`category_for_bandit` (`categories.py:257-267`) is unchanged.

### 6.3 Semgrep result → `FindingDraft`

| Field | Rule |
|---|---|
| `rule_id` | `strip_config_prefix(check_id)` (§5.5) |
| `category` | §6.2 |
| `severity` | `extra.severity` (else `metadata.severity`): `ERROR→high, WARNING→medium, INFO→low`; `CRITICAL/HIGH/MEDIUM/LOW` pass through lowercased; anything else → `low` |
| `severity_static` | = severity |
| `confidence` | `metadata.confidence` HIGH/MEDIUM/LOW → lowercased, missing → `medium`; then one step down when `"audit" in metadata.subcategory`; then one step down on `LOW_CONFIDENCE_PATH` (`normalize.py:23-26`, applies now that tests/ are scanned) |
| `cwe` | first `CWE-\d+` parsed (uppercased form `CWE-89`), else None |
| `owasp` | first `metadata.owasp` entry matching `A\d\d:2021` (prefer 2021, else the first `A\d\d:\d{4}`), only the `Axx:yyyy` token; else `CATEGORY_META[category]["owasp"]` |
| `file` | `_relativise(path, ws.src)`; outside src → basename + `evidence.path_outside_src` |
| `line_start`/`line_end` | `start.line` / `end.line` (end < start → start) |
| `context` | `read_contexts(src, rel, ranges, radius=10)`: one streamed read per file, shared with the snippet |
| `snippet` | context lines `line_start..line_end`, at most 20 lines, each ≤ 400 chars (the same `_truncate` as Bandit) |
| `title` | humanised last id segment: drop a repeated final segment (`eval-detected.eval-detected`), split `-`/`_`, acronyms upper (reuse `humanise`/`_ACRONYMS`, adding `ldap nosql ssti redos cors cwe xpath`), first letter upper |
| `remediation` | `extra.message`, whitespace-normalised, ≤ 2,000 chars, + `\n\nSee: <first metadata.references http(s) URL>` when present (the frontend splits on the first blank line) |
| `evidence` | `{tool: "semgrep", rule_id, pack, mapped_by, message, start_col, end_col, metadata: {cwe: [..], owasp: [..], confidence, likelihood, impact, subcategory, technology[:5], references[:3], source}}`, all strings capped at 300 chars, references `http(s)` only |
| `source_tool` | `"semgrep"` |

Caps: the same per (rule, file) cap of 200 and the same `_limit_note` meta finding. The per-scan
cap of 5,000 is **shared**: `normalize_semgrep(..., budget=MAX_FINDINGS_PER_SCAN - bandit_kept)`,
and over budget it keeps the most severe. Refactor `_cap_issues` into a tool-agnostic helper in
`normalize` so both tools use one implementation.

### 6.4 Dedupe and cross-tool merge

`findings/dedupe.py` is rewritten. Two steps, both pure:

1. **Exact duplicates** (`dedupe_exact`): same `(source_tool, rule_id, file, line_start,
   line_end)`. Keep the first.
2. **Merge** (`merge_drafts(existing, incoming) -> MergePlan`). Two findings are the same issue
   when all of these hold:
   - same `file` (not None) and same `category`, and
   - **different tools** with overlapping line ranges `[ls, le]`, or **the same tool**,
     different rules and the **same `line_start`**.

   CWE equality is **not** required. Semgrep CWE metadata is noisy (`tainted-sql-string` →
   CWE-704 next to CWE-89 rules on the same line, §5.9 item 6).
   - **Primary** is chosen deterministically, not by severity, so fingerprints stay stable
     (§7). The order is tool order `bandit < semgrep < analyzer < ai`, then `rule_id`, then
     `line_start`.
   - The merged row keeps the primary's title, rule_id, source_tool, file, lines, snippet,
     context and fingerprint. `severity = max`, `severity_static = max`, and
     `confidence = max`, then **+1 step (cap high) when ≥ 2 distinct tools** agree. `cwe`
     is the primary's, else the first non-null member's.
   - `evidence.tools = sorted distinct tools` and `evidence.merged = [{tool, rule_id,
     fingerprint, severity, title}]` for every non-primary member. The fingerprints there are
     the members' own v2 fingerprints, used as carry-forward aliases (§7.4).
   - Meta and file-less findings are never merged.

### 6.5 Per-phase persistence

New `backend/app/findings/store.py` (M2-owned; M4 calls it for AI findings):

```python
@dataclass(frozen=True)
class StoredFinding:   # what events and hooks need; no ORM objects leak out
    id: int; title: str; severity: str; category: str; file: str | None; line_start: int | None
    source_tool: str; rule_id: str

@dataclass(frozen=True)
class PersistResult:
    inserted: list[StoredFinding]   # new rows, in draft order
    merged: int                     # drafts folded into rows that already existed

def persist_drafts(sf, scan_id: str, drafts: list[FindingDraft], *,
                   check: Callable[[], None] | None = None) -> PersistResult
```

It loads the scan's existing rows (id, file, category, lines, tool, rule, severity, confidence,
evidence), runs `dedupe_exact` + `merge_drafts`, assigns v2 fingerprints to the new rows (§7.2),
inserts them and updates merged rows in **one transaction**, calling `check()` every 200 items.
The pipeline calls it:

- after **extract**, for the meta drafts (`pipeline.py:135-183`, unchanged content);
- after **bandit**, for Bandit drafts;
- after **semgrep**, for Semgrep drafts. Merges into Bandit rows update those rows; no new
  event.

`persist_findings` (`pipeline.py:186-232`) is removed. The summary is computed **from the DB
rows** (`compute_summary` already accepts ORM rows, `scoring.py:29`), so it reflects merges.

On **user cancel or failure** the pipeline deletes the scan's findings in the same transaction
that sets `cancelled`/`failed`. This keeps M1's meaning: an unfinished scan has no findings and
no summary. Its scan events stay, and a toast that expands after the delete shows the existing
"finding not available" fallback.

### 6.6 Scoring changes

`scoring.py`'s weights, factors, risk cap and grade bands are **unchanged**. Changes:

- The confidence adjustments above (audit −1, tests path −1, corroboration +1) change inputs
  only.
- `summary.by_tool: {bandit: n, semgrep: n, analyzer: n}` counts rows by primary
  `source_tool`, with `summary.corroborated: n` for rows where `len(evidence.tools) ≥ 2`.
- `summary.scanner = {bandit: diag, semgrep: diag}`. `summary.scanner_errors` concatenates both
  tools' user-facing errors, Bandit first.
- `incomplete` stays "no category `ran`" (`scoring.py:41`). With §6.7, a missing Semgrep does
  not by itself withhold the grade on a Python project that Bandit covered.

### 6.7 Coverage with two scanners

`coverage_for` and `coverage_reasons_for` (`pipeline.py:90-132`) are replaced by one function
in `backend/app/findings/coverage.py`:

```python
def compute_coverage(selected: list[str] | None,
                     outcomes: dict[str, ScannerOutcome],   # "bandit", "semgrep"
                     ) -> tuple[dict[str, str], dict[str, str]]   # coverage, coverage_reasons
@dataclass
class ScannerOutcome:
    status: Literal["ran", "partial", "skipped"]
    skip_code: str | None          # COVERAGE_REASON_CODES when skipped
    applicable: bool               # the scan had ≥ 1 readable file this scanner reads
    available: bool                # installed (+ rules present for Semgrep)
```

Detectors per category: Bandit covers `BANDIT_CATEGORIES`; Semgrep covers every real category
not in `NO_SEMGREP_RULES` (`categories.py:134-152`). For each real category `c`, in order:

1. not selected (Targeted) → `n/a`, `targeted_excluded`.
2. `email_auth` → `n/a`, `not_applicable`.
3. no detector covers `c` → `skipped`, `no_detector` (`rate_limit`, `mfa` in M2).
4. `A` = covering detectors that are `available and applicable`. If `A` is empty → `skipped`
   with the first code that applies:
   - a covering detector was applicable but unavailable → its unavailable code
     (`scanner_unavailable` for Bandit, `semgrep_unavailable`, `rules_missing`);
   - else, if Bandit is the only covering detector → Bandit's code (`no_python_files` /
     `all_files_skipped`);
   - else → `no_supported_files`.
5. all of `A` `ran` → `ran`; at least one `ran`/`partial` → `partial`; none → `skipped` with
   the first member's skip code (`no_output`, …).

An unavailable detector **does not** downgrade a category that another detector covered. That
gap shows up in the per-language coverage instead, so ARM64 users get a grade for Python projects.

**New reason codes**, appended to `COVERAGE_REASON_CODES` and the frontend copy (contract
addendum entry, §11):

| code | copy |
|---|---|
| `semgrep_unavailable` | Semgrep isn't available on this PC |
| `rules_missing` | Semgrep rules not downloaded — run setup again |
| `no_supported_files` | no files Semgrep or Bandit can read |

`scanner_unavailable` keeps meaning "Bandit unavailable" and its copy, so stored M1 scans read
the same.

**Per-language coverage** (`summary.languages`), for the results footer:

```
{"<inventory language>": {"files": n_readable, "skipped": n_skipped, "scanned": n_scanned,
                          "scanners": ["bandit", "semgrep"], "status": "ran"|"partial"|"not_scanned",
                          "reason": code|null}}
```

- Only code-like languages appear: `python, javascript, typescript, php, ruby, go, java, kotlin,
  dart, shell, html, yaml, json, dockerfile, sql`, plus `other` for files Semgrep scanned whose
  inventory language is None (e.g. `.tf`). Markdown, text, ini, toml and dotenv are omitted from
  the footer, but Semgrep's generic secrets rules still scan them.
- `scanned` = readable files of that language in Bandit's input (Python) ∪ Semgrep's
  `paths.scanned`.
- `status`: `scanned == files` → `ran`; `0 < scanned < files` → `partial`; `0` → `not_scanned`.
  `reason` is `semgrep_unavailable` / `rules_missing` when Semgrep would have read that language,
  `no_detector` for Dart, and `no_output` when Semgrep failed.

`summary.files_scanned` = |Bandit input ∪ Semgrep `paths.scanned`| in inventory terms (it
replaces `pipeline.py:541`).

## 7. Fingerprints v2

### 7.1 Requirements

- Same issue, same file, code moved up or down → same fingerprint.
- Two identical matches in one file → distinct and stable.
- Computable from a **stored row alone**, so rows written by M1 (v1) can be compared without
  the workspace, which is deleted after `retention_hours`.
- No machine paths. Independent of category and CWE tables, so remapping a rule does not drop
  triage.

### 7.2 Definition (`findings/fingerprint.py`)

```
matched(lines) = the context lines for [line_start, line_end]:
                 context[line_start - first : line_end - first + 1], first = max(1, line_start - 10)
                 (exactly the stored context_json slice; at most 20 lines);
                 if context is empty or line_start is None → snippet.splitlines()
norm(lines)    = [" ".join(l.split()) for l in lines], drop empty, joined with "\n", first 2,000 chars
rule_key       = rule_id; for source_tool "analyzer" meta rows also "|" + evidence.kind + "|" + evidence.path
base           = sha256("v2\x1f" + source_tool + "\x1f" + rule_key + "\x1f" + (file or "")
                        + "\x1f" + norm(matched)).hexdigest()[:32]
fingerprint    = "2:" + base                                  (unique base within the scan)
               | "2:" + base + "." + nb[:8]                    (base shared by ≥ 2 rows)
               | "2:" + base + "." + nb[:8] + "." + str(k)     (still equal; k = 1, 2, … by line_start)
nb             = sha256(norm([prev_nonblank]) + "\x1f" + norm([next_nonblank])).hexdigest(),
                 the nearest non-blank context lines just outside the matched range
```

- `assign_fingerprints(items) -> list[str]` works on one tool's new rows of one scan. It groups
  by base, gives every member of a group of ≥ 2 the neighbour suffix, and then gives ordinals
  inside any still-colliding subgroup. Ordinal 0 keeps no ordinal.
- Matched lines come from the **same 400-char-truncated** context the row stores, so the fresh
  path and the recompute-from-row path produce the same string.
- Length ≤ 46 chars. `UNIQUE(scan_id, fingerprint)` holds: the tool is in the key, and ordinals
  break the remaining ties. If an insert still collides, append `".x" + str(n)` and log, so
  the scan never fails on it.

### 7.3 Existing rows: no data migration

v1 fingerprints are 40 lowercase hex characters, and v2 always starts with `2:`, so they can be
told apart. **Existing rows are not rewritten.** v1 rows belong to finished historical scans and
are only read by carry-forward. This also keeps `SCHEMA_VERSION` out of M2 (§13 needs no
findings DDL). A helper `fingerprint_of_row(row) -> str` returns the v2 value: the stored one if
v2, else recomputed from `(source_tool, rule_id, file, line_start, line_end, context_json,
snippet, evidence_json)` with `assign_fingerprints` over that old scan's rows, in memory only.

### 7.4 Carry-forward matching (`carry_forward.py`)

Previous-scan selection, statuses (`CARRY_STATUSES`, `OPEN_STATUSES`) and the "only categories
that `ran`" rule (`carry_forward.py:20-65`) are unchanged. Matching becomes tiered:

1. Build `old_keys`: for each previous row, `fingerprint_of_row(row)` plus its
   `evidence.merged[].fingerprint` aliases. Build `new_keys` the same way for the new rows.
2. **Tier 1, exact**: a new row whose fingerprint or any alias equals an old key → match.
   The first old row by id wins, and an old row matches at most one new row.
3. **Tier 2, base**: among rows still unmatched, a group with the same `base` (the part
   before the first `.`) that has **exactly one** old triaged row and **exactly one** new row
   → match. This covers a lone duplicate appearing or disappearing, which changes suffixes.
4. Carry status and `status_changed_at` as today. Resolution: an old open/confirmed row is
   resolved when tiers 1–2 found no match **and** its category `ran` **and** (contract R44) a
   tool in `{source_tool} ∪ evidence.tools` has status `ran` in the new scan and scanned the
   row's `file` (Bandit's handed `*.py` files; Semgrep's `paths.scanned` ∩ inventory).
   `analyzer` rows need only the category. So a rescan with Semgrep `semgrep_unavailable` or
   `rules_missing` leaves Semgrep-only findings open even where Bandit grades the category
   `ran`, and a file the inventory skipped on the rescan is never counted as fixed.

`CarryResult` gains `matched_exact` and `matched_base` (logged in a debug event and in
`summary.carry = {previous_scan_id, carried, resolved}`, which the UI ignores).

The transition needs no migration step: the first M2 rescan of a project compares v2 new rows
against v1 old rows recomputed in memory. Results are identical to a v2-vs-v2 comparison
whenever the old row has context. Old rows **without** context (file unreadable at the time)
fall back to the stored snippet, which for Bandit is its `code` block with ±1 lines. Those match
only by tier 2 or not at all. That is accepted and listed in §16.

## 8. Events and progress

### 8.1 One helper: `backend/app/jobs/events.py`

```python
class ScanEvents:
    def __init__(self, session_factory, scan_id: str, *, clock=time.monotonic): ...
    def log(self, phase: str, message: str, *, level: str = "info", pct: int | None = None) -> None
    def progress(self, pct: float, *, phase: str | None = None) -> None
    def band(self, lo: int, hi: int) -> "ProgressBand"          # .at(fraction 0..1)
    def findings(self, rows: list[StoredFinding]) -> int          # finding events actually written
    def done(self, message: str) -> None                           # the only path to 100
    @property
    def pct(self) -> int
```

- **Monotonic**: an in-memory max, plus the SQL guard
  `UPDATE scans SET progress_pct=:p WHERE id=:id AND progress_pct < :p`. A lower value is a
  no-op. Values are clamped to `[0, 99]` everywhere except `done()`.
- **Throttled**: `progress()` writes at most once per 0.5 s **and** only when the integer
  percentage grew by ≥ 1. `log()` always writes, one `ScanEvent` row, and sets `scan.phase`.
- `emit()` (`pipeline.py:62-87`) stays as a thin wrapper over `ScanEvents.log` so existing tests
  and callers keep working. New code uses `ScanEvents`.
- Plain events keep `type = NULL`. Levels stay `info | warn | error`. A missing scan row is still
  a silent no-op (`pipeline.py:73-74` semantics).

### 8.2 Progress plan (real progress across phases)

Fixed bands, then cost-weighted scanner bands computed once after inventory:

| Phase | Band | Movement inside the band |
|---|---|---|
| `queued` | 0 | |
| `extract` | 0–8 | start / end events (sizes unknown before extraction) |
| `inventory` | 8–12 | start / end |
| `bandit` | `12 … 12+wb` | time-based (below) |
| `semgrep` | `… 80` | time-based (below) |
| *(M3 `analyzers`)* | *reserved 80–84* | M2 jumps over it |
| `summary` | 84–89 | persist/score/carry-forward steps: 84 → 86 → 88 → 89 |
| *(M4 hooks)* | **90–99** | `ctx.progress` only (§12) |
| `done` | 100 | `ScanEvents.done()` |

- Scanner span `12..80` = 68 points, split by estimated seconds:
  - `est_bandit_s = 2 + py_bytes / 400_000`
  - `est_semgrep_s = 12 + semgrep_bytes / 60_000`, where `semgrep_bytes` is the readable
    inventory bytes in any language
  - a scanner that will not run has an estimate of 0 and gets no band
  - `wb = round(68 * est_bandit / (est_bandit + est_semgrep))`, at least 4 when Bandit runs.

  These constants are starting points. The builder calibrates them on the fixtures and
  records the numbers in the plan (§16).
- **Inside a scanner band**: `run_hardened` gains `on_tick: Callable[[float], None] | None`,
  called from the watchdog loop (every `poll_s`, 250 ms) with `elapsed_s`. The pipeline passes
  `lambda t: band.at(min(0.95, 1 - math.exp(-t / est)))`. The bar keeps moving, never claims
  completion early, and jumps to the band end when the child exits. Exceptions from `on_tick`
  are caught and logged once; they never break the watchdog.
- Normalise/persist loops call `band.at(...)` with real item counts when the count exceeds 500
  rows (rare).

### 8.3 Finding events

- Schema (§13): `scan_events.type = 'finding'`, `finding_id`, `severity`, `file`, `line`. Per
  contract, `phase='scan'`, `level='info'` and `message=title` (truncated to 200 chars).
  `ScanEventOut.title` is filled from `message`.
- **When**: right after each `persist_drafts` call (§6.5), from `PersistResult.inserted`. Bandit
  events appear when Bandit's results are stored, and Semgrep's when Semgrep's are.
  Merged-into-existing drafts emit nothing.
- **Rate limits** so 2,000 findings don't flood the table or the 50-event window:
  - severities `critical|high|medium` only (`low`/`info`/`meta` never announced);
  - per batch: sort by severity rank, then file, then line; keep at most
    `FINDING_EVENTS_PER_BATCH = 12`;
  - per scan: at most `FINDING_EVENTS_PER_SCAN = 40` (the toast stack shows 4 and "+N more");
  - when rows were held back, one plain info event:
    `"…and 1,234 more findings (shown on the results page)"`, with the count of all inserted
    rows not announced.
  - The constants live in `events.py` and are module-level so tests can lower them.
- The serializer (`api/serializers.py:17-24`) adds `type, finding_id, title, severity, file,
  line`; `title = message` when `type == 'finding'`, else null.

### 8.4 Detail endpoint window

`_detail` (`api/scans.py:163-168`) returns the **last 50 plain events** (`type IS NULL`) plus the
**last 20 finding events**, merged and ordered by `id`. A burst of finding events can no longer
push the phase log out of the waiting screen's step list. `/diagnostics` still returns every event.
Contract addendum line: "`ScanOut.events` = last 50 log events ∪ last 20 finding events, by id".

### 8.5 Event vocabulary added in M2

| phase | level | message (examples) |
|---|---|---|
| `semgrep` | info | `Running Semgrep (1,188 rules, 2 jobs)` · `Semgrep reported 17 issue(s); 9 kept after merging` |
| `semgrep` | warn | unavailable / rules-missing copy (§5.8) · `Semgrep stopped with parallel jobs; retrying with one job` · `Semgrep timed out after 600 s; results so far were kept` (when JSON exists) · `Semgrep could not parse 3 file(s)` |
| `scan` (type finding) | info | `<title>` |
| `summary` | info | `Merged 6 duplicate finding(s) across scanners` · `Carried triage for 4 finding(s) from the previous scan` |

## 9. Cancel, Targeted, Full: what changes

Cancel and both modes already exist (§4). Only these change:

- **Cancel during Semgrep**: the `run_hardened` token path kills the tree, including the job
  object on Windows. `ScanCancelled` propagates as for Bandit. No `-j 1` retry after a cancel.
- **Cancel between steps**: `_check_cancel` before the Semgrep phase, and inside
  `normalize_semgrep` and `persist_drafts` via `check` every 200 items.
- **Cancel/failure cleanup**: the scan's findings are deleted with the status change (§6.5).
- **Cancel during M4 hooks (90–99 %)**: static results, summary and carry-forward are already
  committed. A user cancel stops the hooks: callbacks must poll `ctx.cancel`. The scan then
  **finishes `done`** with event `AI review stopped by user` at `warn`, and the static results
  stay. `SHUTDOWN` during hooks does the same if the 5 s grace allows (`runner.py:76-91`),
  else the scan is left for `mark_interrupted` → `failed` as today.
- **Targeted**: Semgrep always runs the full rule set (product spec §18: "post-filter"); drafts
  outside `selected` are dropped in the normaliser (§6.1) and counted in
  `diag.dropped.targeted`. Bandit keeps its `-t` pre-filter. A Targeted scan whose selection
  has **no** Semgrep-covered category (`rate_limit`/`mfa` only) skips Semgrep with code
  `no_detector`.
- **Full**: unchanged (all categories; `categories_json` stores all ids, `api/scans.py:110-112`).

## 10. Setup, `fetch_rules.py`, smoke gate, egress test

### 10.1 `scripts/fetch_rules.py`

Download, validation, dedupe, manifest and exit codes are unchanged (`fetch_rules.py:199-231`).
Added:

- `--check --mapping` (CI and dev only; never run by setup). The plain `--check` stays
  stdlib-only. With `--mapping` it inserts `<repo>/backend` into `sys.path` and imports
  `yaml`, `app.findings.semgrep_map` and `app.findings.categories`. It parses each vendored
  pack with `yaml.CSafeLoader` (fallback `SafeLoader`) and runs `category_for_semgrep` on
  every rule whose `metadata.category` is `security` or absent and that has no positive-marker
  prefix (§6.1). It prints a table `step → count` and every rule that maps to `uncategorised`
  **and** declares a supported language (`python, javascript, typescript, js, ts, php, ruby,
  go, java, kotlin, kt, generic, regex, yaml, json, dockerfile, html, bash, sh`). It exits 1
  if that list is non-empty. Rules for other languages are reported as `info` only.
- `--emit-overrides`, a dev helper: prints the residual as YAML stubs
  (`<id>: uncategorised  # CWE-…`) for the builder to fill into `semgrep_overrides.yaml`. It
  prints ids and CWE titles only, never rule bodies.
- CI: a new job `rules-mapping` (ubuntu-24.04) runs `fetch_rules.py` then
  `fetch_rules.py --check --mapping` on `schedule: weekly` and `workflow_dispatch` only. It
  needs the network, and upstream drift must not block PRs. The PR-blocking unit test runs
  the same code over a **synthetic** pack of our own rule ids/metadata in
  `tests/fixtures/semgrep/mapping_pack.yaml`.

### 10.2 `scripts/smoke_test.py` (still setup step 9)

- `check_summary` keeps the Bandit expectations (`EXPECTED_CATEGORIES`, `MIN_TOTAL=8`).
- New `check_semgrep(summary, expected: bool, rules_present: bool) -> (problems, warnings)`:
  - `expected and rules_present` → require `summary.scanner.semgrep.status == "ran"` and
    `summary.by_tool.semgrep >= SEMGREP_MIN = 5` (flask-vibe gives 17 raw results, at least 5
    after merging). A failure is a SMOKE FAILED at step `semgrep`.
  - `expected and not rules_present` (`fetch_rules` exited 2, offline) →
    `SMOKE WARN: Semgrep rules are missing; run setup again while online`. Exit 0, because
    setup already printed a non-fatal warning for this.
  - `not expected` → no Semgrep checks (ARM64 / failed probe).
  - `rules_present` = `<repo>/backend/rules/vendor/manifest.json` exists and lists both packs.
- Prints `bandit=N semgrep=M corroborated=K` on success.
- `--check-egress` (§10.4) and `scripts/doctor.py --check-egress` (delegates to
  `smoke_test.main(["--check-egress"])` via `runpy` with the venv python) give the brother a
  one-command proof.

### 10.3 Setup scripts

The only change is that the capability probe argv in `setup.sh:442` and `setup.ps1:444` gains
`--no-git-ignore`, for parity with the runner. The smoke dir sits inside the git checkout, and
its `.gitignore` handling should not depend on how the repo was obtained (ZIP vs clone).
Nothing else in setup changes. Step order stays probe (5) → fetch_rules (6) → smoke gate (9).

### 10.4 Egress test

- New `Settings.child_proxy_for_tests: str | None = None` (`VIBESCAN_CHILD_PROXY_FOR_TESTS`).
  The validator accepts only `http://127.0.0.1:<port>` (same style as `_ollama_is_local`,
  `config.py:37-47`). `scanner_env(scratch, proxy=...)` adds `HTTP_PROXY HTTPS_PROXY ALL_PROXY
  http_proxy https_proxy all_proxy` **after** the forbidden-key scrub (`procs.py:85-88`).
  Production never sets it.
- `tests/helpers.py` `ConnectSink`: a threaded TCP listener on `127.0.0.1:0` that records
  `(peer, first 256 bytes)` per connection and answers `HTTP/1.1 403`.
- `tests/integration/test_egress.py`:
  - (a) `run_scan` Full on `flask-vibe` with real Bandit and real Semgrep (skip if
    Semgrep is not importable). It uses **test rules** from `tests/fixtures/semgrep/rules/`
    copied into a temp `rules_dir`, or the vendored packs when present, with
    `child_proxy_for_tests` pointing at the sink. Assert the scan is `done` and
    `sink.connections == []`.
  - (b) `semgrep_argv(...)` contains `--metrics=off`, `--disable-version-check`,
    `--oss-only`, `--no-secrets-validation`, `--no-git-ignore`, `--disable-nosem`,
    `--project-root`, and **no** `--config` value starting with `p/`, `r/` or `http`.
    `scanner_env` has `SEMGREP_SEND_METRICS=off` and `SEMGREP_ENABLE_VERSION_CHECK=0`, and no
    proxy keys unless the test setting is given.
  - (c) Linux: when `unshare -rn true` succeeds, run the Semgrep argv under `unshare -rn` on the
    fixture and assert exit 0 with ≥ 1 result. On ubuntu-24.04 runners the CI step first runs
    `sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0` (product spec §21.8; skip
    the test otherwise). macOS: `sandbox-exec -p '(version 1)(allow default)(deny network*)'`
    with the same assertion, skipped if `sandbox-exec` is missing or refuses.
- The proxy sink proves the Python layer of Semgrep and Bandit stayed silent. It cannot prove
  `semgrep-core` ignores proxies. That is what (c) is for, and the spec says so in the test
  docstring.
- `smoke_test.py --check-egress`: same as the smoke run, but the backend is started with
  `VIBESCAN_CHILD_PROXY_FOR_TESTS` pointing at an in-process sink. It prints
  `EGRESS OK (0 connections)` or `EGRESS FAILED: <n> connection(s) to <hosts>` and exits 1.

## 11. Frontend touches (M2 lane)

Limited to wiring and copy. M4 owns all AI UI.

1. **Steps**: `scan_page.dart:21-28` `kScanPagePhases` gains `'semgrep'` after `'bandit'`.
   `step_log.dart:44-60` `stepViews` decides "skipped + reason" **per scanner step** from
   `summary.scanner.<tool>.status`/`skip_code`, using the code copy. It falls back to today's
   Bandit-only rule when `summary.scanner.semgrep` is absent (old scans).
2. **Live notifications**: already wired (`waiting_screen.dart:90-93`). Change only
   `EventList` (`step_log.dart:314-330`) to **exclude** `type == 'finding'` events, so the step
   log stays a log. Add a widget test that a scan with 12 finding events shows 4 toasts + "+8
   more" and a step log without them.
3. **Coverage copy**: `core/status.dart` `kCoverageReasonCodes`/`kCoverageReasonCopy` gain
   `semgrep_unavailable`, `rules_missing` and `no_supported_files` with the §6.7 copy.
   `scanner_unavailable` copy is unchanged.
4. **Per-language footer**: `results_page.dart:329` renders a second footer line from
   `summary.languages` when present: `Scanned: Python 12 · JavaScript 30/34 · Not scanned:
   PHP 3 (Semgrep isn't available on this PC) · Dart 2 (no detector yet)`. Languages are
   ordered by file count, names come from a small display map, and everything goes through
   `escapeControlChars`. Nothing is shown for scans without `languages`.
5. **Settings Semgrep card** (`settings_page.dart:65-70`): when `semgrep.available &&
   rules_available == false`, show "Installed, but its rule packs are missing. Run setup again
   while online." When unavailable on ARM64 (reason contains "did not resolve"), show
   "Semgrep doesn't run on ARM-based Windows. Bandit and the built-in checks still run."
6. `core/models.dart`: parse `summary.languages`, `summary.by_tool`,
   `summary.scanner.semgrep.{status,skip_code}` and `health.semgrep.rules_available`. All are
   optional.
7. Rebuild `backend/static/web` once at the end of the frontend tasks (existing
   `build_frontend.sh`).

## 12. Seams with M4 (binding)

> **Superseded in part — owner decision 2026-10-30, "Results first, AI fills in"** (contract
> `plans/2026-10-30-00-m2-m4-contract.md` R32, which wins over this section):
> - The scan is `done` at 100 % as soon as the static phases, summary and carry-forward are
>   committed; the waiting screen then shows results. There is no 90–99 % AI band (static phases
>   may use 0–99; only `ScanEvents.done()` writes 100) and no AI phase, ETA or "Skip AI" on the
>   waiting screen.
> - After-summary hooks run **after** `done`, on the app event loop, with error isolation (a
>   failing hook records a diagnostic and a warn event; the scan stays `done`). Their context
>   has a log-only `ctx.events` (`touch_scan=False`), no `ctx.progress`, and `ctx.submit`.
> - M4's hook never runs AI inline: if the scan requested AI and Ollama passes the quick check,
>   it writes an `ai_runs` row (`trigger='scan'`) and queues job `ai_run` with key
>   `ai:<scan_id>` ahead of waiting scans; re-run queues the same kind (`trigger='rerun'`, FIFO).
>   `enqueue_hooks` / `run_hooks_only` do not exist.
> - The AI job never touches scan status/phase/progress, writes events with `touch_scan=False`,
>   upserts `finding_ai` as it goes, and finishes with `ctx.rescore(...)` so lowered severities
>   change the grade. `ScanOut.ai` is a progress block (`state: queued|running|done|skipped|
>   degraded|cancelled`, `done_count`, `total`, `eta_s`, `reason`); a queued scan shows
>   `ScanOut.waiting_for` ("waiting for the AI on <scan>").
> - `POST /api/scans/{id}/ai-cancel` cancels a queued/running AI job (else `409 ai_not_running`);
>   `POST /cancel` never touches AI work; deleting a scan cancels its AI job.

### 12.1 Ownership

| M2 owns (M4 must not edit) | M4 owns (M2 must not edit) |
|---|---|
| `app/jobs/pipeline.py`, `runner.py`, `procs.py`, `winjob.py`, `events.py`, `hooks.py` | `app/ai/**` (new package) |
| `app/scanners/**`, `app/findings/**` (fingerprints, dedupe/merge, store, scoring, coverage, carry-forward) | `app/api/ai.py` (new router: Re-run AI etc.) |
| `app/api/scans.py`, `serializers.py`, `schemas.py` (M2 fields), `system.py` | M4's frontend AI UI |
| `app/main.py` plugin loading (below) | |
| frontend scan progress, coverage copy, results footer | |

Schema changes for both lanes go only through the shared foundation task (§13).

### 12.2 Hook registry: `backend/app/jobs/hooks.py`

```python
@dataclass(frozen=True)
class HookContext:
    scan_id: str
    session_factory: Callable[[], Session]   # same sessionmaker the pipeline uses
    cancel: CancelToken                      # poll it; set by Cancel or server shutdown
    events: ScanEvents                       # .log(phase, msg, level=), .findings(rows)
    progress: ProgressBand                   # ALREADY scoped to 90..99; .at(fraction)
    settings: Settings                       # process settings snapshot (frozen copy)
    app_settings: dict[str, Any]             # read_settings() snapshot taken when hooks start
    capabilities: Capabilities
    workspace_src: Path | None               # read-only source tree; None if already deleted
    mode: str                                # "full" | "targeted"
    categories: list[str] | None             # None for full
    rescore: Callable[[dict | None], dict]   # recompute + store summary; arg = summary["ai"]
    persist: Callable[[list[FindingDraft]], PersistResult]   # §6.5, fingerprints v2 + merge

AfterSummaryHook = Callable[[HookContext], Awaitable[None]]

def register_after_summary(name: str, fn: AfterSummaryHook) -> None   # idempotent by name
def registered() -> list[str]
def clear_hooks() -> None                                              # tests only
async def run_after_summary(ctx: HookContext) -> None
```

- **Order and timing**: callbacks run in registration order, **after** the summary is written and
  carry-forward is committed, and **before** status `done` (contract addendum's carry-forward
  placement is unchanged). With no callbacks it returns immediately, and the progress goes
  89 → 100 with no stop at 90.
- **Thread/loop**: `run_scan` runs in the worker thread (`runner.py:129-131`), which has no
  event loop. The pipeline calls `asyncio.run(run_after_summary(ctx))` there, one loop per
  scan. M4's async httpx client lives inside that loop.
- **Failure isolation**: each callback is wrapped. An exception is logged and
  `ctx.events.log(phase, f"{name} failed: {exc}", level="warn")` is emitted, the next callback
  runs, and the scan still ends `done`. `ScanCancelled` raised by a callback ends the hook phase
  (§9).
- **Progress**: `ctx.progress.at(f)` maps `f ∈ [0, 1]` to 90..99, monotonic, through the same
  helper. M4 phases use the existing phase names `ai_triage` / `ai_review` (already in
  `kPhaseOrder`, `sonar_loader.dart:56-57`) via `ctx.events.log(...)`.
- **Rescore**: `ctx.rescore(ai_stats)` reloads the scan's findings, recomputes `risk`, `grade`,
  `by_severity`, `by_category`, `top`, `by_tool` and `by_status`, keeps `coverage`,
  `coverage_reasons`, `languages`, `files_scanned` and `scanner` as stored, sets
  `summary["ai"] = ai_stats`, and writes `summary_json`. M4 calls it after changing
  severities/verdicts.
- **Plugin discovery** (so M4 adds files only): `hooks.load_plugins()` is called once from the
  `create_app` lifespan before the runner starts. It runs
  `importlib.import_module("app.ai.plugin")` and calls `module.register(register_after_summary)`.
  A `ModuleNotFoundError` whose `.name` is exactly `app.ai` or `app.ai.plugin` → no plugins.
  Any other import error is logged and **re-raised**, so a broken plugin is loud. In
  `app/main.py`, M2 likewise includes `app.api.ai.router` when that module exists, using the
  same rule.
- **Re-run AI support** (M4's endpoint, M2's machinery): `JobRunner.enqueue_hooks(scan_id)` queues
  a hooks-only job on the same single worker. `pipeline.run_hooks_only(scan_id, sf, settings,
  cancel)` requires `status == "done"`, sets `status="running"` and `phase="ai_triage"` (progress
  restarts at 90 via a direct guarded write), builds the same `HookContext`, runs
  `run_after_summary`, and finishes `done` (100). It returns `False` when the scan is not done
  or the workspace is gone; M4 maps that to 409. Cancel works as in §9.
- **Events for AI findings**: M4 persists through `ctx.persist(...)` and announces through
  `ctx.events.findings(result.inserted)`. The caps (§8.3) are per scan and shared.

### 12.3 Progress contract

One helper (`ScanEvents`), monotonic per scan. M2 static phases never exceed 89. 90–99 is for
hooks only. 100 is set only by `ScanEvents.done()`, from the pipeline or `run_hooks_only`.
M4 never writes `scans.progress_pct` directly.

## 13. Shared schema needs (schema v3, foundation task)

All DDL for M2 **and** M4 lands in **one** foundation task before the lanes branch: migration
2 → 3 in `app/db/migrations.py`, `SCHEMA_VERSION = 3` in `app/db/session.py:11`, and
`TARGET_VERSION = 3`. M2 tasks never touch `SCHEMA_VERSION`. Each step is idempotent
(`_has_column` checks, as in `_v1_to_v2`), and a fresh `create_all` must equal a migrated
database (contract ruling), so model columns use `server_default` where the `ALTER` needs a
default.

M2 needs exactly:

| # | Table | DDL (migration) | ORM (`db/models.py`) | Why |
|---|---|---|---|---|
| 1 | `scan_events` | `ALTER TABLE scan_events ADD COLUMN type VARCHAR` | `type: Mapped[str \| None]` | `'finding'` vs plain log (§8.3) |
| 2 | `scan_events` | `ADD COLUMN finding_id INTEGER` | `finding_id: Mapped[int \| None]` (no FK: rows are deleted together by `DELETE /api/scans`, `api/scans.py:239-241`, and by cancel cleanup) | toast → finding |
| 3 | `scan_events` | `ADD COLUMN severity VARCHAR` | `severity: Mapped[str \| None]` | toast tint |
| 4 | `scan_events` | `ADD COLUMN file VARCHAR` | `file: Mapped[str \| None]` | toast subtitle |
| 5 | `scan_events` | `ADD COLUMN line INTEGER` | `line: Mapped[int \| None]` | toast subtitle |
| 6 | `scan_events` | `CREATE INDEX IF NOT EXISTS ix_scan_events_scan_type_id ON scan_events (scan_id, type, id)` | `Index("ix_scan_events_scan_type_id", "scan_id", "type", "id")` | §8.4 window queries |
| 7 | `scans` | `ALTER TABLE scans ADD COLUMN diagnostics_json VARCHAR NOT NULL DEFAULT '{}'` | `diagnostics_json: Mapped[str] = mapped_column(default="{}", server_default="{}")` | per-scanner diagnostics written after each scanner phase, so failed/cancelled scans keep them; `/diagnostics` reads it first, then `summary.scanner` |

M2 explicitly needs **no** `findings` DDL. Fingerprint v2 reuses the `fingerprint` column (§7.3),
and merged-member aliases live in `evidence_json`. The event `title` reuses `message`, so there is
no `title` column. The foundation task also adds whatever M4 lists (for example the scan's AI
options, which `api/scans.py:105-116` does not store today). Those are not specified here.

The v1 → v2 migration test fixture (`tests/fixtures/db/schema_v1.sql`) gains a v2 sibling,
`schema_v2.sql`, dumped from `main`. `test_migrations.py` covers 1 → 3 and 2 → 3 and asserts
"migrated == fresh".

## 14. Testing strategy

**Fake Semgrep** (`backend/tests/fakes/fake_semgrep.py`, run as `[python, "-I", fake, …]`). The
argv prefix is a monkeypatchable module constant, `semgrep_runner.SEMGREP_ENTRY`, which defaults
to the sanctioned `-c` entrypoint. The fake parses the real argv (it must see
`--json --output <file>`, `--project-root`, `-j`), reads its scenario from a JSON file named by
`--fake-scenario <path>`, and writes the canned output. Scenarios, as files under
`tests/fixtures/semgrep/scenarios/`:

`ok_small` (results with absolute paths and a config-path-prefixed `check_id`), `ok_requires_login`
(`extra.lines == "requires login"`), `partial_parsing` (warn errors), `fatal_config` (exit 7,
error entry, no results), `crash_no_json` (exit 2, stderr only), `sleep` (sleeps past timeout),
`hog` (allocates past the memory cap), `invalid_json`, `huge` (> 64 MiB file),
`fails_unless_j1` (exit 2 unless `-j 1`; used for the Windows retry with
`_retry_platforms` patched to include the test platform), `many` (2,000 results across
50 files, for caps and event limits), `non_security_and_markers`, and `targeted_mix`.

**Real Semgrep** tests are marked `@pytest.mark.semgrep` and skipped when `import semgrep` fails.
They use **our** MIT rules in `tests/fixtures/semgrep/rules/` (an eval rule, a SQL f-string rule,
a JS `innerHTML` rule; each carries `metadata.category: security` + CWE), never vendored packs:

- `tests/` and `vendor/` paths in the upload **are** scanned (BACKLOG item 5 regression;
  reproduces §5.9 items 1–2);
- an inline `# nosemgrep` line is still reported (`--disable-nosem`);
- an inventory-skipped file listed in our ignore file is not in `paths.scanned`;
- stored `rule_id` has no config-path prefix;
- the egress tests (§10.4).

CI already installs the extra on both OSes (`ci.yml:44`), so these run on `windows-latest`. That
is how product spec §21.4 (`-j > 1` on Windows) gets answered in CI.

**Unit tests (pure)**:

- `semgrep_map`: each mapping step, mapping order (override > vibescan > prefix > CWE > keyword),
  list-or-string CWE, lowercase `cwe-502`, CWE-704 not mapped, positive-marker and
  non-security drops, plus the synthetic mapping pack in `--check --mapping`.
- `strip_config_prefix`: POSIX and Windows-style prefixes (`C:.Users.x...`, `Users.x...`,
  `rules.`), unknown id.
- `fingerprint`: moving code ±50 lines keeps the fingerprint; editing the matched line changes
  it; two identical lines get distinct suffixes; adding a third duplicate keeps tier-2 matches
  for the lone-match case; a v1 row recomputed from `context_json` equals the fresh v2; no `:`
  apart from the `2:` prefix; length ≤ 46.
- `merge_drafts`: cross-tool overlap merges; same tool requires the same `line_start`;
  different category never merges; primary order is deterministic whatever the input order;
  corroboration raises confidence; meta never merges.
- `compute_coverage`: the 5-step table in §6.7 as a parametrised matrix (ARM64 Python project →
  `ran`; JS-only + no Semgrep → `semgrep_unavailable`; rules missing; Targeted exclusions;
  Semgrep `partial` + Bandit `ran` → `partial`).
- `ScanEvents`: monotonic under out-of-order calls, throttle, clamp ≤ 99 until `done`, finding
  caps and the "…and N more" line, severity filter.
- `carry_forward`: v2↔v2, v1 old ↔ v2 new, tier-2 base match, alias match through
  `evidence.merged`, unmatched old rows resolved only when the category `ran`.
- `winjob` (Windows only): job create/assign/terminate; kill-on-close when the handle closes
  in a helper process that is then `TerminateProcess`-ed; fallback when `create_job` returns
  None.
- `test_procs` hardening (§5.6.3).

**Integration** (`tests/integration/`):

- `run_scan` with fake Semgrep: per-phase persistence order (meta → bandit → semgrep);
  merged rows; finding events with ids that exist; progress sequence strictly non-decreasing
  and ending at 100; the band boundaries (≤ 89 before hooks); cancel mid-Semgrep → `cancelled`
  with zero findings; Semgrep crash → scan `done` with Semgrep skipped `no_output` and Bandit
  results intact.
- Hooks: no plugins → 89 → 100; a registered async hook sees `ctx.progress` mapped to 90..99,
  can `persist` + `rescore`, and a raising hook → `done` with a warn event; cancel during the
  hook → `done` + warn; `run_hooks_only` on a done scan; plugin loader rules (missing module vs
  broken module).
- API: `GET /api/scans/{id}` event window (50 log + 20 finding); `ScanEventOut` typed fields;
  `/diagnostics` includes `semgrep`; health `rules_available`; categories detectors honour rules.
- `smoke_test.check_semgrep` matrix, and `--check-egress` with a sink that records a fake
  connection (the negative path).

**Frontend**: widget tests for the semgrep step (ran / skipped with each new code), the step log
excluding finding events, the toast stack with 12 events, the per-language footer (present,
absent, escaped names) and the Settings card copy variants. `flutter analyze` clean.

## 15. Acceptance

1. `cd backend && uv run pytest -q` and `uv run ruff check . ../scripts` are green locally; CI is
   green on ubuntu-24.04 and windows-latest, including the real-Semgrep tests.
2. On the dev Mac after `./setup.sh`: upload `flask-vibe.zip` → Full scan → findings from both
   tools. `summary.by_tool.semgrep ≥ 5`, at least one row with `evidence.tools ==
   ["bandit","semgrep"]`, and no stored `rule_id` containing `Users.` or `rules.vendor`.
3. Progress observed by polling never decreases. It passes through at least 4 distinct values
   while the scan is in `semgrep`, and the run ends at 100.
4. The waiting screen shows glass notifications for Bandit and Semgrep findings while the scan
   runs. The step log shows `Semgrep` as its own step and contains no finding lines.
5. Rescan the same project after inserting 10 blank lines at the top of `app.py` → every
   finding marked "Not an issue" in the first scan is still "Not an issue", and nothing is
   newly `resolved`.
6. Rescan a project whose previous scan was made by M1 (v1 fingerprints) → triage carries over
   (tier 1 via the recomputed v2).
7. `clean-control.zip` → zero CRITICAL/HIGH with Semgrep on.
8. Semgrep disabled (`capabilities.json` `semgrep.available=false`) → scan `done`; Python
   categories `ran`; the footer names the non-Python languages as not scanned with the
   "Semgrep isn't available on this PC" copy; grade present for `flask-vibe`.
9. Vendor packs moved away → scan `done`; Semgrep skipped `rules_missing`; Settings card says
   the rules are missing; `smoke_test.py` prints `SMOKE WARN` and exits 0.
10. `uv run python scripts/smoke_test.py --check-egress` → `EGRESS OK (0 connections)`; Linux CI
    `unshare -rn` variant passes (or is skipped with a reason in the log).
11. Windows: killing the backend with `taskkill /F /PID <uvicorn>` mid-Semgrep leaves no
    `semgrep-core.exe` or scanner `python.exe` alive within 5 s (Job Object). The flaky
    `test_unexpected_exception_kills_the_child_and_propagates` passes 50/50 runs in a loop on
    windows-latest (`pytest --count 50` via `pytest-repeat` in a one-off CI run, or a shell
    loop).
12. `fetch_rules.py --check --mapping` on this machine's packs exits 0 (zero uncategorised
    supported-language security rules, with the committed overrides).

## 16. Left to the builder

- Calibrating the progress cost constants (§8.2) on `flask-vibe`, `clean-control` and a
  synthetic 2,000-file tree on macOS and windows-latest, and recording the numbers in the plan.
- The content of `backend/rules/semgrep_overrides.yaml`, from `--emit-overrides`: ids only,
  with a one-line comment per entry. Overrides for C, Solidity or OCaml rules are optional;
  they are outside the gate.
- The thresholds `files_timed_out > max(3, 2 %)` (§5.6.1), `FINDING_EVENTS_PER_BATCH=12` and
  `PER_SCAN=40` (§8.3) may be tuned ±50 % with a note in the plan.
- Title humanisation edge cases and the acronym list (§6.3).
- Whether `normalize.py` becomes a package (§6). There is no behavioural difference.
- The exact event copy in §8.5 and the footer copy in §11.4, within the plain-language rules of
  the design pass.
- Old rows without context fall back to the snippet (§7.4). The builder may add a one-off
  debug log count of how often this happens on the dev DB; there is no product change.
- Suggested task order (one PR per group, the backend lane first):
  1. procs hardening: `winjob.py`, flaky test, `on_tick`;
  2. `ScanEvents` + progress plan + event serializer/window (needs schema v3);
  3. fingerprint v2 + dedupe/merge + `store.persist_drafts` + carry-forward tiers, with Bandit
     only, so M1 behaviour stays green;
  4. Semgrep rules/argv/ignore/parse/normalise/map + coverage;
  5. hooks registry + plugin loader + `run_hooks_only`;
  6. fetch_rules `--mapping`, overrides, smoke gate, egress;
  7. frontend touches + bundle rebuild.

## 17. Backlog (not in M2)

- Trickle finding events during the next phase, at ≤ 1 per poll interval, so they don't arrive
  in one batch per scanner.
- The inline `nosemgrep`/`nosec` comment counter meta finding (product spec §8.5), which
  `--disable-nosem`/`--ignore-nosec` make informational.
- Frontend rule-family and explainer tables for Semgrep rule prefixes (design pass §9.7; out of
  M2's frontend scope by owner ruling).
- A Job Object memory limit as a hard backstop under the watchdog.
- A Targeted pre-filter: build a per-selection rule subset (cached by manifest sha) to cut
  Semgrep time on Targeted scans.
- A compiled rule-set cache (parsed once, language-filtered) if rule parse time dominates small
  scans on Windows.
- SARIF/Markdown exports using `evidence.merged` (M7).
- Fingerprint survival across file renames/moves (a path-insensitive tier keyed by
  `rule + matched text` with a unique-match rule).
- Writing v2 fingerprints back into v1 rows if a future feature needs them in SQL. Today only
  carry-forward reads them.
