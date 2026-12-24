# M7 polish and release Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Ship VibeScan 1.0.0: SARIF/Markdown/JSON exports, bulk triage, the Diagnostics page, real upload progress, the four deferred kind slots plus age-based purge of network/email scans, a 14 MB web bundle, the responsive/accessibility bar, README/SECURITY/THIRD_PARTY_NOTICES, `/about`, one version everywhere, and the tag after the user's clean Windows run.

**Architecture:** Backend additions are additive modules beside the existing routers: `app/findings/export.py` (pure renderers over one `ExportBundle`) served by `app/api/reports.py`; a bulk route in `app/api/findings.py`; a fourth retention pass in `jobs/cleanup.py`; `app/notices.py` shared by `scripts/third_party_notices.py` and `GET /api/about`; `app/version.py` as the single version source. Frontend additions are new feature folders (`results/export_menu.dart`, `results/selection.dart`+`bulk_bar.dart`, `diagnostics/`, `about/`, `scan_new/upload_progress.dart`) plus three optional `ScanKindUi` slots and two inherited scopes provided by `NonCodeResultsShell`; the upload goes through an `UploadTransport` seam (XHR on web). Bundle pruning is one stdlib script called by both build scripts and CI. No schema change (`SCHEMA_VERSION` 4).

**Tech Stack:** Python 3.13, FastAPI, SQLAlchemy 2.1 (SQLite), pydantic 2, pytest (`asyncio_mode = "auto"`), ruff (line length 100, tests exempt from E501); Flutter 3.47.7 / Dart 3.13.5 in CI only, Riverpod 3, go_router, `package:web`, `http/testing.dart`. No new packages on either side; `lottie` is removed.

**Spec:** `docs/superpowers/specs/2026-11-06-vibescan-m7-polish-release-design.md`. **Binding:** `docs/superpowers/plans/2026-11-06-00-m7-contract.md` (R109–R127; R1–R108 still bind) — it wins over the spec. History: `plans/REVIEW-NOTES.md`, `docs/superpowers/BACKLOG.md`.

## Global Constraints

- **Lane.** One lane on `plan/m7` (from `main` `94e21c2`); task branches `feat/m7-<ID>` (e.g. `feat/m7-F03`); the controller merges each task into `plan/m7` with `[skip ci]` in the merge commit (see CI plan); one PR to `main`. Before any push: `git remote get-url origin` prints `https://github.com/muhammadumer-waheed/vibescan.git`.
- **CI budget ≈ 150 billable minutes (R122).** Frontend-only run ≈ 5, `scope: backend` dispatch ≈ 20, full run ≈ 28 (Windows 2×). Frontend tasks: tests and code in ONE push; the per-task ceiling is in §18.1 (≤ 2 or ≤ 3) and the lane total is ≤ 10 runs, so every task plans one run and the two spare runs are a shared pool — a task needing a third run asks the controller first. Backend tasks gate locally and never dispatch the matrix; one `scope: backend` dispatch after M7-B05; full runs only on the PR and on `main`. **`[skip ci]` rule:** every commit on a backend (`feat/m7-B0x`) or docs (`feat/m7-D0x`) task branch carries `[skip ci]` — they gate locally, and an unmarked push there still starts the frontend job for checkout (`fetch-depth: 0`) + detect, ≈ 1 billable minute each; only F-task pushes, M7-B05's one push (it edits `ci.yml` and adds `frontend/tool/dart_licenses.dart`, so the frontend job runs format, analyze and test — the only `flutter analyze` evidence for the Dart tool; budgeted and watched like an F task) and the two deliberate `plan/m7` runs (M7-B00's push and the F07 merge commit, decision 12) are unmarked.
- **No Flutter locally.** Never run or install `flutter`/`dart` on the dev Mac. Frontend "run" steps are the CI push loop of `/Users/muhammad.waheed/Desktop/ali-sdd/ci-howto-base.md`: push `feat/m7-<ID>`, `gh run list --branch feat/m7-<ID> --workflow ci.yml --limit 1 --json databaseId,headSha,status,conclusion`, `gh run watch <id> --exit-status --interval 20`, on failure `gh run view <id> --log-failed | tail -200`. GREEN-only evidence is accepted when the implementer states, per new test, why it fails on the old code.
- **Backend gates** ("the gates", every backend task and every docs task that touches a test): `cd backend && uv run ruff format . && uv run pytest -q && uv run ruff check . && uv run ruff check ../scripts && uv run ruff format --check .` — all clean.
- **No Lottie (R116):** `lottie` leaves `pubspec.yaml`; no animation asset or licence file is ever added.
- **Version 1.0.0 in one place (R121):** `backend/app/version.py::VERSION`; pyproject, pubspec (`version:` before `+`) and the README badge equal it; `HealthOut.version`, `DiagnosticsOut.scan_version`, `GET /api/about` return it.
- **Downloads are text or JSON only (R109):** `application/json`, `text/markdown`, `application/sarif+json` (each `; charset=utf-8`), `Content-Disposition: attachment` with a server-chosen ASCII name, `Cache-Control: no-store`; never `text/html` or `image/svg+xml`; no endpoint returns uploaded bytes.
- **Bulk limits (R112):** 500 ids or 5,000 rule rows per request, `extra="forbid"`, rows scoped to the scan in the path, `X-VibeScan: 1` required.
- **Bundle ≤ 20 MB (R119):** `canvasKitVariant: "full"`, `PRUNE_GLOBS` removed by `scripts/prune_web_bundle.py` in CI and both build scripts; the bundle gate fails above 20 MB.
- **Cleaning everywhere (R111):** every scanner/model/banner/DNS string passes `export.clean_text` before a renderer and `escapeControlChars` before it is drawn; Markdown inline text through `md_inline`, code through `md_fence`.
- **Never read workspace or archive bytes** in any export or diagnostics path; a swept scan exports identically.
- **No network in tests:** the autouse `no_real_network` fixture stays on; Ollama is `respx`-mocked; the frontend uses `MockClient`/fakes, fixed window sizes, `clockProvider`, no golden images, no timers left running.
- **Windows-safe:** every new script is stdlib, `python -I`-safe, ASCII output, CRLF-tolerant; paths through `pathlib`; no `shell: pwsh` in CI.
- **Frozen files (contract):** `db/migrations.py`, `db/models.py`, `db/session.py`, `jobs/kinds.py`, `jobs/hooks.py` signatures, `netpolicy.py`, `attest.py`, `jobs/pipeline.py`, `jobs/events.py`, `findings/carry_forward.py`, `scripts/check_build_stamp.py`. Never commit `backend/static/web/**` or `.build-stamp` from a task branch (R37).
- **Commits:** conventional prefixes, one per Commit step, small and frequent (`[skip ci]` on backend and docs task branches per the rule above), each ending with the trailers `Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>` and `Claude-Session: https://claude.ai/code/session_01SxQoveZZNiH6eHWoYhzzgk`.

## Review Focus

1. **Hostile strings in an export** — a finding with `title = "#"`, a snippet containing ```` ``` ````, a remediation containing `<script>`, a file name with U+202E and a title with a bare URL → the Markdown parses as text (fence longer than the inner run, `&lt;script&gt;`, URL in a code span), the SARIF `artifactLocation.uri` has no control characters and `properties.path_dropped` is absent (M7-B02 `test_markdown_hostile_strings`, `test_sarif_code_location_is_percent_encoded`).
2. **Bulk ids that are not this scan's** — 3 ids of scan B plus 2 of scan A sent to `/api/scans/A/findings/bulk` → `not_found == [B ids]`, `updated == 2`, both rows share one `status_changed_at`; duplicate ids → 422 (M7-B03 `test_ids_outside_the_scan_are_not_found_and_timestamps_match`, `test_duplicate_ids_are_422`).
3. **The non-code sweep never touches a live or code row** — a running email scan older than the cutoff, a code scan 400 days old, and a done network scan with `finished_at` null all survive; a cancelled network scan 91 days old goes (M7-B04 `test_noncode_sweep_skips_active_code_and_unfinished_rows`).
4. **Upload cancelled or refused after the bar reached 100 %** — a scripted transport that reports `(48, 48)` and then returns a 413 envelope shows the "zip ≤ 200 MB" hint with the file still selected; a cancel at 60 % returns to idle with "Upload cancelled" and creates no scan (M7-F05 `upload_progress_test.dart`: 'a 413 after full progress keeps the file and shows the hint', 'cancel midway returns to idle with the file kept and no scan created').
5. **The prune script on the wrong tree** — a `build/web` whose `flutter_bootstrap.js` lacks `canvasKitVariant: "full"` is refused (exit 2, nothing removed); a `canvaskit/chromium` symlink pointing outside the tree is unlinked, never descended (M7-B05 `test_prune_refuses_without_the_variant_line`, `test_prune_never_follows_a_symlink_out`).

## Plan decisions

1. **Route modules.** `app.api.reports` and `app.api.about` are both appended to `main.OPTIONAL_ROUTER_MODULES` (R78 pattern). The bulk route lives in `app/api/findings.py` as a second router `bulk_router = APIRouter(prefix="/api/scans", tags=["findings"])`, included by `register_routers` right after `findings.router`.
2. **Export bundle.** `reports.build_bundle` does the DB work and raises the 404/409; `findings/export.py` is pure (no SQLAlchemy import). Scanner versions for SARIF `tool.driver.version` come from `CapabilitiesDep` (`bandit_version`, `semgrep_version`), else `VERSION`.
3. **Export slug.** Backend: `unicodedata.normalize("NFKD")` then ASCII filter. Frontend `exportSlug` (Dart has no normaliser): a fixed fold table for U+00C0–U+017F letters, every other non-ASCII dropped; the three spec fixtures agree on both sides, and for names outside that range only the snackbar text can differ (the server's name wins). Known spec drift: §5.7 lists `"Shop (2).zip" → shop`, but §5.1's rule (every non-alphanumeric run → one `-`) gives `shop-2-zip`, which both test suites assert; the plan is right — nobody "fixes" the Dart or Python test back to `shop`.
4. **Markdown goldens** are hand-written from spec §5.4 for small in-test bundles (`tests/unit/export_fixtures.py`); when renderer and golden disagree, the one that departs from §5.4 is wrong.
5. **Size assertions** for the seeded 5,001-finding scan (minimal rows): `report.json` body < 2 MiB, `report.sarif` < 4 MiB.
6. **Smoke `--exports`** is not a flag: `check_exports(base, scan_id)` runs inside `run_smoke` after the summary check, before `SMOKE OK` (local GETs/POST to the backend under test, no scanner egress, so R107 is untouched) and prints `[smoke] exports OK`.
7. **Bulk undo** replays per previous status using `changed` (spec §19 call 4); the bar never sends `note`.
8. **Non-code sweep imports** `purge_scans`/`finish_purge` lazily inside `_sweep_noncode` (`app.api.scans` imports `cleanup` at module level; a top-level import would be circular). Default `NONCODE_RETENTION_DEFAULT_DAYS = 90`, bounds 7..365, read like `retention_hours` (an odd stored value falls back to the default).
9. **`egress_count`** is a new keyword argument of `scan_to_out(..., egress_count: int | None = None)`; only `_detail` passes it (one `COUNT(*)` on `scan_events` where `type = 'egress'`) and only for `kind != 'code'`.
10. **Notices before CI has Dart data.** M7-B05 commits a header-only `docs/THIRD_PARTY_DART.txt` and the generated `THIRD_PARTY_NOTICES.md` (Dart packages read "see CI artifact"), so the backend `--check` passes on `plan/m7`; M7-D03 replaces both from the `dart-licenses` artifact of the one `plan/m7` build run. Packages the lock reaches only through environment markers (`pywin32` and `colorama` off Windows — the walk in `runtime_packages` records `marker_only` per package) take their licence from `PLATFORM_ONLY` in `app/notices.py`, on every OS, so `THIRD_PARTY_NOTICES.md` is identical whether written on the dev Mac, ubuntu or Windows; a marker-only package missing from both the env and the table is a `NoticesError` that names the fix. Recorded deviation from spec §13.3 item 1: the check runs lock → environment only (every locked runtime package must be installed at the locked version); a package installed in the env but absent from the lock is not flagged (`uv sync` keeps the env exact, and the notices list is derived from the lock, so such a package could never reach the file).
11. **`--dart-define` plumbing** (the `flutter build web` lines in `ci.yml`, `build_frontend.sh`, `build_frontend.ps1`) is M7-F01's; M7-B05 adds the prune/size/notices/Windows steps as separate lines; the second to merge rebases.
12. **`plan/m7` merges carry `[skip ci]`** so the frontend job does not run on every merge — except the **M7-F07 merge commit itself**, which omits `[skip ci]` and is the one `plan/m7` build run (≈ 6 min): its diff touches `frontend/`, so the detect step (compares `github.event.before` with the pushed SHA) marks `present=true` and the build runs; an empty or docs-only trigger commit would build nothing (and `paths-ignore` drops a docs-only push entirely), so never use one. That run builds, prunes, uploads `web-build` and `dart-licenses`, which M7-R01 and M7-D03 consume; both artifacts expire after 7 days (`retention-days: 7`, `ci.yml` L181), so R01 and D03 download within the week of that run (else re-run it from the reserve). The R01 rebuild commit carries `[skip ci]` (spec §19 call 11). M7-F01's `pubspec.lock` commit also carries `[skip ci]`.
13. **Diagnostics models** are new classes (`DiagScanner` with an `extra` map) rather than edits to `core/models.dart`'s `ScannerRun`; `ApiClient.diagnostics` and `ApiClient.about` live in `core/api_client.dart` (contract listing), their providers in the feature folder.
14. **State labels.** `core/status.dart` must not import features, so `StatusLabel` gains `String? label` (overrides the first line) and feature callers pass `kindStateLabel(scan)`.
15. **Rule families.** `familyFor(String ruleId, {String? category})` keeps its name (R123 and spec §9 say `familyOf`; the existing name stays, no rename) and gains the category fallback (Bandit exact → longest Semgrep prefix → `kCategoryDefaultFamily[category]` → null).
16. **`FindingRow` grows four optional members** (`selecting`, `selected`, `onSelectedChanged`, `onRuleWide`) instead of a wrapper widget, so the row inside an email record card behaves like the flat list.
17. **Rule-wide count** uses `ApiClient.findings(..., rule: f.ruleId, limit: 1)`; `findings` gains the optional `rule` query (the backend already accepts it).
18. **Version test and README badge.** M7-B01 adds the badge line to the README (one line under the title, pinned by `test_version.py`); M7-D01 keeps it; M7-D03 extends `test_version.py` with the first line of `docs/releases/v1.0.0.md`.
19. **`uv lock`** for the pyproject version bump is run locally by M7-B01 (`uv lock --offline` first, plain `uv lock` only if it fails); only the `vibescan-backend` entry may change.
20. **Responsive tests** live in `test/responsive/` with one shared `pumpAt` helper; page fixtures are the existing fakes (60-finding code scan, 3-target network scan, 2-domain email scan built in `test/responsive/fixtures.dart`).
21. **Rule-wide button visibility.** The count is known only after a fetch, so `triage-rule-false-positive` shows on every row whose status is not `false_positive`; `_ruleWide` answers `total <= 1` with the snackbar `Only this finding has that rule` instead of the dialog (spec §6.4 hides the button for one finding; fetching on tap avoids one request per expanded row).

---

### Task M7-B00: CI globs, merge-base and the task-branch rule for M7

**Files:**
- Modify: `.github/workflows/ci.yml` (L16 `branches:` list; L104 `git merge-base origin/plan/m3-m5-m6` — the detect step's fallback; L165 the *Build web* `if`; the header comment L4–14)
- Test: `backend/tests/unit/test_ci_workflow.py` (`BRANCHES` L191, `TASK_BRANCH_GUARD` L252, `test_pushes_without_frontend_changes_skip_the_flutter_steps` L287; `test_docs_only_changes_skip_the_workflow` L296 must keep passing)

**Interfaces:**
- Consumes: nothing new.
- Produces (`ci.yml`): `on.push.branches: [main, feat/frontend, feat/m0-m1-foundation, feat/design-pass-**, feat/m3-**, feat/m5-**, feat/m6-**, plan/m3-m5-m6**, feat/m7-**, plan/m7**]`; detect step fallback `git merge-base origin/plan/m7 "$GITHUB_SHA"`; *Build web* `if: steps.flutter.outputs.present == 'true' && !(github.event_name == 'push' && (contains(github.ref_name, '-lane-') || startsWith(github.ref_name, 'feat/m7-')))`. The docs-only filter beside these edits stays intact: the new globs go on the `branches:` line only, both `paths-ignore:` blocks (push and pull_request) stay, and nothing after `paths-ignore:` in the push block may mention `frontend`, `backend`, `scripts` or `.github` (`test_docs_only_changes_skip_the_workflow` asserts exactly that).

Controller-run, lands on `plan/m7` directly (like DB-00).

- [ ] **Step 1: Write the failing tests** — in `test_ci_workflow.py` set `BRANCHES` to the new list, set `TASK_BRANCH_GUARD = "!(github.event_name == 'push' && (contains(github.ref_name, '-lane-') || startsWith(github.ref_name, 'feat/m7-')))"`, change the merge-base assertion to `'git merge-base origin/plan/m7 "$GITHUB_SHA"'`, and add:

```python
def test_m7_task_branches_skip_the_web_build_and_plan_m7_keeps_it():
    job = _frontend_job(text())
    build = _step(job, "Build web")
    assert "startsWith(github.ref_name, 'feat/m7-')" in build
    assert "plan/m7" not in build  # plan/m7 pushes build web
    assert "origin/plan/m3-m5-m6" not in text()
```

- [ ] **Step 2: Run to verify they fail** — `cd backend && uv run pytest tests/unit/test_ci_workflow.py -q` → FAIL on `BRANCHES`, the merge-base string and the new test.
- [ ] **Step 3: Edit `ci.yml`** per Produces; update the header comment's sentence about task branches ("a `-lane-` infix or a `feat/m7-` prefix").
- [ ] **Step 4: Run to pass, then the gates.**
- [ ] **Step 5: Commit on `plan/m7`** — `ci: M7 push globs, origin/plan/m7 merge-base and the feat/m7- task-branch rule`; push (this run is the budgeted 5 minutes: the workflow changed, so the frontend job runs once).

---

### Task M7-B01: One version (`app/version.py`, pyproject, lock, `HealthOut.version`, `DiagnosticsOut.scan_version`, `scripts/version.py`)

**Files:**
- Create: `backend/app/version.py`, `scripts/version.py`, `backend/tests/unit/test_version.py`
- Modify: `backend/pyproject.toml` L7 (`version = "1.0.0"`), `backend/uv.lock` (one `uv lock`, decision 19), `backend/app/api/schemas.py` (`HealthOut` L159–166, `DiagnosticsOut` L521–526), `backend/app/api/system.py` (`health()` L48–91 passes `version=VERSION`), `backend/app/api/scans.py` (`_diagnostics` return dict L672–687 adds `"scan_version": VERSION`), `README.md` (badge line under the title, decision 18), `backend/tests/unit/test_schemas.py` (`HEALTH` L12 gains `"version": "1.0.0"`), `backend/tests/integration/test_system_health.py` (`test_health_shape_when_ollama_down` L53 key list), `backend/tests/integration/test_scans_api.py` (`test_diagnostics_shape` L381)
- Test: `backend/tests/unit/test_version.py`

**Interfaces:**
- Produces (`app/version.py`): `VERSION = "1.0.0"` (one constant; docstring says pyproject, pubspec and the README badge must match, `tests/unit/test_version.py`).
- Produces (`scripts/version.py`): stdlib; `read_version(repo: Path) -> str` parses `backend/app/version.py` with `re.search(r'^VERSION = "([^"]+)"', text, re.M)` (never imports `app`); `main(argv) -> int` prints it and returns 0, or prints `ERROR: VERSION not found in backend/app/version.py` and returns 2. Used by the build scripts and CI as `--dart-define=VIBESCAN_VERSION=$(python3 -I scripts/version.py)` (plumbed in M7-F01).
- Produces (schemas): `HealthOut.version: str`; `DiagnosticsOut.scan_version: str`.
- README badge line (exact): `![version 1.0.0](https://img.shields.io/badge/version-1.0.0-blue) ![CI](https://github.com/muhammadumer-waheed/vibescan/actions/workflows/ci.yml/badge.svg) ![MIT](https://img.shields.io/badge/licence-MIT-green)`

- [ ] **Step 1: Write the failing tests** (`tests/unit/test_version.py`)

```python
REPO = Path(__file__).resolve().parents[3]

def test_the_four_version_sources_agree():
    from app.version import VERSION
    assert re.fullmatch(r"\d+\.\d+\.\d+", VERSION)
    assert VERSION == "1.0.0"
    pyproject = tomllib.loads((REPO / "backend" / "pyproject.toml").read_text(encoding="utf-8"))
    assert pyproject["project"]["version"] == VERSION
    pubspec = (REPO / "frontend" / "pubspec.yaml").read_text(encoding="utf-8")
    assert re.search(r"^version: ([^+\s]+)", pubspec, re.M).group(1) == VERSION
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    assert re.search(r"badge/version-(\d+\.\d+\.\d+)-", readme).group(1) == VERSION

def test_the_lock_names_the_same_backend_version():
    lock = tomllib.loads((REPO / "backend" / "uv.lock").read_text(encoding="utf-8"))
    ours = [p for p in lock["package"] if p["name"] == "vibescan-backend"]
    assert ours and ours[0]["version"] == "1.0.0"

def test_scripts_version_prints_it(tmp_path, capsys):
    mod = load("scripts/version.py")      # importlib.util pattern of test_check_build_stamp.py
    assert mod.main(["--repo", str(REPO)]) == 0 and capsys.readouterr().out.strip() == "1.0.0"
    (tmp_path / "backend" / "app").mkdir(parents=True)
    (tmp_path / "backend" / "app" / "version.py").write_text("x = 1\n")
    assert mod.main(["--repo", str(tmp_path)]) == 2
```

Also: in `test_system_health.py` add `"version"` to the expected top-level key set and `assert body["version"] == "1.0.0"`; in `test_scans_api.py::test_diagnostics_shape` add `assert d["scan_version"] == "1.0.0"`; in `test_schemas.py` add `"version": "1.0.0"` to `HEALTH` (the round-trip test then fails until the field exists).

- [ ] **Step 2: Run to verify they fail** — `uv run pytest tests/unit/test_version.py tests/unit/test_schemas.py tests/integration/test_system_health.py tests/integration/test_scans_api.py -q` → FAIL (`ModuleNotFoundError: app.version`, missing keys).
- [ ] **Step 3: Implement** — create `app/version.py` and `scripts/version.py` per Interfaces (the script takes `--repo`, default two parents up from the script); add the two schema fields; `system.health()` passes `version=VERSION`; `_diagnostics` adds `"scan_version": VERSION`; `pyproject.toml` `version = "1.0.0"`; `cd backend && uv lock --offline || uv lock` and check `git diff --stat uv.lock` touches only the `vibescan-backend` block; `frontend/pubspec.yaml` `version: 1.0.0+1`; README badge line.
- [ ] **Step 4: Run to pass, then the gates.** Also `git diff --stat` must show no file under `backend/static/web`.
- [ ] **Step 5: Commit** — `feat(version): VERSION = 1.0.0 in app/version.py, surfaced in health and diagnostics; pyproject, lock, pubspec and README agree [skip ci]`

---

### Task M7-B02: Exports — `findings/export.py`, `api/reports.py`, goldens, smoke `check_exports`

**Files:**
- Create: `backend/app/findings/export.py`, `backend/app/api/reports.py`, `backend/tests/unit/export_fixtures.py`, `backend/tests/fixtures/exports/{code,network,email,failed}.md`
- Modify: `backend/app/main.py` L37 (`OPTIONAL_ROUTER_MODULES` += `"app.api.reports"`, `"app.api.about"` is M7-B05's), `scripts/smoke_test.py` (`run_smoke` L402–449: call `check_exports(base, scan_id)` before `return scan["summary"]`; new `check_exports` beside it), `backend/tests/unit/test_smoke_test_script.py` (`test_run_smoke_happy_path_with_fake_requests` L83: a scripted `request_full` answers the two `report.*` GETs with headers, the scripted `request` answers `GET …/findings?limit=2` and `POST …/findings/bulk`; both fakes append to `calls`, so the assertion `[c[0] for c in calls] == ["POST", "POST", "GET", "GET"]` at L125 becomes `["POST", "POST", "GET", "GET", "GET", "GET", "GET", "POST"]`)
- Test: `backend/tests/unit/test_export.py`, `backend/tests/integration/test_reports_api.py`

**Interfaces:**
- Consumes: `serializers.scan_to_out`, `finding_to_out`, `finding_ai_for`, `scan_ai_for`; `scans._diagnostics` (its `scanner` map) and `scans.FINISHED`; `findings.statuses.CARRY_STATUSES`; `textcheck.FORBIDDEN_CONTROLS`; `app.version.VERSION`; `CapabilitiesDep`; `ApiError`.
- Produces (`findings/export.py`, pure, no SQLAlchemy import):
  - `EXPORT_MAX_FINDINGS = 5000`, `EXPORT_MAX_BYTES = 64 * 1024 * 1024`, `FORMATS = {"json": ("application/json; charset=utf-8", "json"), "md": ("text/markdown; charset=utf-8", "md"), "sarif": ("application/sarif+json; charset=utf-8", "sarif")}`, `TOOL_ORDER = ("bandit", "semgrep", "analyzer", "ai", "network", "email")`, `TOOL_NAMES = {"bandit": "Bandit", "semgrep": "Semgrep", "analyzer": "VibeScan analyzers", "ai": "VibeScan AI review", "network": "VibeScan network check", "email": "VibeScan email check"}`, `CAPS = {"title": 300, "message": 300, "file": 500, "rule_id": 200, "note": 4000, "snippet": 2000, "context_line": 500, "remediation": 8000, "ai_text": 4000, "evidence_json": 8000}`, `FENCE_LANGUAGES = frozenset("py js ts tsx jsx php go java rb dart yaml json toml ini env dockerfile sh ps1 html css sql".split())`, `ID_RE = re.compile(r"^[0-9a-f:.x]{1,80}$")`, `REPO_URL = "https://github.com/muhammadumer-waheed/vibescan"`, `SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"`.
  - `@dataclass(frozen=True) ExportBundle(scan: dict, project: dict | None, findings: list[dict], scanner: dict, version: str, generated_at: str, tool_versions: Mapping[str, str | None], total: int)` — `findings` already cleaned and in export order, at most `EXPORT_MAX_FINDINGS`; `truncated` property → `None` when `total <= len(findings)` else `{"shown": len(findings), "total": total}`; `with_findings(n: int) -> ExportBundle` keeps the first `n`.
  - `export_slug(name: str | None) -> str` (NFKD, keep ASCII letters and digits, other runs → one `-`, lower, strip `-`, ≤ 40 chars, `"scan"` when empty).
  - `clean_text(s: object, *, multiline: bool = False, cap: int | None = None) -> str` (non-str → `""`; NFC; `\r\n`/`\r` → `\n`; remove every `FORBIDDEN_CONTROLS` match except `\n` and `\t` when `multiline`; cut at `cap` and suffix `…`).
  - `clean_finding(f: dict) -> dict` (every string field through `clean_text` with its cap; `context` lines; `evidence` → `json.loads(clean_text(json.dumps(evidence, sort_keys=True, ensure_ascii=False), cap=8000))` falling back to `{"truncated": true}` when the cut JSON no longer parses; `ai.{reason,explanation,fix}` with `ai_text`; keeps `fingerprint` when present and it matches `ID_RE`, else `"unknown"`), `clean_scan(scan: dict) -> dict` (`display_name`, `error`, `summary.scanner_errors[]`, every string inside `summary.network`/`summary.email` recursively with cap 2000).
  - `export_order(findings: Iterable[dict]) -> list[dict]` (severity rank desc, then `file or ""`, `line_start or 0`, `id`).
  - `md_inline(s: str) -> str`, `md_fence(text: str) -> tuple[str, str]` (fence string of backticks one longer than the longest run inside, min 3; the text with a leading line that is only `` ` ``/`~` runs stripped), `fence_language(file: str | None) -> str`, `html_neutral(prose: str) -> str` (`<` → `&lt;`, a `>` at line start → `&gt;`), `level_for(severity: str) -> str`, `tool_of(f: dict) -> str` (`source_tool` mapped onto `TOOL_ORDER`, unknown → `"analyzer"`).
  - `render_json(bundle) -> bytes`, `render_markdown(bundle) -> str`, `render_sarif(bundle) -> dict` (shapes exactly §5.2–§5.5; `json.dumps(..., ensure_ascii=False, allow_nan=False)`), `render(bundle, fmt: str) -> tuple[bytes, ExportBundle]` — encodes, and while `len > EXPORT_MAX_BYTES` halves the finding list (`with_findings(len // 2)`); at 0 findings still too large → `raise ExportTooLarge`. Each renderer asserts in `__debug__` that no string it emits matches `FORBIDDEN_CONTROLS` other than `\n`/`\t`.
- Produces (`api/reports.py`): `router = APIRouter(prefix="/api/scans", tags=["reports"])`; `@router.get("/{scan_id}/report.{fmt}")` → `Response(content, media_type, headers={"Content-Disposition": f'attachment; filename="vibescan-{slug}-{scan_id[:8]}.{ext}"', "Cache-Control": "no-store"})`; `build_bundle(sf, scan_id: str, *, tool_versions, now: datetime) -> ExportBundle` (404 `not_found` via `scans._not_found`; `409 scan_not_finished` "The scan is still running" / "Export it once it has finished" when status not in `FINISHED`; `scan_to_out(scan, display_name, events=[], project_name, by_status=count_by_status(s, [scan_id])[scan_id])` (`by_status` is required keyword-only, serializers.py L79–88; the same call `_detail` makes at scans.py L359, so the exported `summary.by_status` matches the UI) then drop `"events"`; findings via one `select(Finding).where(scan_id)` in export order with `finding_ai_for` in chunks of 500; `scanner` from `scans._diagnostics(sf, scan_id)["scanner"]`); `422 unsupported_format` "That report format is not available" / "Use json, md or sarif" for any other `fmt`; `ExportTooLarge` → `500 export_too_large`. Rendering under `asyncio.to_thread`.
- Produces (`scripts/smoke_test.py`): `check_exports(base: str, scan_id: str) -> None` — `GET /api/scans/{id}/report.sarif` must be 200 with `content-disposition` starting `attachment; filename="vibescan-` and JSON `version == "2.1.0"`; `GET …/report.md` body starts with `# VibeScan report`; `GET …/findings?limit=2` → two ids → `POST …/findings/bulk {"status": "confirmed", "finding_ids": ids}` → `updated == 2`; raises `SmokeFailure("exports", reason)`; prints `[smoke] exports OK`. `request()` must expose headers: extend it to return `(status, payload, headers)` only inside a new `request_full`, leaving `request` as is.

- [ ] **Step 1: Write the fixture bundles** (`tests/unit/export_fixtures.py`): `code_bundle()` (display name `Shop (2).zip`, scan id `0123456789abcdef`, two findings: a Bandit `B608` high at `app/db.py:12-13` with snippet `cur.execute("SELECT " + q)` and status `false_positive` with note `seen`, and a Semgrep `python.flask.security.audit.debug-enabled` medium with `evidence.function = "create_app"`; AI block on the first; `finished_at` `2026-11-06T10:00:00Z`; `generated_at` fixed), `network_bundle()` (one target with two ports from M5's `summary.network.targets[]` shape, one finding with `evidence.subject = "nas.local:5432"`), `email_bundle()` (one domain, one record with a raw value, one finding `vibescan.email.spf.all_pass` critical), `failed_bundle()` (status `failed`, error text, no findings), `big_bundle(n)`.
- [ ] **Step 2: Write the goldens by hand** from §5.4/§5.5 for the four bundles into `tests/fixtures/exports/*.md` (decision 4).
- [ ] **Step 3: Write the failing unit tests** (`tests/unit/test_export.py`)

```python
@pytest.mark.parametrize("name,slug", [
    ("Shop (2).zip", "shop-2-zip"), ("Ünïcode – Test", "unicode-test"), ("", "scan"), (None, "scan"),
    ("‮evil", "evil"), ("🙂🙂", "scan"), ("a" * 200, "a" * 40), ("CON", "con"),
    ("my project.tar.gz", "my-project-tar-gz"), ("___", "scan"), ("Ñandú 3", "nandu-3"), ("x-", "x"),
])
def test_export_slug(name, slug): assert export_slug(name) == slug

def test_clean_text_removes_every_forbidden_class_and_caps():
    raw = "a\x00b‮c​d﻿e\r\nf\tg"
    assert clean_text(raw) == "abcdefg"
    assert clean_text(raw, multiline=True) == "abcde\nf\tg"
    assert clean_text("x" * 10, cap=4) == "xxxx…"

def test_markdown_golden_per_fixture(): ...   # code, network, email, failed == the four files
def test_markdown_hostile_strings():          # Review Focus 1
    b = code_bundle(title="#", snippet="```\nx\n```", remediation="<script>alert(1)</script>\n> quoted",
                    file="a‮b.py", note="see https://evil.example/x")
    md = render_markdown(b)
    assert "#### \\#" in md and "````" in md and "&lt;script&gt;" in md and "`https://evil.example/x`" in md
    assert "‮" not in md
def test_md_fence_and_inline_edges(): ...     # "|" in titles, backtick runs, a leading "~~~" line
def test_markdown_malformed_kind_block_is_a_sentence_not_an_error():   # §5.5: dict.get + type checks, never an exception
    for broken in (None, "nope", [], {"targets": "x"}, {"targets": [{"ports": 3}]}):
        md = render_markdown(network_bundle(network=broken))
        assert "Details for this check were not stored" in md and "Traceback" not in md
    assert "Details for this check were not stored" in render_markdown(email_bundle(email={}))

def test_sarif_structure_and_run_order():      # the 200-line structural check lives here
    doc = render_sarif(code_bundle())
    assert doc["$schema"] == SARIF_SCHEMA and doc["version"] == "2.1.0"
    assert [r["tool"]["driver"]["name"] for r in doc["runs"]] == ["Bandit", "Semgrep"]
    check_sarif_structure(doc)                   # required keys, level/kind enums, ruleIndex in range
    run = doc["runs"][0]                         # §5.3 run-level keys
    assert run["columnKind"] == "utf16CodeUnits"
    assert run["automationDetails"]["id"] == "vibescan/0123456789abcdef/bandit" and "Shop (2).zip" in run["automationDetails"]["description"]["text"]
    assert run["invocations"][0]["executionSuccessful"] is True and {"startTimeUtc", "endTimeUtc", "properties"} <= run["invocations"][0].keys()
    assert run["originalUriBaseIds"] == {"%SRCROOT%": {"description": {"text": "root of the uploaded archive"}}}
    assert run["taxonomies"][0]["name"] == "CWE" and {t["id"] for t in run["taxonomies"][0]["taxa"]} == {"CWE-89"}
    rule = run["tool"]["driver"]["rules"][0]
    assert rule["relationships"][0]["target"]["id"] == "CWE-89" and rule["relationships"][0]["target"]["toolComponent"]["name"] == "CWE"
    assert "originalUriBaseIds" not in render_sarif(network_bundle())["runs"][0]   # code runs only
def test_sarif_levels(): assert [level_for(s) for s in SEVERITIES] == ["error", "error", "warning", "note", "none"]
def test_sarif_code_location_is_percent_encoded(): ...  # uri "app/d%C3%A9b.py", uriBaseId %SRCROOT%, region 12-13, no path_dropped
def test_sarif_fileless_network_and_email_rows(): ...   # uri == quote(subject, safe=":/@._-"), no uriBaseId/region, logicalLocations kind resource
def test_sarif_suppressions_for_carried_statuses(): ... # false_positive/accepted_risk/dismissed → one suppression; fixed → none, properties.status == "fixed"
def test_sarif_partial_fingerprints_and_rule_dedupe(): ...
def test_sarif_empty_scan_has_one_empty_run(): ...      # failed_bundle → one run, results == []
def test_truncation_records_shown_and_total(monkeypatch):
    monkeypatch.setattr(export, "EXPORT_MAX_FINDINGS", 3)
    ...                                                   # JSON truncated == {"shown": 3, "total": 5}; MD has the "Only 3 of 5" bullet; SARIF run.properties.vibescan.truncated
def test_render_halves_until_it_fits(monkeypatch): ...  # EXPORT_MAX_BYTES small → shown < total; at 0 still too big → ExportTooLarge
def test_json_round_trips_with_fingerprints(): ...
```

- [ ] **Step 4: Write the failing API tests** (`tests/integration/test_reports_api.py`): headers for each `fmt` (content type, disposition `vibescan-shop-2-zip-<id8>.sarif`, `cache-control: no-store`, `x-content-type-options: nosniff`, `content-length`); 409 on a running scan with the exact message and hint; 422 on `report.xml`; 404; a network and an email seeded scan export in all three formats; `test_cross_site_navigation_to_a_report_is_refused` (`Sec-Fetch-Site: cross-site` → 403 `cross_site_blocked`; `none` → 200); `test_report_download_needs_no_x_vibescan_header` (§5.10: a client built like the `plain` fixture of `tests/unit/test_security.py` L40–41 — no `X-VibeScan` — GETs `report.json` → 200 with the attachment headers, while its `POST …/findings/bulk` stays 403); `test_json_export_has_no_prompt_or_response_text` (§5.9: seed an `AiCall` row — `prompt_text = "PROMPT-SENTINEL"`, `response_text = "REPLY-SENTINEL"` — for a finding with an AI block; neither sentinel nor the keys `prompt_text`/`response_text`/`ai_calls` appear in the JSON, Markdown or SARIF bytes); `test_a_5001_finding_scan_truncates_and_stays_small` (seed with `s.add_all` of minimal `Finding` rows; JSON `truncated == {"shown": 5000, "total": 5001}`; `len(body) < 2 * 1024 * 1024`; SARIF `< 4 * 1024 * 1024`); a swept scan (`workspace_path = None`) exports the same bytes as before the sweep.
- [ ] **Step 5: Write the failing smoke test** (`test_smoke_test_script.py`): `test_check_exports_happy_and_failing(smoke, monkeypatch)` with a scripted `request_full` (the two `report.*` GETs: status, headers, body) and `request` (`/findings?limit=2`, `/findings/bulk`); extend the happy-path fake the same way (both fakes record into `calls`) and update the L125 call-list assertion as the Files block says, so `run_smoke` still passes.
- [ ] **Step 6: Run to verify they fail** — `uv run pytest tests/unit/test_export.py tests/integration/test_reports_api.py tests/unit/test_smoke_test_script.py -q` → FAIL (`ModuleNotFoundError: app.findings.export`; 404 from the API fallback).
- [ ] **Step 7: Implement** `export.py`, `reports.py`, the `main.py` tuple entry and `check_exports` per Interfaces.
- [ ] **Step 8: Run to pass, then the gates.**
- [ ] **Step 9: Commit** — `feat(exports): SARIF 2.1.0, Markdown and JSON report downloads with cleaned text, caps and the smoke exports check [skip ci]`

---

### Task M7-B03: Bulk triage endpoint `POST /api/scans/{id}/findings/bulk`

**Files:**
- Modify: `backend/app/api/schemas.py` (append after `FindingPatchIn` L408–410: `BULK_IDS_MAX`, `BULK_RULE_MAX`, `BulkChangedOut`, `BulkTriageIn`, `BulkTriageOut`), `backend/app/api/findings.py` (append `bulk_router`, `_bulk`, `bulk_triage` after L61), `backend/app/main.py` (`register_routers`: `app.include_router(findings.bulk_router)` right after `app.include_router(findings.router)` L120), `backend/tests/unit/test_schemas.py` (append)
- Test: `backend/tests/integration/test_bulk_triage_api.py`, `backend/tests/unit/test_schemas.py` additions

**Interfaces:**
- Consumes: `Finding`, `utcnow`, `MAX_SQLITE_INT`, `scans._not_found`, `FindingStatus`; `tests/unit/test_carry_forward.py` helpers `_run`, `_pair`, `status_of` (imported by the carry test); `tests/seed.py::seed_scan`, `seed_finding`.
- Produces (`schemas.py`):
  - `BULK_IDS_MAX = 500`, `BULK_RULE_MAX = 5000`.
  - `class BulkTriageIn(BaseModel)`: `model_config = ConfigDict(extra="forbid")`; `status: FindingStatus`; `note: str | None = Field(default=None, max_length=4000)`; `finding_ids: list[int] | None = Field(default=None, min_length=1, max_length=BULK_IDS_MAX)`; `rule_id: str | None = Field(default=None, min_length=1, max_length=200)`; `field_validator("finding_ids")`: each `1 <= id <= MAX_SQLITE_INT` ("every finding id must be a positive integer") and unique ("finding_ids must not repeat"); `model_validator(mode="after")`: exactly one selector else `ValueError("Give finding_ids or rule_id (one of them)")`.
  - `class BulkChangedOut(BaseModel)`: `id: int`; `from_: str = Field(alias="from")` with `model_config = ConfigDict(validate_by_name=True, validate_by_alias=True, serialize_by_alias=True)` (copied from `AiSeverityChangeOut`, schemas.py L54–57, so `changed[].from` serialises as `"from"` under `response_model`).
  - `class BulkTriageOut(BaseModel)`: `updated: int`, `unchanged: int`, `not_found: list[int]`, `changed: list[BulkChangedOut]`.
- Produces (`findings.py`): `bulk_router = APIRouter(prefix="/api/scans", tags=["findings"])`; `_bulk(sf, scan_id: str, body: BulkTriageIn) -> dict` (one session/transaction: scan exists else 404; ids form → `select(Finding.id, Finding.status).where(Finding.scan_id == scan_id, Finding.id.in_(chunk))` per 500; rule form → `.where(Finding.scan_id == scan_id, Finding.rule_id == body.rule_id)`, more than `BULK_RULE_MAX` rows → `ApiError(409, "too_many_findings", "That rule has more than 5,000 findings in this scan", "Narrow it down with the filters and select them in pages")`; `now = utcnow()` once; `update(Finding).where(Finding.id.in_(chunk)).values(status=..., status_changed_at=now)` per chunk of the rows whose status differs; when `"note" in body.model_fields_set` one `update(...).values(note=body.note)` over every matched id; `not_found` = requested ids not matched, in request order; `changed` = `[{"id": id, "from": old}]` for updated rows in id order); `@bulk_router.post("/{scan_id}/findings/bulk", response_model=BulkTriageOut) async def bulk_triage(scan_id: str, body: BulkTriageIn, sf: SessionFactoryDep)` → `asyncio.to_thread(_bulk, ...)`.

- [ ] **Step 1: Write the failing schema tests** (append to `test_schemas.py`): `test_bulk_triage_in_requires_exactly_one_selector` (neither → `ValidationError` whose message contains `Give finding_ids or rule_id (one of them)`; both → same), `test_bulk_triage_in_bounds` (501 ids → error; `[0]` → error; `[1, 1]` → error; `rule_id=""` → error; `extra` key → error), `test_bulk_changed_out_serialises_from`.
- [ ] **Step 2: Write the failing API tests** (`tests/integration/test_bulk_triage_api.py`; fixtures: `client`, `session_factory`, `seed_scan`/`seed_finding`)

```python
def test_ids_outside_the_scan_are_not_found_and_timestamps_match(client, session_factory):   # Review Focus 2
    a = seed_scan(sf, None); b = seed_scan(sf, None)
    a_ids = [seed_finding(sf, a, fingerprint=f"a{i}") for i in range(2)]
    b_ids = [seed_finding(sf, b, fingerprint=f"b{i}") for i in range(3)]
    r = client.post(f"/api/scans/{a}/findings/bulk", json={"status": "fixed", "finding_ids": b_ids + a_ids})
    assert r.status_code == 200
    body = r.json()
    assert body["not_found"] == b_ids and body["updated"] == 2 and body["unchanged"] == 0
    assert body["changed"] == [{"id": i, "from": "open"} for i in a_ids]
    stamps = {row.status_changed_at for row in rows(sf, a_ids)}
    assert len(stamps) == 1 and stamps != {None}
    assert all(row.status == "open" and row.status_changed_at is None for row in rows(sf, b_ids))

def test_duplicate_ids_are_422(client, session_factory): ...
def test_unchanged_rows_are_counted_and_keep_their_stamp(client, session_factory): ...
def test_note_is_written_to_unchanged_rows_null_clears_omitted_keeps(client, session_factory): ...
def test_rule_form_touches_every_tool_including_ai_rows(client, session_factory): ...   # bandit + ai rows with the same rule_id
def test_rule_form_over_5000_rows_is_409(client, session_factory, monkeypatch):           # monkeypatch BULK_RULE_MAX = 3 in app.api.findings
def test_resolved_at_is_never_written(client, session_factory): ...
def test_missing_header_is_403_and_cross_site_is_403(client, session_factory): ...
def test_unknown_scan_is_404(client): ...
def test_bulk_false_positive_carries_onto_the_next_scan(client, session_factory): ...   # uses test_carry_forward._pair/_run/status_of
```

- [ ] **Step 3: Run to verify they fail** — `uv run pytest tests/unit/test_schemas.py tests/integration/test_bulk_triage_api.py -q` → FAIL (`AttributeError: BulkTriageIn`; 404 from the fallback).
- [ ] **Step 4: Implement** per Interfaces.
- [ ] **Step 5: Run to pass, then the gates.**
- [ ] **Step 6: Commit** — `feat(findings): bulk triage by ids or rule id, scoped to the scan, with previous statuses for undo [skip ci]`

---

### Task M7-B04: `ScanOut.egress_count` and the age-based purge of network/email scans

**Files:**
- Modify: `backend/app/api/schemas.py` (`ScanOut` L313–341: `egress_count: int | None = None`; `SettingsOut` L178–187: `noncode_retention_days: int = 90`; `SettingsPatch` L190–203: `noncode_retention_days: StrictInt | None = Field(default=None, ge=7, le=365)`; `_NON_NULLABLE_PATCH_FIELDS` L39–48 += `"noncode_retention_days"`), `backend/app/api/serializers.py` (`scan_to_out` L79–141: new kwarg, emitted as `"egress_count"`), `backend/app/api/scans.py` (`_detail` L351–368), `backend/app/db/settings_store.py` (`SETTINGS_DEFAULTS` L16–27 += `"noncode_retention_days": 90`), `backend/app/jobs/cleanup.py` (`SweepResult` L127–131, constants after L38, `_sweep_noncode` after `_sweep_orphan_uploads`, `sweep` L297–322), `backend/tests/unit/test_schemas.py` (`SETTINGS` L47 gains the key), `backend/tests/integration/test_system_settings.py` (`DEFAULTS` gains the key)
- Test: `backend/tests/unit/test_cleanup.py` additions, `backend/tests/integration/test_scans_api.py` addition, `backend/tests/integration/test_system_settings.py` addition

**Interfaces:**
- Consumes: `ScanEvent` (`type == "egress"`), `CODE_KIND`, `read_settings`, `scans.purge_scans`/`finish_purge` (lazy import, decision 8), `tests.seed.seed_scan(kind=..., status=..., finished_at=...)`.
- Produces (`cleanup.py`): `NONCODE_RETENTION_DEFAULT_DAYS = 90`, `NONCODE_RETENTION_MIN_DAYS = 7`, `NONCODE_RETENTION_MAX_DAYS = 365`, `NONCODE_PURGE_CHUNK = 100`; `noncode_retention_days(sf, settings) -> int`; `_sweep_noncode(sf, settings, days: int, stop) -> int` (rows: `Scan.kind != CODE_KIND`, `Scan.status.in_(FINISHED)`, `Scan.finished_at.is_not(None)`, `Scan.finished_at < utcnow() - timedelta(days=days)`, chunks of 100; per chunk `purge_scans(s, ids)`, `s.commit()`, `finish_purge(sf, settings, rows)`; `stop` checked between chunks; one `log.info("retention sweep deleted %d network/email scan(s) older than %d days", ...)` when > 0); `SweepResult(expired, orphans, orphan_uploads=0, noncode=0)`; `sweep()` runs it fourth and returns it.
- Produces (`scans.py`): `_detail` computes `egress = s.scalar(select(func.count()).select_from(ScanEvent).where(ScanEvent.scan_id == scan_id, ScanEvent.type == "egress"))` when `scan.kind != CODE_KIND` and passes `egress_count=egress`.

- [ ] **Step 1: Write the failing tests**

```python
# test_cleanup.py
def test_noncode_sweep_skips_active_code_and_unfinished_rows(sf, settings):      # Review Focus 3
    old = utcnow() - timedelta(days=91)
    gone = seed_scan(sf, None, kind="network", status="cancelled", finished_at=old, target={"label": "x"})
    running = seed_scan(sf, None, kind="email", status="running", created_at=old, target={"label": "y"})
    code = seed_scan(sf, None, kind="code", status="done", finished_at=old - timedelta(days=309))   # workspace_path is None, so _sweep_expired leaves it alone too: only the kind guard is under test
    fresh = seed_scan(sf, None, kind="network", status="done", finished_at=utcnow() - timedelta(days=89), target={"label": "z"})
    unfinished = seed_scan(sf, None, kind="network", status="done", target={"label": "w"})
    with sf() as s:   # seed_scan sets finished_at = created_at for finished statuses (tests/seed.py L62–63); null it explicitly
        s.execute(update(Scan).where(Scan.id == unfinished).values(finished_at=None)); s.commit()
    result = sweep(sf, settings)
    assert result.noncode == 1
    assert ids_left(sf) == {running, code, fresh, unfinished}
def test_noncode_retention_is_read_from_the_database_and_bounded(sf, settings): ...  # stored 7 → 7; 400 → default 90; "x" → 90
def test_noncode_sweep_deletes_children_in_chunks(sf, settings, monkeypatch): ...  # 250 scans with findings+events; NONCODE_PURGE_CHUNK=100 → noncode == 250, no Finding/ScanEvent/Attestation rows left
def test_a_stop_flag_ends_the_noncode_sweep_between_chunks(sf, settings): ...
# test_scans_api.py
def test_detail_counts_egress_events_for_noncode_scans_only(client, session_factory): ...  # network scan with 25 egress + 3 plain events → 25; list → key absent or null; code scan → null
# test_system_settings.py
def test_noncode_retention_days_round_trips_and_is_bounded(client): ...  # PATCH 30 → 30; 6 and 366 → 422; null → 422
```

- [ ] **Step 2: Run to verify they fail** — `uv run pytest tests/unit/test_cleanup.py tests/integration/test_scans_api.py tests/integration/test_system_settings.py tests/unit/test_schemas.py -q` → FAIL (`SweepResult` has no `noncode`; `DEFAULTS` mismatch; missing `egress_count`).
- [ ] **Step 3: Implement** per Interfaces.
- [ ] **Step 4: Run to pass, then the gates.**
- [ ] **Step 5: Commit** — `feat(retention): purge finished network/email scans after noncode_retention_days (R118); egress_count on the scan detail (R117) [skip ci]`

---

### Task M7-B05: Notices, `GET /api/about`, bundle pruning, build-script `--from`, the CI steps

**Files:**
- Create: `backend/app/notices.py`, `backend/app/api/about.py`, `scripts/third_party_notices.py`, `scripts/prune_web_bundle.py`, `frontend/tool/dart_licenses.dart`, `docs/THIRD_PARTY_DART.txt` (header-only, decision 10), `THIRD_PARTY_NOTICES.md` (generated), `backend/tests/unit/test_notices.py`, `backend/tests/unit/test_third_party_notices.py`, `backend/tests/unit/test_prune_web_bundle.py`, `backend/tests/unit/test_static_bundle.py`, `backend/tests/integration/test_about_api.py`, `backend/tests/fixtures/notices/{uv.lock,pubspec.lock,dart_licenses.txt}` (small hand-written fixtures)
- Modify: `backend/app/main.py` L37 (`"app.api.about"`), `scripts/build_frontend.sh` (`--from <dir>`; prune; size line), `scripts/build_frontend.ps1` (`-From <dir>`; prune; size line), `.github/workflows/ci.yml` (frontend job: *Prune the web bundle*, *Dart licences*, the 20 MB assertion in *Committed bundle equals the build*; backend job: the notices `--check` step, Linux only; scripts job: *build_frontend.ps1 -From a fixture tree*), `backend/tests/unit/test_ci_workflow.py` (append), `docs/superpowers/BACKLOG.md` ("Build and size" lines, per spec §12.4)
- Test: the five new test files plus the `test_ci_workflow.py` additions

**Interfaces:**
- Consumes: `tomllib`, `importlib.metadata`, `app.version.VERSION`, `CapabilitiesDep`, `SettingsDep`, `app.capabilities.probe_ollama` (`system.py` L23 imports it from `app.capabilities`; `async`, returns `{"reachable", "version", "models", "model"}`; respx-mocked in tests), `app.config.REPO_ROOT` (`config.py` L11), `cleanup._directly_under` (copied, not imported, into the stdlib prune script).
- Produces (`app/notices.py`, stdlib only, importable from the script and the API):
  - `@dataclass(frozen=True) PackageRow(name: str, version: str, license: str, homepage: str)`; `@dataclass(frozen=True) DartPackage(name: str, version: str, source: str)`.
  - `ROOT_PACKAGE = "vibescan-backend"`, `RUNTIME_EXTRAS = ("semgrep",)`, `PLATFORM_ONLY = {"pywin32": ("PSF-2.0", "https://github.com/mhammond/pywin32"), "colorama": ("BSD-3-Clause", "https://github.com/tartley/colorama")}` (licence and homepage for packages the lock reaches only through environment markers — `bandit → colorama` and `click → colorama` carry `sys_platform == 'win32'`, `mcp → pywin32` and `semgrep → pywin32` likewise — so the rendered file is identical on macOS, ubuntu and Windows), `TOOLS: tuple[tuple[str, str, str], ...]` (name, licence, note) for uv, CPython, Ollama, qwen2.5-coder, Semgrep rule packs, own rules (spec §13.3 item 4 verbatim), `ENGINE_AND_FONTS` (Flutter engine/CanvasKit BSD-3-Clause, Skia BSD-3-Clause, Inter and JetBrains Mono SIL OFL 1.1).
  - `@dataclass(frozen=True) Wanted(version: str, marker_only: bool)`; `runtime_packages(lock: Mapping) -> dict[str, Wanted]` — name → `Wanted` for the closure of `ROOT_PACKAGE`'s `dependencies` plus `optional-dependencies[extra]` for `RUNTIME_EXTRAS`, following each package's `dependencies` (and the `optional-dependencies[e]` named by an edge's `extra` list); `dev-dependencies` never followed; marker-aware: `marker_only` is `True` when every edge that reached the package carried a `marker` key (one unmarked edge anywhere in the walk clears it; the root's own edges count too).
  - `license_of(meta: Mapping[str, str] | PackageMetadata) -> str` — `License-Expression`, else `License` when set and not `UNKNOWN`, else the `License ::` classifiers' last segments joined with `" OR "`, else `"see package"`.
  - `installed_rows(wanted: Mapping[str, Wanted]) -> list[PackageRow]` — through `importlib.metadata.distribution`; a package named in `PLATFORM_ONLY` always takes its licence and homepage from the table (installed or not, so the output never depends on the OS) with the lock's version, and its version is still compared when it is installed; any other package that is not installed → `NoticesError(f"{name}: lock says {v} but the environment has nothing" + (" (reached only through environment markers; add it to PLATFORM_ONLY)" if marker_only else ""))`; an installed version differing from the lock → `NoticesError(f"{name}: lock says {v} but the environment has {w}")`; sorted by lower-case name; semgrep's row note "(CLI; invoked as a child process, never imported)".
  - `read_pubspec_lock(text: str) -> list[DartPackage]` (the fixed `packages:` block shape: 2-space `name:`, 4-space `version: "x"`, `source: hosted|sdk|path`), `read_dart_licenses(text: str | None) -> dict[str, str]` (lines `name\tversion\tlicence`, `#` comments ignored; `None` → `{}`), `render_notices(python: list[PackageRow], dart: list[DartPackage], dart_licences: Mapping[str, str], *, version: str) -> str` (header `# Third-party notices` + `Generated by scripts/third_party_notices.py; do not edit`, the four sections of §13.3; a Dart package without a licence reads "see CI artifact").
  - `about_packages(lock_path: Path) -> list[PackageRow]` — `runtime_packages(tomllib.loads(...))` then `installed_rows`.
- Produces (`app/api/about.py`): `router = APIRouter(prefix="/api", tags=["about"])`; `ABOUT_CACHE_S = 2.0`; `@router.get("/about", response_model=AboutOut) async def about(settings: SettingsDep, caps: CapabilitiesDep)` → `{"version": VERSION, "python_packages": [row._asdict-like dicts], "tools": {"semgrep": {"version": caps.semgrep_version}, "bandit": {"version": caps.bandit_version}, "ollama": {"version": ollama["version"], "model": ollama["model"]}}, "notices_file": "THIRD_PARTY_NOTICES.md"}`; `AboutOut`, `AboutPackageOut`, `AboutToolsOut` defined in `about.py` (not `schemas.py`); the package list is `about_packages(REPO_ROOT / "backend" / "uv.lock")` computed in a thread and cached for 2 s (`_cache: tuple[float, list] | None`); a missing lock or any `NoticesError` yields `python_packages: []` and logs once (never a 500 on the About page).
- Produces (`scripts/third_party_notices.py`, stdlib, run as `uv run python -I scripts/third_party_notices.py`): args `--write | --check` (one required), `--repo <dir>` (default: parent of `scripts/`), `--dart-licenses <file>` (default `docs/THIRD_PARTY_DART.txt`; missing → `{}`); imports `app.notices` after `sys.path.insert(0, repo/"backend")`; `--check` prints a unified diff and exits 1 when `THIRD_PARTY_NOTICES.md` differs, 2 on `NoticesError`; output ASCII-safe (`…` never used; UTF-8 file written with `\n`).
- Produces (`scripts/prune_web_bundle.py`): `PRUNE_GLOBS = ("canvaskit/skwasm*", "canvaskit/wimp*", "canvaskit/**/*.symbols", "canvaskit/chromium", "canvaskit/webparagraph", "**/*.map")`, `VARIANT_LINE = 'canvasKitVariant: "full"'`; `prune(root: Path) -> tuple[list[Path], int]` (returns removed paths and the remaining size in bytes; every match is `lstat`ed first — `is_symlink()` → `unlink()`, a real directory → `rmtree`, a file → `unlink()` — so a symlink matching a glob (`canvaskit/chromium` is a *directory* glob; a directory symlink there is unlinked, never descended) is never followed; a non-symlink match that resolves outside `root` → `PruneError`); `main(argv) -> int`: 2 when `root/flutter_bootstrap.js` is missing or lacks `VARIANT_LINE` (message `refusing: flutter_bootstrap.js does not set canvasKitVariant: "full"`), 1 on `PruneError`, else prints each removed path and `bundle size: N MB` and returns 0.
- Produces (`frontend/tool/dart_licenses.dart`): reads `.dart_tool/package_config.json` and `pubspec.lock`; for each hosted/sdk package finds `LICENSE`/`LICENSE.md`/`LICENSE.txt` under its root; `classify(String firstLines) -> String` ∈ `MIT`, `BSD-3-Clause`, `BSD-2-Clause`, `Apache-2.0`, `MPL-2.0`, `unknown` (builder's patterns, spec §19); prints `# dart licences (generated by tool/dart_licenses.dart)` then `name\tversion\tlicence` sorted by name. `flutter analyze` covers `tool/`, so it must be lint-clean.
- Produces (`build_frontend.sh` / `.ps1`): `--from <dir>` / `-From <dir>` skips the Flutter PATH check (`.sh` L10–13 `command -v flutter`, `.ps1` L10–13 `Get-Command flutter`), `flutter --version` (`.sh` L16–17, `.ps1` L17), `flutter pub get` and `flutter build web`, and uses that tree as `build/web` — nothing in the `--from` path ever runs `flutter`, so it works on the dev Mac and on `windows-latest` where no Flutter is installed; `.ps1` resolves `$Python` (today L30–31) before the version/`--dart-define` line, as M7-F01 already moved it (M7-F01 L383); after the build (or from the given tree) run `python3 -I scripts/prune_web_bundle.py <tree>` (`.ps1`: `$Python -I`), then the existing mirror and stamp; final line `Bundle copied to backend/static/web (N MB). Commit it together with .build-stamp.`
- Produces (`ci.yml`): frontend job after *Build web*: `- name: Prune the web bundle` (same `if` as *Build web*; `run: python3 -I ../scripts/prune_web_bundle.py build/web`), `- name: Dart licences` (same `if`; `run: dart run tool/dart_licenses.dart > build/THIRD_PARTY_DART.txt`), the *Format* step (L144–146) gains `tool` on its three `lib test` lists (`dart format --output=none --set-exit-if-changed lib test tool` and the two fallback lines) so `tool/dart_licenses.dart` is format-checked as well as analyzed, `- name: Upload Dart licences` (`actions/upload-artifact@v7`, `name: dart-licenses`, `path: frontend/build/THIRD_PARTY_DART.txt`), `- name: Dart licences match the committed list` (PR/main `if`, `run: diff build/THIRD_PARTY_DART.txt ../docs/THIRD_PARTY_DART.txt`); *Committed bundle equals the build* gains a second line `test "$(du -sm ../backend/static/web | cut -f1)" -le 20`; backend job after `uv run pytest -q`: `- name: Third-party notices are current` with `if: runner.os == 'Linux'` and `run: uv run python -I ../scripts/third_party_notices.py --check --dart-licenses ../docs/THIRD_PARTY_DART.txt`; scripts job (Windows): `- name: build_frontend.ps1 -From a fixture tree` (`shell: powershell`; first asserts no Flutter is on PATH — `if (Get-Command flutter -ErrorAction SilentlyContinue) { throw 'flutter must not be on PATH for this step' }` — so the step proves `-From` runs without Flutter; builds the five-file fake tree in `$env:RUNNER_TEMP\web` (its `flutter_bootstrap.js` carries `VARIANT_LINE`), copies the repo to `$env:RUNNER_TEMP\repo`, runs `scripts\build_frontend.ps1 -From <tree>` there, asserts exit code 0, `canvaskit\skwasm.wasm` and `canvaskit\canvaskit.js.symbols` are gone, `index.html` and `canvaskit\canvaskit.wasm` present, `backend\static\web\.build-stamp` written).

- [ ] **Step 1: Write the failing tests**

```python
# test_notices.py (fixtures under tests/fixtures/notices/)
def test_runtime_closure_excludes_dev_and_includes_the_semgrep_extra(): ...  # fixture lock: root → fastapi → starlette; dev pytest; extra semgrep → semgrep → rich; rich → colorama with marker = "sys_platform == 'win32'"
def test_runtime_closure_keeps_marker_only_packages_from_the_table(monkeypatch): ...  # runtime_packages(fixture)["colorama"].marker_only is True and ["rich"].marker_only is False; with importlib.metadata.distribution raising PackageNotFoundError for colorama, installed_rows yields PackageRow("colorama", "<lock version>", "BSD-3-Clause", "https://github.com/tartley/colorama") and no NoticesError; a marker-only name that is NOT in PLATFORM_ONLY and not installed → NoticesError whose message ends with "add it to PLATFORM_ONLY"; render_notices is byte-identical with colorama installed (fake metadata License: BSD) and absent
def test_license_precedence(): ...   # expression > License > classifiers > "see package"; "UNKNOWN" ignored
def test_installed_rows_flags_a_version_mismatch_and_uses_platform_only(monkeypatch): ...
def test_pubspec_lock_and_dart_licence_readers(): ...
def test_render_notices_has_the_four_sections_and_no_lottie(): ...
# test_third_party_notices.py
def test_check_fails_on_a_stale_file_and_write_fixes_it(tmp_path, monkeypatch): ...  # exit 1 with a diff, then 0
# test_prune_web_bundle.py (fake tree in tmp_path)
def test_prune_removes_exactly_the_globs(tmp_path): ...  # skwasm.wasm, wimp.js, chromium/, webparagraph/, canvaskit.js.symbols, main.dart.js.map gone; canvaskit.{js,wasm}, main.dart.js, assets/NOTICES, flutter_service_worker.js kept; size printed
def test_prune_refuses_without_the_variant_line(tmp_path, capsys): ...      # Review Focus 5: exit 2, nothing removed
def test_prune_never_follows_a_symlink_out(tmp_path): ...                   # canvaskit/chromium is a DIRECTORY symlink (symlink_to(..., target_is_directory=True)) → tmp_path/outside; creation raising OSError → pytest.skip("symlinks are not available here") (pattern of test_cleanup.py L157: the Windows backend matrix needs a privilege for directory symlinks); afterwards the link is gone, outside/keep.txt survives
# test_static_bundle.py
def test_committed_bundle_is_pruned_and_uses_the_full_variant(): ...  # pytest.skip when backend/static/web is absent; pytest.skip("committed bundle predates M7-R01 (no canvasKitVariant line)") while the committed flutter_bootstrap.js lacks VARIANT_LINE (today's plan/m7 tree is the unpruned 44 MB bundle, so without this skip every backend gate is red from B05 until R01); once the line is present: no PRUNE_GLOBS match, canvaskit/canvaskit.wasm exists. The docstring names the condition. A rebuild after M7-F01 always carries the line (it comes from frontend/web/flutter_bootstrap.js), so an unpruned hand rebuild is still caught and M7-R01 runs the test for real.
# test_about_api.py
def test_about_shape_sorted_without_dev_packages(client, settings): ...  # respx ollama down; names sorted; "pytest" not in names; "fastapi" in names; version == "1.0.0"; notices_file
def test_about_is_cached_for_two_seconds(client, monkeypatch): ...
# test_ci_workflow.py additions
def test_m7_frontend_steps_present(): ...  # the four step names, the du -sm line, "name: dart-licenses", "lib test tool" in the Format step, upload-artifact count becomes 3; order: job.index("name: Prune the web bundle") < job.index("name: Upload web build") (the web-build artifact must be uploaded already pruned — R01 and D03 consume it as is)
def test_notices_check_runs_on_linux_backend_only(): ...
def test_windows_scripts_job_runs_build_frontend_from_a_fixture_tree(): ...  # "-From", "flutter must not be on PATH", "skwasm.wasm", "canvaskit.js.symbols", ".build-stamp" in the scripts job; "shell: pwsh" still absent
```

(`test_ci_workflow_pins_runner_images_and_action_majors` L163: `upload-artifact@v7` count 2 → 3 at L169.)

- [ ] **Step 2: Run to verify they fail** — `uv run pytest tests/unit/test_notices.py tests/unit/test_third_party_notices.py tests/unit/test_prune_web_bundle.py tests/unit/test_static_bundle.py tests/integration/test_about_api.py tests/unit/test_ci_workflow.py -q` → FAIL (`ModuleNotFoundError`, 404, missing CI snippets).
- [ ] **Step 3: Implement** per Interfaces; then `uv run python -I ../scripts/third_party_notices.py --write` from `backend/` with the header-only `docs/THIRD_PARTY_DART.txt`; replace the two BACKLOG "Build and size" lines with `Windows: the Flutter build itself is not run in CI (cost); build_frontend.ps1 -From is`.
- [ ] **Step 4: Run to pass, then the gates** (`ruff check ../scripts` covers the two new scripts).
- [ ] **Step 5: Commit, push and watch (B05's one planned frontend run)** — intermediate commits carry `[skip ci]`; the final commit `feat(release): generated third-party notices and /api/about; prune the web bundle in CI and both build scripts; build_frontend.ps1 -From on windows-latest` is unmarked; push `feat/m7-B05` and follow the CI loop of Global Constraints (≈ 5 min: the workflow and `frontend/tool/` changed, so the frontend job runs format, analyze and test, no web build). Expected: `flutter analyze` clean for `tool/dart_licenses.dart` (nothing else exercises it before the `plan/m7` build run). A second run comes from the shared pool.
- [ ] **Step 6: Controller, after B01–B05 are merged into `plan/m7`:** `gh workflow run ci.yml --ref plan/m7 -f scope=backend`, watch it (≈ 20 min, the one backend dispatch). Expected: backend ubuntu and windows green, the notices check green on ubuntu. Known and accepted: D01–D03 (waves 5 and 8) later change `test_readme.py`/`test_version.py`; those run only in the local gates and in the PR's full run (R02), never in another dispatch.

---

### Task M7-F01: Lottie out, `canvasKitVariant: "full"`, `Health.version`, `VIBESCAN_VERSION` plumbing

**Depends on:** M7-B01 (`scripts/version.py`, which the `--dart-define` lines call; wave 2 lands before wave 3).

**Files:**
- Create: `frontend/lib/core/version.dart`
- Modify: `frontend/pubspec.yaml` (drop `lottie: ^3.6.1` L19; `version: 1.0.0+1` L4 — already set by M7-B01 if it merged first), `frontend/web/flutter_bootstrap.js` (L9–14 `initializeEngine` options), `frontend/lib/core/models.dart` (`Health` L206–239: `version`), `frontend/test/scaffold_test.dart` (L9–22 list; L33–38 forbidden test), `frontend/test/brand/web_shell_test.dart` (append a test), `frontend/test/support/fakes.dart` (`fakeHealth` L5–46: `String? version = '1.0.0'`), `frontend/test/core/models_test.dart` (Health round-trip gains `version`), `.github/workflows/ci.yml` (the *Build web* `run:` line), `scripts/build_frontend.sh` L19, `scripts/build_frontend.ps1` L20, `backend/tests/unit/test_ci_workflow.py` (`REQUIRED_SNIPPETS`: add `--dart-define=VIBESCAN_VERSION=$(python3 -I ../scripts/version.py)`)
- Test: the edited tests above

**Interfaces:**
- Produces (`core/version.dart`): `const String kUiVersion = String.fromEnvironment('VIBESCAN_VERSION', defaultValue: 'dev');`
- Produces (`models.dart`): `Health.version: String?` (from `json['version']`, null when absent) — the About page (M7-F08) compares it with `kUiVersion`.
- Produces (`flutter_bootstrap.js`): `initializeEngine({canvasKitBaseUrl: "/canvaskit/", canvasKitVariant: "full", fontFallbackBaseUrl: "/fonts/fallback/"})` with a comment: `// "full": one canvaskit.wasm for every browser; scripts/prune_web_bundle.py removes the chromium/ and webparagraph/ variants, so this line must stay.`
- Produces (build lines): `flutter build web --release --csp --no-web-resources-cdn --dart-define=VIBESCAN_VERSION=$(python3 -I ../scripts/version.py)` in `ci.yml` (working directory `frontend`) and `build_frontend.sh` (`"$ROOT/scripts/version.py"`); `.ps1`: move the `$Python` resolution (today L30–31, after the build) above `Push-Location $Frontend` L15, then `$Version = & $Python -I (Join-Path $Root 'scripts\version.py')` before the build line and `--dart-define=VIBESCAN_VERSION=$Version` on it (M7-B05's `-From` path relies on `$Python` being resolved before any Flutter line).

- [ ] **Step 1: Write the failing tests** — `scaffold_test.dart`: remove `'lottie: ^3.6.1'` from `required`; in the forbidden test add `expect(pubspec, isNot(contains('lottie')));` and `expect(pubspec, contains('version: 1.0.0+1'));`. `web_shell_test.dart`: `test('flutter_bootstrap.js pins the full CanvasKit variant (the prune depends on it)')` asserting the file contains `canvasKitVariant: "full"` and `canvasKitBaseUrl: "/canvaskit/"`. `models_test.dart`: `Health.fromJson({... 'version': '1.0.0'}).version == '1.0.0'` and absent → null. `test_ci_workflow.py`: the new snippet (fails locally until `ci.yml` is edited; run `uv run pytest tests/unit/test_ci_workflow.py -q` to see RED, then GREEN after Step 2).
- [ ] **Step 2: Implement** per Interfaces (`dead_code_test.dart` stays as is).
- [ ] **Step 3: Push and watch (run 1 of ≤ 2)** — commit `chore(frontend): remove lottie, pin canvasKitVariant full, Health.version and VIBESCAN_VERSION dart-define`; push `feat/m7-F01`; the CI loop of Global Constraints. Expected: format, analyze, test green (no web build on a `feat/m7-` branch). RED evidence: the new assertions fail on `main` because the pubspec still names lottie and the bootstrap lacks the variant line; state this in the report.
- [ ] **Step 4: Commit the lock** — `gh run download <id> -n pubspec-lock -D /tmp/m7-lock && cp /tmp/m7-lock/pubspec.lock frontend/pubspec.lock`; commit `chore(frontend): pubspec.lock without lottie [skip ci]`; push (decision 12: no run).

---

### Task M7-F02: Export menu and the download opener (both results shells)

**Files:**
- Create: `frontend/lib/features/results/export_menu.dart`, `frontend/lib/core/platform_download.dart`, `frontend/lib/core/platform_download_web.dart`, `frontend/lib/core/platform_download_stub.dart`
- Modify: `frontend/lib/core/format.dart` (append `exportSlug`), `frontend/lib/features/results/verdict_row.dart` (L270–277: the disabled Export becomes `ExportMenu`), `frontend/lib/features/scan_kinds/noncode_results_shell.dart` (`AppBar` L160–163: `actions: [ExportMenu(...)]`), `frontend/test/core/format_test.dart`
- Test: `frontend/test/features/results/export_menu_test.dart`

**Interfaces:**
- Consumes: `ScanSummary.isActive`, `.title`, `escapeControlChars`, `ApiException.display`.
- Produces (`core/platform_download.dart`): `typedef OpenDownload = void Function(Uri uri);` `final downloadOpenerProvider = Provider<OpenDownload>((_) => openDownload);` where `openDownload` comes from the conditional export `platform_download_stub.dart` (`void openDownload(Uri uri) {}`) `if (dart.library.js_interop) 'platform_download_web.dart'` (`web.HTMLAnchorElement()..href = uri.toString()..download = ''`, appended to `document.body`, `.click()`, removed; no `target`, no navigation).
- Produces (`core/format.dart`): `String exportSlug(String? name)` (decision 3; fixtures `"Shop (2).zip" → "shop-2-zip"`, `"Ünïcode – Test" → "unicode-test"`, `"" → "scan"`, `null → "scan"`, 200 × `a` → 40 × `a`); `String exportFileName(String? displayName, String scanId, String ext) => 'vibescan-${exportSlug(displayName)}-${scanId.length > 8 ? scanId.substring(0, 8) : scanId}.$ext'`.
- Produces (`export_menu.dart`): `class ExportMenu extends ConsumerWidget { const ExportMenu({super.key, required this.scanId, required this.displayName, required this.enabled, this.compact = false}); }` — `MenuAnchor` (key `results-export`) whose anchor is `FilledButton.tonalIcon` "Export" (`Icons.download_outlined`, `Semantics(label: 'Export report')`, tooltip "Available when the scan has finished" and `onPressed: null` while `!enabled`; `compact` renders an `IconButton` with tooltip "Export", used by M7-F07 at ≤ 430 px); items `MenuItemButton` keys `export-sarif` "SARIF (for code-scanning tools)", `export-md` "Markdown (readable report)", `export-json` "JSON (everything)"; choosing one calls `ref.read(downloadOpenerProvider)(Uri.parse('${Uri.base.origin}/api/scans/${Uri.encodeComponent(scanId)}/report.$fmt'))` and shows the snackbar `Your browser is downloading ${exportFileName(displayName, scanId, ext)}`. (`Uri.base.origin` is `file:` on the VM; the widget takes `Uri? baseOverride` only through `ApiClient.base`: use `ref.read(apiClientProvider).base.origin`.)
- Placement: `VerdictRow` → `ExportMenu(scanId: scan.id, displayName: scan.displayName, enabled: !scan.isActive)`; non-code shell `AppBar.actions`. Spec §5.8: a failed download cannot be detected; the snackbar says "is downloading".

- [ ] **Step 1: Write the failing tests**

```dart
// test/core/format_test.dart
test('exportSlug agrees with the backend fixtures', () {
  expect(exportSlug('Shop (2).zip'), 'shop-2-zip');
  expect(exportSlug('Ünïcode – Test'), 'unicode-test');
  expect(exportSlug(''), 'scan'); expect(exportSlug(null), 'scan');
  expect(exportSlug('a' * 200), 'a' * 40);
  expect(exportFileName('Shop (2).zip', '0123456789abcdef', 'sarif'), 'vibescan-shop-2-zip-01234567.sarif');
});
// test/features/results/export_menu_test.dart — pumpHost (test/support/harness.dart L111) with apiClientProvider → ApiClient(base: Uri.parse('http://127.0.0.1:8000')) and downloadOpenerProvider → (uri) => opened.add(uri)
testWidgets('three items, each opens its URI and announces the file name', ...);  // tap results-export → export-sarif → opened.single == http://127.0.0.1:8000/api/scans/abc/report.sarif; snackbar text
testWidgets('disabled while the scan is active, with the tooltip', ...);          // enabled: false → onPressed null, Tooltip 'Available when the scan has finished'
testWidgets('enabled for done, failed and cancelled scans', ...);
testWidgets('keyboard: Enter opens, ArrowDown twice then Enter picks Markdown', ...);  // opened.single ends with /report.md
testWidgets('semantics label is Export report', ...);                                    // tester.getSemantics(find.byKey(Key('results-export'))) matchesSemantics(label: 'Export report')
testWidgets('the verdict row and the non-code shell show the menu', ...);               // VerdictRow for a done scan has results-export; NonCodeResultsShell AppBar has it
```

- [ ] **Step 2: Implement** per Interfaces.
- [ ] **Step 3: Push and watch (run 1 of ≤ 2)** — commit `feat(results): Export menu with SARIF, Markdown and JSON downloads through a platform download opener`; push `feat/m7-F02`. RED evidence: `results-export` and `exportSlug` do not exist on `main`.

---

### Task M7-F03: Bulk triage UI — selection mode, the sticky bar, undo, "this rule everywhere"

**Files:**
- Create: `frontend/lib/features/results/selection.dart`, `frontend/lib/features/results/bulk_bar.dart`
- Modify: `frontend/lib/core/api_client.dart` (`findings` L225–247: `String? rule`; append `bulkTriage`), `frontend/lib/core/models.dart` (append `BulkChange`, `BulkTriageResult`), `frontend/lib/features/results/finding_row.dart` (`FindingRow` L65–127: four optional members; `_ScannerDetails` L570–572: the rule-wide button under the Rule line), `frontend/lib/features/results/results_page.dart` (header row L260–275: the Select button; body: `BulkBar` pinned at the bottom of the `Column` L222–232; `_row` L619–627; `_triage` invalidations reused by `_applyBulk`), `frontend/lib/features/scan_kinds/noncode_results_shell.dart` (same three blocks). The fake client is built in the tests with `recordingClient(log, respond)` from `frontend/test/support/harness.dart` L33 (a `MockClient` factory: records every request, answers `respond(req)` as JSON) — `fakes.dart` holds JSON builders only, not clients
- Test: `frontend/test/features/results/bulk_triage_test.dart`, `frontend/test/features/results/noncode_bulk_test.dart`

**Interfaces:**
- Consumes: `findingsProvider`/`FindingsKey`, `segmentCountsProvider`, `scanProvider`, `projectsProvider`, `statsOverviewProvider`, `nonCodeFindingsProvider`, `statusLabel()`, `ScaffoldMessenger`/`SnackBar`/`SnackBarAction`, `escapeControlChars`. (Not `GlassToast`: `features/scan_progress/glass_toast.dart` is `GlassToast({required FindingEvent event, required bool expanded, required onTap, required onDismiss})`, a finding-event card with no free text and no action slot.)
- Produces (`models.dart`): `class BulkChange { final int id; final String from; }` (`fromJson` reads `'from'`); `class BulkTriageResult { final int updated; final int unchanged; final List<int> notFound; final List<BulkChange> changed; }`; `Map<String, List<int>> groupByPreviousStatus(List<BulkChange> changed)` (insertion order of first appearance).
- Produces (`api_client.dart`): `Future<BulkTriageResult> bulkTriage(String scanId, {required String status, List<int>? findingIds, String? ruleId, String? note})` → `POST /api/scans/<seg>/findings/bulk` with only the given keys; `findings(..., String? rule)` adds `'rule': rule` when non-empty.
- Produces (`selection.dart`): `const int kBulkMax = 500;` `class SelectionController extends ChangeNotifier { bool active = false; final Set<int> ids = {}; int? capTotal; bool busy = false; void enter(); void leave(); void toggle(int id); void selectAll(Iterable<int> visibleIds, {required int total}); void clear(); String get countLabel; }` — `countLabel` is `'1 selected'` / `'N selected'`; `selectAll` keeps the first `kBulkMax` ids and sets `capTotal = total` when `total > kBulkMax` (else null); `capNote(int total) => '500 of $total selected — the first 500 in this view; narrow the filter for the rest'`.
- Produces (`bulk_bar.dart`): `class BulkBar extends StatelessWidget { const BulkBar({super.key, required this.selection, required this.onApply, required this.onClear, required this.onSelectAll, this.compact = false}); final SelectionController selection; final Future<void> Function(String status) onApply; final VoidCallback onClear; final Future<void> Function() onSelectAll; }` — key `bulk-bar`, 56 px, `FocusTraversalGroup`, glass per appearance (`GlassSurface`), a 2 px `LinearProgressIndicator` on top while `busy`; children: tristate `Checkbox` key `results-select-all` (semantics "Select all in this view"), `Text(countLabel, key: Key('bulk-count'))` inside `Semantics(liveRegion: true)`, note key `bulk-cap-note` when `capTotal != null`, buttons `bulk-fixed` "Mark as fixed", `bulk-false-positive` "Not an issue", `bulk-accepted-risk` "Accepted risk", `bulk-reopen` "Reopen", overflow `bulk-more` (`MenuAnchor`: "Confirmed" → `confirmed`, "Dismissed" → `dismissed`), `bulk-clear` "Clear"; `compact` shows count, Fixed, Not an issue, overflow, Clear (M7-F07 passes it at ≤ 430 px). Buttons disabled while `busy` or `ids.isEmpty`. Slides in only when `!MediaQuery.disableAnimationsOf(context)`.
- Produces (`finding_row.dart`): `FindingRow({..., this.selecting = false, this.selected = false, this.onSelectedChanged, this.onRuleWide})` — when `selecting`: a leading `Checkbox` key `select-<id>` (semantics `'Select: ${plainTitle(f)}'`, 44 px hit box via `visualDensity` + padding), tap toggles instead of expanding; `_ScannerDetails` shows `TextButton` key `triage-rule-false-positive` "Not an issue — this rule everywhere in this scan" when `onRuleWide != null && f.status != 'false_positive'`.
- Produces (results page and shell): toolbar `TextButton.icon` key `results-select` (`Icons.checklist`, "Select"/"Done"), shown when the scan has findings; `_applyBulk(String status)` → `bulkTriage(ids)` → invalidate `findingsProvider`, `segmentCountsProvider`, `scanProvider`, `projectsProvider`, `statsOverviewProvider` (shell: `nonCodeFindingsProvider`, `scanProvider`), clear + leave, then `ScaffoldMessenger.of(context).showSnackBar(SnackBar(duration: const Duration(seconds: 6), content: Text(msg), action: SnackBarAction(key: const Key('bulk-undo'), label: 'Undo', onPressed: _undo)))` where `msg` is `Marked N as <label>` / `Reopened N` (+ ` · N were already gone` when `notFound` is non-empty) — `SnackBarAction` is keyboard-reachable; undo = one `bulkTriage(status: from, findingIds: ids)` per group of `groupByPreviousStatus(changed)` sequentially, then the invalidations and snackbar "Undone"; a failing undo → `Undo did not finish — N findings were restored`; select-all on the results page reads `findingsProvider((scanId: scanId, filters: filters.copyWith(limit: kBulkMax, offset: 0)))` — the view's current `FindingsFilters` (providers.dart L81–135, `FindingsKey` L138) with only `limit`/`offset` changed, spelled once in a `_selectAllKey` getter — then `selection.selectAll(page.items.map((f) => f.id), total: page.total)`; on the shell it is the loaded page; `_ruleWide(Finding f)`: `findings(scanId, rule: f.ruleId, limit: 1).total`; `total <= 1` → snackbar `Only this finding has that rule` (decision 21); else `AlertDialog` title `Mark $total findings as not an issue?`, body per spec §6.4, actions `Cancel` (autofocus) / `Mark all` key `rule-wide-confirm` → `bulkTriage(status: 'false_positive', ruleId: f.ruleId)` → same invalidations and snackbar (with Undo). Escape leaves selection mode (`Shortcuts`/`Actions` on the page `Scaffold`); Space toggles a focused checkbox (Material default).

- [ ] **Step 1: Write the failing tests** (`bulk_triage_test.dart`, results-page harness of `results_page_test.dart` over `pumpRouted` (`harness.dart` L68) and `apiWith` (L27); the client is `recordingClient` (`harness.dart` L33), whose `respond` answers `POST …/findings/bulk` with `{"updated": n, "unchanged": 0, "not_found": [], "changed": [{"id": i, "from": "open"} ...]}` and whose `log` keeps the bodies)

```dart
testWidgets('Select enters selection mode, rows get checkboxes, Done leaves it', ...);  // select-1 appears; tapping a row toggles select-1 instead of expanding; results-select text becomes 'Done'
testWidgets('select all in this view sends the first 500 ids and shows the cap note', ...); // fake total 1240 → bulk-cap-note text == '500 of 1240 selected — the first 500 in this view; narrow the filter for the rest'; body finding_ids.length == 500
testWidgets('select all with total 3 selects three and no note', ...);
testWidgets('selection survives a filter change; select-all is per view', ...);          // §6.3: select-1 and select-2, then type "sql" in results-search → bulk-count still '2 selected' and select-1 still checked when visible; select-all afterwards sends only the filtered view's ids
testWidgets('each bar button sends the right status and clears the selection', ...);      // bulk-fixed → status fixed; bulk-more → Dismissed → dismissed
testWidgets('the snackbar offers Undo which replays per previous status', ...);           // tap bulk-undo (a SnackBarAction); changed: 1,2 from open; 3 from confirmed → two bulk calls: {open:[1,2]}, {confirmed:[3]}; snackbar 'Undone'
testWidgets('not_found adds the already-gone note', ...);                                 // 'Marked 2 as fixed · 1 were already gone'
testWidgets('rule-wide button fetches the count and sends rule_id after confirm', ...);   // dialog title 'Mark 7 findings as not an issue?'; body {status: false_positive, rule_id: 'B608'}
testWidgets('rule-wide button is hidden for a false_positive row', ...);
testWidgets('an API error keeps the selection and shows the escaped message', ...);
testWidgets('keyboard: Tab reaches the bar first, Space toggles a checkbox, Escape leaves selection', ...);
testWidgets('the bar count is a live region announcing N selected', ...);
```

`noncode_bulk_test.dart`: Select, checkboxes, select-all over the loaded page (no second fetch: the fake sees exactly one `/findings` GET), the bar applies and invalidates `nonCodeFindingsProvider`, the rule-wide button works inside the shell.

- [ ] **Step 2: Implement** per Interfaces.
- [ ] **Step 3: Push and watch (run 1 of ≤ 3)** — commit `feat(results): multi-select bulk triage with a sticky action bar, undo per previous status and rule-wide "not an issue"`; push `feat/m7-F03`. RED evidence: none of the keys exist on `main`; `ApiClient.bulkTriage` is undefined.

---

### Task M7-F04: Diagnostics page — models, timings, text renderer, links, route

**Files:**
- Create: `frontend/lib/core/diagnostics_models.dart`, `frontend/lib/features/diagnostics/diagnostics_page.dart`, `frontend/lib/features/diagnostics/diagnostics_text.dart`, `frontend/lib/features/diagnostics/diagnostics_providers.dart`
- Modify: `frontend/lib/core/api_client.dart` (append `diagnostics`), `frontend/lib/app.dart` (route after L82), `frontend/lib/features/results/results_page.dart` (header L260–275: the bare Step-log icon becomes the `results-more` menu, icon kept at ≥ 800 px), `frontend/lib/features/results/verdict_row.dart` (L247–252: `verdict-diagnostics`), `frontend/lib/features/scan_kinds/noncode_results_shell.dart` (`AppBar.actions`: the menu; `_header`: the button on `failed`), `frontend/lib/features/scan_progress/step_log.dart` (L486–491: `log-diagnostics` beside View results), `frontend/test/support/fakes.dart` (`fakeDiagnosticsJson({files, events, scanner, hooks, extra})`)
- Test: `frontend/test/features/diagnostics/diagnostics_models_test.dart`, `phase_timings_test.dart`, `diagnostics_text_test.dart`, `diagnostics_page_test.dart`

**Interfaces:**
- Consumes: `GET /api/scans/{id}/diagnostics` (`files[]`, `events[]`, `scanner{}`, `hooks{}`, `extra{}`, `scan_version`), `scanProvider`, `kPhaseOrder`, `kScanKinds[kind]!.steps(scan)`, `ScanEvent.fromJson`, `escapeControlChars`, `formatBytes`, `relativeTime`, `clockProvider`, `AppBackButton`.
- Produces (`diagnostics_models.dart`): `class DiagFile { final String relPath; final String? language; final int sizeBytes; final int lineCount; final String? skippedReason; }`; `class DiagScanner { final String? status; final String? skipCode; final int? returncode; final double durationS; final bool timedOut; final bool killedForMemory; final List<String> errors; final int? filesScanned; final Map<String, Object?> extra; }` (every key not named above lands in `extra`: `jobs`, `rules`, `rules_missing`, M3 keys); `class HookDiag { final String status; final double durationS; final String? error; }`; `class Diagnostics { final List<DiagFile> files; final List<ScanEvent> events; final Map<String, DiagScanner> scanner; final Map<String, HookDiag> hooks; final Map<String, Object?> extra; final String scanVersion; factory Diagnostics.fromJson(Map<String, Object?> json); }` (missing `analyzer` is simply absent; `scan_version` missing → `'unknown'`).
- Produces (`api_client.dart`): `Future<Diagnostics> diagnostics(String scanId)`.
- Produces (`diagnostics_providers.dart`): `final diagnosticsProvider = FutureProvider.autoDispose.family<Diagnostics, String>(...)` (no polling; the page calls `ref.invalidate` on Refresh and when `scanProvider` goes from active to finished).
- Produces (`diagnostics_text.dart`): `class PhaseTiming { final String phase; final Duration? duration; final int events; }`; `List<PhaseTiming> phaseTimings(List<ScanEvent> events, List<String> order, DateTime? finishedAt, {required DateTime now})` (a phase starts at its first event and ends at the next listed phase's first event, else `finishedAt ?? now`; no events → `duration null`, `events 0`); `const int kDiagFilesCap = 2000; const int kDiagEventsCap = 5000; const int kDiagJsonCap = 20000;` `String diagnosticsText(Diagnostics d, ScanSummary s, {required DateTime now})` (eight `== Section ==` blocks in the page's order, two-space columns, files and events uncapped, every string through `escapeControlChars`); `String prettyJson(Object? value)` (`JsonEncoder.withIndent('  ')`, cut at `kDiagJsonCap` with `… (cut)`).
- Produces (`diagnostics_page.dart`): `class DiagnosticsPage extends ConsumerStatefulWidget { const DiagnosticsPage({super.key, required this.scanId}); }` — `Scaffold` with `AppBackButton(fallback: '/scans/<seg>/findings')`, title "Diagnostics", actions `diag-copy` (`Icons.copy_all_outlined`, tooltip "Copy diagnostics as text") and `diag-refresh`; body `ListView` of `ExpansionTile` cards keyed `diag-scan`, `diag-timings`, `diag-scanners`, `diag-files` (hidden when `files` is empty; header `N files · M scanned · K skipped`; reason chips, `skipped_dir:<name>` → `skipped directory <name>`; a fixed-height `ListView.builder` table inside a horizontal `SingleChildScrollView` keyed `table-scroll` with a `Scrollbar`; footer `Showing 2,000 of N — Copy as text includes all of them`), `diag-ai` (code scans only), `diag-analyzers`, `diag-extra` (monospace `prettyJson` per remaining key), `diag-events` (filter `SegmentedButton` key `diag-events-filter`: All / Warnings and errors / Connections; a count line; rows `ts · level · phase · message`, egress rows prefixed with `file`, finding rows with `severity`; cap 5,000); first three tiles open by default. Copy: `Clipboard.setData(ClipboardData(text: diagnosticsText(...)))` then snackbar "Copied — paste it into a bug report".
- Links: `results-more` `MenuAnchor` (`Icons.more_vert`, semantics "More actions") with `menu-step-log` and `menu-diagnostics` (`context.push('/scans/<seg>/diagnostics')`); `VerdictRow` adds `TextButton` key `verdict-diagnostics` "See diagnostics" when `scan.status == 'failed' || (scan.summary?.incomplete ?? false)`; the shell's state line gets the same button on `failed`; `StepLogPage` adds `TextButton` key `log-diagnostics` "Diagnostics"; route `GoRoute(path: '/scans/:id/diagnostics', builder: (_, state) => DiagnosticsPage(scanId: state.pathParameters['id']!))` inside the shell.

- [ ] **Step 1: Write the failing tests**

```dart
// phase_timings_test.dart
test('phases start at their first event and end at the next phase or finishedAt', ...);  // first events: inventory 10:00:00.0, bandit 10:00:12.4 (34 events), semgrep 10:01:00.0; finished 10:02:00 → inventory 12.4 s, bandit 47.6 s · 34 events, semgrep 60 s; analyzers: duration null, 0 events
test('an unfinished scan ends its last phase at now', ...);
// diagnostics_models_test.dart
test('fromJson keeps M2/M3 extra keys and tolerates a missing analyzer', ...);  // scanner['semgrep'].extra['rules'] == 120; scanner.containsKey('analyzer') == false; scanVersion '1.0.0'
// diagnostics_text_test.dart
test('code fixture renders the eight sections with escaped names', ...);   // file 'a‮b.py' appears as the escaped form; an error 'boom\x00' likewise; '== Files ==' lists all 2,500 rows
test('network fixture has no Files section and shows extra.network', ...);
// diagnostics_page_test.dart (pumpRouted — harness.dart L68 — with routes /scans/:id/findings and /scans/:id/diagnostics; recordingClient (harness.dart L33) answering /diagnostics and /scans/:id)
testWidgets('renders every card and the files cap footer', ...);           // 2,500 files → 'Showing 2,000 of 2,500 — Copy as text includes all of them'
testWidgets('copy writes the full text to the clipboard and confirms', ...); // TestDefaultBinaryMessengerBinding...setMockMethodCallHandler(SystemChannels.platform, ...) captures Clipboard.setData text containing '== Files ==' and all 2,500 paths
testWidgets('the three links reach the route and back returns to results', ...);  // results-more → menu-diagnostics; verdict-diagnostics on a failed scan; log-diagnostics
testWidgets('at 360 px the files table scrolls inside its card and the page has no horizontal page scroll', ...);  // see the responsive predicate of M7-F07; written here first
testWidgets('the events filter chips narrow the list and keep the count line', ...);
testWidgets('the page refetches once when the scan goes from active to finished', ...);   // §7.1: fake /scans/:id answers running then done; /diagnostics is GET twice in total (initial + one after the status flip), not polled — advance the clock, no third GET
testWidgets('scanner errors are cut at 300 characters and listed 20 at most', ...);        // §7.2 item 3: 25 errors of 400 chars → 20 monospace rows each 300 chars + '…', then the line 'and 5 more'; diagnosticsText() shows the same cut
```

- [ ] **Step 2: Implement** per Interfaces.
- [ ] **Step 3: Push and watch (run 1 of ≤ 2)** — commit `feat(diagnostics): /scans/:id/diagnostics page with client-derived timings, copy as text and links from results, verdict and step log`; push `feat/m7-F04`. RED evidence: no `Diagnostics` model, no route, no keys on `main`.

---

### Task M7-F05: Upload progress — the transport seam, XHR on web, determinate bar, cancel

**Files:**
- Create: `frontend/lib/core/upload_transport.dart`, `frontend/lib/core/upload_transport_web.dart`, `frontend/lib/core/upload_transport_io.dart`, `frontend/lib/features/scan_new/upload_progress.dart`
- Modify: `frontend/lib/core/api_client.dart` (constructor L90–92: `UploadTransport? uploadTransport`; `upload` L130–136), `frontend/lib/core/format.dart` (append `formatDuration`), `frontend/lib/features/scan_new/new_scan_page.dart` (`NewScanState` L40–90: `UploadStage? upload`; `start()` L140–195: progress callback, cancel token, `UploadCancelled`; `_startButton` L408–428, whose label is `state.stage` L427; the `Column` in `build` L476: `UploadProgressView` goes directly above the `Align(... child: _startButton(state))` L588, not in `_projectSelector` L319), `frontend/test/support/fakes.dart` (`FakeUploadTransport`)
- Test: `frontend/test/core/upload_transport_test.dart`, `frontend/test/features/scan_new/upload_progress_test.dart`, `frontend/test/core/api_client_test.dart` (upload tests keep passing through the io transport)

**Interfaces:**
- Produces (`upload_transport.dart`): `typedef UploadProgress = void Function(int sentBytes, int totalBytes);` `class UploadCancelToken { bool get isCancelled; void cancel(); void onCancel(void Function() f); }` (idempotent; a listener added after cancel runs at once); `class UploadCancelled implements Exception { const UploadCancelled(); }`; `class RawResponse { const RawResponse(this.status, this.body, this.headers); final int status; final String body; final Map<String, String> headers; }`; `abstract class UploadTransport { Future<RawResponse> send({required Uri url, required Map<String, String> headers, required String field, required String filename, required Uint8List bytes, UploadProgress? onProgress, UploadCancelToken? cancel}); }`; `UploadTransport defaultUploadTransport(http.Client client)` from the conditional export (`_io` by default, `_web` under `dart.library.js_interop`).
- Produces (`upload_transport_io.dart`): `class IoUploadTransport implements UploadTransport` over `http.MultipartRequest` sent with the given client (today's behaviour; reports `(bytes.length, bytes.length)` once on completion so the UI reaches "Checking the archive…").
- Produces (`upload_transport_web.dart`): `class XhrUploadTransport implements UploadTransport` per spec §8.3 (`XMLHttpRequest`, `open('POST')`, headers except `Content-Type`, `responseType 'text'`, `withCredentials false`, `timeout 0`, `FormData.append(field, Blob, filename)`, `upload.onprogress` throttled to 100 ms and always on the last event, `onload` → `RawResponse(status, responseText, {})`, `onerror` → the existing offline exception reused verbatim (`api_client.dart` L347–352): `ApiException(0, 'network_error', 'Could not reach the VibeScan backend (upload failed).', 'Is run.cmd / run.sh still running? Reload the page once it is.')`, `onabort` → `UploadCancelled`, `cancel.onCancel(xhr.abort)`, completer resolves once).
- Produces (`api_client.dart`): `ApiClient({Uri? base, http.Client? inner, UploadTransport? uploadTransport})`; `Future<UploadResult> upload(String filename, Uint8List bytes, {UploadProgress? onProgress, UploadCancelToken? cancel})` → `transport.send(url: _url('/api/uploads'), headers: {'X-VibeScan': '1', 'Accept': 'application/json'}, field: 'file', ...)` then `_decode(http.Response(raw.body, raw.status, headers: raw.headers))`.
- Produces (`format.dart`): `String formatDuration(Duration d)` (`'20 s'`, `'1 min 5 s'`, `'2 h 3 min'`).
- Produces (`upload_progress.dart`): `class UploadStage { const UploadStage({required this.sent, required this.total, required this.startedAt}); }`; `class UploadSpeed { UploadSpeed({required DateTime Function() clock}); void sample(int sent, int total); double? get bytesPerSecond; Duration? get eta; }` (EMA over the last 2 s; `eta` null during the first second and when speed is 0); `String uploadText(UploadStage s, UploadSpeed speed)` → `'12.0 MB of 48.0 MB · 2.1 MB/s · about 20 s left'` (speed/eta parts omitted when null); `class UploadProgressView extends StatelessWidget` — while `sent < total`: `LinearProgressIndicator(value: sent/total)` key `upload-bar` inside `Semantics(label: 'Uploading, $pct percent', liveRegion: true)` (label updated every 10 %), `Text` key `upload-text`, `TextButton` key `upload-cancel` "Cancel" (semantics "Cancel upload"); when `sent == total`: indeterminate bar, text `Checking the archive…`, no Cancel. Placement: rendered by the page above `_startButton` while `state.upload != null`; `_startButton` keeps its own spinner and `state.stage` label only while `state.upload == null` (no two progress indicators at once).
- `NewScanController.start()`: creates `UploadCancelToken`, passes `onProgress: (s, t) => state = state.copyWith(upload: UploadStage(...))`; catches `UploadCancelled` → `state = state.copyWith(busy: false, stage: '', upload: null)` keeping `file`, and the page shows snackbar "Upload cancelled"; `cancel()` method on the controller.
- Produces (`fakes.dart`): `class FakeUploadTransport implements UploadTransport { FakeUploadTransport({required this.events, this.response, this.error, this.gap = Duration.zero, this.cancelMidway = false}); final List<(int, int)> events; final RawResponse? response; final Object? error; final List<Map<String, String>> headersSeen = []; String? fieldSeen; }` — emits each event, waiting `gap` between them (tests drive with `tester.pump(gap)`), throws `UploadCancelled` as soon as the token is cancelled when `cancelMidway`, then returns `response` or throws `error`.

- [ ] **Step 1: Write the failing tests**

```dart
// upload_transport_test.dart
test('ApiClient.upload passes headers and field name to the transport and decodes the body', ...);  // headersSeen.single == {'X-VibeScan': '1', 'Accept': 'application/json'}; fieldSeen == 'file'; UploadResult.uploadId
test('a 413 raw response becomes the existing ApiException with the zip hint', ...);
test('the io transport sends a multipart request through MockClient', ...);
test('UploadSpeed: EMA over 2 s, eta hidden in the first second and at zero speed', ...);  // fake clock
test('formatDuration', ...);
// upload_progress_test.dart (new scan page harness of new_scan_page_test.dart over pumpRouted/pumpHost from test/support/harness.dart L68/L111; apiClientProvider → ApiClient(base: Uri.parse('http://127.0.0.1:8000'), inner: recordingClient(...), uploadTransport: fake) — apiWith (harness.dart L27) has no transport parameter, so the client is built inline)
testWidgets('the bar follows the events and the text reads 12.0 MB of 48.0 MB', ...);  // events (12 MiB,48 MiB),(48,48): value 0.25 then indeterminate + 'Checking the archive…', upload-cancel gone
testWidgets('cancel midway returns to idle with the file kept and no scan created', ...);  // Review Focus 4
testWidgets('a 413 after full progress keeps the file and shows the hint', ...);           // Review Focus 4
testWidgets('semantics label updates at most every 10 percent', ...);
```

- [ ] **Step 2: Implement** per Interfaces.
- [ ] **Step 3: Push and watch (run 1 of ≤ 2)** — commit `feat(upload): XHR upload transport with real progress, speed, ETA and cancel behind an UploadTransport seam`; push `feat/m7-F05`. RED evidence: `ApiClient` has no `uploadTransport`; `upload-bar` does not exist on `main`.

---

### Task M7-F06: Kind slots (`waitingExtra`, `stateLabel`, filter scope, rows scope), network/email adoption, the retention-days field

**Files:**
- Create: `frontend/lib/features/scan_kinds/noncode_filter.dart`, `frontend/lib/features/scan_kinds/noncode_rows.dart`
- Modify: `frontend/lib/features/scan_kinds/scan_kind.dart` (L45–78: three members), `frontend/lib/features/scan_kinds/registry.dart` (append `kindStateLabel`), `frontend/lib/features/scan_kinds/noncode_scan_view.dart` (L72–78 title → `kindStateLabel`; the `waitingExtra` widget between the steps and `EgressTail` L88), `frontend/lib/features/scan_kinds/noncode_results_shell.dart` (`_header` L82–96; `_rows` L124–158; `build` L160–185: scopes, filter chip, "Other findings"), `frontend/lib/core/status.dart` (`StatusLabel` L382–410: `String? label`), `frontend/lib/features/dashboard/dashboard_page.dart` L350, `frontend/lib/features/projects/project_detail_page.dart` L457, `frontend/lib/features/scan_progress/step_log.dart` L473 (pass `label: kindStateLabel(scan)`), `frontend/lib/features/network/network_kind.dart` (`networkKind`: `waitingExtra`, `stateLabel`; `networkStateLine` L63–96 drops the label part), `frontend/lib/features/network/network_copy.dart` (append `kConnectionLimits`), `frontend/lib/features/network/targets_ports_section.dart` (L342–347 and L383: Issues becomes a button), `frontend/lib/features/email/email_kind.dart` (`stateLabel`, `ownsFindingRows: true`), `frontend/lib/features/email/email_results.dart` (`_DomainSection` L260–290 drops its own findings map), `frontend/lib/features/email/record_card.dart` (`RecordCard` L56–60 loses `findings`; L103 `_IssueLine` → `rows.row(f)`), `frontend/lib/core/models.dart` (`ScanSummary.egressCount: int?`; `AppSettings.noncodeRetentionDays: int` default 90, in `fromJson`/`toJson`), `frontend/lib/features/settings/settings_page.dart` (`_SettingsFormState` L661–720: a second controller; the storage block L944–975: the new field), `frontend/test/support/fakes.dart` (`fakeScan(egressCount:)`, `fakeSettings(noncodeRetentionDays:)`), `frontend/test/features/settings_page_test.dart` (`settingsJson` L32–47 gains `'noncode_retention_days': 90` — it carries `retention_hours` today and no `network_enabled`)
- Test: `frontend/test/features/scan_kinds/kind_slots_test.dart`, `frontend/test/features/network/issues_filter_test.dart`, `frontend/test/features/email/record_card_rows_test.dart`, `frontend/test/features/settings_page_test.dart` (append), `frontend/test/features/dashboard_page_test.dart` (append), existing `network_kind_test.dart`/`email_results_test.dart` adjusted for the new signatures

**Interfaces:**
- Produces (`scan_kind.dart`): `typedef WaitingExtra = Widget? Function(BuildContext, ScanSummary scan);` `ScanKindUi({..., this.waitingExtra = _noWaitingExtra, this.stateLabel = _noStateLabel, this.ownsFindingRows = false})` with `final WaitingExtra waitingExtra; final String? Function(ScanSummary scan) stateLabel; final bool ownsFindingRows;` (`const` constructor keeps compiling for `emailKind` and `testKind`).
- Produces (`registry.dart`): `String kindStateLabel(ScanSummary scan) => kScanKinds[scan.kind]?.stateLabel(scan) ?? scanStateLabel(scan);`
- Produces (`noncode_filter.dart`): `class NonCodeFilter { const NonCodeFilter(this.label, this.ids); final String label; final Set<int> ids; }` `class NonCodeFilterScope extends InheritedNotifier<ValueNotifier<NonCodeFilter?>> { static ValueNotifier<NonCodeFilter?> of(BuildContext c); }` (asserts an ancestor).
- Produces (`noncode_rows.dart`): `abstract class NonCodeRows { List<Finding> get items; Widget row(Finding f); void claim(int id); }` `class NonCodeRowsScope extends InheritedWidget { static NonCodeRows of(BuildContext c); }`.
- Produces (shell): wraps its body in both scopes; its `NonCodeRows` builds `FindingRow`s wired to `_expanded`, `_busy`, `_triage` and (after M7-F03) the selection; when `kind.ownsFindingRows` the kind's sections render first and the flat list shows only unclaimed rows under a `Text('Other findings', key: Key('noncode-other-findings'))` (hidden when none); when a filter is set the list shows only `filter.ids` with a chip key `noncode-filter-chip` `Showing N findings for <label> · Show all` (semantics `Showing N findings for <label>, show all`), or `No findings on this page for <label> · Show all` when none match; the header line becomes `'$label · ${kindStateLabel(scan)} · finished $finished'`; the list has `key: Key('noncode-findings-list')` for `Scrollable.ensureVisible`.
- Produces (`noncode_scan_view.dart`): renders `kind.waitingExtra(context, scan)` (when non-null) in a `KeyedSubtree(key: Key('kind-waiting-extra'))` between the steps and `EgressTail`; the title line uses `kindStateLabel(scan)` under the label.
- Produces (`status.dart`): `StatusLabel({..., this.label})` — `label ?? scanStateLabel(scan)` on the first line.
- Produces (network): `const Map<String, int> kConnectionLimits = {'loopback': 400, 'private': 400, 'public': 250};` — the values are `NetworkCaps.max_connections` of `NETWORK_CAPS` in `backend/app/netpolicy.py` L287–289 (verified: 400 / 400 / 250); the Dart constant carries a one-line comment naming that source, and F06 re-reads those three lines before committing; `Widget? networkWaitingExtra(BuildContext c, ScanSummary scan)` → `Text('Connections · $n of $limit', key: Key('network-connections-line'))` with `n = scan.egressCount ?? 0`, `limit = kConnectionLimits[scan.target?['scope']]`, or `Connections · $n` when the scope is unknown; `String? networkStateLabel(ScanSummary scan)` → `'Checking <label>'` (active), `'Check stopped'` (failed), `'Stopped by you'` (cancelled), `'Nothing answered'` / `'Exposed services found'` / `'Nothing exposed found'` (done, same branches as today's `networkStateLine`); `networkStateLine` returns only what followed the ` — ` (e.g. `'3 issues on nas.local'`, `'nas.local did not answer on any checked port — it may be off, or a firewall drops connections'`, the step name while checking, the error text when failed, null when there is nothing to add). `TargetsPortsSection`: the Issues cell/line becomes `TextButton(key: Key('port-issues-<port>'), ...)` with semantics `Show N issues for port <port>` when `findingIds` is non-empty (plain text for 0) → `NonCodeFilterScope.of(context).value = NonCodeFilter('Port <port>', ids)` then `Scrollable.ensureVisible` on the list key.
- Produces (email): `String? emailStateLabel(ScanSummary scan)` → `'Checking <domain>'`, `'Check stopped'`, `'Stopped by you'`, `'Issues found'`, `'No issues in what was checked'` (done, no open findings, coverage partial), `'No issues found'`, `'Nothing checked'` (incomplete); `emailKind` gets `stateLabel: emailStateLabel, ownsFindingRows: true`; `RecordCard({required this.record})` renders `NonCodeRowsScope.of(context).row(f)` for each finding of `record.findingIds` (claiming them) in place of `_IssueLine`; `_DomainSection` no longer reads `nonCodeFindingsProvider`.
- Produces (settings): `TextField` key `settings-noncode-retention` + `FilledButton.tonal` key `settings-noncode-retention-save` under the label `Keep network and email checks for (days)`, subtitle `Code scans keep their results; only their extracted code is removed after the hours above.`; PATCH `{'noncode_retention_days': n}`; the same `_patch`/`_adopt` flow as hours.

- [ ] **Step 1: Write the failing tests**

```dart
// kind_slots_test.dart (testKind gains waitingExtra/stateLabel/ownsFindingRows params)
testWidgets('waitingExtra renders between the steps and the egress tail', ...);   // kind-waiting-extra present; default kind → absent
testWidgets('kindStateLabel prefers the kind and falls back to scanStateLabel', ...);
testWidgets('the shell filters rows through NonCodeFilterScope and shows the chip', ...);  // 5 rows, filter {2,4} → two FindingRows, chip 'Showing 2 findings for Port 5432 · Show all'; tap → all five
testWidgets('a stale filter shows the no-findings chip', ...);
testWidgets('ownsFindingRows: claimed rows leave the flat list; unclaimed sit under Other findings', ...);
// issues_filter_test.dart
testWidgets('tapping port-issues-5432 filters the list and scrolls it into view', ...);
testWidgets('the Connections line counts egress against the scope limit', ...);  // egressCount 12, scope private → 'Connections · 12 of 400'; unknown scope → 'Connections · 12'
test('network state labels and lines are split', ...);  // done with 3 open → label 'Exposed services found', line '3 issues on nas.local'
// record_card_rows_test.dart
testWidgets('record cards render full FindingRows with triage and expansion', ...);  // triage-false-positive inside email-record-shop.dev-0 calls PATCH; expanding one row collapses another
test('email state labels', ...);
// settings_page_test.dart
testWidgets('saving the non-code retention days PATCHes one key and adopts the answer', ...);  // enter 30 → body {'noncode_retention_days': 30}
// dashboard_page_test.dart
testWidgets('recent network rows show the kind state label', ...);  // 'Exposed services found'
// kind_slots_test.dart (continued): §10.3 wants the label on all three surfaces, so project detail and the step log each get one assertion
testWidgets('project detail scan rows show the kind state label', ...);   // ProjectDetailPage with a done network scan (3 open) → text 'Exposed services found', not 'Done'
testWidgets('the step log header shows the kind state label', ...);       // StepLogPage for a cancelled email scan → 'Stopped by you'
```

- [ ] **Step 2: Implement** per Interfaces.
- [ ] **Step 3: Push and watch (run 1 of ≤ 2)** — commit `feat(scan-kinds): waitingExtra, stateLabel and ownsFindingRows slots, filter and rows scopes; network Connections line and Issues filter; email record cards with full rows; non-code retention setting`; push `feat/m7-F06`. RED evidence: `ScanKindUi` has no such members on `main`; `kindStateLabel` undefined.

---

### Task M7-F07: Responsive and accessibility pass, `test/responsive/`

**Files:**
- Create: `frontend/test/responsive/pump_at.dart`, `frontend/test/responsive/fixtures.dart`, `frontend/test/responsive/pages_test.dart`, `frontend/test/responsive/results_layout_test.dart`, `frontend/test/responsive/keyboard_test.dart`, `frontend/test/responsive/semantics_test.dart`
- Modify: `frontend/lib/core/format.dart` (append `middleEllipsis`), `frontend/lib/features/results/results_page.dart` (header L260–300: `FocusTraversalGroup(policy: OrderedTraversalPolicy())` + `FocusTraversalOrder` on Back/Select/Export/More/view switch/search/category/segments; ≤ 430 px: `ExportMenu(compact: true)`, search full width with the category menu as its leading icon button, the segment switcher inside a `table-scroll` box; ≥ 1440 px: two-column body, left column 360 px fixed), `frontend/lib/features/results/bulk_bar.dart` (`compact` at ≤ 430 px; focus moves to its first button on appear and back to the last focused row on hide), `frontend/lib/features/results/count_tiles.dart` (horizontal `table-scroll` box below 390 px), `frontend/lib/features/results/routes_view.dart` (matrix in a `table-scroll` box with `Scrollbar`), `frontend/lib/features/network/targets_ports_section.dart` (L330: the `SingleChildScrollView` gets `key: Key('table-scroll')` and a `Scrollbar`), `frontend/lib/features/results/finding_row.dart` (title `maxLines: 2`; file path through `middleEllipsis(path, 48)`), `frontend/lib/features/settings/settings_page.dart` (≤ 430 px: single-column cards, full-width model dropdown, stacked retention fields), `frontend/lib/features/dashboard/dashboard_page.dart` and `at_a_glance.dart` (≤ 430 px: 96 px ring, bars under it, full-width rows; ≥ 1440 px: tiles in one row of four), `frontend/lib/features/shell/app_shell.dart` (`VsSidebar`: between 800 and 1000 px hide the Projects shortcuts), `frontend/test/core/contrast_test.dart` (append the bulk-bar and chip pairs: `label`/`tintText` on `glass`, `amberText` on `amberBackground`)
- Test: the six files under `test/responsive/`

**Interfaces:**
- Produces (`format.dart`): `String middleEllipsis(String text, int max)` — unchanged when `text.length <= max`; else the first `max - 1 - tail` chars + `…` + the last `tail` chars where `tail = min(16, max ~/ 2)`; the file name after the last `/` is kept whole when it fits in `tail`.
- Produces (`pump_at.dart`): `const List<Size> kCheckedSizes = [Size(360, 740), Size(390, 844), Size(430, 932), Size(800, 1280), Size(1440, 900), Size(1920, 1080)];` `Future<void> pumpAt(WidgetTester tester, Size size, Widget page, {List<Override> overrides = const [], List<RouteBase>? routes, String initial = '/'})` (sets `tester.view.physicalSize`/`devicePixelRatio = 1`, tears down, pumps through `pumpRouted`/`pumpHost`); `void expectNoOverflow(WidgetTester tester)` (`tester.takeException()` is null); `void expectNoHorizontalPageScroll(WidgetTester tester)` — `find.byWidgetPredicate((w) => w is Scrollable && axisDirectionToAxis(w.axisDirection) == Axis.horizontal)`, each must have an ancestor `Key('table-scroll')` (`find.ancestor(of: ..., matching: find.byKey(const Key('table-scroll')))` non-empty); `bool usesRail(WidgetTester tester)` (`shell-rail` present and `shell-bar` absent).
- Produces (`fixtures.dart`): `codeScan60()` (flask-vibe-like, 60 findings across severities, 12-category coverage, routes summary), `networkScan3()` (three targets, ports with findingIds), `emailScan2()` (two domains, records with findingIds), and `recordingClientFor(scan, findings)` answering `/api/scans/:id`, `/findings`, `/segments`-equivalent counts, `/api/health`, `/api/settings`, `/api/projects`, `/api/stats/overview`, `/api/scans/:id/diagnostics`, `/api/about`.
- Rules enforced (R124): no overflow and no horizontal page scroll on dashboard, new scan (with the upload stage), results code shell (bulk bar + Export + More menus open), results non-code shells, finding row expanded, routes view, diagnostics, settings, about at every `kCheckedSizes`; rail at 800, bottom bar at 799; two-column results at 1440; `ExportMenu(compact: true)` at 430 (an `IconButton` with tooltip "Export", no "Export" text); bulk bar compact at 430 (no `bulk-accepted-risk`, `bulk-more` present), all five inline at 800; Projects shortcuts hidden at 900 and shown at 1100; focus order on results `app-back → results-select → results-export → results-more → results-view → results-search → results-category → segments → [bulk-bar] → rows`; `Escape` leaves selection mode; `Enter`/`Space` open the menus, arrows move, `Escape` closes; checkboxes have ≥ 44 px hit boxes (`tester.getSize(find.byKey(Key('select-1'))) >= Size(44, 44)`); semantics labels per spec §11.2 (`Select: <title>`, `N selected` live region, `Export report`, `More actions`, `Uploading, N percent`, `Cancel upload`, `Show N issues for port P`, `Copy diagnostics as text`, `Showing N findings for <label>, show all`); `middleEllipsis` keeps the file name.

- [ ] **Step 1: Write the failing tests** (~40 cases)

```dart
// pages_test.dart — for each (page, size) in pages × kCheckedSizes
testWidgets('$name at ${size.width}: no overflow, no horizontal page scroll', (tester) async {
  await pumpAt(tester, size, page, overrides: overrides);
  expectNoOverflow(tester);
  expectNoHorizontalPageScroll(tester);
});
testWidgets('rail at 800 and bottom bar at 799', ...);
// results_layout_test.dart
testWidgets('two-column results at 1440, single column at 1200', ...);        // Key('results-left-column') width == 360 at 1440; absent at 1200
testWidgets('Export collapses to an icon and the segments scroll inside table-scroll at 430', ...);
testWidgets('bulk bar is compact at 430 and full at 800', ...);
testWidgets('projects shortcuts hide between 800 and 1000', ...);
test('middleEllipsis keeps the file name', () {
  expect(middleEllipsis('src/app/controllers/very/long/path/to/settings_controller.py', 40), endsWith('settings_controller.py'));
  expect(middleEllipsis('short.py', 40), 'short.py');
});
// keyboard_test.dart
testWidgets('focus order on results is header, bulk bar, rows', ...);          // sendKeyEvent(LogicalKeyboardKey.tab) repeatedly; FocusManager.instance.primaryFocus!.context!.widget keys in order
testWidgets('Escape leaves selection mode; Enter opens the Export menu and arrows move', ...);
testWidgets('a menu focuses its first item on open', ...);                      // §11.2: Enter on results-export → FocusManager.instance.primaryFocus is inside export-sarif; same for results-more → menu-step-log and bulk-more → its first item
testWidgets('the bulk bar takes focus when it appears and gives it back to the last row when it hides', ...);  // focus a row's select-2, enter selection so the bar appears → primaryFocus inside bulk-bar (its first button); Escape/Clear hides it → primaryFocus back on the row that held it
testWidgets('checkbox hit box is at least 44 px', ...);
// semantics_test.dart
testWidgets('every new control has its semantics label', ...);                  // the list in Rules enforced, via tester.getSemantics(find.byKey(...)) matchesSemantics(label: ...)
```

- [ ] **Step 2: Implement** the layout changes per Files/Rules enforced (the tests name the keys: `results-left-column`, `table-scroll` on each horizontal scrollable, `compact` flags).
- [ ] **Step 3: Push and watch (run 1 of ≤ 3)** — commit `feat(ui): responsive and accessibility pass — no horizontal page scroll at 360–1920, focus order, semantics labels, compact header and bulk bar`; push `feat/m7-F07`. RED evidence: on `plan/m7` before this task the targets table's scroll view has no `table-scroll` key and the two-column key does not exist, so `expectNoHorizontalPageScroll` and the layout tests fail.

---

### Task M7-F08: `/about` and the Semgrep rule-prefix families

**Files:**
- Create: `frontend/lib/features/about/about_page.dart`, `frontend/lib/features/about/about_copy.dart`
- Modify: `frontend/lib/core/api_client.dart` (append `about`), `frontend/lib/core/models.dart` (append `AboutPackage`, `AboutTools`, `AboutInfo`), `frontend/lib/app.dart` (route `/about` after `/settings` L99), `frontend/lib/features/settings/settings_page.dart` (`SettingsPage` L459–552: a last `ListTile` key `settings-about` "About VibeScan" → `context.push('/about')`), `frontend/lib/features/shell/app_shell.dart` (`_Lockup` L181–215: `Tooltip(message: 'VibeScan $kUiVersion · About')` around the lockup; the tap stays Home), `frontend/lib/core/families.dart` (append `kRulePrefixFamilyOf`, `kCategoryDefaultFamily`; `familyFor` gains `category`), `frontend/lib/features/results/finding_row.dart` L358 (`familyFor(f.ruleId, category: f.category)`), `frontend/lib/core/families.dart::topFamilies` (pass `rule.category` when `TopRule` has it; else unchanged), `frontend/test/support/fakes.dart` (`fakeAboutJson()`)
- Test: `frontend/test/features/about/about_page_test.dart`, `frontend/test/core/families_prefix_test.dart`

**Interfaces:**
- Consumes: `GET /api/about` (M7-B05 shape), `healthProvider` (`Health.version`, `dataDir`, `semgrep.available`, `bandit.available`, `ollama.model`), `kUiVersion`, `SonarMark`, `showLicensePage`, `Clipboard.setData`, `defaultTargetPlatform`.
- Produces (`models.dart`): `class AboutPackage { final String name; final String version; final String license; final String homepage; }`, `class AboutTools { final String? semgrepVersion; final String? banditVersion; final String? ollamaVersion; final String? ollamaModel; }`, `class AboutInfo { final String version; final List<AboutPackage> pythonPackages; final AboutTools tools; final String noticesFile; factory AboutInfo.fromJson(Map<String, Object?> json); }`.
- Produces (`api_client.dart`): `Future<AboutInfo> about()`; provider `aboutProvider = FutureProvider.autoDispose<AboutInfo>` in `about_page.dart`.
- Produces (`about_copy.dart`, all `const`): `kNeverDoes = ['runs your code', 'sends your code anywhere', 'connects to the internet after setup unless you start a network or email check', 'stores anything outside the data folder']`; `kCredits` (Semgrep and its Registry rules · Semgrep Rules License v1.0; Bandit (PyCQA) · Apache-2.0; Ollama · MIT; Qwen2.5-Coder (Alibaba Cloud) · Apache-2.0; Inter (Rasmus Andersson) · SIL OFL 1.1; JetBrains Mono · SIL OFL 1.1; Flutter · BSD-3-Clause); `kRepoUrl = 'https://github.com/muhammadumer-waheed/vibescan'`; `kLicenceLine = 'MIT licence · © 2026 Muhammad Umer Waheed'`; `kVersionMismatch = 'The page and the backend are different versions; restart with run'`.
- Produces (`about_page.dart`): `class AboutPage extends ConsumerWidget` — `Scaffold` with `AppBackButton(fallback: '/settings')`, title "About"; sections: `SonarMark(size: 96)`, "VibeScan", `Text('Version $kUiVersion', key: Key('about-version'))`, `Text('UI $kUiVersion · backend ${health.version ?? '—'}', key: Key('about-versions'))`, amber `Text(kVersionMismatch, key: Key('about-version-mismatch'))` only when both are known and differ; `kLicenceLine`; `SelectableText(kRepoUrl)` monospace with `IconButton` key `about-copy-repo` (tooltip "Copy repository address"; never a link); **What it never does** (four `ListTile`s); **Open-source licences**: `FilledButton.tonal` key `about-dart-licences` "Flutter and Dart packages" → `showLicensePage(context: context, applicationName: 'VibeScan', applicationVersion: kUiVersion)`, `ExpansionTile` key `about-python-packages` "Python packages" listing `name version · license` (each through `escapeControlChars`), the line `The full list is in THIRD_PARTY_NOTICES.md in the VibeScan folder`; **Credits** (`kCredits`); **Diagnostics for this install**: data folder (`health.dataDir`), Semgrep/Bandit available, `OutlinedButton` key `about-copy-support` "Copy support info" (version line, `defaultTargetPlatform.name`, capabilities, model) then snackbar "Copied".
- Produces (`families.dart`): `const Map<String, String> kRulePrefixFamilyOf` (≥ 25 Semgrep prefixes, the builder picks them from the vendored rule ids; must include `python.django.security.injection.sql` → `sql_injection`, `javascript.express.security.audit.xss` → `xss`, `generic.secrets` → `hardcoded_secret`, `python.flask.security.audit.debug-enabled` → `debug_mode`, `python.lang.security.audit.dangerous-subprocess-use` → `shell_injection`, `python.lang.security.deserialization` → `unsafe_deserialization`); `const Map<String, String> kCategoryDefaultFamily` (one entry per `kCategoryIds` value that has a family in `kRuleFamilies`, e.g. `injection → sql_injection`, `xss → xss`, `secrets → hardcoded_secret`; categories without one are absent); `RuleFamily? familyFor(String ruleId, {String? category})` (R123 says `familyOf`; the existing name stays) — exact `kRuleFamilyOf` → the longest key of `kRulePrefixFamilyOf` that is a dot-boundary prefix of `ruleId` (equal, or followed by `.`) → `kCategoryDefaultFamily[category]` → null.

- [ ] **Step 1: Write the failing tests**

```dart
// families_prefix_test.dart
test('longest dot-boundary prefix wins', () {
  expect(familyFor('python.django.security.injection.sql.sql-injection-using-raw')!.id, 'sql_injection');
  expect(familyFor('javascript.express.security.audit.xss.direct-response-write')!.id, 'xss');
  expect(familyFor('generic.secrets.security.detected-aws-key')!.id, 'hardcoded_secret');
  expect(familyFor('python.flask.security.audit.debug-enabled')!.id, 'debug_mode');
  expect(familyFor('python.flask.security.audit.debug-enabledx'), isNull);   // not a dot boundary
  expect(familyFor('B608')!.id, 'sql_injection');                              // Bandit still first
  expect(familyFor('vibescan.custom.unknown', category: 'injection')!.id, 'sql_injection');
  expect(familyFor('vibescan.custom.unknown'), isNull);
});
test('the prefix table has at least 25 entries and every family exists', ...);
// about_page_test.dart (pumpRouted with /about and /settings; fake health version '1.0.0'; fake /api/about)
testWidgets('renders version, never-does, credits and the sorted Python list', ...);
testWidgets('shows the mismatch note when the backend says 0.9.9', ...);     // kUiVersion is 'dev' in tests, so AboutPage(uiVersion: '1.0.0') is pumped and the fake health says 0.9.9
testWidgets('the licence button opens LicensePage', ...);                      // find.byType(LicensePage)
testWidgets('copy buttons write to the clipboard; the repository is text, not a link', ...);  // no InkWell/launcher around kRepoUrl; clipboard text == kRepoUrl
testWidgets('Copy support info writes the version line, platform, capabilities and model', ...);  // §14.2 item 5: clipboard text contains 'VibeScan UI 1.0.0 · backend 1.0.0', 'platform: ${defaultTargetPlatform.name}', 'semgrep: available', 'bandit: available', 'model: qwen2.5-coder:7b', 'data: <health.dataDir>'; snackbar 'Copied'
testWidgets('settings has the About row and the rail tooltip names the version', ...);
testWidgets('semantics labels on the copy buttons', ...);
```

- [ ] **Step 2: Implement** per Interfaces (`AboutPage({super.key, this.uiVersion = kUiVersion})`).
- [ ] **Step 3: Push and watch (run 1 of ≤ 2)** — commit `feat(about): /about page with versions, licences, credits and support info; Semgrep rule-prefix families`; push `feat/m7-F08`. RED evidence: no `/about` route, `familyFor` has no prefix table on `main`.

---

### Task M7-D01: README rewrite (brother first, portfolio reader second)

**Files:**
- Modify: `README.md` (full rewrite, keeping every pinned string), `backend/tests/unit/test_readme.py` (append)
- Test: `backend/tests/unit/test_readme.py`

**Interfaces:**
- Consumes: the exact `setup.ps1` `Invoke-Step` names (read them from `setup.ps1` before writing; spec §13.1 item 3 lists the eleven), `run.ps1`'s "[run] VibeScan is running at" line and the single-instance message, the Troubleshooting rows of today's README, spec §13.1 structure 1–13, the badge line from M7-B01.
- Produces: the section order (exact `##` headings): `Quick start — Windows 10/11`, `Quick start — macOS / Linux`, `Your first scan`, `The three kinds of check`, `Exports and triage`, `What setup downloads (and where it goes)`, `Data on your disk`, `What happens when you close the window`, `Troubleshooting`, `Uninstall`, `For developers`, `Security`, `Licence`; a `## Quick start` anchor is kept as the parent heading of the two quick starts (the existing test asserts `## Quick start` and `## Safety`: `## Safety` becomes `## Security` — update the test's order assertion to `Quick start < Troubleshooting < Security`); screenshots block with `docs/screenshots/dashboard.png`, `results.png`, `finding-expanded.png`, `network-results.png` and an HTML comment `<!-- screenshots are placeholders until captured from the preview server (spec §13.1.1) -->`; a "More screenshots" line naming the other nine; the four new Troubleshooting rows of §13.1 item 10; the Job Objects paragraph; the developer section (layout, `uv run pytest`, `flutter test` in CI, build stamp, bundle rebuild, CI minutes, `scripts/third_party_notices.py`).

- [ ] **Step 1: Write the failing tests** (append to `test_readme.py`)

```python
def test_readme_m7_sections_in_order():
    text = README.read_text(encoding="utf-8")
    heads = ["## Quick start", "## Your first scan", "## The three kinds of check", "## Exports and triage",
             "## What happens when you close the window", "## Troubleshooting", "## Uninstall", "## For developers", "## Security", "## Licence"]
    positions = [text.index(h) for h in heads]
    assert positions == sorted(positions)

def test_readme_names_the_setup_steps_and_screens():
    text = README.read_text(encoding="utf-8")
    for needle in ("Setup complete. Double-click run.cmd", "already set up", "[run] VibeScan is running at http://127.0.0.1:8000",
                   "VibeScan is already running (pid", "More info", "Run anyway", "press Enter", "Export menu", "SARIF",
                   "Diagnostics", "Copy as text", "Job Object", "SECURITY.md", "THIRD_PARTY_NOTICES.md",
                   "docs/screenshots/dashboard.png", "docs/screenshots/results.png", "docs/screenshots/finding-expanded.png",
                   "docs/screenshots/network-results.png", "The upload bar stops at 100", "A scan found less than expected"):
        assert needle in text, needle
    assert "(coming)" not in text and "in development" not in text
```

Also change the existing order assertion to `## Security`.

- [ ] **Step 2: Run to verify they fail** — `uv run pytest tests/unit/test_readme.py -q` → FAIL.
- [ ] **Step 3: Write the README** per Interfaces (every string of `test_readme_quick_start_is_final_and_names_the_launchers` and `test_readme_documents_extract_all_nesting_uninstall_and_linux_ollama` stays verbatim).
- [ ] **Step 4: Run to pass, then the gates.**
- [ ] **Step 5: Commit** — `docs(readme): rewrite for the brother and a portfolio reader — exact setup prompts, screenshots, exports, diagnostics, Job Objects, developer notes [skip ci]`

---

### Task M7-D02: SECURITY.md

**Files:**
- Create: `SECURITY.md`
- Modify: `backend/tests/unit/test_readme.py` (append one test)
- Test: `backend/tests/unit/test_readme.py`

**Interfaces:**
- Consumes: spec §13.2 sections 1–7; the intake rules (`backend/app/intake/`), `app/security.py` header names, `winjob.py`, `jobs/procs.py` (psutil memory watchdog: `default_memory_cap`, `tree_rss`, `killed_for_memory`; the timeout; `kill_tree`), `netpolicy` (`VIBESCAN_NETWORK_OFF`), `scripts/doctor.py --check-egress`, the retention settings of M7-B04.
- Produces: `SECURITY.md` with exactly these `##` headings in order: `Scope`, `Threat model`, `Network behaviour`, `Data locations and retention`, `Process isolation`, `Reporting a vulnerability`, `Supported versions`. Q1 default (spec §20): reporting goes through GitHub private vulnerability reporting on `muhammadumer-waheed/vibescan`, acknowledgement within 14 days, no bounty, credit in release notes on request; `Supported versions`: `1.x` latest only. The threat-model section names what is **not** defended: a compromised local user account, a malicious Ollama binary or model file, Semgrep/Bandit supply-chain compromise beyond `uv.lock` pinning, a browser that ignores the headers.

- [ ] **Step 1: Write the failing test**

```python
def test_security_md_sections_and_facts():
    text = (REPO_ROOT / "SECURITY.md").read_text(encoding="utf-8")
    heads = ["## Scope", "## Threat model", "## Network behaviour", "## Data locations and retention",
             "## Process isolation", "## Reporting a vulnerability", "## Supported versions"]
    positions = [text.index(h) for h in heads]
    assert positions == sorted(positions)
    for needle in ("X-VibeScan", "Sec-Fetch-Site", "connect-src 'self'", "VIBESCAN_NETWORK_OFF", "doctor.py --check-egress",
                   "retention_hours", "noncode_retention_days", "Job Object", "kill", "memory watchdog", "private vulnerability reporting",
                   "never executed", "zip-slip", "nosniff", "attachment", "1.x"):
        assert needle in text, needle
    assert "bounty" in text.lower()
```

- [ ] **Step 2: Run to verify it fails** — `uv run pytest tests/unit/test_readme.py -q` → FAIL (`FileNotFoundError`).
- [ ] **Step 3: Write `SECURITY.md`** per Produces; every claim checked against the code it names (no feature is described that the repository does not have). In particular spec §13.2 item 5's "RLIMIT on POSIX" is wrong — `grep -rn "RLIMIT\|setrlimit\|import resource" backend/app` finds nothing; memory is capped by the psutil RSS watchdog in `jobs/procs.py` (plus the timeout and `kill_tree`; Job Objects on Windows in `winjob.py`) — so SECURITY.md must not mention RLIMIT; write "memory watchdog" (the spec line was amended in the same review).
- [ ] **Step 4: Run to pass, then the gates.**
- [ ] **Step 5: Commit** — `docs(security): SECURITY.md — scope, threat model, network behaviour, data and retention, process isolation, reporting [skip ci]`

---

### Task M7-D03: Generated notices with the CI Dart list, release notes, BACKLOG sweep, product spec §21 item 9

**Files:**
- Create: `docs/releases/v1.0.0.md`
- Modify: `docs/THIRD_PARTY_DART.txt` (replaced by the `dart-licenses` artifact of the `plan/m7` build run, decision 12), `THIRD_PARTY_NOTICES.md` (regenerated with `--write`), `docs/superpowers/BACKLOG.md` (remove: the three "Deferred from M2" lines' third item, the five "Deferred from M5 and M6" slot/purge lines, the "Exports: SARIF and Markdown (M7)" product line; add under "Product features": "A server-side filter body for bulk triage", "Export of AI explanations and fixes into the Markdown body", "SARIF fixes[] with concrete replacements", "A history rewrite to drop the old CanvasKit blobs from git clone"), `docs/superpowers/specs/2026-10-16-vibescan-design.md` L287 (item 9 → `9. ~~Lottie Simple License exact wording and chosen animation URLs (M7).~~ Resolved 2026-11-06: no Lottie; the UI's animations are drawn in code (M7 contract R116).`), `backend/tests/unit/test_version.py` (append), `backend/tests/unit/test_readme.py` (append)
- Test: `backend/tests/unit/test_version.py`, `backend/tests/unit/test_readme.py`

**Interfaces:**
- Produces (`docs/releases/v1.0.0.md`): first line `# VibeScan 1.0.0` then the spec §14.3 draft verbatim (the quoted block, un-quoted), ending with the "Full details" line.
- Produces (tests): `test_release_notes_first_line_names_the_version` (first line of `docs/releases/v1.0.0.md` ends with `VERSION`); `test_backlog_no_longer_lists_shipped_items` (`"Prune unused CanvasKit"`, `"ScanKindUi.waitingExtra"`, `"never purged automatically"`, `"Exports: SARIF and Markdown (M7)"`, `"explainer tables for Semgrep rule prefixes"` absent from BACKLOG; `"never executed on Windows"` replaced by `"build_frontend.ps1 -From"`); `test_product_spec_item_9_is_struck` (`"Resolved 2026-11-06: no Lottie"` present).

- [ ] **Step 1: Write the failing tests** (above) and run `uv run pytest tests/unit/test_version.py tests/unit/test_readme.py -q` → FAIL.
- [ ] **Step 2: Produce the files** — `gh run download <plan/m7 build run id> -n dart-licenses -D /tmp/m7-dart && cp /tmp/m7-dart/THIRD_PARTY_DART.txt docs/THIRD_PARTY_DART.txt`; `cd backend && uv run python -I ../scripts/third_party_notices.py --write --dart-licenses ../docs/THIRD_PARTY_DART.txt && uv run python -I ../scripts/third_party_notices.py --check --dart-licenses ../docs/THIRD_PARTY_DART.txt` (exit 0); write the release notes; sweep BACKLOG; strike item 9.
- [ ] **Step 3: Run to pass, then the gates.**
- [ ] **Step 4: Commit** — `docs(release): v1.0.0 release notes, third-party notices from the CI Dart list, BACKLOG sweep, product spec item 9 struck [skip ci]`

---

### Task M7-R01: Bundle rebuild on `plan/m7` (controller checklist, R37/R127)

- [ ] Every task above is merged into `plan/m7`; the `scope: backend` dispatch (M7-B05 Step 6) and the one `plan/m7` build run (decision 12) are green.
- [ ] `gh run download <that build run id> -n web-build -D /tmp/m7-web` (already pruned by the CI step); confirm `grep -c 'canvasKitVariant: "full"' /tmp/m7-web/flutter_bootstrap.js` is 1 and `ls /tmp/m7-web/canvaskit` shows only `canvaskit.js canvaskit.wasm`.
- [ ] `scripts/build_frontend.sh --from /tmp/m7-web` (runs without Flutter — this Mac has none; `--from` skips the PATH check and every `flutter` command, so an `ERROR: flutter not found` exit 2 here is a script bug, not a missing tool; prunes again, mirrors into `backend/static/web`, writes `.build-stamp`, prints the size; expected ≤ 15 MB). `git status --short backend/static/web | head` shows the `chromium/`, `webparagraph/`, `skwasm*`, `wimp*`, `*.symbols` deletions.
- [ ] `cd backend && uv run pytest tests/unit/test_static_bundle.py tests/unit/test_check_build_stamp.py -q -rs && python3 -I ../scripts/check_build_stamp.py` → OK, and `test_committed_bundle_is_pruned_and_uses_the_full_variant` reports PASSED, not SKIPPED (the variant line is now in the committed bootstrap, so the globs are asserted for real).
- [ ] Commit `build: rebuild the committed Flutter bundle for M7 (R37) [skip ci]` on `plan/m7`; push. This is the last commit before the PR apart from docs.

### Task M7-R02: PR, merge, the user's Windows run, tag, glob clean-up (controller checklist, spec §17.2)

- [ ] Open the PR `plan/m7 → main` with `docs/releases/v1.0.0.md` as the body; wait for the full run (backend ×2, frontend with the bundle gates incl. the 20 MB check and the Dart licences diff, scripts ×2 incl. the Windows `-From` step, setup-windows) — ≈ 28 min.
- [ ] Dev-Mac verification on a fresh clone of the PR head (spec §17.1 items 3–7): `./setup.sh`, `./run.sh`, `flask-vibe.zip` Full scan, Export (all three, opened), bulk triage + undo, Diagnostics + Copy as text, a 150 MB upload with the progress bar, network this-computer check with the Connections line and the Issues filter, pasted email check with record-card rows; devtools network tab shows only `127.0.0.1`, no CSP violation, downloads create no navigation.
- [ ] Screenshots (Q3): if the user captures them now, add `docs/screenshots/*.png` (≤ 400 KB each) to `plan/m7` in a docs-only commit with `[skip ci]`; else the placeholders ship.
- [ ] Merge with a merge commit; the `main` run green (≈ 28 min).
- [ ] **User**: clean Windows 11 run from the GitHub ZIP of `main` per §17.1 item 8; report the `setup.log` tail, the `/about` version, one SARIF opened in VS Code's SARIF Viewer, a bulk triage, the single-instance message.
- [ ] Q1–Q3 answered or deferred in writing.
- [ ] `git tag -a v1.0.0 -m "VibeScan 1.0.0"` on the merge commit; `git push origin v1.0.0`; GitHub release from `docs/releases/v1.0.0.md` (source archive only).
- [ ] Housekeeping commit on `main` (after `plan/m7` is deleted): remove the `feat/m3-**`, `feat/m5-**`, `feat/m6-**`, `plan/m3-m5-m6**` and `plan/m7**` globs (keep `feat/m7-**` until the lane's branches are deleted, then drop it too); update `BRANCHES` in `test_ci_workflow.py`; the workflow test runs locally, no dispatch; the commit message ends with `[skip ci]` (a `main` push otherwise starts a full run, ≈ 28 min, which the budget does not carry).
- [ ] Memory and ledger notes: released 1.0.0; what remains in BACKLOG.

---

## Waves (cap 5, file-disjoint)

```json
[["M7-B00"],
 ["M7-B01", "M7-D02"],
 ["M7-B02", "M7-B03", "M7-B04", "M7-F01"],
 ["M7-B05", "M7-F04", "M7-F05", "M7-F02"],
 ["M7-F03", "M7-F06", "M7-D01"],
 ["M7-F08"],
 ["M7-F07"],
 ["M7-D03"],
 ["M7-R01"],
 ["M7-R02"]]
```

A wave starts when every task of the previous wave is merged into `plan/m7` (merge commits `[skip ci]`, decision 12). Files are disjoint inside a wave except the declared append-only shared files, where the merge order is fixed and the second to merge rebases: wave 3 — `app/api/schemas.py` and `tests/unit/test_schemas.py` (B03 appends after `FindingPatchIn`, B04 edits the `ScanOut`/`SettingsOut`/`SettingsPatch` blocks; order B04 → B03), `app/main.py` (B02 then B03, one line each); wave 4 — `app/main.py` (B05 one line), `core/api_client.dart` and `test/support/fakes.dart` (F04 appends, F05 edits the constructor and `upload`; order F04 → F05), `core/format.dart` (F02 and F05 append; order F02 → F05), `verdict_row.dart` and `noncode_results_shell.dart` (**F04 → F02**, the spec's order); wave 5 — `noncode_results_shell.dart`, `finding_row.dart`, `core/models.dart`, `fakes.dart` (**F03 → F06**, the spec's order); B05's `ci.yml`/build-script lines land after F01's `--dart-define` lines (wave 3 before 4). After wave 4 the controller runs the `scope: backend` dispatch (B05 Step 6); the wave 7 merge of F07 is pushed without `[skip ci]` and is the one `plan/m7` build run (decision 12); F07 is last among the frontend tasks (spec §18.1).

## CI plan

| Task | Runs allowed | Planned runs | Minutes |
|---|---|---|---|
| M7-B00 | 1 (the `plan/m7` push; frontend job because the workflow changed) | 1 | 5 |
| M7-B01, B02, B03, B04 | 0 (local gates; every commit `[skip ci]`) | 0 | 0 |
| M7-B05 | 1 frontend run (its final push is unmarked: `ci.yml` and `frontend/tool/` change, so format, analyze and test run; no web build) + the one `scope: backend` dispatch after it merges | 2 | 25 |
| M7-F01 | ≤ 2 (the lock commit is `[skip ci]`) | 1 | 5 |
| M7-F02 | ≤ 2 | 1 | 5 |
| M7-F03 | ≤ 3 | 1 | 5 |
| M7-F04 | ≤ 2 | 1 | 5 |
| M7-F05 | ≤ 2 | 1 | 5 |
| M7-F06 | ≤ 2 | 1 | 5 |
| M7-F07 | ≤ 3 | 1 | 5 |
| M7-F08 | ≤ 2 | 1 | 5 |
| Shared frontend fix pool (lane cap 10 runs) | 2 | 2 | 10 |
| `plan/m7` build run = the M7-F07 merge commit pushed without `[skip ci]` (web-build + dart-licenses artifacts) | 1 | 1 | 6 |
| M7-D01, D02, D03 | 0 (every commit `[skip ci]`) | 0 | 0 |
| M7-R01 | 0 (`[skip ci]`) | 0 | 0 |
| M7-R02 | PR full run + `main` run | 2 | 56 |
| Reserve (one more frontend rerun; a partial PR rerun comes out of it too) | — | — | 8 |
| **Total** | | | **150** |

Rules: a frontend task that needs a run beyond its planned one takes it from the shared pool and says so in its report; when the pool is empty it asks the controller before pushing. Backend tasks never dispatch. Nothing under `backend/static/web/**` is committed before M7-R01.
