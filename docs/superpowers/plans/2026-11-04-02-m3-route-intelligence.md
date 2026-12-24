# M3 Route Intelligence and Custom Detectors Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give every code scan a framework-aware route inventory (Flask, FastAPI, Django, Express, Next.js, SvelteKit, Nuxt) built in a hardened child process without executing the upload, and five detectors on top of it (`rate_limit`, `mfa`, `api_auth`, `session`, `exposure`) whose findings flow through dedupe, carry-forward, coverage, scoring, the API and a Routes section on the results page.

**Architecture:** A new package `backend/app/analyzers/` holds a pure, in-process-testable `analyze(src, manifest)` (fact tables over `ast` and our own JS tokenizer, per-framework adapters that emit `Route`/`App`/`Site` records, guard resolution, detectors that emit `RawFinding`s) and a child entry `python -I -m app.analyzers <in> <out>`. The parent side (`app/analyzers/run.py`) launches the child with `run_hardened`, validates its JSON, renders titles and remediation from its own templates, persists drafts and writes `scans.routes_json`; `jobs/pipeline.py` calls it as the `analyzers` phase in the band 76–84. Findings amendments (coverage per category, the analyzer same-line merge rule, carry-forward R50) live in `app/findings/**`; `GET /api/scans/{id}/routes` lives in the new `app/api/routes.py`.

**Tech Stack:** Python 3.13 (`ast`, `json`, `tomllib`, `threading`), the existing `regex` dependency (every pattern on upload text with `timeout=`), FastAPI, SQLAlchemy 2.1 (SQLite WAL), pydantic 2, pytest; Flutter 3.47.7 / Dart 3.13.5 (Riverpod 3, go_router), GitHub Actions for Flutter only.

**Spec:** `docs/superpowers/specs/2026-11-04-vibescan-m3-route-intelligence-design.md` (the plan argues from it; §5–§10 and §14 carry every table this plan cites by number). **Binding contract:** `docs/superpowers/plans/2026-11-04-00-m3-m5-m6-contract.md` (R50–R89; R1–R49 of the earlier contracts still bind) — it wins over the spec. **Foundation (landed on `plan/m3-m5-m6` before the lane branches):** `docs/superpowers/plans/2026-11-04-01-m3-m5-m6-foundation.md` FN2-01..FN2-06 — consumed by the names in its Interfaces blocks, never re-implemented. Also read `docs/superpowers/plans/REVIEW-NOTES.md` and `docs/superpowers/BACKLOG.md`.

## Lane mechanics

- Lane branch `feat/m3-lane`, cut from the foundation commit on `plan/m3-m5-m6`. Every task runs on `feat/m3-lane-<ID>` (`feat/m3-lane-M3-B07`, `feat/m3-lane-M3-F02`) cut from the lane head and merges back into `feat/m3-lane` (contract "Execution order"). The lane that merges into `main` later rebases.
- Backend tasks (`M3-B..`) gate locally only. Frontend tasks (`M3-F..`) gate only in GitHub CI on the push of their task branch (no local Flutter on the dev Mac): format, analyze and test run; the web build is skipped for `-lane-` branches (R83).
- Frontend CI loop: `git push -u origin feat/m3-lane-<ID>`, `gh run list --branch feat/m3-lane-<ID> --event push --limit 1`, `gh run watch <id> --exit-status`, `gh run view <id> --log-failed`. GREEN = every frontend step passes; record the run id and URL in the task's merge note.
- Bundle rule (R37): no task commits `backend/static/web/**` or `.build-stamp`; the bundle is rebuilt once after the last lane merges into `main`.
- Foundation names used here, never redefined: `models.CODE_KIND`, `Scan.kind`; `hooks.register_post_inventory`, `run_post_inventory`, `PostInventoryContext`, `RESERVED_SUMMARY_KEYS` (contains `routes`); `coverage.COVERAGE_REASON_CODES` (12, ending `no_framework_detected`, `framework_unsupported`), `coverage.PARTIAL_REASON_CODES = ("framework_unsupported", "no_framework_detected")`; `store.persist_subject_drafts` (kept untouched); the code-only filters in `carry_forward`, `run_scan`; `runner._mark_crashed(scan_id, hint=CRASHED_HINT)`; `main.OPTIONAL_ROUTER_MODULES` (already lists `"app.api.routes"`); `DiagnosticsOut.extra` (excludes `analyzer`); Dart `ScanSummary.kind/isCode`, `RiskSummary.raw`, `findingLocation`, `kCodeResultsCards`, `ScanResultsRoute`, `resultsFor(ScanSummary, {int? linkedFindingId})`, the two coverage codes and their copy already in `core/status.dart`.

## Global Constraints

- Before any `git push` or `gh` call: `git remote get-url origin` prints `https://github.com/muhammadumer-waheed/vibescan.git` (personal namespace only; never a Careem remote).
- Gates after every backend task, all clean: `cd backend && uv run pytest -q`, `uv run ruff check .`, `uv run ruff check ../scripts`, `uv run ruff format --check .` (run `uv run ruff format .` first; code blocks fix names, inputs and assertions, not layout). Ruff `line-length = 100`, rules `E F I B UP`; `tests/**` exempt from E501 only.
- **Never execute or import the scanned project.** The child never imports, `exec`s, `eval`s, `compile`s to code objects, runs `npm`/`node`/`python` on, or `ast.literal_eval`s upload content. Python is read with `ast.parse` only and constants with our own `const_value` (depth ≤ 8); JS/TS with `jstok`; JSON with `json.loads` (size-capped); YAML, `.env`, nginx/Caddy/Traefik/Terraform with line regexes. Every pattern applied to upload text uses the `regex` module with `timeout=REGEX_TIMEOUT_S` (0.25 s; matcher patterns 0.05 s).
- Child import boundary: modules under `app/analyzers/` other than `run.py` import only the standard library, `regex` and `app.analyzers.*` (a test walks the package). `run.py` is the parent side and may import `app.findings`, `app.jobs`, `app.db`.
- The child runs exactly like Bandit: `[venv_python(), "-I", "-m", "app.analyzers", <in>, <out>]` under `run_hardened(cwd=ws.scratch, env=scanner_env(ws.scratch, proxy=settings.child_proxy_for_tests), memory_cap_bytes=default_memory_cap(), cancel=..., on_tick=...)`; it makes no network call.
- No new Python dependency, no new dev dependency, no new Flutter package (`pyproject.toml`, `uv.lock`, `pubspec.yaml`, `pubspec.lock` untouched); no YAML library, no tree-sitter.
- M3 never edits: `SCHEMA_VERSION`, `db/migrations.py`, `db/models.py`, `jobs/kinds.py`, `jobs/hooks.py`, `app/netpolicy.py`, `app/attest.py`, `app/network/**`, `app/email/**`, `.github/workflows/ci.yml`, `features/settings/settings_page.dart`, `features/scan_new/new_scan_page.dart`, `core/models.dart`, `test/support/fakes.dart`, `main.py`. `pipeline.py` keeps the foundation's `run_post_inventory` call, kind guard and `summary.update(extra)`.
- API changes are additive: no field renamed, retyped or removed; new response fields have defaults; timestamps ISO-8601 UTC `Z`; `scans.routes_json` written only for `kind = 'code'`.
- Every backend string shown in the UI goes through `escapeControlChars`; colour is never the only signal; layouts work at 360 px with a 16 px gutter and no horizontal scroll.
- Analyzer evidence never has a top-level `kind` or `path` key (fingerprint v2 rule key, spec §8.2). Rule ids `vibescan.<category>.<name>`; `source_tool = "analyzer"`.
- **CI budget (contract R84, binding):** 2,000 billable minutes a month for the repository, Windows at 2×; a full six-job run ≈ 28 billable minutes, a frontend-only run ≈ 5, a `scope: backend` dispatch ≈ 20, a backend-only task push ≈ 1. M3's cap is **300**: ≤ 3 CI push runs per frontend task, each push carrying the task's tests **and** code together (no separate RED push; batch every fix into the next push); task branches run format/analyze/test only, `feat/m3-lane` builds; at most 1 mid-lane `scope: backend` dispatch (after M3-B22) and 1 full run at lane end as a dispatch (R92: `gh workflow run ci.yml --repo muhammadumer-waheed/vibescan --ref feat/m3-lane -f scope=full`, ≈ 28 billable minutes; a bare push skips the backend and Windows jobs under R83). Backend tasks never trigger the backend matrix themselves; push a backend task branch once, when it is green locally (R93: the first push of a task branch has an all-zero `before` and may still run the Flutter job until the pre-lane CI fix lands). At 80 % of the cap (240) stop pushing task branches and report to the controller.
- Commits: conventional prefix, subject only (the controller adds trailers); never `git add -A`; one commit per task unless a step says otherwise.

## Review Focus

1. **A Flask app whose only auth is a global `@app.before_request` guard** (it aborts 401 unless `session.get("user")`, with a literal allowlist `if request.endpoint in ("login", "health"): return`) → every route not in the allowlist is `global`, the allowlisted `login` route falls back to its own evidence (`none`, class `login`), zero api_auth findings; a guard whose allowlist is not a literal makes every route `unknown` (still silent). Test: `test_before_request_guard_with_an_endpoint_allowlist_protects_every_route` (M3-B06).
2. **An Express app that mounts routers with prefixes** — `app.use('/api/v1', require('./routes/users'))` (inline require), `usersRouter.use('/admin', adminRouter)` (nested), `app.use(requireAuth)` *after* one mount and *before* another → paths `/api/v1/users/:id` and `/api/v1/users/admin/stats`, the router mounted before the guard stays `none`, the one after is `global`; a mounted router named `authRoutes` never counts as auth middleware. Test: `test_prefixed_nested_mounts_and_guard_order` (M3-B09).
3. **A Next.js app router with `middleware.ts`** (`export const config = { matcher: ['/api/:path*'] }` calling `getToken(`) → `app/api/**/route.ts` handlers are `global`, `app/webhooks/stripe/route.ts` is `none`; an unparseable matcher (`'/:path((?!x).*)'`) makes every route `unknown` and silences api_auth. Test: `test_app_router_middleware_matcher_scopes_the_guard` (M3-B10).
4. **A 10,000-route Express file** → the inventory stops at `MAX_ROUTES = 5000`, `truncated = true`, the analyzer status is `partial`, coverage of the route categories is `partial` with no reason code, and the scan still finishes `done`. Tests: `test_ten_thousand_routes_truncate_at_the_cap` (M3-B16), `test_hostile_uploads_never_fail_the_scan` (M3-B24).
5. **A route file with a syntax error between two scans** (`app.py` breaks after a fix elsewhere) → the file is `parse_failed`, it is not in `rechecked`, its previous analyzer findings stay open (not resolved), the rest of the upload is analysed and the scan is `done`. Tests: `test_syntax_error_file_is_counted_and_not_rechecked` (M3-B16), `test_unparsed_file_keeps_old_analyzer_rows_open` (M3-B21), `test_rescan_with_a_broken_route_file_keeps_its_findings_open` (M3-B24).

## Conflicts with the contract/foundation

Listed for the controller; each line says how this plan handles it.

1. **New-scan tooltip label** (spec §10.3 "Detectors: semgrep, analyzer" shown as "VibeScan route checks") lives in `features/scan_new/new_scan_page.dart`, a foundation-edited file M3 does not own → not built; recorded in `BACKLOG.md` at lane end. `detectorLabel` (F01) is ready for whoever owns that page.
2. **`_diagnostics` in `api/scans.py`** must add `scanner.analyzer` (spec §7.4); the foundation only excludes `analyzer` from `DiagnosticsOut.extra` → in M3 scope by ruling **R104** ("M3 may add the `scanner.analyzer` diagnostics block in `_diagnostics`"); B23 makes exactly that block-scoped edit.
3. **Coverage reason codes and the `run_scan` kind guard** (spec §7.5, §10.3, §11 say M3 adds them) are landed by the foundation (R65, R75; FN2-04, FN2-06) → consumed, never re-added.
4. **`summary.routes` on the frontend**: `core/models.dart` and `test/support/fakes.dart` are foundation-owned → the Dart side reads `RiskSummary.raw['routes']` (F01 `routesSummaryOf`); M3 adds `test/support/routes_fakes.dart` instead of editing `fakes.dart`. `ScanOut.routes` is still added on the API (B23).
5. **Test-only time limits** (spec §13.4 "a test-only setting"): `config.py` is a frozen foundation file → tests monkeypatch `app.analyzers.limits.ANALYZER_TIMEOUT_S` / `ANALYZER_SOFT_DEADLINE_S`, which the parent copies into the child's manifest.
6. **Golden image for the route row** (spec §13.5): not producible without local Flutter inside the R84 budget → a widget test asserts the badge colours from `VsColors` in light and dark (F02).
7. **Existing test files M3 changes** (outside M3's contract test list; smallest-diff rule): `tests/unit/test_run_scan.py` (`no_detector`, grade and band expectations, B22), `tests/integration/test_system_health.py` (rate_limit/mfa detectors, B20), `tests/integration/test_egress.py` (one analyzer argv/env test appended, B22), `tests/unit/test_runner.py` (one `routes_json` reset test appended, B22); plus `frontend/lib/core/explainers.dart` (five entries, forced by the explainers-equal-families invariant, F01).

---

## Plan decisions (where the spec or contract leaves a choice)

- **Child output carries `slots` and `variant`** in addition to the spec §7.3 finding keys; the parent ignores the child's `title` and renders title and remediation itself from `remediation.RULES` with those slots (spec §7.3 "text from the upload appears only inside the documented slots"). The child shape is M3-internal.
- **`summary.routes` comes from `RiskSummary.raw['routes']` on the frontend**, because `core/models.dart` is a foundation file; `ScanOut.routes` is still added on the API (spec §9.2).
- **Route-specific handler facts** (`webhook_signature`, `session_write`, `session_rotated`, `reads_password`, `limiter_unapplied`) travel on an in-memory `Route.markers` set that is never serialised; app-level facts (debug flags, cookie settings, CORS, listen calls, static mounts, limiter imports) travel as `Site` records. Adapters emit, detectors consume; this is what lets adapters and detectors be built in parallel.
- **`AUTH_WORD` is applied to final names only**: a decorator's or called function's last dotted component (`jwt.encode` → `encode`), an Express chain member identifier, a FastAPI `Depends` target, a Next/Nuxt/SvelteKit handler or callee name. Mounted router variables (`app.use('/auth', authRoutes)`) are never auth middleware.
- **Flask heuristic marker added** (spec §15 allows marker additions with tests): an `abort(401|403)` inside an `if` whose test reads `session`, `request.cookies`, `request.headers`, `g.user` or `current_user`. It is what makes the corrected `clean-control` routes heuristic; Django's `request.user.is_*` heuristic requires a read inside a test expression (an assignment such as `user.is_superuser = True` is not a check).
- **Effective auth order**: `explicit` > `global` > `heuristic` > `unknown` > `edge` > `none` (`unknown` comes from an unevaluable guard of the route's app and beats edge so it never produces a finding). Limits: `exempt` (route) > `route` > `router` > `global` > `edge` > `none`.
- **`unsupported` order**: `routes_json.unsupported` is sorted by `files` descending, ties in §5.1 table order; `summary.routes.unsupported` lists labels in §5.1 table order (the §14 golden: Sinatra, Go net/http, Spring, PHP).
- **`.tf` is an analyzer candidate** (spec §5.2 reads Terraform throttling; §5.6's list omits it). `Caddyfile*` and `*.conf` are candidates by name.
- **Debug mode from config** fires only for JSON/YAML whose top-level key is exactly `debug` (the sample's `.env.example` `DEBUG=true` and compose `FLASK_DEBUG` do not fire).
- **Caps live in the parent**: the child returns every finding; `run.py` applies 100 per rule and 1,000 per scan (minus the shared scan budget) and adds the `vibescan.meta.findings_limit.analyzer` note through `normalize._limit_note(..., tool="analyzer")`.
- **Test-only time limits** are the module constants `app.analyzers.limits.ANALYZER_TIMEOUT_S` / `ANALYZER_SOFT_DEADLINE_S`, monkeypatched by tests and copied into the manifest's `limits` by the parent (`config.py` is a frozen foundation file).
- **Step log**: the Analyzers step reads `summary.scanner.analyzer.{status, skip_code}` like the Bandit/Semgrep steps (spec §10.4's "warn line" rule is equivalent and the summary is already loaded); a finished pre-M3 scan shows it skipped "not part of this scan".
- **No golden image files** for the route row (spec §13.5): images cannot be generated without local Flutter inside the R84 budget; the light/dark check asserts the badge colours from `VsColors` in both themes instead.
- **Routes view deep link** `/scans/:id/routes?route=<id>` expands the row when it is in the loaded pages.
- **`/scans/:id/routes` honours R87**: its builder `RoutesResultsRoute` returns `resultsFor(scan)` (the foundation's non-code shell) for non-code scans and `ResultsPage(view: ResultsView.routes)` for code scans.

## File map

| Path | Task | Responsibility |
|---|---|---|
| `backend/app/analyzers/{__init__,limits,textutil,model,paths}.py`, `tests/unit/analyzers/{__init__,factories}.py` | B01 | caps, safe reads, `const_value`, records, ids, path normalisation, test factories |
| `backend/app/analyzers/jstok.py` | B02 | JS/TS tokenizer, `split_call` |
| `backend/app/analyzers/classify.py` | B03 | route classes, mutating, login markers, test code |
| `backend/app/analyzers/detect.py`, `app/intake/inventory.py` | B04 | frameworks, app roots, unsupported markers; 2 inventory hints |
| `backend/app/analyzers/{pyfacts,guards,corpus}.py`, `routes/__init__.py` | B05 | Python fact tables, import resolution, guard resolution, edge configs, corpus |
| `backend/app/analyzers/routes/{flask,fastapi,django}.py` | B06, B07, B08 | Python adapters |
| `backend/app/analyzers/routes/{express,nextjs,sveltekit,nuxt}.py` | B09, B10, B11 | JS adapters |
| `backend/app/analyzers/{configscan,remediation}.py`, `detectors/__init__.py` | B12 | config flags, rule registry, titles, remediation, detector helpers |
| `backend/app/analyzers/detectors/{rate_limit,mfa,api_auth,session,exposure}.py` | B13, B14, B15 | detectors |
| `backend/app/analyzers/{analyze,__main__}.py` | B16 | orchestration, soft deadline, child entry |
| `backend/tests/fixtures/projects/routes/**` | B17 | golden framework fixtures |
| `backend/tests/fixtures/projects/vibescan-sample/**` | B18 | frozen sample + `EXPECTED.json` |
| `backend/app/analyzers/run.py` | B19 | parent: manifest, child, validation, drafts, outcomes, routes doc |
| `backend/app/findings/{coverage,categories}.py` | B20 | analyzer coverage, step 6, `detectors_for` |
| `backend/app/findings/{dedupe,carry_forward}.py` | B21 | same-line merge rule, `route_ids` union, R50 |
| `backend/app/jobs/{pipeline,progress_plan,runner}.py`, `tests/fixtures/projects/clean-control/**` | B22 | analyzers phase, bands, resets, clean-control fix |
| `backend/app/api/{routes,schemas,serializers,scans}.py` | B23 | routes endpoint, `ScanOut.routes`, diagnostics |
| `backend/tests/integration/test_routes_*.py`, `test_scan_flow_analyzer.py` | B24 | end-to-end acceptance |
| `frontend/lib/core/{routes_models,routes_api,status,families,titles,explainers}.dart` | F01 | models, API, partial footer, families, labels |
| `frontend/lib/features/results/{routes_view,route_row,routes_route,results_page,finding_row}.dart`, `lib/app.dart` | F02 | Routes view, switch, View route |
| `frontend/lib/features/scan_progress/{scan_page,step_log,sonar_loader}.dart` | F03 | Analyzers step, caption |

## Dependency map

| Task | Needs (merged into `feat/m3-lane` first) |
|---|---|
| B01 model, limits, textutil, paths | foundation only |
| B02 jstok | B01 |
| B03 classify | B01 |
| B04 detect + inventory hints | B01 |
| B05 pyfacts, guards, corpus | B01, B02 |
| B06 Flask, B07 FastAPI, B08 Django | B03, B05 |
| B09 Express, B10 Next.js, B11 SvelteKit + Nuxt | B02, B03, B05 |
| B12 configscan, remediation, detector helpers | B01 (B05 types only, under `TYPE_CHECKING`) |
| B13 rate_limit + mfa | B03, B05, B12 |
| B14 api_auth | B03, B12 |
| B15 session + exposure | B12 |
| B16 analyze + child entry | B04, B06–B15 |
| B17 golden framework fixtures | B16 |
| B18 frozen sample | B16 |
| B19 run.py (parent) | B01, B12, B20 |
| B20 coverage + categories | foundation only |
| B21 dedupe + carry-forward | foundation only |
| B22 pipeline, bands, resets, clean-control | B16, B19, B20, B21 |
| B23 routes API, `ScanOut.routes`, diagnostics | B01, B03 |
| B24 acceptance integration | B18, B22, B23 |
| F01 core models, API, footer, families | contract shapes only |
| F02 Routes view, switch, View route | F01 |
| F03 Analyzers step | foundation only |

## WAVES (at most 3 tasks at once; files disjoint inside a wave)

| Wave | Tasks | Files touched (disjoint) |
|---|---|---|
| W1 | B01, B20, B21 | B01: new `app/analyzers/{__init__,limits,textutil,model,paths}.py`, `tests/unit/analyzers/**`; B20: `findings/{coverage,categories}.py`, `tests/unit/test_coverage.py` (append), `tests/unit/test_categories.py` (append), `tests/integration/test_system_health.py` (two assertions); B21: `findings/{dedupe,carry_forward}.py`, new `tests/unit/test_dedupe_analyzer.py`, `tests/unit/test_carry_forward_analyzer.py` |
| W2 | B02, B03, B04 | `jstok.py` + `test_jstok.py`; `classify.py` + `test_classify.py`; `detect.py`, `intake/inventory.py`, `test_detect.py`, `tests/unit/test_intake_inventory.py` (append) |
| W3 | B05, B12, F01 | `pyfacts.py`, `guards.py`, `corpus.py`, `routes/__init__.py` + tests; `configscan.py`, `remediation.py`, `detectors/__init__.py` + tests; `frontend/lib/core/**` + `frontend/test/core/**`, `frontend/test/support/routes_fakes.dart` |
| W4 | B06, B07, B08 | `routes/flask.py`, `routes/fastapi.py`, `routes/django.py` and their `test_<fw>.py` |
| W5 | B09, B10, B11 | `routes/express.py`, `routes/nextjs.py`, `routes/{sveltekit,nuxt}.py` and tests |
| W6 | B13, B14, B15 | `detectors/{rate_limit,mfa}.py`, `detectors/api_auth.py`, `detectors/{session,exposure}.py` and their tests |
| W7 | B16, B19, B23 | `analyze.py`, `__main__.py` + tests; `run.py` + `test_run.py`; `api/routes.py`, `api/schemas.py`, `api/serializers.py`, `api/scans.py` (`_diagnostics`) + `tests/integration/test_routes_api.py`, `tests/unit/test_schemas.py` (append) |
| W8 | B17, B18, B22 | `tests/fixtures/projects/routes/**` + `test_golden_fixtures.py`; `tests/fixtures/projects/vibescan-sample/**` + `test_sample_golden.py`; `jobs/{pipeline,progress_plan,runner}.py`, `clean-control/**`, `tests/unit/test_{progress_plan,run_scan,runner}.py`, new `tests/unit/test_run_scan_analyzer.py`, `tests/integration/test_egress.py` (one test) |
| W9 | B24, F02, F03 | new `tests/integration/test_scan_flow_analyzer.py`, `test_routes_rescan.py`; `frontend/lib/features/results/**`, `frontend/lib/app.dart`, `frontend/test/features/results/**`; `frontend/lib/features/scan_progress/**`, `frontend/test/features/scan_progress/**`, `frontend/test/features/scan_page_test.dart` |

Shared files, each with exactly one M3 writer: `tests/unit/analyzers/factories.py` (B01 only; later tasks import it, never edit it), `app/analyzers/routes/__init__.py` (B05 only), `app/analyzers/detectors/__init__.py` (B12 only), `api/schemas.py` and `api/serializers.py` (B23; shared with M5/M6 as block-scoped appends — the later lane rebases), `frontend/lib/app.dart` (F02 appends one `GoRoute`; M5/M6 may append theirs), `jobs/pipeline.py` (B22 only). After W8: one `scope: backend` dispatch on `feat/m3-lane` (`gh workflow run ci.yml --repo muhammadumer-waheed/vibescan --ref feat/m3-lane -f scope=backend`, then `gh run watch`), which proves `python -I -m app.analyzers` resolves the installed package on Windows. After W9: one full run on `feat/m3-lane` by dispatch (R92: `gh workflow run ci.yml --repo muhammadumer-waheed/vibescan --ref feat/m3-lane -f scope=full`).

## WAVES (cap 5) — supersedes the cap-3 table above

The owner raised the per-lane cap to 5. Same dependency map, files disjoint inside each wave; files a task only reads (imports) are not "touched".

| Wave | Tasks | Shared files in the wave |
|---|---|---|
| C1 | B01, B20, B21, F01, F03 | none (B01 creates `tests/unit/analyzers/factories.py`; F01 creates `frontend/test/support/routes_fakes.dart`; B20 appends to `tests/unit/test_coverage.py`, `test_categories.py` and edits `tests/integration/test_system_health.py` alone) |
| C2 | B02, B03, B04, B12, F02 | none (B04 alone edits `app/intake/inventory.py` + `tests/unit/test_intake_inventory.py`; B12 creates `detectors/__init__.py`; F02 alone edits `frontend/lib/app.dart` and `features/results/**`, reads `routes_fakes.dart`) |
| C3 | B05, B14, B15, B19, B23 | none (B05 creates `routes/__init__.py`; B14/B15 own separate `detectors/*.py`; B23 alone edits `api/{schemas,serializers,scans}.py` + appends `tests/unit/test_schemas.py`; all read `factories.py`) |
| C4 | B06, B07, B08, B09, B10 | none (each owns `routes/<fw>.py` + its test; all read `routes/__init__.py`, `factories.py`) |
| C5 | B11, B13 | none |
| C6 | B16 | — |
| C7 | B17, B18, B22 | none (B22 alone edits `jobs/**`, `clean-control/**`, `tests/unit/test_{progress_plan,run_scan,runner}.py`, `tests/integration/test_egress.py`); **then the mid-lane `scope: backend` dispatch** |
| C8 | B24 | — ; **then the lane-end `scope: full` dispatch (R92)** |

Ordering notes: B12 runs beside B05 because it imports `Corpus`/`Edge` only under `TYPE_CHECKING`; B19 needs B20 (C1) and B12 (C2); B23 needs B03 (C2); F02 needs only F01.

---

### Task M3-B01: Analyzer foundations (limits, safe text, `const_value`, records, ids, paths)

**Files:**
- Create: `backend/app/analyzers/__init__.py` (docstring only, no side effects), `backend/app/analyzers/limits.py`, `backend/app/analyzers/textutil.py`, `backend/app/analyzers/model.py`, `backend/app/analyzers/paths.py`, `backend/tests/unit/analyzers/__init__.py`, `backend/tests/unit/analyzers/factories.py`
- Test: `backend/tests/unit/analyzers/test_const_value.py`, `test_paths.py`, `test_model.py`, `test_import_boundary.py`

**Interfaces:**
- Consumes: nothing (stdlib + `regex`).
- Produces:

```python
# limits.py — spec §5.6 values, module constants (tests monkeypatch them)
ANALYZER_TIMEOUT_S = 180; ANALYZER_SOFT_DEADLINE_S = 120; ANALYZER_MAX_FILES = 6000
ANALYZER_FILE_MAX_BYTES = 512 * 1024; ANALYZER_TOTAL_MAX_BYTES = 64 * 1024 * 1024
MINIFIED_MIN_BYTES = 20 * 1024; MINIFIED_AVG_LINE = 400; JS_MAX_TOKENS = 400_000
PY_MAX_NODES = 2_000_000; REGEX_TIMEOUT_S = 0.25; MATCHER_TIMEOUT_S = 0.05
IMPORT_HOPS = 4; INCLUDE_DEPTH = 8; MAX_ROUTES = 5000; MAX_APPS = 200
MAX_ANALYZER_FINDINGS = 1000; MAX_FINDINGS_PER_RULE = 100; MAX_ANALYZER_JSON_BYTES = 16 * 1024 * 1024
CONFIG_JSON_MAX_BYTES = 1024 * 1024; CONFIG_MAX_DEPTH = 6; UNSUPPORTED_SCAN_BYTES = 64 * 1024
NO_AUTH_LAYER_MIN = 3; RECURSION_LIMIT = 6000; THREAD_STACK_BYTES = 64 * 1024 * 1024
CANDIDATE_SUFFIXES = (".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".json", ".yaml",
                      ".yml", ".toml", ".conf", ".tf")
def is_candidate(rel: str) -> bool   # suffix above, or basename startswith ".env" or "Caddyfile",
                                     # or "svelte.config." / "nuxt.config." prefix

# textutil.py
LOW_CONFIDENCE_PATH: re.Pattern     # same pattern text as app.findings.normalize.LOW_CONFIDENCE_PATH
class NotConst: ...; NOT_CONST = NotConst()
def const_value(node: ast.AST, env: Mapping[str, object] | None = None, depth: int = 8) -> object
def strip_controls(text: str, cap: int) -> str      # \x00-\x1f\x7f -> "?", then cut to cap chars
def rx_search(rx: regex.Pattern, text: str, counter: Counter, *, timeout: float = REGEX_TIMEOUT_S)
    -> regex.Match | None                           # regex.TimeoutError -> counter["regex_timeouts"] += 1
def rx_finditer(rx, text, counter, *, timeout=REGEX_TIMEOUT_S) -> list[regex.Match]  # same rule
class LineIndex:                                    # bisect over newline offsets
    def __init__(self, text: str) -> None
    def line_of(self, offset: int) -> int           # 1-based

# model.py — records (dataclasses); vocabularies verbatim from spec §5.0 / §7.6
FRAMEWORKS = ("flask", "fastapi", "django", "express", "nextjs", "sveltekit", "nuxt")
FRAMEWORK_LABELS = {"flask": "Flask", "fastapi": "FastAPI", "django": "Django",
    "express": "Express", "nextjs": "Next.js", "sveltekit": "SvelteKit", "nuxt": "Nuxt"}
ROUTE_KINDS = ("route", "websocket", "server_action", "form_action")
METHODS = ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "*")
PATH_STATUSES = ("resolved", "prefix_unknown", "unmounted", "pattern")
AUTH_STATES = ("explicit", "heuristic", "global", "edge", "none", "unknown")
LIMIT_STATES = ("route", "router", "global", "edge", "exempt", "none", "unknown")
CSRF_STATES = ("protected", "exempt", "off", "not_needed", "unknown")
SCOPES = ("route", "router", "app", "middleware", "body", "config", "edge")
CLASSES = ("login", "reset", "otp", "signup", "payment", "admin", "debug", "data", "public", "webhook")
BODY_KINDS = ("json", "form", "multipart", "raw", "query")
ROUTE_MARKERS = ("webhook_signature", "session_write", "session_rotated", "reads_password",
                 "limiter_unapplied")
SITE_KINDS = ("debug", "bind_all", "cookie_config", "set_cookie", "session_lifetime", "cors",
              "allowed_hosts", "static", "limiter_import")
EVIDENCE_MAX = 6

@dataclass(frozen=True) class Evidence: marker: str; scope: str; strength: str; file: str | None = None; line: int | None = None
@dataclass class State: state: str; evidence: list[Evidence] = field(default_factory=list)
@dataclass class Route: app_id: str; framework: str; kind: str; methods: list[str]; path: str;
    path_status: str; handler: str | None; file: str; line: int; handler_line: int | None;
    auth: State; rate_limit: State; csrf: State; body: list[str]; body_limit: str | None;
    mutating: bool; classes: list[str]; login_handler: bool; test_code: bool; confidence: str;
    finding_rules: list[str] = []; id: str = ""; markers: set[str] = set()   # default_factory; markers never serialised
@dataclass class App: id: str; framework: str; root: str; entry_file: str; entry_line: int;
    routes: int = 0; guards: list[Evidence] = []; limiters: list[Evidence] = [];
    csrf_global: str = "unknown"; mfa_markers: list[str] = []; idp: list[str] = []; has_dockerfile: bool = False
@dataclass(frozen=True) class Site: kind: str; file: str; line: int; app_id: str | None; framework: str | None; data: dict
@dataclass(frozen=True) class ConfigFlag: file: str; line: int; key: str; value: object; source: str  # json|env|yaml
@dataclass class RawFinding: rule_id: str; severity: str; confidence: str; file: str; line_start: int;
    line_end: int; slots: dict[str, str]; variant: str | None; fw: str | None;
    route_ids: list[str]; details: dict
    @property category -> str            # rule_id.split(".")[1]
@dataclass(frozen=True) class ManifestFile: rel: str; language: str | None; size: int; hints: list[str]
@dataclass(frozen=True) class Manifest: src: str; files: list[ManifestFile]; selected: list[str] | None; limits: dict
    @classmethod from_json(cls, data: dict) -> "Manifest"; def to_json(self) -> dict   # {"version": 1, ...}
@dataclass class AnalyzerOutput: status: str; truncated: bool; apps: list[App]; routes: list[Route];
    unsupported: list[dict]; edge: dict; findings: list[RawFinding]; stats: dict
    def to_json(self) -> dict            # {"version": 1, ...}; Route without `markers`; each finding as
                                         # {rule_id, category, severity, confidence, cwe: None, file, line_start, line_end,
                                         #  title: "", remediation_key: rule_id or f"{rule_id}:{variant}", fw, route_ids,
                                         #  slots, variant, details} (B16's main fills title and cwe)
def app_id_for(framework: str, root: str) -> str            # "ap_" + sha256(f"{framework}|{root}")[:8]
def route_id_for(r: Route) -> str   # "rt_" + sha256("|".join([fw, app_id, path, ",".join(sorted(methods)), file, handler or ""]))[:12]
def assign_route_ids(routes: list[Route]) -> None           # collisions get ".1", ".2" in list order
def cap_evidence(items: Iterable[Evidence]) -> list[Evidence]  # first EVIDENCE_MAX, duplicates dropped

# paths.py — spec §5.5
MAX_PATH = 256; UNKNOWN_PREFIX = "…"
def join_paths(*parts: str) -> str
def normalize_path(path: str, *, framework: str) -> str
def flask_path(rule: str) -> str; def fastapi_path(path: str) -> str; def django_path(route: str) -> str
def convention_path(segments: Sequence[str]) -> str         # file-convention frameworks
def matcher_regex(matcher: str) -> str | None               # Next.js config.matcher entry
```

`tests/unit/analyzers/factories.py` (written once here; later tasks import, never edit): `ev(marker="login_required", scope="route", strength="explicit", file="app.py", line=1) -> Evidence`, `route(**overrides) -> Route` (defaults: `app_id="ap_00000000"`, `framework="flask"`, `kind="route"`, `methods=["POST"]`, `path="/login"`, `path_status="resolved"`, `handler="login"`, `file="app.py"`, `line=10`, `handler_line=11`, every state `none`/`none`/`unknown` with no evidence, `body=[]`, `body_limit=None`, `mutating=True`, `classes=["login"]`, `login_handler=False`, `test_code=False`, `confidence="high"`), `app(**overrides) -> App` (`id="ap_00000000"`, `framework="flask"`, `root="."`, `entry_file="app.py"`, `entry_line=3`), `site(kind, **data) -> Site` (`file="app.py"`, `line=5`, `app_id="ap_00000000"`, `framework="flask"`).

- [ ] **Step 1: Write the failing tests**

```python
# test_const_value.py
import ast
import pytest
from app.analyzers.textutil import NOT_CONST, const_value

def node(src: str) -> ast.AST:
    return ast.parse(src, mode="eval").body

@pytest.mark.parametrize("src,value", [
    ("60 * 60 * 24 * 365", 31_536_000), ("'a' + 'b'", "ab"), ("[1, 'x', None]", [1, "x", None]),
    ("{'debug': True, 'n': -3}", {"debug": True, "n": -3}), ("(1, 2)", [1, 2]), ("not False", True),
])
def test_literals_and_constant_arithmetic_fold(src, value):
    assert const_value(node(src)) == value

@pytest.mark.parametrize("src", ["foo()", "x", "2 ** 10", "'a' * 1000000000", "[1] * 3", "100000000 * 100000000",
                                 "{x: 1}", "f'{a}'"])
def test_names_calls_and_bombs_are_refused(src):
    assert const_value(node(src)) is NOT_CONST

def test_env_names_and_the_depth_cap():
    assert const_value(node("DAY * 30"), env={"DAY": 86_400}) == 2_592_000
    assert const_value(node("[" * 9 + "1" + "]" * 9)) is NOT_CONST
    assert const_value(node("[" * 8 + "1" + "]" * 8)) == [[[[[[[[1]]]]]]]]
```

(Numeric results with `abs(value) > 10**15` are refused; `**`, `str * int` and `list * int` are always refused.)

```python
# test_paths.py
import pytest
from app.analyzers.paths import (convention_path, django_path, fastapi_path, flask_path,
                                 join_paths, matcher_regex, normalize_path)

def test_join_and_normalise():
    assert join_paths("/auth", "/login") == "/auth/login"
    assert join_paths("/", "/") == "/" and join_paths("…", "/x") == "…/x"
    assert normalize_path("api//users/", framework="flask") == "/api/users"
    assert normalize_path("api//users/", framework="django") == "/api/users/"
    assert normalize_path("/a\x00b\x7f", framework="express") == "/a?b?"
    assert len(normalize_path("/" + "a" * 300, framework="express")) == 256

def test_framework_param_syntax():
    assert flask_path("/u/<int:id>/<path:rest>/<name>") == "/u/:id/*rest/:name"
    assert fastapi_path("/orders/{order_id}/{p:path}") == "/orders/:order_id/*p"
    assert django_path("customer/<str:cid>/") == "/customer/:cid/"

@pytest.mark.parametrize("segments,path", [
    (["api", "users", "index"], "/api/users"), (["api", "[id]"], "/api/:id"),
    (["(shop)", "api", "[...slug]"], "/api/*slug"), (["[[...slug]]"], "/*slug?"),
    (["[[opt]]"], "/:opt?"), (["[id=integer]"], "/:id"), (["index"], "/"),
])
def test_convention_segments(segments, path):
    assert convention_path(segments) == path

@pytest.mark.parametrize("matcher,rx", [
    ("/api/:path*", r"^/api(?:/.*)?$"), ("/admin/:p+", r"^/admin/.+$"),
    ("/dashboard/:id", r"^/dashboard/[^/]+$"), ("/about", r"^/about$"),
    ("/((?!api|_next/static|_next/image|favicon.ico).*)",
     r"^/((?!api|_next/static|_next/image|favicon.ico).*)$"),
    ("/:path((?!x).*)", None), ("/a/:id(\\d+)", None),
])
def test_matcher_translation(matcher, rx):
    assert matcher_regex(matcher) == rx
```


```python
# test_model.py
import hashlib
from app.analyzers.model import AnalyzerOutput, Manifest, app_id_for, assign_route_ids, route_id_for
from app.analyzers.textutil import LOW_CONFIDENCE_PATH
from app.findings import normalize
from tests.unit.analyzers.factories import route

def test_ids_follow_the_spec_formula():
    assert app_id_for("flask", "apps/storefront-flask") == (
        "ap_" + hashlib.sha256(b"flask|apps/storefront-flask").hexdigest()[:8])
    r = route(methods=["POST", "GET"])
    raw = "flask|ap_00000000|/login|GET,POST|app.py|login".encode()
    assert route_id_for(r) == "rt_" + hashlib.sha256(raw).hexdigest()[:12]

def test_collisions_get_suffixes_and_line_moves_keep_the_id():
    a, b, c = route(line=10), route(line=40), route(path="/other")
    assign_route_ids([a, b, c])
    assert b.id == a.id + ".1" and c.id != a.id and "." not in c.id

def test_output_json_never_carries_markers():
    r = route(); r.markers.add("reads_password"); assign_route_ids([r])
    doc = AnalyzerOutput("ran", False, [], [r], [], {"auth": False, "limit": False, "files": []}, [], {}).to_json()
    assert doc["version"] == 1 and "markers" not in doc["routes"][0]
    assert set(doc["routes"][0]["flags"]) == {"mutating", "classes", "login_handler", "test_code"}

def test_manifest_round_trips():
    data = {"version": 1, "src": "/w/src", "files": [{"rel": "a.py", "language": "python", "size": 3,
            "hints": ["flask"]}], "selected": None, "limits": {"soft_deadline_s": 120}}
    assert Manifest.from_json(data).to_json() == data

def test_low_confidence_path_matches_the_normaliser():
    assert LOW_CONFIDENCE_PATH.pattern == normalize.LOW_CONFIDENCE_PATH.pattern
```

`Route` JSON follows the spec §7.6 schema exactly: `flags = {mutating, classes, login_handler, test_code}`, states as `{state, evidence: [{marker, scope, strength, file, line}]}`.

```python
# test_import_boundary.py — the child must not pull in the backend's heavy layers
import ast
import sys
from pathlib import Path

import app.analyzers

ALLOWED_THIRD_PARTY = {"regex"}

def test_child_modules_import_only_stdlib_regex_and_the_package():
    root = Path(app.analyzers.__file__).parent
    bad = []
    for path in root.rglob("*.py"):
        if path.name == "run.py":
            continue  # parent side
        for n in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = [a.name for a in n.names] if isinstance(n, ast.Import) else (
                [n.module or ""] if isinstance(n, ast.ImportFrom) and n.level == 0 else [])
            for name in names:
                top = name.split(".")[0]
                if top == "app" and not name.startswith("app.analyzers"):
                    bad.append((path.name, name))
                elif top != "app" and top not in ALLOWED_THIRD_PARTY and top not in sys.stdlib_module_names:
                    bad.append((path.name, name))
    assert bad == []
```

- [ ] **Step 2: Run to verify they fail**

Run: `cd backend && uv run pytest -q tests/unit/analyzers`
Expected: FAIL — `ModuleNotFoundError: No module named 'app.analyzers'`.

- [ ] **Step 3: Implement** the five modules per the Interfaces block. `const_value` is iterative-safe up to `depth` and accepts `Constant`, `List`/`Tuple`/`Set` (→ list), `Dict` with constant keys, `UnaryOp` (`-`, `+`, `not`), `BinOp` `+ - * //` on two numbers or `+` on two strings/lists, `Name` found in `env`. `LOW_CONFIDENCE_PATH` is a literal copy of the normaliser's pattern (the test pins equality). `matcher_regex` escapes literal text with `re.escape`, translates `/:p*` → `(?:/.*)?`, `/:p+` → `/.+`, `/:p` → `/[^/]+`, keeps a whole `(.*)` group and the exact negative-lookahead form above, returns `None` for anything else containing `(`, `)` or `:` after translation.

- [ ] **Step 4: Run the tests and the gates**

Run: `cd backend && uv run pytest -q tests/unit/analyzers && uv run pytest -q && uv run ruff check . && uv run ruff check ../scripts && uv run ruff format --check .`
Expected: all pass.

- [ ] **Step 5: Commit**

```bash
git add backend/app/analyzers backend/tests/unit/analyzers
git commit -m "feat(analyzers): limits, safe text helpers, route records, ids and path normalisation"
```

### Task M3-B02: JS/TS tokenizer (`jstok.py`)

**Files:**
- Create: `backend/app/analyzers/jstok.py`, `backend/tests/unit/analyzers/test_jstok.py`

**Interfaces:**
- Consumes: B01 `limits.JS_MAX_TOKENS`.
- Produces:

```python
@dataclass(frozen=True, slots=True)
class Token:
    kind: str          # "id" | "num" | "str" | "tpl" | "regex" | "punct"
    value: str         # str: contents without quotes; tpl: full text only when it has no ${...}, else ""
    line: int          # 1-based line of the token's first character
    head: str = ""     # tpl with substitutions: the literal text before the first "${"
@dataclass(frozen=True) class TokenStream: tokens: list[Token]; truncated: bool
def tokenize(text: str, *, max_tokens: int = JS_MAX_TOKENS) -> TokenStream
def match_close(tokens: Sequence[Token], i: int) -> int        # index of the bracket closing tokens[i]; -1 if unterminated
def split_call(tokens: Sequence[Token], i: int) -> list[tuple[int, int]]   # top-level argument ranges [start, end)
def string_value(tok: Token) -> str | None                    # "str", or "tpl" without substitution
```

Rules (spec §5.3.4): comments dropped; a `/` starts a regex literal after `( , = : [ ! & | ? { } ;` or the keywords `return typeof case do else`, or at the start of input; strings end at the closing quote, a newline (unterminated) or EOF; template nesting tracked by a depth counter (never recursion); punctuation is single characters except `=>`, `===`, `!==`, `==`, `!=`, `...`, `?.`, `&&`, `||`, `??`; one pass, no backtracking.

- [ ] **Step 1: Write the failing tests**

```python
import time
from app.analyzers.jstok import match_close, split_call, string_value, tokenize

def kv(text):
    return [(t.kind, t.value) for t in tokenize(text).tokens]

def test_comments_strings_and_lines():
    s = tokenize("const a = 'x'; // c\n/* d\n */ b")
    assert [(t.kind, t.value) for t in s.tokens] == [
        ("id", "const"), ("id", "a"), ("punct", "="), ("str", "x"), ("punct", ";"), ("id", "b")]
    assert [t.line for t in s.tokens] == [1, 1, 1, 1, 1, 3] and s.truncated is False

def test_templates_keep_text_only_without_substitution():
    toks = tokenize("`a${b + `c${d}`}e` x `plain`").tokens
    assert (toks[0].kind, toks[0].value, toks[0].head) == ("tpl", "", "a")
    assert kv("`plain`") == [("tpl", "plain")] and toks[1].value == "x"
    assert string_value(tokenize("`vs_session=${t}; Path=/`").tokens[0]) is None
    assert tokenize("`vs_session=${t}; Path=/`").tokens[0].head == "vs_session="

def test_regex_versus_division():
    assert all(t.kind != "regex" for t in tokenize("x = a / b / c").tokens)
    assert ("regex", "/ab+c/g") in kv("x = /ab+c/g.test(s)")
    assert ("regex", "/x/") in kv("return /x/")

def test_unterminated_input_and_jsx_and_generics_never_raise():
    assert kv("'abc\nd") == [("str", "abc"), ("id", "d")]
    tokenize("const el = <div className='a'>{x}</div>;")
    tokenize("function f<T>(a: T): T { return a }")
    tokenize("`never closed ${ a")

def test_token_cap_truncates():
    s = tokenize("a " * 500_000, max_tokens=400_000)
    assert len(s.tokens) == 400_000 and s.truncated is True

def test_linear_on_ten_megabytes():
    text = "foo(bar, 'x', `t${y}`) / 2;\n" * 360_000          # ≈ 10 MB
    started = time.monotonic()
    tokenize(text, max_tokens=10**8)
    assert time.monotonic() - started < 2.0

def test_split_call_and_deep_nesting():
    toks = tokenize("router.post('/login', limiter, (req, res) => { a(1, 2) })").tokens
    i = next(n for n, t in enumerate(toks) if t.value == "(")
    ranges = split_call(toks, i)
    assert len(ranges) == 3 and string_value(toks[ranges[0][0]]) == "/login"
    deep = tokenize("(" * 50_000 + ")" * 50_000).tokens
    assert match_close(deep, 0) == 99_999 and split_call(deep, 0) == [(1, 99_999)]
    assert match_close(tokenize("f(a, b").tokens, 1) == -1
```

- [ ] **Step 2: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/analyzers/test_jstok.py`. Expected: FAIL — `ModuleNotFoundError`.

- [ ] **Step 3: Implement** `jstok.py` per the Interfaces block (index-driven loop, precomputed bracket matching with an explicit stack so `match_close` is O(1) after one pass).

- [ ] **Step 4: Run the tests and the gates.** Expected: PASS; gates clean.

- [ ] **Step 5: Commit**

```bash
git add backend/app/analyzers/jstok.py backend/tests/unit/analyzers/test_jstok.py
git commit -m "feat(analyzers): linear JS/TS tokenizer and call-argument splitter"
```

### Task M3-B03: Route classes, mutating, login markers (`classify.py`)

**Files:**
- Create: `backend/app/analyzers/classify.py`, `backend/tests/unit/analyzers/test_classify.py`

**Interfaces:**
- Consumes: B01 `model.CLASSES`, `textutil.LOW_CONFIDENCE_PATH`.
- Produces:

```python
RATE_CLASSES = ("login", "reset", "otp", "signup", "payment")       # rate_limit precedence order is otp > login > reset > signup > payment
API_AUTH_EXEMPT = ("public", "login", "reset", "otp", "signup", "webhook")
SENSITIVE_CLASSES = ("login", "reset", "otp", "signup", "payment", "admin", "debug", "data")
PASSWORD_FIELDS = frozenset({"password", "passwd", "pass"})
LOGIN_CALLS = ("check_password", "checkpw", "bcrypt.compare", "verify_password", "authenticate",
               "pwd_context.verify", "argon2.verify", "login_user", "signInWithPassword")
WRITE_CALLS = ("save", "delete", "create", "create_user", "update", "bulk_create")
def segment_tokens(path: str) -> list[list[str]]     # per literal segment: [segment, *parts split on - _ .]; params, catch-alls and "…" skipped
def classes_for(path: str, methods: Sequence[str]) -> list[str]   # in CLASSES order
def is_mutating(methods: Sequence[str], body: Sequence[str], write_marker: bool) -> bool
def is_login_call(dotted: str) -> bool              # dotted name ends with one of LOGIN_CALLS
def is_test_code(rel: str) -> bool                  # LOW_CONFIDENCE_PATH.search(rel)
```

Token tables are spec §5.4 verbatim (lower-cased path; multi-part entries such as `oauth/token`, `password-reset`, `create-account`, `verify-otp`, `__admin` match a whole segment or consecutive segments; `session`/`sessions` count as `login` only when the methods include `POST` or `*`; `payment` is dropped when a `webhook` token (`webhook webhooks hook callback notify ipn`) is present).

- [ ] **Step 1: Write the failing tests**

```python
import pytest
from app.analyzers.classify import classes_for, is_login_call, is_mutating, is_test_code

@pytest.mark.parametrize("path,methods,classes", [
    ("/login", ["POST"], ["login"]), ("/auth/sign-in", ["POST"], ["login"]),
    ("/oauth/token", ["POST"], ["login"]), ("/api/session", ["POST", "*"], ["login"]),
    ("/api/session", ["GET"], []), ("/auth", ["POST"], []), ("/catalog", ["GET"], []),
    ("/blog/login-tips", ["GET"], ["login"]), ("/password-reset", ["POST"], ["reset"]),
    ("/users/change-password", ["POST"], ["reset", "data"]), ("/verify-otp", ["POST"], ["otp"]),
    ("/2fa/verify", ["POST"], ["otp"]), ("/magic-link", ["POST"], ["otp"]),
    ("/signup", ["POST"], ["signup"]), ("/create-account", ["POST"], ["signup"]),
    ("/checkout", ["POST"], ["payment"]), ("/webhooks/payment", ["POST"], ["webhook"]),
    ("/payments/callback", ["POST"], []), ("/admin/export", ["GET"], ["admin"]),
    ("/__admin", ["GET"], ["admin"]), ("/management/users", ["GET"], ["admin", "data"]),
    ("/debug/seed/", ["*"], ["debug"]), ("/diagnostics/ping/", ["*"], ["debug"]),
    ("/docs", ["GET"], []), ("/swagger", ["GET"], []), ("/me", ["GET"], ["data"]),
    ("/orders/:order_id", ["DELETE"], ["data"]), ("/profile", ["GET"], []),
    ("/health", ["GET"], ["public"]), ("/logout/", ["*"], ["public"]),
    ("/admin/debug/users", ["GET"], ["admin", "debug", "data"]), ("/users/*rest", ["GET"], ["data"]),
])
def test_classes(path, methods, classes):
    assert classes_for(path, methods) == classes

def test_mutating():
    assert is_mutating(["POST"], [], False) and is_mutating(["*"], ["json"], False)
    assert is_mutating(["*"], [], True) and not is_mutating(["*"], ["query"], False)
    assert not is_mutating(["GET"], ["json"], False)

def test_login_calls_and_test_code():
    assert is_login_call("bcrypt.compare") and is_login_call("auth.verify_password")
    assert is_login_call("supabase.auth.signInWithPassword") and not is_login_call("verify")
    assert is_test_code("tests/test_storefront.py") and is_test_code("web/src/a.spec.ts")
    assert not is_test_code("apps/storefront-flask/app.py")
```

- [ ] **Step 2: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/analyzers/test_classify.py`. Expected: FAIL — `ModuleNotFoundError`.
- [ ] **Step 3: Implement** `classify.py` per the Interfaces block.
- [ ] **Step 4: Run the tests and the gates.** Expected: PASS; gates clean.
- [ ] **Step 5: Commit**

```bash
git add backend/app/analyzers/classify.py backend/tests/unit/analyzers/test_classify.py
git commit -m "feat(analyzers): route classes, mutating rule and login-handler markers"
```

### Task M3-B04: Frameworks, app roots, unsupported markers (`detect.py`) and two inventory hints

**Files:**
- Create: `backend/app/analyzers/detect.py`, `backend/tests/unit/analyzers/test_detect.py`
- Modify: `backend/app/intake/inventory.py:76-92` (`_package_json_hints`)
- Test: `backend/tests/unit/test_intake_inventory.py` (append one test)

**Interfaces:**
- Consumes: B01 `ManifestFile`, `FRAMEWORKS`, `textutil.rx_search/rx_finditer`, `LineIndex`, `limits.UNSUPPORTED_SCAN_BYTES`, `MAX_APPS`.
- Produces:

```python
@dataclass(frozen=True) class AppRoot: framework: str; root: str; entry_file: str; entry_line: int
@dataclass(frozen=True) class Detected: apps: list[AppRoot]; unsupported: list[dict]   # {key, label, files, sample_file}
UNSUPPORTED = (("sinatra", "Sinatra"), ("rails", "Rails"), ("spring", "Spring"), ("go_http", "Go net/http"),
               ("php", "PHP"), ("nestjs", "NestJS"), ("js_other", "Fastify / Koa / Hono / hapi"),
               ("py_other", "aiohttp / Tornado / Sanic / Bottle / Falcon / Starlette"))
def package_deps(text: str) -> set[str]          # dependencies ∪ devDependencies; bad JSON -> set()
def detect(files: Sequence[ManifestFile], read: Callable[[str], str | None], counter: Counter) -> Detected
```

Recognition is spec §5.1 verbatim. Python constructors by regex on the text: `^\s*(\w+)\s*=\s*(?:\w+\.)?(Flask|Quart)\(` (Flask), `…FastAPI\(` (FastAPI); the entry line is the constructor's line. Django: `manage.py` (root = its directory, entry = `manage.py:1`), else a module containing both `INSTALLED_APPS` and `ROOT_URLCONF` (root = parent of its package, entry = that file's `INSTALLED_APPS` line). JS: the nearest `package.json` listing `express` / `next` / `@sveltejs/kit` / `nuxt` or `nuxt3` (root = its directory); Express without a manifest: a file with `require('express')` / `from 'express'` and `express()` (root = the file's directory). Express entry = the first file under the root (sorted) whose text calls `express()`, at that line, else `package.json:1`; Next.js/SvelteKit/Nuxt entry = the first route file under the conventional directories (sorted), line 1, else `package.json:1`. One app per `(framework, root)`; the first constructor in sorted file order is the entry; at most `MAX_APPS` (later ones dropped, `counter["apps_dropped"]`). Apps are ordered by entry file. Unsupported patterns: the §5.1 table with `regex` `timeout=0.25` on the first 64 KiB of readable files of that language; `py_other` requires an import of `aiohttp.web`/`tornado.web`/`sanic`/`bottle`/`falcon` or `Starlette(` in a file without `FastAPI(`; `js_other` uses `package.json` deps without `express`. `unsupported` sorted by `files` descending, ties in `UNSUPPORTED` order; `sample_file` = first matching file in sorted order.

- [ ] **Step 1: Write the failing tests**

```python
from collections import Counter
from app.analyzers.detect import detect, package_deps
from app.analyzers.model import ManifestFile

def run(files: dict[str, str]):
    mf = [ManifestFile(rel, None, len(t), []) for rel, t in sorted(files.items())]
    return detect(mf, files.get, Counter())

def test_each_supported_framework_and_its_root():
    d = run({
        "fl/app.py": "from flask import Flask\n\napp = Flask(__name__)\n",
        "fa/main.py": "import fastapi\napp = fastapi.FastAPI(debug=True)\n",
        "dj/manage.py": "#!/usr/bin/env python\n", "dj/site/settings.py": "INSTALLED_APPS = []\nROOT_URLCONF = 'site.urls'\n",
        "ex/package.json": '{"dependencies": {"express": "4"}}', "ex/server.js": "const app = express();\n",
        "nx/package.json": '{"dependencies": {"next": "14"}}', "nx/pages/api/a.ts": "export default function h() {}\n",
        "sk/package.json": '{"devDependencies": {"@sveltejs/kit": "2"}}',
        "nu/package.json": '{"dependencies": {"nuxt3": "3"}}',
    })
    assert [(a.framework, a.root, a.entry_file, a.entry_line) for a in d.apps] == [
        ("django", "dj", "dj/manage.py", 1), ("express", "ex", "ex/server.js", 1),
        ("fastapi", "fa", "fa/main.py", 2), ("flask", "fl", "fl/app.py", 3),
        ("nuxt", "nu", "nu/package.json", 1), ("nextjs", "nx", "nx/pages/api/a.ts", 1),
        ("sveltekit", "sk", "sk/package.json", 1)]

def test_unsupported_markers_sorted_by_file_count():
    d = run({
        "r/app.rb": 'require "sinatra"\npost "/login" do\nend\n', "g/main.go": 'http.HandleFunc("/token", h)\n',
        "j/C.java": '@PostMapping("/pay")\n', "p/a.php": "<?php echo $_GET['q'];", "p/b.php": "<?php $_POST['x'];",
        "p/c.php": "<?php Route::get('/x', f);", "k/R.kt": "class R\n",
        "s/main.py": "from starlette.applications import Starlette\napp = Starlette()\n",
    })
    assert [(u["key"], u["files"], u["sample_file"]) for u in d.unsupported] == [
        ("php", 3, "p/a.php"), ("sinatra", 1, "r/app.rb"), ("spring", 1, "j/C.java"),
        ("go_http", 1, "g/main.go"), ("py_other", 1, "s/main.py")]
    assert d.apps == []

def test_negatives():
    d = run({"a/app.rb": 'get "/x" do\nend\n', "b/x.py": "app = Flask  # not a call\n",
             "c/package.json": '{"dependencies": {"fastify": "4", "express": "4"}}'})
    assert [u["key"] for u in d.unsupported] == [] and [a.framework for a in d.apps] == ["express"]
    assert package_deps("{not json") == set()
```

`test_intake_inventory.py` (appended):

```python
def test_package_json_hints_name_sveltekit_and_nuxt():
    from app.intake.inventory import _package_json_hints
    assert _package_json_hints(b'{"devDependencies": {"@sveltejs/kit": "2", "nuxt": "3"}}') == {"sveltekit", "nuxt"}
```

- [ ] **Step 2: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/analyzers/test_detect.py tests/unit/test_intake_inventory.py`. Expected: FAIL — `ModuleNotFoundError` and the hints assertion.
- [ ] **Step 3: Implement** `detect.py` per the Interfaces block; in `_package_json_hints` add exactly two lines after the `next` line: `if "@sveltejs/kit" in deps: hints.add("sveltekit")` and `if "nuxt" in deps: hints.add("nuxt")` (smallest-diff rule; intake has no lane owner).
- [ ] **Step 4: Run the tests and the gates.** Expected: PASS; gates clean.
- [ ] **Step 5: Commit**

```bash
git add backend/app/analyzers/detect.py backend/tests/unit/analyzers/test_detect.py backend/app/intake/inventory.py backend/tests/unit/test_intake_inventory.py
git commit -m "feat(analyzers): detect frameworks, app roots and unsupported web frameworks"
```

### Task M3-B05: Python fact tables, guard resolution, edge configs, corpus

**Files:**
- Create: `backend/app/analyzers/pyfacts.py`, `backend/app/analyzers/guards.py`, `backend/app/analyzers/corpus.py`, `backend/app/analyzers/routes/__init__.py`
- Test: `backend/tests/unit/analyzers/test_pyfacts.py`, `test_guards.py`, `test_corpus.py`

**Interfaces:**
- Consumes: B01 (`limits`, `textutil`, `model`), B02 `tokenize`, `TokenStream`, B03 `classes_for`, `is_mutating`, `is_test_code`, B04 `AppRoot`.
- Produces:

```python
# pyfacts.py
@dataclass(frozen=True) class Imported: module: str; name: str | None; level: int   # from .routers import users -> ("routers", "users", 1)
@dataclass class PyModule: rel: str; tree: ast.Module; imports: dict[str, Imported];
    consts: dict[str, object]                 # top-level NAME = <const_value>
    assigns: dict[str, tuple[ast.Call, int]]  # top-level NAME = Call(...) -> (call, line)
    functions: dict[str, ast.FunctionDef | ast.AsyncFunctionDef]; classes: dict[str, ast.ClassDef]
    calls: list[ast.Call]                     # module-level expression calls, incl. under `if __name__ == "__main__":`
    truncated: bool
@dataclass(frozen=True) class ParseFailed: rel: str; reason: str   # "SyntaxError" | "ValueError" | "RecursionError" | "MemoryError"
def parse_module(rel: str, text: str, *, max_nodes: int = PY_MAX_NODES) -> PyModule | ParseFailed
def resolve_module(dotted: str, importing: str, *, level: int, app_root: str, known: Collection[str]) -> str | None
def dotted_name(node: ast.AST) -> str | None     # Name/Attribute chain ("app.route"); Call -> its func's name
def final_name(node: ast.AST) -> str | None      # last component ("jwt.encode" -> "encode")
def kwarg(call: ast.Call, name: str) -> ast.expr | None

# guards.py
AUTH_WORD = regex.compile(r"(?i)auth|login|logged|session|token|jwt|guard|protect|verify|permission"
                          r"|role|admin_?required|require_?(user|admin)|current_?user|api_?key")
LIMIT_WORD = regex.compile(r"(?i)limit|throttle|brute")
NOT_AUTH = frozenset({"get_db", "db", "limiter", "cors", "csrf"})
def auth_word(identifier: str) -> bool           # final-name rule; NOT_AUTH (case-insensitive) never matches
def limit_word(identifier: str) -> bool          # "body_limit"/"limit" keyword args are not identifiers here
def resolve_auth(route: Sequence[Evidence], router: Sequence[Evidence], app: Sequence[Evidence], *,
                 unknown: bool, edge: bool) -> State
def resolve_limit(route: Sequence[Evidence], router: Sequence[Evidence], app: Sequence[Evidence], *,
                  exempt: bool, edge: bool) -> State
@dataclass(frozen=True) class Edge: auth: bool = False; limit: bool = False; files: tuple[str, ...] = ()
    def to_json(self) -> dict                    # {"auth", "limit", "files": [...≤ 20]}
def scan_edge(texts: Mapping[str, str], counter: Counter) -> Edge

# corpus.py
@dataclass class Corpus: src: Path | None; texts: dict[str, str]; py: dict[str, PyModule];
    js: dict[str, TokenStream]; failed: dict[str, str]; truncated: set[str]; counter: Counter
    @classmethod def from_texts(cls, texts: Mapping[str, str]) -> "Corpus"   # tests and analyze share the parse path
    def under(self, root: str) -> list[str]      # sorted rels under root ("." = all)
    def rechecked(self) -> set[str]              # read fully, parsed/tokenized, not failed, not truncated
def build_corpus(src: Path, files: Sequence[ManifestFile], *, stop: Callable[[], bool], counter: Counter) -> Corpus

# routes/__init__.py
@dataclass class AdapterResult: app: App; routes: list[Route]; sites: list[Site]
Adapter = Callable[[AppRoot, Corpus, Edge], AdapterResult]
def make_route(app: App, *, kind: str = "route", methods: list[str], path: str, path_status: str,
               handler: str | None, file: str, line: int, handler_line: int | None, auth: State,
               rate_limit: State, csrf: State, body: list[str], body_limit: str | None = None,
               write_marker: bool = False, login_handler: bool = False, markers: set[str] | None = None,
               via_import: bool = False) -> Route
```

`resolve_auth` order (plan decision): any `explicit` in route or router evidence → `explicit`; any app evidence → `global`; any `heuristic` route/router evidence → `heuristic`; `unknown` flag → `unknown`; `edge` flag → `edge`; else `none`; evidence = the chosen items, `cap_evidence`. `resolve_limit`: `exempt` → `exempt` (wins over a global limit); route evidence → `route`; router → `router`; app → `global`; edge → `edge`; else `none`. `make_route` fills `classes` (`classes_for`), `mutating` (`is_mutating`), `test_code`, and `confidence` = `low` when `path_status != "resolved"` or test code, `medium` when `via_import`, else `high`; `path` through `normalize_path`. `scan_edge` (spec §5.2 "Edge auth"/"Edge limiters"): `*.conf` → `auth_request`, `auth_basic` / `limit_req_zone`, `limit_req`; `Caddyfile*` → `basicauth`, `forward_auth` / `rate_limit`; `.yaml/.yml/.toml` → `forwardAuth`, `basicAuth` / `rateLimit`, `rate-limiting`; `.tf/.json/.yaml/.yml` → `throttling_rate_limit`, `ThrottlingRateLimit`; matches only outside `#` comments. `build_corpus` applies §5.6: `is_candidate`, `ANALYZER_MAX_FILES` (`files_skipped.max_files`), `ANALYZER_FILE_MAX_BYTES` (`too_large_for_analysis`), `ANALYZER_TOTAL_MAX_BYTES` (`total_bytes`), minified JS/TS (`minified`), reads with `errors="replace"` through a resolved path that must stay under `src`, and calls `stop()` before each file (true → `counter["soft_deadline"] = 1`, remaining files untouched).

- [ ] **Step 1: Write the failing tests**

```python
# test_pyfacts.py
from app.analyzers.pyfacts import Imported, ParseFailed, PyModule, dotted_name, final_name, parse_module, resolve_module
import ast

KNOWN = {"apps/a/main.py", "apps/a/routers/__init__.py", "apps/a/routers/users.py", "lib/x.py"}

def test_fact_table():
    m = parse_module("apps/a/main.py", "from fastapi import FastAPI\nfrom .routers import users\nDAY = 86400\n"
                     "app = FastAPI(debug=True)\n@app.get('/x')\ndef x():\n    pass\nif __name__ == '__main__':\n    run(app)\n")
    assert isinstance(m, PyModule) and m.imports["users"] == Imported("routers", "users", 1)
    assert m.consts["DAY"] == 86400 and m.assigns["app"][1] == 4 and "x" in m.functions
    assert [dotted_name(c.func) for c in m.calls] == ["run"]

def test_resolution():
    assert resolve_module("routers.users", "apps/a/main.py", level=0, app_root="apps/a", known=KNOWN) == "apps/a/routers/users.py"
    assert resolve_module("routers", "apps/a/main.py", level=1, app_root="apps/a", known=KNOWN) == "apps/a/routers/__init__.py"
    assert resolve_module("lib.x", "apps/a/main.py", level=0, app_root="apps/a", known=KNOWN) == "lib/x.py"
    assert resolve_module("nope", "apps/a/main.py", level=0, app_root="apps/a", known=KNOWN) is None
    assert resolve_module("x", "apps/a/main.py", level=4, app_root="apps/a", known=KNOWN) is None

@pytest.mark.parametrize("text,reason", [("def f(:\n", "SyntaxError"), ('print "py2"\n', "SyntaxError"),
                                         ("a = 1\x00\n", "ValueError"), ("x = " + "(" * 50_000 + ")" * 50_000, None)])
def test_parse_failures(text, reason):
    out = parse_module("bad.py", text)
    assert isinstance(out, ParseFailed) and (reason is None or out.reason == reason)

def test_node_cap_and_names():
    assert parse_module("x.py", "a = 1\n" * 10, max_nodes=5).truncated is True
    assert final_name(ast.parse("jwt.encode(x)").body[0].value.func) == "encode"
```

(`import pytest` at the top of the module.)

```python
# test_guards.py
import pytest
from collections import Counter
from app.analyzers.guards import Edge, auth_word, resolve_auth, resolve_limit, scan_edge
from tests.unit.analyzers.factories import ev

@pytest.mark.parametrize("name,hit", [("requireAuth", True), ("ensureLoggedIn", True), ("checkJwt", True),
    ("require_admin", True), ("current_user", True), ("apiKey", True), ("get_db", False), ("db", False),
    ("limiter", False), ("CORS", False), ("csrf", False), ("handler", False), ("encode", False)])
def test_auth_word(name, hit):
    assert auth_word(name) is hit

def test_auth_preference():
    x, h, g = ev(strength="explicit"), ev(strength="heuristic"), ev(scope="app", strength="explicit")
    assert resolve_auth([x], [], [g], unknown=True, edge=True).state == "explicit"
    assert resolve_auth([h], [], [g], unknown=False, edge=False).state == "global"
    assert resolve_auth([h], [], [], unknown=True, edge=True).state == "heuristic"
    assert resolve_auth([], [], [], unknown=True, edge=True).state == "unknown"
    assert resolve_auth([], [], [], unknown=False, edge=True).state == "edge"
    assert resolve_auth([], [], [], unknown=False, edge=False).state == "none"
    assert len(resolve_auth([ev(marker=f"m{i}") for i in range(9)], [], [], unknown=False, edge=False).evidence) == 6

def test_limit_preference():
    r, g = ev(marker="limiter.limit"), ev(marker="default_limits", scope="app")
    assert resolve_limit([r], [], [g], exempt=True, edge=False).state == "exempt"
    assert resolve_limit([r], [], [g], exempt=False, edge=False).state == "route"
    assert resolve_limit([], [r], [g], exempt=False, edge=False).state == "router"
    assert resolve_limit([], [], [g], exempt=False, edge=True).state == "global"
    assert resolve_limit([], [], [], exempt=False, edge=True).state == "edge"

@pytest.mark.parametrize("files,expected", [
    ({"infra/nginx.conf": "location / {\n  auth_request /auth;\n}\n"}, Edge(True, False, ("infra/nginx.conf",))),
    ({"nginx.conf": "limit_req zone=one burst=5;\n"}, Edge(False, True, ("nginx.conf",))),
    ({"nginx.conf": "# limit_req zone=one;\n"}, Edge()),
    ({"Caddyfile": "basicauth /admin/* {\n}\n"}, Edge(True, False, ("Caddyfile",))),
    ({"traefik.yml": "middlewares:\n  a:\n    rateLimit:\n      average: 5\n"}, Edge(False, True, ("traefik.yml",))),
    ({"main.tf": "throttling_rate_limit = 10\n"}, Edge(False, True, ("main.tf",))),
    ({"infra/nginx/nginx.conf": "server_tokens on;\nautoindex on;\n"}, Edge()),
])
def test_scan_edge(files, expected):
    assert scan_edge(files, Counter()) == expected
```

```python
# test_corpus.py
from collections import Counter
from app.analyzers import limits
from app.analyzers.corpus import Corpus, build_corpus
from app.analyzers.model import ManifestFile

def write(tmp_path, files: dict[str, bytes]):
    for rel, data in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_bytes(data)
    return [ManifestFile(rel, None, len(d), []) for rel, d in sorted(files.items())]

def test_caps_and_reasons(tmp_path, monkeypatch):
    monkeypatch.setattr(limits, "ANALYZER_MAX_FILES", 5)  # a, b, bad, big, min; z.ts is the extra
    mf = write(tmp_path, {"a.py": b"x = 1\n", "b.js": b"a(1)\n", "big.py": b"#" * (513 * 1024),
                          "min.js": b"a" * 30_000, "bad.py": b"def f(:\n", "z.ts": b"b(2)\n", "readme.md": b"x"})
    c = build_corpus(tmp_path, mf, stop=lambda: False, counter=Counter())
    assert c.counter["files_skipped.too_large_for_analysis"] == 1 and c.counter["files_skipped.minified"] == 1
    assert c.counter["files_skipped.max_files"] == 1 and "readme.md" not in c.texts
    assert c.failed == {"bad.py": "SyntaxError"} and c.rechecked() == {"a.py", "b.js"}

def test_invalid_utf8_is_read_with_replacement_and_stop_halts(tmp_path):
    mf = write(tmp_path, {"a.py": b"x = '\xff'\n", "b.py": b"y = 2\n"})
    calls = iter([False, True])
    c = build_corpus(tmp_path, mf, stop=lambda: next(calls), counter=Counter())
    assert set(c.py) == {"a.py"} and c.counter["soft_deadline"] == 1

def test_from_texts_parses_both_languages():
    c = Corpus.from_texts({"m.py": "a = 1\n", "s.js": "x()\n", "t.py": "def (:\n"})
    assert set(c.py) == {"m.py"} and set(c.js) == {"s.js"} and set(c.failed) == {"t.py"}
```

Counter keys for skips are `files_skipped.<reason>` (the parent folds them into `diag.files_skipped`).

- [ ] **Step 2: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/analyzers/test_pyfacts.py tests/unit/analyzers/test_guards.py tests/unit/analyzers/test_corpus.py`. Expected: FAIL — `ModuleNotFoundError`.
- [ ] **Step 3: Implement** the four modules per the Interfaces block (`parse_module` catches `SyntaxError`, `ValueError`, `RecursionError`, `MemoryError`; node counting stops the fact walk at `max_nodes` and sets `truncated`).
- [ ] **Step 4: Run the tests and the gates.** Expected: PASS; gates clean.
- [ ] **Step 5: Commit**

```bash
git add backend/app/analyzers/pyfacts.py backend/app/analyzers/guards.py backend/app/analyzers/corpus.py backend/app/analyzers/routes backend/tests/unit/analyzers/test_pyfacts.py backend/tests/unit/analyzers/test_guards.py backend/tests/unit/analyzers/test_corpus.py
git commit -m "feat(analyzers): Python fact tables, guard resolution, edge configs and the corpus"
```

### Task M3-B06: Flask adapter (`routes/flask.py`)

**Files:**
- Create: `backend/app/analyzers/routes/flask.py`, `backend/tests/unit/analyzers/test_flask.py`

**Interfaces:**
- Consumes: B05 `Corpus`, `PyModule`, `resolve_module`, `dotted_name`, `final_name`, `kwarg`, `auth_word`, `limit_word`, `resolve_auth`, `resolve_limit`, `Edge`, `make_route`, `AdapterResult`; B04 `AppRoot`; B03 `is_login_call`, `PASSWORD_FIELDS`, `WRITE_CALLS`; B01 `const_value`, `flask_path`, `join_paths`, `app_id_for`, `Site`, `Evidence`.
- Produces: `def adapt(root: AppRoot, corpus: Corpus, edge: Edge) -> AdapterResult` and these facts, which B13–B16 rely on:
  - Routes per spec §5.3.1 (Quart identical); `methods` default `["GET"]`; `add_url_rule(..., view_func=Cls.as_view(...))` → the class's `get/post/put/patch/delete` defs; registration line = first decorator line, `handler_line` = `def` line.
  - Auth markers per spec §5.2 Flask row plus the plan's session-check heuristic (marker `session_check`). `@X.before_request` / `@bp.before_request` guards (marker `before_request:<fn>`, scope `app` / `router`) whose body has an explicit/heuristic marker, `abort(401|403)` or `redirect(url_for("login"…))`. A literal `request.endpoint in/not in (<consts>)` allowlist exempts the listed handler names (they fall back to their own evidence); any other read of `request.endpoint`/`request.path` in the guard → `unknown=True` for that scope.
  - Limits: `@limiter.limit`, `@limiter.shared_limit` (route), `@limiter.exempt` (exempt); `Limiter(...)`/`init_app` with `default_limits=`/`application_limits=` (global, `App.limiters`). A `flask_limiter` import or `Limiter(` in the app root without a global limit and without the route's own limit → route marker `limiter_unapplied`; one `Site("limiter_import", data={"lib": "flask_limiter"})` per app at the import line.
  - CSRF: `CSRFProtect(app)` → `protected`; `@csrf.exempt` → `exempt`; `WTF_CSRF_ENABLED = False` → `off`; bearer-only handlers (read `Authorization`, no `session`/`request.cookies`) → `not_needed`; else `unknown`. `App.csrf_global` ∈ `protected | off | unknown`.
  - Body kinds and `MAX_CONTENT_LENGTH` → `body_limit` (string of the constant). Route markers: `reads_password` (a `request.form/json[...]`/`.get(...)` key in `PASSWORD_FIELDS`), `session_write` / `session_rotated` (only when `flask_session.Session(app)` is configured). `login_handler` = `reads_password` or an `is_login_call` callee in the handler or a same-file function it calls.
  - Sites: `debug` (`{"value": True, "binds_all": bool, "source": "run"|"attr"|"config"}`), `bind_all` (`{"host": "0.0.0.0"|"::", "call": "app.run"}`), one `cookie_config` per app config site (`{"lib": "flask", "settings": [{"setting", "value", "expected", "line", "explicit"}], "dev": bool}`, line = first offending key; offending per spec §6.4 Flask list), `set_cookie` (`{"name", "missing": ["HttpOnly", "Secure"] subset}`, only for literal names), `session_lifetime` (`{"setting": "PERMANENT_SESSION_LIFETIME", "seconds": int}` from `timedelta(days=…, hours=…, seconds=…)` or a constant), `cors` from flask-cors (`{"mode": "reflect", "credentials": True}` for `CORS(app, supports_credentials=True)` without `origins`, `{"mode": "star", …}` for `origins="*"`). `dev` = settings module named `dev.py`/`local.py`/`development.py` or the assignment sits under `if DEBUG:`.

- [ ] **Step 1: Write the failing tests**

```python
from app.analyzers.corpus import Corpus
from app.analyzers.detect import AppRoot
from app.analyzers.guards import Edge
from app.analyzers.routes.flask import adapt

SRC = '''\
from flask import Blueprint, Flask, abort, request, session
from flask_limiter import Limiter
from flask_login import login_required
from .api import api_bp

app = Flask(__name__)
limiter = Limiter(app=app)
bp = Blueprint("admin", __name__, url_prefix="/admin")
app.config["SESSION_COOKIE_SECURE"] = False
app.config["MAX_CONTENT_LENGTH"] = 1024


@app.route("/login", methods=["POST"])
@limiter.limit("5 per minute")
def login():
    return check_password(request.form["password"])


@app.post("/signup")
def signup():
    return request.json


@bp.get("/users/<int:uid>")
@login_required
def user(uid):
    return ""


@app.route("/me")
def me():
    if not session.get("user"):
        abort(401)
    return ""


app.register_blueprint(bp)
app.register_blueprint(api_bp, url_prefix="/api")

if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
'''

def run(files, root="."):
    c = Corpus.from_texts(files)
    entry = next(r for r in sorted(files) if "Flask(" in files[r])
    line = files[entry][: files[entry].index("Flask(")].count("\n") + 1
    return adapt(AppRoot("flask", root, entry, line), c, Edge())

def test_routes_states_and_lines():
    res = run({"app.py": SRC})
    got = sorted((r.line, r.handler_line, r.methods, r.path, r.auth.state, r.rate_limit.state) for r in res.routes)
    assert got == [(13, 15, ["POST"], "/login", "none", "route"), (19, 20, ["POST"], "/signup", "none", "none"),
                   (24, 26, ["GET"], "/admin/users/:uid", "explicit", "none"), (30, 31, ["GET"], "/me", "heuristic", "none")]
    login = next(r for r in res.routes if r.path == "/login")
    assert login.login_handler and login.markers == {"reads_password"} and login.body == ["form"]
    assert login.body_limit == "1024" and login.classes == ["login"] and login.confidence == "high"
    signup = next(r for r in res.routes if r.path == "/signup")
    assert signup.markers == {"limiter_unapplied"} and signup.body == ["json"]
    assert [(s.kind, s.line) for s in sorted(res.sites, key=lambda s: (s.line, s.kind))] == [
        ("limiter_import", 2), ("cookie_config", 9), ("bind_all", 41), ("debug", 41)]
    debug = next(s for s in res.sites if s.kind == "debug")
    assert debug.data == {"value": True, "binds_all": True, "source": "run"}
    cfg = next(s for s in res.sites if s.kind == "cookie_config")
    assert cfg.data["settings"] == [{"setting": "SESSION_COOKIE_SECURE", "value": False, "expected": True,
                                     "line": 9, "explicit": True}]
    assert res.app.entry_line == 6 and res.app.routes == 4

GUARD = '''\
from flask import Flask, abort, request, session

app = Flask(__name__)


@app.before_request
def require_login():
    if request.endpoint in ("login", "health"):
        return None
    if not session.get("user"):
        abort(401)


@app.post("/login")
def login():
    return ""


@app.delete("/items/<int:i>")
def drop(i):
    return ""
'''

def test_before_request_guard_with_an_endpoint_allowlist_protects_every_route():
    res = run({"app.py": GUARD})
    states = {r.path: (r.auth.state, [e.marker for e in r.auth.evidence]) for r in res.routes}
    assert states == {"/login": ("none", []), "/items/:i": ("global", ["before_request:require_login"])}
    unreadable = GUARD.replace('("login", "health")', "PUBLIC_ENDPOINTS")
    assert {r.auth.state for r in run({"app.py": unreadable}).routes} == {"unknown"}

def test_prefixes_mounts_method_views_and_parse_failures():
    files = {
        "app.py": "from flask import Flask\nfrom views import shop, Items\napp = Flask(__name__)\n"
                  "app.register_blueprint(shop, url_prefix=PREFIX)\napp.add_url_rule('/items', view_func=Items.as_view('items'))\n",
        "views.py": "from flask import Blueprint\nfrom flask.views import MethodView\nshop = Blueprint('shop', __name__)\n"
                    "lost = Blueprint('lost', __name__)\n@shop.post('/cart')\ndef cart():\n    pass\n"
                    "@lost.get('/x')\ndef x():\n    pass\nclass Items(MethodView):\n    def get(self):\n        pass\n"
                    "    def post(self):\n        pass\n",
        "broken.py": "from app import app\n@app.get('/gone')\ndef gone(:\n",
    }
    got = {r.path: (r.methods, r.path_status, r.confidence) for r in run(files).routes}
    assert got == {"…/cart": (["POST"], "prefix_unknown", "low"), "/x": (["GET"], "unmounted", "low"),
                   "/items": (["GET", "POST"], "resolved", "high")}

def test_session_check_heuristic_needs_an_abort_inside_the_check():
    src = ("from flask import Flask, session, abort\napp = Flask(__name__)\n@app.get('/a')\ndef a():\n"
           "    if not session.get('token'):\n        abort(401)\n    return ''\n@app.get('/b')\ndef b():\n"
           "    x = session.get('token')\n    return x\n")
    assert {r.path: r.auth.state for r in run({"app.py": src}).routes} == {"/a": "heuristic", "/b": "none"}
```

- [ ] **Step 2: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/analyzers/test_flask.py`. Expected: FAIL — `ModuleNotFoundError: app.analyzers.routes.flask`.
- [ ] **Step 3: Implement** `routes/flask.py` per the Interfaces block (blueprints and apps found across every parsed module under the root; imports followed with `resolve_module` up to `IMPORT_HOPS`; a blueprint registered through an import is `via_import=True`).
- [ ] **Step 4: Run the tests and the gates.** Expected: PASS; gates clean.
- [ ] **Step 5: Commit**

```bash
git add backend/app/analyzers/routes/flask.py backend/tests/unit/analyzers/test_flask.py
git commit -m "feat(analyzers): Flask routes, guards, limiters and settings sites"
```

### Task M3-B07: FastAPI adapter (`routes/fastapi.py`)

**Files:**
- Create: `backend/app/analyzers/routes/fastapi.py`, `backend/tests/unit/analyzers/test_fastapi.py`

**Interfaces:**
- Consumes: the B06 list (B05 fact tables and guards, B03, B01).
- Produces: `def adapt(root: AppRoot, corpus: Corpus, edge: Edge) -> AdapterResult` with spec §5.3.2 routes (`@X.<verb>`, `api_route`, `add_api_route`, `websocket` → `kind="websocket"`, `["GET"]`), `APIRouter(prefix=…)` + `include_router(R, prefix=…)` joined, routers resolved through imports (`users.router` with `from .routers import users`) with `via_import=True`, unresolved → `prefix_unknown`, never included → `unmounted`. Auth per the §5.2 FastAPI row: `Depends(f)`/`Security(f)` in a parameter default or `Annotated[...]` metadata, `dependencies=[Depends(f)]` on the decorator/`APIRouter`/`include_router` (explicit when `f` is a listed name or an instance of a listed scheme class assigned at module level; heuristic when `auth_word(f)`); global: `FastAPI(dependencies=[Depends(auth f)])`, `add_middleware(AuthenticationMiddleware, …)`, `@app.middleware("http")` whose body returns/raises 401/403 or reads `Authorization`. Limits: slowapi `@limiter.limit`, `Depends(RateLimiter(times=…))`; global = `SlowAPIMiddleware` added **and** `Limiter(default_limits=…)`. Body per §5.3.2. Sites: `debug` (`source "ctor"` for `FastAPI(debug=True)`/`Starlette(debug=True)`), `bind_all` (`uvicorn.run(..., host="0.0.0.0")`, `call "uvicorn.run"`), `cors` (`CORSMiddleware(allow_origins=["*"], allow_credentials=True)` → `{"mode": "reflect", "credentials": True}`; `["*"]` without credentials → `{"mode": "star", "credentials": False}`; a list of origins → no site), `static` (`mount(p, StaticFiles(directory="." or the app root))` → `{"mount": p, "reason": "root_dir"}`), `cookie_config` for `SessionMiddleware` (`https_only=False` or absent → `{"lib": "starlette", …}`), `session_lifetime` (`max_age`), `limiter_import` (`slowapi`, `fastapi_limiter`).

- [ ] **Step 1: Write the failing tests**

```python
import pytest
from app.analyzers.corpus import Corpus
from app.analyzers.detect import AppRoot
from app.analyzers.guards import Edge
from app.analyzers.routes.fastapi import adapt

SRC = '''\
from fastapi import APIRouter, Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from slowapi import Limiter
from .routers import users

app = FastAPI(debug=True, dependencies=[])
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)
limiter = Limiter(key_func=lambda r: "x")
admin = APIRouter(prefix="/admin", dependencies=[Depends(get_current_user)])


@app.post("/token")
@limiter.limit("5/minute")
async def token(request: Request):
    return await request.form()


@app.delete("/orders/{order_id}")
def delete_order(order_id: str, user=Depends(require_user)):
    return {}


@admin.get("/stats")
def stats():
    return {}


@app.websocket("/ws")
async def ws(socket):
    pass


app.include_router(admin)
app.include_router(users.router, prefix="/users")
app.mount("/static", StaticFiles(directory="."))
uvicorn.run(app, host="0.0.0.0")
'''
USERS = "from fastapi import APIRouter\n\nrouter = APIRouter()\n\n@router.get('/{uid}')\ndef get_user(uid: int):\n    pass\n"

def run(files):
    return adapt(AppRoot("fastapi", "svc", "svc/main.py", 6), Corpus.from_texts(files), Edge())

def test_routes_prefixes_and_states():
    res = run({"svc/main.py": SRC, "svc/routers/users.py": USERS})
    got = sorted((r.file, r.line, r.methods, r.path, r.kind, r.auth.state, r.rate_limit.state, r.confidence)
                 for r in res.routes)
    assert got == [
        ("svc/main.py", 12, ["POST"], "/token", "route", "none", "route", "high"),
        ("svc/main.py", 18, ["DELETE"], "/orders/:order_id", "route", "explicit", "none", "high"),
        ("svc/main.py", 23, ["GET"], "/admin/stats", "route", "explicit", "none", "high"),
        ("svc/main.py", 28, ["GET"], "/ws", "websocket", "none", "none", "high"),
        ("svc/routers/users.py", 5, ["GET"], "/users/:uid", "route", "none", "none", "medium")]
    assert next(r for r in res.routes if r.path == "/token").body == ["form"]
    assert sorted((s.kind, s.line, s.data.get("mode") or s.data.get("source") or s.data.get("reason") or s.data.get("lib"))
                  for s in res.sites) == [("bind_all", 36, None), ("cors", 7, "reflect"), ("debug", 6, "ctor"),
                                          ("limiter_import", 3, "slowapi"), ("static", 35, "root_dir")]

@pytest.mark.parametrize("guard", [
    "app = FastAPI(dependencies=[Depends(get_current_user)])\n",
    "app = FastAPI()\napp.add_middleware(AuthenticationMiddleware, backend=B())\n",
    "app = FastAPI()\n@app.middleware('http')\nasync def gate(request, call_next):\n"
    "    if not request.headers.get('Authorization'):\n        return JSONResponse({}, status_code=401)\n"
    "    return await call_next(request)\n",
])
def test_global_guards(guard):
    src = "from fastapi import FastAPI, Depends\n" + guard + "@app.post('/items')\ndef items():\n    pass\n"
    assert [r.auth.state for r in run({"svc/main.py": src}).routes] == ["global"]

def test_scheme_instances_and_heuristic_names_and_unresolved_routers():
    src = ("from fastapi import FastAPI, Depends\nfrom fastapi.security import HTTPBearer\nfrom x import r\n"
           "bearer = HTTPBearer()\napp = FastAPI()\n@app.post('/a')\ndef a(t=Depends(bearer)):\n    pass\n"
           "@app.post('/b')\ndef b(u=Depends(load_session_user)):\n    pass\n@app.post('/c')\ndef c(db=Depends(get_db)):\n    pass\n"
           "app.include_router(r, prefix=P)\n")
    assert {r.path: r.auth.state for r in run({"svc/main.py": src}).routes} == {
        "/a": "explicit", "/b": "heuristic", "/c": "none"}
```

- [ ] **Step 2: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/analyzers/test_fastapi.py`. Expected: FAIL — `ModuleNotFoundError`.
- [ ] **Step 3: Implement** `routes/fastapi.py` per the Interfaces block.
- [ ] **Step 4: Run the tests and the gates.** Expected: PASS; gates clean.
- [ ] **Step 5: Commit**

```bash
git add backend/app/analyzers/routes/fastapi.py backend/tests/unit/analyzers/test_fastapi.py
git commit -m "feat(analyzers): FastAPI routes, dependencies, middleware and settings sites"
```

### Task M3-B08: Django adapter (`routes/django.py`)

**Files:**
- Create: `backend/app/analyzers/routes/django.py`, `backend/tests/unit/analyzers/test_django.py`

**Interfaces:**
- Consumes: the B06 list.
- Produces: `def adapt(root: AppRoot, corpus: Corpus, edge: Edge) -> AdapterResult` with spec §5.3.3 routes: `ROOT_URLCONF` (else every `urls.py` under the root) walked through `urlpatterns` (`=`, `+=`, `.append`, `.extend`), `path`/`re_path`/`url`, `include("mod")`/`include(module)`/`include((patterns, "ns"))` with prefixes joined, a visited set (cycle guard) and depth ≤ `INCLUDE_DEPTH`; registration line = the `path(` entry line; included routes `via_import=True`; `re_path`/`url` regexes kept verbatim (control characters stripped, ≤ 256) with `path_status = "pattern"`; trailing `/` kept. Methods: function views `["*"]` unless `require_http_methods([...])`, `require_POST`, `require_GET` (`["GET"]`), `require_safe` (`["GET", "HEAD"]`), DRF `@api_view([...])`; class views their `get/post/put/patch/delete` defs, else the generic base (`TemplateView`/`ListView`/`DetailView` → GET; `CreateView`/`FormView`/`UpdateView`/`DeleteView` → GET+POST); DRF `DefaultRouter`/`SimpleRouter` `register(r"x", VS)`: `ModelViewSet` → `/x/` GET+POST and `/x/:pk/` GET+PUT+PATCH+DELETE, `ReadOnlyModelViewSet` → GET only, `@action(detail=…, methods=[…])` extras; `admin.site.urls` → one route `/admin/*` (`["*"]`, auth `explicit` marker `django_admin`, class `admin`). `write_marker` = §5.3.3 body/write markers (`request.POST`, `request.body`, `request.FILES`, `json.loads(request.body…)`, `.save(`, `.delete(`, `.create(`, `.create_user(`, `.update(`, `.bulk_create(`). Auth per the §5.2 Django row; the `request.user.is_authenticated|is_staff|is_superuser` heuristic only counts inside an `if`/`assert`/boolean test (marker `user_check`); global: `LoginRequiredMiddleware` (either dotted path) for function views, opt-out `@login_not_required`; DRF `DEFAULT_PERMISSION_CLASSES` without `AllowAny` for DRF views; DRF `permission_classes` other than `[AllowAny]` → explicit. Limits per the §5.2 Django row (`@ratelimit`, `throttle_classes`, `axes` + `AxesMiddleware` for `login` routes; global DRF throttles). CSRF: `CsrfViewMiddleware` in `MIDDLEWARE` → `protected`, absent → `off`, `@csrf_exempt` → `exempt`. Settings module (one with `INSTALLED_APPS`) read with `const_value` (module constants as `env`) → Sites: `debug` (`{"value": True, "binds_all": False, "source": "settings", "allowed_hosts_wildcard": bool}` at the `DEBUG` line), `allowed_hosts` (`{"wildcard": True}`), one `cookie_config` (`lib "django"`, offending per §6.4: `SESSION_COOKIE_SECURE False` explicit, `SESSION_COOKIE_HTTPONLY False`, `SESSION_COOKIE_SAMESITE None`, `CSRF_COOKIE_SECURE False` explicit; absent HttpOnly not flagged), `session_lifetime` (`SESSION_COOKIE_AGE` seconds), `cors` (`CORS_ALLOW_ALL_ORIGINS`/`CORS_ORIGIN_ALLOW_ALL = True` → `{"mode": "reflect", "credentials": True}` with `CORS_ALLOW_CREDENTIALS = True`, else `{"mode": "star", "credentials": False}`), `static` (`django.views.static.serve` with `show_indexes=True`). Route marker `session_write` for `request.session[...] =`, `session_rotated` for `login(`/`cycle_key(`/`flush(` in the same handler. The adapter sets `App.entry_file`/`entry_line` to the root urlconf's `urlpatterns =` line (the anchor of app-level findings, spec §6.0).

- [ ] **Step 1: Write the failing tests**

```python
from app.analyzers.corpus import Corpus
from app.analyzers.detect import AppRoot
from app.analyzers.guards import Edge
from app.analyzers.routes.django import adapt

URLS = '''\
from django.contrib import admin
from django.urls import include, path, re_path
from shop import views

urlpatterns = [
    path("admin/", admin.site.urls),
    path("search/", views.search),
    path("notes/save/", views.save_note),
    path("secret/", login_required(views.secret)),
    path("items/<int:pk>/", views.ItemView.as_view()),
    re_path(r"^legacy/(?P<id>\\d+)$", views.legacy),
    path("api/", include("shop.api_urls")),
]
'''
VIEWS = '''\
from django.views.decorators.http import require_POST
from django.views.generic import UpdateView


def search(request):
    return request.GET.get("q")


@require_POST
def save_note(request):
    request.session["note"] = request.POST["note"]


def secret(request):
    return ""


class ItemView(UpdateView):
    pass


def legacy(request, id):
    if not request.user.is_authenticated:
        raise PermissionDenied
    user = request.user
    user.is_superuser = True
    return ""
'''
API_URLS = ('from django.urls import include, path\nfrom rest_framework.routers import DefaultRouter\n'
            'from shop.api import NoteViewSet\n\nrouter = DefaultRouter()\nrouter.register(r"notes", NoteViewSet)\n'
            'urlpatterns = [path("", include(router.urls))]\n')
API = "from rest_framework import viewsets\n\nclass NoteViewSet(viewsets.ModelViewSet):\n    permission_classes = [IsAuthenticated]\n"
SETTINGS = ('DEBUG = True\nALLOWED_HOSTS = ["*"]\nINSTALLED_APPS = ["shop", "rest_framework"]\n'
            'MIDDLEWARE = ["django.contrib.sessions.middleware.SessionMiddleware"]\nROOT_URLCONF = "site.urls"\n'
            'SESSION_COOKIE_SECURE = False\nSESSION_COOKIE_AGE = 60 * 60 * 24 * 365\n'
            'CORS_ALLOW_ALL_ORIGINS = True\nCORS_ALLOW_CREDENTIALS = True\n')

def files(**over):
    base = {"dj/manage.py": "", "dj/site/settings.py": SETTINGS, "dj/site/urls.py": URLS,
            "dj/shop/views.py": VIEWS, "dj/shop/api_urls.py": API_URLS, "dj/shop/api.py": API}
    return {**base, **over}

def run(fs):
    return adapt(AppRoot("django", "dj", "dj/manage.py", 1), Corpus.from_texts(fs), Edge())

def test_url_tree_methods_and_states():
    res = run(files())
    got = sorted((r.file, r.line, r.methods, r.path, r.path_status, r.auth.state, r.mutating, r.csrf.state)
                 for r in res.routes)
    assert got == [
        ("dj/shop/api_urls.py", 6, ["GET", "POST"], "/api/notes/", "resolved", "explicit", True, "off"),
        ("dj/shop/api_urls.py", 6, ["GET", "PUT", "PATCH", "DELETE"], "/api/notes/:pk/", "resolved", "explicit", True, "off"),
        ("dj/site/urls.py", 6, ["*"], "/admin/*", "resolved", "explicit", False, "off"),
        ("dj/site/urls.py", 7, ["*"], "/search/", "resolved", "none", False, "off"),
        ("dj/site/urls.py", 8, ["POST"], "/notes/save/", "resolved", "none", True, "off"),
        ("dj/site/urls.py", 9, ["*"], "/secret/", "resolved", "explicit", False, "off"),
        ("dj/site/urls.py", 10, ["GET", "POST"], "/items/:pk/", "resolved", "none", True, "off"),
        ("dj/site/urls.py", 11, ["*"], "^legacy/(?P<id>\\d+)$", "pattern", "heuristic", False, "off")]
    assert next(r for r in res.routes if r.path == "/notes/save/").markers == {"session_write"}
    assert sorted((s.kind, s.line) for s in res.sites) == [
        ("allowed_hosts", 2), ("cookie_config", 6), ("cors", 8), ("debug", 1), ("session_lifetime", 7)]
    sites = {s.kind: s.data for s in res.sites}
    assert sites["debug"]["allowed_hosts_wildcard"] is True and sites["session_lifetime"]["seconds"] == 31_536_000
    assert sites["cors"] == {"mode": "reflect", "credentials": True}
    assert (res.app.entry_file, res.app.entry_line) == ("dj/site/urls.py", 5)

def test_login_required_middleware_is_global_and_include_cycles_end():
    mw = SETTINGS.replace('"django.contrib.sessions.middleware.SessionMiddleware"',
                          '"django.contrib.auth.middleware.LoginRequiredMiddleware"')
    assert {r.path: r.auth.state for r in run(files(**{"dj/site/settings.py": mw})).routes}["/search/"] == "global"
    loop = {"dj/manage.py": "", "dj/site/settings.py": 'INSTALLED_APPS = []\nROOT_URLCONF = "a.urls"\n',
            "dj/a/urls.py": 'from django.urls import include, path\nurlpatterns = [path("b/", include("b.urls"))]\n',
            "dj/b/urls.py": 'from django.urls import include, path\nfrom b import v\n'
                            'urlpatterns = [path("a/", include("a.urls")), path("x/", v.x)]\n',
            "dj/b/v.py": "def x(request):\n    return ''\n"}
    assert [r.path for r in run(loop).routes] == ["/b/x/"]
```

- [ ] **Step 2: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/analyzers/test_django.py`. Expected: FAIL — `ModuleNotFoundError`.
- [ ] **Step 3: Implement** `routes/django.py` per the Interfaces block (`ROOT_URLCONF` resolved from the app root; DRF routes take the router's `register` line).
- [ ] **Step 4: Run the tests and the gates.** Expected: PASS; gates clean.
- [ ] **Step 5: Commit**

```bash
git add backend/app/analyzers/routes/django.py backend/tests/unit/analyzers/test_django.py
git commit -m "feat(analyzers): Django url trees, class views, DRF routers and settings sites"
```

### Task M3-B09: Express adapter (`routes/express.py`)

**Files:**
- Create: `backend/app/analyzers/routes/express.py`, `backend/tests/unit/analyzers/test_express.py`

**Interfaces:**
- Consumes: B02 `Token`, `tokenize`, `match_close`, `split_call`, `string_value`; B05 `Corpus`, `auth_word`, `limit_word`, `resolve_auth`, `resolve_limit`, `make_route`, `AdapterResult`; B03; B01.
- Produces: `def adapt(root: AppRoot, corpus: Corpus, edge: Edge) -> AdapterResult` with spec §5.3.4 semantics over the token streams of every `.js/.jsx/.mjs/.cjs/.ts/.tsx` file under the root:
  - Bindings: `X = express()` (app), `X = express.Router()` / `Router()` bound from `express` / `require('express').Router()` (router); `X = require('./r')` / `import X from './r'` / inline `require('./r')` in a `use` call; module exports `module.exports = R`, `export default R`, `module.exports = { R }` (extensions `.js .ts .mjs .cjs`, then `/index.*`). Resolution hops ≤ `IMPORT_HOPS`; a mount through a variable we cannot resolve → `prefix_unknown` for nothing (no routes) and `unknown=True` for guards whose order depends on it.
  - Routes: `X.<verb>(path, ...mw, handler)` (`all` → `["*"]`), `X.route(path).get(h).post(h2)` (one route per verb); path = string literal, template without substitution, array of literals (one route each) or regex literal (`pattern`); registration line = the call's line, `handler_line` = the handler's `function`/arrow line. Routers never mounted → `unmounted`; mounted routers `via_import=True` when they come from another file.
  - Middleware order (spec §5.2 Express row): `X.use(mw)` / `X.use(path, ...mw)` applies only to routes **registered later** in that file and to routers **mounted later**; `X.use(path, …)` scopes by prefix; a `use` argument that resolves to a router is a **mount, never middleware** (so `authRoutes` is not auth). Chain members and `use` middleware are explicit when they are one of the §5.2 explicit names (`passport.authenticate(...)` with a strategy other than `'local'`, `expressjwt(`, `requiresAuth(`, …), heuristic when `auth_word(identifier)`; an inline `function (req, res, next)`/arrow middleware whose body sends 401/403 and reads `authorization`/`cookies`/`session`/`jwt` is a guard; handler-body heuristics `jwt.verify(` and `req.user`/`req.session.user` tested before `res.status(401|403)`.
  - Limits: a chain member or `use` argument whose binding is `rateLimit(…)`/`slowDown(…)`/`new RateLimiterMemory(…)` wrapper/`brute.prevent`, or whose identifier matches `limit_word`; `X.use(<limiter>)` before a route → `global` (scoped by prefix).
  - CSRF: `csurf`, `lusca.csrf`, `doubleCsrfProtection` → `protected`; bearer-only → `not_needed`; else `unknown`.
  - Body: `express.json(opts)`/`bodyParser.json(opts)` → `json` with `limit` → `body_limit`; `urlencoded` → `form`; `multer(`/`upload.single(` in the chain → `multipart`; `express.raw`/`text` → `raw`; handler reads `req.body`/`req.files`/`req.query`. Markers: `reads_password` (`req.body.password` and the other `PASSWORD_FIELDS`), `login_handler` (that or `bcrypt.compare(`, `passport.authenticate('local'`), `session_write` (`req.session.<x> =`), `session_rotated` (`req.session.regenerate(`), `webhook_signature` (spec §6.3 marker list in the handler).
  - Sites: `bind_all` (`X.listen(port, '0.0.0.0'|'::')`, `call "listen"`), `cookie_config` (`session({...})` express-session: `cookie.secure` false/absent, `cookie.httpOnly false`, `sameSite 'none'` without secure, `saveUninitialized: true`; `cookieSession({...})`: `secure` absent/false, `httpOnly false`; settings items `{"setting", "value", "expected", "line", "explicit"}` with `value None` when absent), `session_lifetime` (`maxAge` ms → seconds), `set_cookie` (`res.cookie(name, v, opts)` with a literal name), `cors` (`cors({origin: '*', credentials: true})` → `{"mode": "star", "credentials": True}`; `origin: true` or a callback that always accepts → `{"mode": "reflect", …}`; `res.header/setHeader('Access-Control-Allow-Origin', '*' | req.headers.origin)` + `Allow-Credentials 'true'` in one function → one site at the origin header line), `static` (`serveIndex(` → `reason "serve_index"`, `express.static(p, {dotfiles: 'allow'})` → `"dotfiles"`), `limiter_import` (`express-rate-limit`, `express-slow-down`, `rate-limiter-flexible`, `express-brute`).

- [ ] **Step 1: Write the failing tests**

```python
from app.analyzers.corpus import Corpus
from app.analyzers.detect import AppRoot
from app.analyzers.guards import Edge
from app.analyzers.routes.express import adapt

SERVER = """const express = require('express');
const rateLimit = require('express-rate-limit');
const session = require('express-session');
const users = require('./routes/users');
const authRoutes = require('./routes/auth');
const app = express();
const loginLimiter = rateLimit({ windowMs: 60000, max: 5 });

app.use(express.json({ limit: '1mb' }));
app.use(session({ secret: 's', cookie: { secure: false } }));
app.post('/login', loginLimiter, function (req, res) { bcrypt.compare(req.body.password, h); });
app.use('/auth', authRoutes);
app.use('/api/v1', require('./routes/legacy'));
app.use(requireAuth);
app.use('/api/v1/users', users);
app.route('/items').get(list).post(create);
app.listen(3000, '0.0.0.0');
"""
FILES = {
    "ex/server.js": SERVER,
    "ex/routes/users.js": "const router = require('express').Router();\nconst admin = require('./admin');\n"
                          "router.get('/:id', (req, res) => res.json({}));\nrouter.use('/admin', admin);\nmodule.exports = router;\n",
    "ex/routes/admin.js": "const express = require('express');\nconst r = express.Router();\n"
                          "r.get('/stats', (req, res) => res.json({}));\nmodule.exports = r;\n",
    "ex/routes/legacy.js": "const { Router } = require('express');\nconst legacy = Router();\n"
                           "legacy.delete('/notes/:id', function (req, res) { res.sendStatus(204); });\nmodule.exports = legacy;\n",
    "ex/routes/auth.js": "const router = require('express').Router();\n"
                         "router.post('/whoami', (req, res) => res.json(req.user));\nmodule.exports = router;\n",
    "ex/routes/orphan.js": "const r = require('express').Router();\nr.post('/x', h);\nmodule.exports = r;\n",
}

def run(files):
    return adapt(AppRoot("express", "ex", "ex/server.js", 6), Corpus.from_texts(files), Edge())

def test_prefixed_nested_mounts_and_guard_order():
    res = run(FILES)
    got = sorted((r.file, r.line, r.methods, r.path, r.path_status, r.auth.state, r.rate_limit.state) for r in res.routes)
    assert got == [
        ("ex/routes/admin.js", 3, ["GET"], "/api/v1/users/admin/stats", "resolved", "global", "none"),
        ("ex/routes/auth.js", 2, ["POST"], "/auth/whoami", "resolved", "none", "none"),
        ("ex/routes/legacy.js", 3, ["DELETE"], "/api/v1/notes/:id", "resolved", "none", "none"),
        ("ex/routes/orphan.js", 2, ["POST"], "/x", "unmounted", "none", "none"),
        ("ex/routes/users.js", 3, ["GET"], "/api/v1/users/:id", "resolved", "global", "none"),
        ("ex/server.js", 11, ["POST"], "/login", "resolved", "none", "route"),
        ("ex/server.js", 16, ["GET"], "/items", "resolved", "global", "none"),
        ("ex/server.js", 16, ["POST"], "/items", "resolved", "global", "none")]
    login = next(r for r in res.routes if r.path == "/login")
    assert login.login_handler and "reads_password" in login.markers
    assert (login.body, login.body_limit) == (["json"], "1mb")
    assert next(r for r in res.routes if r.path == "/api/v1/notes/:id").confidence == "medium"
    assert sorted((s.kind, s.line) for s in res.sites) == [("bind_all", 17), ("cookie_config", 10), ("limiter_import", 2)]

def test_inline_guard_counts_but_cors_middleware_does_not():
    head = "const express = require('express');\nconst app = express();\n"
    guard = (head + "app.use(function (req, res, next) {\n"
             "  if (!req.session.user) return res.status(401).end();\n  next();\n});\napp.delete('/a/:id', h);\n")
    cors = (head + "app.use(function (req, res, next) {\n"
            "  res.header('Access-Control-Allow-Origin', '*');\n  res.header('Access-Control-Allow-Credentials', 'true');\n"
            "  next();\n});\napp.delete('/a/:id', h);\n")
    assert [r.auth.state for r in run({"ex/server.js": guard}).routes] == ["global"]
    res = run({"ex/server.js": cors})
    assert [r.auth.state for r in res.routes] == ["none"]
    assert [(s.kind, s.line, s.data) for s in res.sites] == [("cors", 4, {"mode": "star", "credentials": True})]

def test_sample_style_sites():
    src = ("const express = require('express');\nconst app = express();\n"
           "app.use(cors({ origin: '*', credentials: true }));\n"
           "app.use(cookieSession({ name: 'session', keys: ['k'] }));\n"
           "app.get('/t', (req, res) => { res.cookie('token', t, { httpOnly: false, secure: false }); });\n"
           "app.use('/files', serveIndex('public'));\n")
    sites = {(s.kind, s.line): s.data for s in run({"ex/server.js": src}).sites}
    assert sites == {
        ("cors", 3): {"mode": "star", "credentials": True},
        ("cookie_config", 4): {"lib": "cookie-session", "dev": False, "settings": [
            {"setting": "secure", "value": None, "expected": True, "line": 4, "explicit": False}]},
        ("set_cookie", 5): {"name": "token", "missing": ["HttpOnly", "Secure"]},
        ("static", 6): {"mount": "/files", "reason": "serve_index"}}
```

- [ ] **Step 2: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/analyzers/test_express.py`. Expected: FAIL — `ModuleNotFoundError`.
- [ ] **Step 3: Implement** `routes/express.py` per the Interfaces block (one pass per file over tokens; a per-file event list of `use`/route/mount in source order drives guard scoping; work is linear in tokens so a 10,000-route file stays fast).
- [ ] **Step 4: Run the tests and the gates.** Expected: PASS; gates clean.
- [ ] **Step 5: Commit**

```bash
git add backend/app/analyzers/routes/express.py backend/tests/unit/analyzers/test_express.py
git commit -m "feat(analyzers): Express routes, mounts, middleware order and settings sites"
```

### Task M3-B10: Next.js adapter (`routes/nextjs.py`)

**Files:**
- Create: `backend/app/analyzers/routes/nextjs.py`, `backend/tests/unit/analyzers/test_nextjs.py`

**Interfaces:**
- Consumes: B02 tokenizer; B05 `Corpus`, guards, `make_route`; B01 `convention_path`, `matcher_regex`, `MATCHER_TIMEOUT_S`.
- Produces: `def adapt(root: AppRoot, corpus: Corpus, edge: Edge) -> AdapterResult` with spec §5.3.5: `pages/api/**` and `src/pages/api/**` (`/api/<segments>`, handler = default export, registration line = the `export default` line); `app/**/route.{js,ts}` and `src/app/**` (one route per exported `GET POST PUT PATCH DELETE HEAD OPTIONS`, function or `const`, line = that export's line; `(group)` dropped; `@slot` and `_private` folders skipped); `'use server'` first statement of a file (or of an exported async function) → each exported async function `kind="server_action"`, `["POST"]`, path `action:<file>#<name>`, `path_status="resolved"`. Pages-router methods: `req.method === 'X'`/`!== 'X'`/`switch (req.method) case 'X'` → listed methods (METHODS order); listed plus `"*"` unless a `switch` `default` returns or an `if (req.method !== 'X') return …` guard precedes the rest; no comparison → `["*"]`. Auth per the §5.2 Next.js row; `middleware.{js,ts}` at the root or `src/` is a guard (explicit marker in its body, a redirect to a path with a `login` class, `export { default } from "next-auth/middleware"`, `clerkMiddleware(`, `authMiddleware(`) scoped by `config.matcher` string literals through `matcher_regex` (matched with `regex`, `timeout=MATCHER_TIMEOUT_S`); no matcher → every route; any matcher entry that translates to `None` → `unknown=True` for every route of the app. Limits: handler calls `ratelimit.limit(`, `limiter.check(`, `isLimited(`, `rateLimit(` or a `limit_word` callee → `route`; middleware calling one → `global` (same scope rule). Body: `req.body` / `await req.json()` → `json`, `req.formData()` → `form`, `req.query`/`searchParams` → `query`. Markers as in B09 (`webhook_signature` uses the §6.3 list, e.g. `constructEvent(`). Sites: `set_cookie` for `res.setHeader('Set-Cookie', <str or tpl>)` (name = text before `=` of the string or the template `head`), `cookies().set(name, v, opts)`, `NextResponse…cookies.set(...)`; `limiter_import` (`@upstash/ratelimit`).

- [ ] **Step 1: Write the failing tests**

```python
from app.analyzers.corpus import Corpus
from app.analyzers.detect import AppRoot
from app.analyzers.guards import Edge
from app.analyzers.routes.nextjs import adapt

MIDDLEWARE = """import { getToken } from 'next-auth/jwt';
export async function middleware(req) {
  const token = await getToken({ req });
  if (!token) return NextResponse.redirect(new URL('/login', req.url));
}
export const config = { matcher: ['/api/:path*'] };
"""
APP_ROUTER = {
    "ar/middleware.ts": MIDDLEWARE,
    "ar/app/api/orders/[id]/route.ts": "export async function GET(req) {}\nexport async function DELETE(req) {}\n",
    "ar/app/(shop)/api/cart/route.ts": "export const POST = async (req) => { const b = await req.json(); };\n",
    "ar/app/webhooks/stripe/route.ts": "export async function POST(req) { stripe.webhooks.constructEvent(b, s, k); }\n",
    "ar/app/actions.ts": "'use server'\nexport async function saveNote(form) {}\n",
    "ar/app/page.tsx": "export default function Page() { return null }\n",
    "ar/app/_private/route.ts": "export async function GET() {}\n",
    "ar/app/@modal/route.ts": "export async function GET() {}\n",
}

def run(files, root="ar"):
    return adapt(AppRoot("nextjs", root, sorted(files)[0], 1), Corpus.from_texts(files), Edge())

def test_app_router_middleware_matcher_scopes_the_guard():
    res = run(APP_ROUTER)
    got = sorted((r.file, r.line, r.kind, r.methods, r.path, r.auth.state) for r in res.routes)
    assert got == [
        ("ar/app/(shop)/api/cart/route.ts", 1, "route", ["POST"], "/api/cart", "global"),
        ("ar/app/actions.ts", 2, "server_action", ["POST"], "action:ar/app/actions.ts#saveNote", "none"),
        ("ar/app/api/orders/[id]/route.ts", 1, "route", ["GET"], "/api/orders/:id", "global"),
        ("ar/app/api/orders/[id]/route.ts", 2, "route", ["DELETE"], "/api/orders/:id", "global"),
        ("ar/app/webhooks/stripe/route.ts", 1, "route", ["POST"], "/webhooks/stripe", "none")]
    assert next(r for r in res.routes if r.path == "/webhooks/stripe").markers == {"webhook_signature"}
    assert next(r for r in res.routes if r.path == "/api/cart").body == ["json"]
    broken = {**APP_ROUTER, "ar/middleware.ts": MIDDLEWARE.replace("'/api/:path*'", "'/:path((?!x).*)'")}
    assert {r.auth.state for r in run(broken).routes} == {"unknown"}

SESSION = """// Session API route.
import type { NextApiRequest, NextApiResponse } from 'next';
import jwt from 'jsonwebtoken';

const SESSION_SECRET = 'x';

export default function handler(req: NextApiRequest, res: NextApiResponse) {
  if (req.method === 'POST') {
    const token = jwt.sign({ user: req.body.user }, 'k', { algorithm: 'none' });
    res.setHeader('Set-Cookie', `vs_session=${token}; Path=/`);
    return res.json({ token });
  }
  const claims = jwt.decode(String(req.query.token));
  res.json({ claims });
}
"""
PAGES = {
    "nx/pages/api/session.ts": SESSION,
    "nx/pages/api/users/[id].ts": "export default async function handler(req, res) {\n  switch (req.method) {\n"
        "    case 'GET': return res.json({});\n    case 'DELETE': return res.status(204).end();\n"
        "    default: return res.status(405).end();\n  }\n}\n",
    "nx/pages/api/index.ts": "export default withApiAuthRequired(async function handler(req, res) { res.json({}); });\n",
    "nx/pages/product/[id].tsx": "export default function P() { return null }\n",
}

def test_pages_router_methods_auth_and_cookie_sites():
    res = run(PAGES, root="nx")
    got = sorted((r.file, r.line, r.methods, r.path, r.auth.state, r.classes) for r in res.routes)
    assert got == [
        ("nx/pages/api/index.ts", 1, ["*"], "/api", "explicit", []),
        ("nx/pages/api/session.ts", 7, ["POST", "*"], "/api/session", "none", ["login"]),
        ("nx/pages/api/users/[id].ts", 1, ["GET", "DELETE"], "/api/users/:id", "none", ["data"])]
    assert [(s.kind, s.line, s.data) for s in res.sites] == [
        ("set_cookie", 10, {"name": "vs_session", "missing": ["HttpOnly", "Secure"]})]
```

- [ ] **Step 2: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/analyzers/test_nextjs.py`. Expected: FAIL — `ModuleNotFoundError`.
- [ ] **Step 3: Implement** `routes/nextjs.py` per the Interfaces block.
- [ ] **Step 4: Run the tests and the gates.** Expected: PASS; gates clean.
- [ ] **Step 5: Commit**

```bash
git add backend/app/analyzers/routes/nextjs.py backend/tests/unit/analyzers/test_nextjs.py
git commit -m "feat(analyzers): Next.js pages and app routes, middleware matchers and server actions"
```

### Task M3-B11: SvelteKit and Nuxt adapters (`routes/sveltekit.py`, `routes/nuxt.py`)

**Files:**
- Create: `backend/app/analyzers/routes/sveltekit.py`, `backend/app/analyzers/routes/nuxt.py`, `backend/tests/unit/analyzers/test_sveltekit_nuxt.py`

**Interfaces:**
- Consumes: as B10.
- Produces: `sveltekit.adapt(root, corpus, edge) -> AdapterResult` and `nuxt.adapt(root, corpus, edge) -> AdapterResult`.
  - SvelteKit (spec §5.3.6): `src/routes/**/+server.{js,ts}` → one route per exported `GET POST PUT PATCH DELETE OPTIONS HEAD` (line = the export), `fallback` → `["*"]`; `+page.server.{js,ts}` with `export const actions = {default, x}` → `kind="form_action"`, `["POST"]`, path `<route>` for `default` and `<route>?/x` otherwise (line = the property line); segments via `convention_path`. Guards: `src/hooks.server.{js,ts}` `export const handle` (or `sequence(...)` members) with an auth marker (`locals.user`/`locals.session`/`await locals.auth()`/`locals.getSession()` followed by `error(401|403`/`redirect(`), scoped to a literal `event.url.pathname.startsWith('<lit>')` prefix when the marker sits inside that `if`; handler-level markers per the §5.2 row. Limits: `limiter.check(`/`isLimited(`/`limit_word` callee; `handle` calling one → `global`. CSRF: form actions `protected` unless `svelte.config.*` has `checkOrigin: false` → `off`; `App.csrf_global` likewise.
  - Nuxt (spec §5.3.7): `server/api/**` → `/api/...`, `server/routes/**` → `/...`; method suffix `name.<verb>.ts`; no suffix → `["*"]` unless `assertMethod(event, 'X')` or a comparison of `event.method`/`getMethod(event)`; `index` collapses; handler = `export default defineEventHandler(...)`/`eventHandler(...)` (line = that export). Body: `readBody(` → `json`, `readMultipartFormData(` → `multipart`, `readFormData(` → `form`, `getQuery(` → `query`. Guards: any `server/middleware/*.{js,ts}` with an auth marker (`requireUserSession(event)`, `getServerSession(event)` + 401 `createError`, heuristics `getUserSession(`, `getCookie(event, '<token-ish>')` with 401), scoped by a literal `event.path.startsWith('<lit>')`. Limits: `nuxt.config.*` `modules` containing `nuxt-security` (rate limiter on by default) or `nuxt-rate-limit` → `global` for every route (`App.limiters` marker = the module name); `nuxt-csurf` → csrf `protected`.

- [ ] **Step 1: Write the failing tests**

```python
from app.analyzers.corpus import Corpus
from app.analyzers.detect import AppRoot
from app.analyzers.guards import Edge
from app.analyzers.routes import nuxt, sveltekit

SK = {
    "sk/src/routes/api/items/+server.ts": "export async function GET() {}\n"
        "export async function POST({ request }) { const b = await request.json(); }\nexport const fallback = async () => {};\n",
    "sk/src/routes/(app)/account/[id=integer]/+page.server.ts":
        "export const actions = {\n  default: async ({ request }) => {},\n  delete: async () => {},\n};\n",
    "sk/src/hooks.server.ts": "export const handle = async ({ event, resolve }) => {\n"
        "  if (event.url.pathname.startsWith('/api')) {\n    if (!event.locals.user) throw error(401, 'no');\n  }\n"
        "  return resolve(event);\n};\n",
    "sk/svelte.config.js": "export default { kit: { csrf: { checkOrigin: false } } };\n",
}
NU = {
    "nu/server/api/users.post.ts": "export default defineEventHandler(async (event) => { const b = await readBody(event); });\n",
    "nu/server/api/users/[id].get.ts": "export default defineEventHandler(() => ({}));\n",
    "nu/server/api/orders/index.ts": "export default defineEventHandler((event) => { assertMethod(event, 'POST'); });\n",
    "nu/server/routes/health.ts": "export default eventHandler(() => 'ok');\n",
    "nu/server/middleware/auth.ts": "export default defineEventHandler(async (event) => {\n"
        "  if (event.path.startsWith('/api/users')) {\n    await requireUserSession(event);\n  }\n});\n",
    "nu/nuxt.config.ts": "export default defineNuxtConfig({ modules: ['nuxt-security'] });\n",
}

def test_sveltekit_routes_actions_hooks_and_csrf():
    res = sveltekit.adapt(AppRoot("sveltekit", "sk", sorted(SK)[0], 1), Corpus.from_texts(SK), Edge())
    got = sorted((r.line, r.kind, r.methods, r.path, r.auth.state, r.csrf.state) for r in res.routes)
    assert got == [
        (1, "route", ["GET"], "/api/items", "global", "unknown"),
        (2, "form_action", ["POST"], "/account/:id", "none", "off"),
        (2, "route", ["POST"], "/api/items", "global", "unknown"),
        (3, "form_action", ["POST"], "/account/:id?/delete", "none", "off"),
        (3, "route", ["*"], "/api/items", "global", "unknown")]
    assert res.app.csrf_global == "off"

def test_nuxt_suffixes_middleware_scope_and_security_module():
    res = nuxt.adapt(AppRoot("nuxt", "nu", "nu/server/api/orders/index.ts", 1), Corpus.from_texts(NU), Edge())
    got = sorted((r.path, r.methods, r.auth.state, r.rate_limit.state, r.body) for r in res.routes)
    assert got == [("/api/orders", ["POST"], "none", "global", []),
                   ("/api/users", ["POST"], "global", "global", ["json"]),
                   ("/api/users/:id", ["GET"], "global", "global", []),
                   ("/health", ["*"], "none", "global", [])]
    assert [e.marker for e in res.app.limiters] == ["nuxt-security"]
```

- [ ] **Step 2: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/analyzers/test_sveltekit_nuxt.py`. Expected: FAIL — `ModuleNotFoundError`.
- [ ] **Step 3: Implement** both modules per the Interfaces block.
- [ ] **Step 4: Run the tests and the gates.** Expected: PASS; gates clean.
- [ ] **Step 5: Commit**

```bash
git add backend/app/analyzers/routes/sveltekit.py backend/app/analyzers/routes/nuxt.py backend/tests/unit/analyzers/test_sveltekit_nuxt.py
git commit -m "feat(analyzers): SvelteKit and Nuxt file-convention routes, hooks and middleware"
```

### Task M3-B12: Config flags, rule registry, titles and remediation, detector helpers

**Files:**
- Create: `backend/app/analyzers/configscan.py`, `backend/app/analyzers/remediation.py`, `backend/app/analyzers/detectors/__init__.py`
- Test: `backend/tests/unit/analyzers/test_configscan.py`, `test_remediation.py`, `test_detector_helpers.py`

**Interfaces:**
- Consumes: B01 (`ConfigFlag`, `RawFinding`, `Route`, `App`, `Site`, `FRAMEWORK_LABELS`, `strip_controls`, `LOW_CONFIDENCE_PATH`, `CONFIG_JSON_MAX_BYTES`, `CONFIG_MAX_DEPTH`); B05 `Corpus`, `Edge` (annotations only, under `TYPE_CHECKING`).
- Produces:

```python
# configscan.py — spec §6.6
SKIP_JSON = ("package-lock.json", "composer.lock")         # plus tsconfig*.json, *.map, anything under node_modules/
def is_config_file(rel: str) -> bool                       # .json (not skipped), .env*, .yaml/.yml
def scan_config(rel: str, text: str, counter: Counter) -> list[ConfigFlag]
def truthy(value: object) -> bool | None                    # False: false 0 "false" "0" "off" "no"; True: true 1 "true" "on" "yes"; else None (case-insensitive)

# remediation.py
@dataclass(frozen=True) class RuleSpec:
    rule_id: str; cwe: str; titles: dict[str, str]          # variant ("default", ...) -> template with {slots}
    why: str; fix: dict[str, str]                           # framework key or "*" -> text
    see: str; variant_cwe: dict[str, str] = field(default_factory=dict)
    @property category -> str
RULES: dict[str, RuleSpec]                                  # the 28 rule ids below
SUFFIXES = {"edge_limit": " (a proxy may limit it)", "edge_auth": " (a proxy may require sign-in)",
            "limiter_unapplied": " — limiter imported but not applied"}
def route_label(methods: Sequence[str], path: str) -> str   # "POST /login", "GET/DELETE /x", "ANY /x" for "*"
def render_title(rule_id: str, slots: Mapping[str, str], variant: str | None = None) -> str
def render_remediation(rule_id: str, fw: str | None, variant: str | None = None) -> str   # "<why>\n\n<fix>\n\nSee: <url>"
def rule_cwe(rule_id: str, variant: str | None = None) -> str

# detectors/__init__.py
@dataclass class DetectorInput: apps: list[App]; routes: list[Route]; sites: list[Site];
    config: list[ConfigFlag]; corpus: "Corpus"; edge: "Edge"
def step_down(confidence: str, steps: int = 1) -> str       # floor "low"
def route_confidence(base: str, route: Route) -> str        # −1 test_code, −1 route.confidence == "low"
def file_confidence(base: str, rel: str) -> str             # −1 on LOW_CONFIDENCE_PATH
def route_span(route: Route) -> tuple[int, int]             # (line, handler_line) when 0 ≤ handler_line − line ≤ 15, else (line, line)
def route_ref(route: Route) -> dict                         # {"method": "POST/GET"|"ANY", "path", "file", "line"}
def route_finding(rule_id: str, route: Route, *, severity: str, confidence: str,
                  slots: Mapping[str, str] | None = None, variant: str | None = None,
                  details: dict | None = None) -> RawFinding   # fills slots "route" and "fw", route_ids [route.id], span
```

Rule ids and title templates (spec §6.1–§6.5; `{suffix}` is `SUFFIXES[slots["suffix"]]` or empty; every slot value passes `strip_controls(…, 120)` and the rendered title is cut to 200 characters):

| Rule id (`vibescan.` omitted) | CWE | Titles (`default` unless named) |
|---|---|---|
| `rate_limit.login_unlimited` / `reset_unlimited` / `otp_unlimited` / `signup_unlimited` / `payment_unlimited` | 307 / 307 / 307 / 799 / 799 | `{route} has no rate limit ({fw} login){suffix}` / `… (password reset){suffix}` / `… (one-time code check){suffix}` / `… (sign-up){suffix}` / `… (payment){suffix}` |
| `rate_limit.auth_global_only` | 307 | `{route} only has the app-wide rate limit` |
| `rate_limit.disabled_by_config` | 799 | `Rate limiting is switched off in {file}` |
| `mfa.otp_bypass_constant` | 287 | `{func} accepts the fixed code {literal} (MFA bypass)` |
| `mfa.otp_compare_timing` | 208 | `One-time code compared with == in {func}` |
| `mfa.disabled_by_config` | 308 | `MFA is switched off in {file} ({key}: false)` |
| `mfa.bypass_flag` | 287 | `{func} skips the second factor when {flag} is set` |
| `mfa.password_login_without_mfa` | 308 | `{route} logs users in with a password only — no second factor`; `idp`: `Sign-in is handled by {idp}; check that it enforces MFA` |
| `api_auth.no_auth_layer` | 306 | `No route of this {fw} app checks who is calling ({n} routes, {m} change data){suffix}` |
| `api_auth.admin_route_unauthenticated` | 862 | `Admin route {route} has no sign-in check{suffix}` |
| `api_auth.mutating_route_unauthenticated` | 306 | `{route} changes data without a sign-in check{suffix}` |
| `api_auth.sensitive_get_unauthenticated` | 862 | `{route} returns {class} data without a sign-in check{suffix}` |
| `api_auth.webhook_unverified` | 345 | `Webhook {route} does not verify the sender's signature` |
| `session.cookie_insecure_config` | 614 (`httponly_only`: 1004) | `Session cookie settings in {file} let the cookie leak ({settings})` |
| `session.token_cookie_flags` | 1004 (`secure_only`: 614) | `Cookie {name} holds a session token without {missing}` |
| `session.long_lifetime` | 613 | `Sessions last {days} days` |
| `session.fixation_on_login` | 384 | `{route} keeps the pre-login session id (session fixation)` |
| `exposure.debug_mode` | 489 | `Debug mode is on in {file} ({fw})`; `config`: `Debug mode is on in {file}` |
| `exposure.debug_route` | 489 | `Debug route {route} is reachable without sign-in` |
| `exposure.admin_console_config` | 1188 (`default_creds`: 1392) | `Admin console is enabled in {file}`; `default_creds`: `… with default credentials` |
| `exposure.cors_wildcard` | 942 | `credentials`: `CORS lets any site call this API with the user's cookies ({file})`; default: `CORS allows every origin ({file})` |
| `exposure.bind_all_interfaces` | 1327 | `Server listens on every network interface` |
| `exposure.allowed_hosts_wildcard` | 16 | `Django accepts any Host header` |
| `exposure.directory_listing` | 548 | `Directory listing is switched on for {mount}` |

Why/Fix/See: the spec's texts verbatim where given (rate_limit login why and Flask fix, reset/OTP/payment why variants, MFA bypass, api_auth mutating why + per-framework fixes + "If the route is public on purpose, say so in a comment and keep it read-only.", cookie config, CORS high, debug mode); every other rule gets one plain-language why sentence and a concrete fix in the same voice; `see` URLs are the spec's OWASP links per category (rate_limit → Authentication Cheat Sheet, mfa → Multifactor Authentication Cheat Sheet, api_auth → `https://owasp.org/Top10/A01_2021-Broken_Access_Control/`, session → Session Management Cheat Sheet, CORS → HTML5 Security Cheat Sheet `#cross-origin-resource-sharing`), other exposure rules an OWASP cheat-sheet page the builder opens once to confirm it resolves. Fix texts name the framework's own tool (`flask` Flask-Limiter, `fastapi` slowapi, `django` django-ratelimit, `express` express-rate-limit, `nextjs`/`sveltekit`/`nuxt` `@upstash/ratelimit` / sveltekit-rate-limiter / nuxt-security).

- [ ] **Step 1: Write the failing tests**

```python
# test_configscan.py
from collections import Counter
from app.analyzers.configscan import is_config_file, scan_config, truthy

FLAGS = '''{
  "debug": true,
  "mfaRequired": false,
  "rateLimit": { "enabled": false, "loginAttemptsPerMinute": 0 },
  "cors": { "origins": ["*"], "credentials": true },
  "adminConsole": { "enabled": true, "path": "/__admin", "basicAuth": "admin:admin" }
}
'''

def flags(rel, text):
    return {(f.key, f.line): f.value for f in scan_config(rel, text, Counter())}

def test_json_keys_lines_and_nesting():
    assert flags("config/feature-flags.json", FLAGS) == {
        ("debug", 2): True, ("mfaRequired", 3): False, ("rateLimit.enabled", 4): False,
        ("rateLimit.loginAttemptsPerMinute", 4): 0, ("cors.origins", 5): ["*"], ("cors.credentials", 5): True,
        ("adminConsole.enabled", 6): True, ("adminConsole.path", 6): "/__admin",
        ("adminConsole.basicAuth", 6): "admin:admin"}

def test_env_and_yaml_lines():
    assert flags(".env", "# c\nRATE_LIMIT_ENABLED=false\nMFA_REQUIRED='0'\n") == {
        ("RATE_LIMIT_ENABLED", 2): "false", ("MFA_REQUIRED", 3): "0"}
    assert flags("cfg.yml", "rateLimit:\n  enabled: false  # off\nusers:\n  - a\nx: *alias\n") == {
        ("rateLimit.enabled", 2): "false", ("x", 5): "*alias"}

def test_skips_and_truthiness():
    assert not is_config_file("package-lock.json") and not is_config_file("tsconfig.base.json")
    assert not is_config_file("web/node_modules/a/package.json") and not is_config_file("a.js.map")
    assert is_config_file(".env.example") and is_config_file("config/flags.json")
    assert [truthy(v) for v in (False, 0, "false", "OFF", "no", True, 1, "Yes", "on", "maybe")] == [
        False, False, False, False, False, True, True, True, True, None]
    assert scan_config("deep.json", "{" + '"a": {' * 7 + "}" * 8, Counter()) == []
```

```python
# test_remediation.py
import re
from app.analyzers.remediation import RULES, render_remediation, render_title, route_label, rule_cwe

def test_registry_is_complete_and_consistent():
    assert len(RULES) == 28
    for rule_id, spec in RULES.items():
        assert re.fullmatch(r"vibescan\.(rate_limit|mfa|api_auth|session|exposure)\.[a-z_]+", rule_id)
        assert spec.category == rule_id.split(".")[1] and re.fullmatch(r"CWE-\d+", spec.cwe)
        assert spec.why and spec.fix.get("*") and spec.see.startswith("https://")

def test_titles():
    assert route_label(["POST"], "/login") == "POST /login" and route_label(["*"], "/x") == "ANY /x"
    assert route_label(["POST", "*"], "/api/session") == "POST/ANY /api/session"
    assert render_title("vibescan.rate_limit.login_unlimited", {"route": "POST /login", "fw": "Flask"}) == (
        "POST /login has no rate limit (Flask login)")
    assert render_title("vibescan.rate_limit.login_unlimited",
                        {"route": "POST /login", "fw": "Flask", "suffix": "edge_limit"}) == (
        "POST /login has no rate limit (Flask login) (a proxy may limit it)")
    assert render_title("vibescan.api_auth.no_auth_layer", {"fw": "FastAPI", "n": "9", "m": "4"}) == (
        "No route of this FastAPI app checks who is calling (9 routes, 4 change data)")
    assert render_title("vibescan.mfa.password_login_without_mfa", {"idp": "Auth0"}, "idp") == (
        "Sign-in is handled by Auth0; check that it enforces MFA")
    assert render_title("vibescan.mfa.otp_bypass_constant", {"func": "check_otp", "literal": "000000"}) == (
        "check_otp accepts the fixed code 000000 (MFA bypass)")
    long = render_title("vibescan.session.token_cookie_flags", {"name": "x\x00" * 500, "missing": "HttpOnly"})
    assert len(long) <= 200 and "\x00" not in long

def test_remediation_shape_and_variants():
    text = render_remediation("vibescan.rate_limit.login_unlimited", "flask")
    why, fix, see = text.split("\n\n")
    assert why.startswith("Anyone can try passwords against this endpoint")
    assert '@limiter.limit("5 per minute; 20 per hour")' in fix and see.startswith("See: https://")
    assert "express-rate-limit" in render_remediation("vibescan.rate_limit.login_unlimited", "express")
    assert rule_cwe("vibescan.session.cookie_insecure_config", "httponly_only") == "CWE-1004"
    assert rule_cwe("vibescan.exposure.admin_console_config", "default_creds") == "CWE-1392"
```

```python
# test_detector_helpers.py
from app.analyzers.detectors import file_confidence, route_confidence, route_finding, route_span, step_down
from tests.unit.analyzers.factories import route

def test_steps_and_spans():
    assert step_down("high") == "medium" and step_down("low", 2) == "low"
    assert route_confidence("high", route(test_code=True, confidence="low")) == "low"
    assert route_confidence("high", route(test_code=True)) == "medium"
    assert file_confidence("medium", "tests/test_a.py") == "low"
    assert route_span(route(line=10, handler_line=11)) == (10, 11)
    assert route_span(route(line=10, handler_line=40)) == (10, 10)

def test_route_finding_fills_slots_ids_and_span():
    r = route(id="rt_aaaaaaaaaaaa", methods=["POST"], path="/login")
    f = route_finding("vibescan.rate_limit.login_unlimited", r, severity="high", confidence="high")
    assert (f.slots["route"], f.slots["fw"], f.route_ids, f.line_start, f.line_end, f.category) == (
        "POST /login", "Flask", ["rt_aaaaaaaaaaaa"], 10, 11, "rate_limit")
```

- [ ] **Step 2: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/analyzers/test_configscan.py tests/unit/analyzers/test_remediation.py tests/unit/analyzers/test_detector_helpers.py`. Expected: FAIL — `ModuleNotFoundError`.
- [ ] **Step 3: Implement** the three modules per the Interfaces block (JSON: `json.loads` under `CONFIG_JSON_MAX_BYTES`, walk ≤ `CONFIG_MAX_DEPTH`, deeper input → no flags; each key's line = the first `"key"` occurrence after its parent's position; `RecursionError`/`ValueError` → no flags. YAML: `key: value` lines with indentation building a dotted key, `#` comments and quotes stripped, list items and empty values skipped, `&`/`*` values kept as raw text).
- [ ] **Step 4: Run the tests and the gates.** Expected: PASS; gates clean.
- [ ] **Step 5: Commit**

```bash
git add backend/app/analyzers/configscan.py backend/app/analyzers/remediation.py backend/app/analyzers/detectors backend/tests/unit/analyzers/test_configscan.py backend/tests/unit/analyzers/test_remediation.py backend/tests/unit/analyzers/test_detector_helpers.py
git commit -m "feat(analyzers): config flags, rule registry with titles and remediation, detector helpers"
```

### Task M3-B13: `rate_limit` and `mfa` detectors

**Files:**
- Create: `backend/app/analyzers/detectors/rate_limit.py`, `backend/app/analyzers/detectors/mfa.py`
- Test: `backend/tests/unit/analyzers/test_detectors_rate_limit.py`, `test_detectors_mfa.py`

**Interfaces:**
- Consumes: B12 `DetectorInput`, `route_finding`, `route_confidence`, `file_confidence`, `step_down`, `truthy`, `RawFinding`; B03 `RATE_CLASSES`, `segment_tokens`; B05 `Corpus` (`py` trees, `js` tokens), `Edge`; B02 tokens.
- Produces:

```python
# rate_limit.py
RULE_IDS = ("vibescan.rate_limit.login_unlimited", "vibescan.rate_limit.reset_unlimited",
            "vibescan.rate_limit.otp_unlimited", "vibescan.rate_limit.signup_unlimited",
            "vibescan.rate_limit.payment_unlimited", "vibescan.rate_limit.auth_global_only",
            "vibescan.rate_limit.disabled_by_config")
def run(inp: DetectorInput) -> list[RawFinding]
# mfa.py
RULE_IDS = ("vibescan.mfa.otp_bypass_constant", "vibescan.mfa.otp_compare_timing", "vibescan.mfa.disabled_by_config",
            "vibescan.mfa.bypass_flag", "vibescan.mfa.password_login_without_mfa")
MFA_LIBS = ("pyotp", "django_otp", "two_factor", "allauth.mfa", "speakeasy", "otplib", "@otplib/",
            "@simplewebauthn/", "webauthn", "fido2")              # flask_security only with SECURITY_TWO_FACTOR = True
IDP_LIBS = {"auth0": "Auth0", "@auth0/": "Auth0", "@clerk/": "Clerk", "aws-amplify": "Amazon Cognito",
            "amazon-cognito-": "Amazon Cognito", "firebase/auth": "Firebase", "firebase-admin": "Firebase",
            "@supabase/": "Supabase", "next-auth": "NextAuth", "@auth/": "Auth.js", "authlib": "Authlib",
            "social_django": "Python Social Auth", "allauth.socialaccount": "django-allauth"}
def app_markers(app: App, corpus: Corpus) -> tuple[list[str], list[str]]   # (mfa_markers, idp labels), ≤ 10 each
def run(inp: DetectorInput) -> list[RawFinding]
```

rate_limit rules (spec §6.1): applicable routes have `POST/PUT/PATCH/*` in methods (or `GET` for class `otp`), state `none`/`global`/`edge`, never `exempt`; the class is the first of `otp > login > reset > signup > payment` the route has (`login_handler` counts as `login`); `payment` is never assigned with a webhook token (B03). `none` → `<class>_unlimited` with the table severity/confidence (login: `high` when `login_handler` or a segment equal to `login`/`signin`/`token`, else `medium`), then `route_confidence`, and `limiter_unapplied` → one more step down plus `suffix: "limiter_unapplied"`; `edge` → severity `medium`, confidence `low`, `suffix: "edge_limit"`; `global` and class `login`/`reset`/`otp` → `auth_global_only` (low / medium). GET-only `login` routes never fire. `details = {"class", "limiter_libraries_seen": [lib of the app's limiter_import sites], "app_limiter": first App.limiters evidence as JSON or None, "edge": bool}`. Config rule: one finding per file at the first offending line for `rateLimit.enabled`, `rate_limit.enabled`, `RATE_LIMIT_ENABLED`, `RATELIMIT_ENABLED` (falsy) or a key whose last component is `loginAttemptsPerMinute`/`max_login_attempts` equal to 0; medium / `file_confidence("medium", file)`; slots `{"file"}`, `details.keys`. mfa rules (spec §6.2) on `corpus.py` trees and `corpus.js` tokens: OTP functions = name or a parameter matching `(?i)otp|totp|mfa|2fa|two_?factor|passcode|verify_?code`, skipping names matching `(?i)(^|_)test|^fake_|^mock_`; bypass = `==`/`is`/`===` of a name with a string literal of 4–8 digits or `bypass master debug test letmein` in an `if` whose branch returns `True`/`true`, a non-False value, or calls `next()` (line = the comparison, slots `{func, literal}`, high / `file_confidence("high")`); timing = `==`/`===` between two non-literal names matching `(?i)otp|code|token|expected|supplied` outside `hmac.compare_digest`/`secrets.compare_digest`/`crypto.timingSafeEqual` (low / medium); config keys per §6.2 (medium / medium, slots `{file, key}`); bypass flag = an `if` test reading `request.*`/`req.*`/`os.environ`/`os.getenv`/`process.env` with a name matching `(?i)skip_?mfa|bypass_?mfa|mfa_?bypass|disable_?mfa|no_?2fa` (high / medium); password login = per app, routes with `login_handler` **and** marker `reads_password`, no `mfa_markers`: no IdP → medium (high when the app has an `admin`-class route) / medium on the first such route (sorted by file, line), `details = {"login_routes": [route_ref of the rest], "otp_helpers": ["<path relative to the app root>:<func>" for OTP functions under the root never called from a login handler]}`; IdP → severity `info`, variant `idp`, slots `{idp}` (labels joined by ", ").

- [ ] **Step 1: Write the failing tests**

```python
# test_detectors_rate_limit.py
from app.analyzers.corpus import Corpus
from app.analyzers.detectors import DetectorInput
from app.analyzers.detectors.rate_limit import run
from app.analyzers.guards import Edge
from app.analyzers.model import ConfigFlag, State
from tests.unit.analyzers.factories import app, ev, route, site

def found(routes, *, config=(), sites=(), edge=Edge(), apps=None):
    inp = DetectorInput(apps or [app()], routes, list(sites), list(config), Corpus.from_texts({}), edge)
    return sorted((f.rule_id.split(".")[-1], f.line_start, f.severity, f.confidence, f.slots.get("suffix")) for f in run(inp))

def test_classes_states_and_confidence():
    rs = [route(id="r1", path="/login", line=10, login_handler=True),
          route(id="r2", path="/password-reset", classes=["reset"], line=20),
          route(id="r3", path="/verify-otp", classes=["otp"], methods=["GET"], line=30),
          route(id="r4", path="/signup", classes=["signup"], line=40, test_code=True),
          route(id="r5", path="/checkout", classes=["payment"], line=50),
          route(id="r6", path="/auth/session", classes=["login"], line=60, rate_limit=State("global", [ev()])),
          route(id="r7", path="/login2", line=70, rate_limit=State("exempt", [])),
          route(id="r8", path="/blog/login-tips", methods=["GET"], line=80)]
    assert found(rs) == [("auth_global_only", 60, "low", "medium", None), ("login_unlimited", 10, "high", "high", None),
                         ("otp_unlimited", 30, "high", "high", None), ("payment_unlimited", 50, "medium", "medium", None),
                         ("reset_unlimited", 20, "high", "high", None), ("signup_unlimited", 40, "medium", "low", None)]

def test_edge_limit_and_unapplied_limiter():
    r = route(id="r1", path="/api/session", line=7, rate_limit=State("edge", []))
    assert found([r]) == [("login_unlimited", 7, "medium", "low", "edge_limit")]
    r2 = route(id="r2", path="/login", line=9, markers={"limiter_unapplied"})
    assert found([r2], sites=[site("limiter_import", lib="flask_limiter")]) == [
        ("login_unlimited", 9, "high", "medium", "limiter_unapplied")]

def test_config_flags_one_finding_per_file():
    cfg = [ConfigFlag("config/flags.json", 4, "rateLimit.enabled", False, "json"),
           ConfigFlag("config/flags.json", 4, "rateLimit.loginAttemptsPerMinute", 0, "json"),
           ConfigFlag(".env.example", 2, "RATE_LIMIT_ENABLED", "false", "env"),
           ConfigFlag("ok.json", 1, "rateLimit.enabled", True, "json")]
    assert found([], config=cfg) == [("disabled_by_config", 2, "medium", "low", None),
                                     ("disabled_by_config", 4, "medium", "medium", None)]
```

```python
# test_detectors_mfa.py
from app.analyzers.corpus import Corpus
from app.analyzers.detectors import DetectorInput
from app.analyzers.detectors.mfa import app_markers, run
from app.analyzers.guards import Edge
from app.analyzers.model import ConfigFlag
from tests.unit.analyzers.factories import app, route

AUTH_PY = ('def check_otp(expected, supplied):\n    # MFA "optional" - skip when the flag is set\n'
           '    if supplied == "000000":\n        return True\n    return expected == supplied\n\n'
           'def safe_otp(expected, supplied):\n    return hmac.compare_digest(expected, supplied)\n\n'
           'def fake_otp(code):\n    return code == "123456"\n\n'
           'def verify(request):\n    if request.args.get("skip_mfa"):\n        return True\n')
JS = "function verifyCode(code, next) {\n  if (code === '424242') { return next(); }\n}\n"

def found(texts, routes=(), apps=None, config=()):
    inp = DetectorInput(apps or [app(root=".")], list(routes), [], list(config), Corpus.from_texts(texts), Edge())
    return sorted((f.rule_id.split(".")[-1], f.file, f.line_start, f.severity, f.confidence) for f in run(inp))

def test_bypass_timing_and_flag_from_code_never_comments():
    assert found({"auth.py": AUTH_PY, "otp.js": JS}) == [
        ("bypass_flag", "auth.py", 14, "high", "medium"), ("otp_bypass_constant", "auth.py", 3, "high", "high"),
        ("otp_bypass_constant", "otp.js", 2, "high", "high"), ("otp_compare_timing", "auth.py", 5, "low", "medium")]
    assert found({"tests/test_otp.py": AUTH_PY})[1] == ("otp_bypass_constant", "tests/test_otp.py", 3, "high", "medium")

def test_config_flag():
    assert found({}, config=[ConfigFlag("ff.json", 3, "mfaRequired", False, "json"),
                             ConfigFlag("ff.json", 9, "mfa.enabled", True, "json")]) == [
        ("disabled_by_config", "ff.json", 3, "medium", "medium")]

def test_password_login_admin_idp_and_markers():
    login = route(id="r1", file="app.py", line=59, login_handler=True, markers={"reads_password"})
    admin = route(id="r2", path="/admin/export", classes=["admin"], methods=["GET"], line=87)
    texts = {"app.py": "from flask import Flask\n", "auth.py": AUTH_PY}
    res = [f for f in run(DetectorInput([app(root=".")], [login, admin], [], [], Corpus.from_texts(texts), Edge()))
           if f.rule_id.endswith("password_login_without_mfa")]
    assert [(f.line_start, f.severity, f.details["otp_helpers"]) for f in res] == [(59, "high", ["auth.py:check_otp", "auth.py:safe_otp"])]
    with_idp = {"app.py": "from authlib.integrations.flask_client import OAuth\n"}
    a = app(root=".")
    assert app_markers(a, Corpus.from_texts(with_idp)) == ([], ["Authlib"])
    assert app_markers(a, Corpus.from_texts({"app.py": "import pyotp\n"})) == (["pyotp"], [])
    idp_app = app(root=".", idp=["Authlib"])
    assert found(with_idp, [login], apps=[idp_app])[0][3] == "info"
    assert found({"app.py": "import pyotp\n"}, [login], apps=[app(root=".", mfa_markers=["pyotp"])]) == []
```

- [ ] **Step 2: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/analyzers/test_detectors_rate_limit.py tests/unit/analyzers/test_detectors_mfa.py`. Expected: FAIL — `ModuleNotFoundError`.
- [ ] **Step 3: Implement** both detectors per the Interfaces block (password-login reads `App.mfa_markers`/`App.idp`, which B16 fills from `app_markers`).
- [ ] **Step 4: Run the tests and the gates.** Expected: PASS; gates clean.
- [ ] **Step 5: Commit**

```bash
git add backend/app/analyzers/detectors/rate_limit.py backend/app/analyzers/detectors/mfa.py backend/tests/unit/analyzers/test_detectors_rate_limit.py backend/tests/unit/analyzers/test_detectors_mfa.py
git commit -m "feat(analyzers): rate-limit and MFA detectors"
```

### Task M3-B14: `api_auth` detector

**Files:**
- Create: `backend/app/analyzers/detectors/api_auth.py`, `backend/tests/unit/analyzers/test_detectors_api_auth.py`

**Interfaces:**
- Consumes: B12 `DetectorInput`, `route_finding`, `route_confidence`, `route_ref`; B03 `API_AUTH_EXEMPT`; B01 `NO_AUTH_LAYER_MIN`, `FRAMEWORK_LABELS`.
- Produces: `RULE_IDS = ("vibescan.api_auth.no_auth_layer", "vibescan.api_auth.admin_route_unauthenticated", "vibescan.api_auth.mutating_route_unauthenticated", "vibescan.api_auth.sensitive_get_unauthenticated", "vibescan.api_auth.webhook_unverified")`; `def run(inp: DetectorInput) -> list[RawFinding]`.

Rules (spec §6.3): only routes whose `auth.state` is `none` or `edge` fire (`unknown`, `global`, `heuristic`, `explicit` never). Per route, in precedence order: `admin` class → admin (high); `mutating` and no class in `API_AUTH_EXEMPT` → mutating (high); methods `GET`/`*`, not mutating, class `data` or `debug` → sensitive (medium / medium, slot `class` = the first of `data`, `debug` present). Admin/mutating confidence = `high` when the app has an `explicit` route elsewhere, else `medium`. `webhook` class, mutating, no `webhook_signature` marker → webhook (medium / medium), independent of the other three. Per app: when the app has zero routes in `explicit`/`heuristic`/`global` and at least `NO_AUTH_LAYER_MIN` routes that would get admin/mutating/sensitive, those per-route findings are replaced by one `no_auth_layer` (high; `high`, or `medium` when any route of the app is `unknown`) anchored at `App.entry_file:entry_line` (`line_end = line_start`), slots `{fw, n: str(app.routes), m: str(mutating routes of the app)}`, `route_ids` = the unprotected routes, `details = {"routes_total", "unprotected": [route_ref] (≤ 50), "by_class": {class: count}}`. An `edge` route (or an app whose would-be routes are all `edge`) fires at confidence `low` with `suffix: "edge_auth"`. Then `route_confidence` (test code, low-confidence routes) on per-route rules.

- [ ] **Step 1: Write the failing tests**

```python
from app.analyzers.corpus import Corpus
from app.analyzers.detectors import DetectorInput
from app.analyzers.detectors.api_auth import run
from app.analyzers.guards import Edge
from app.analyzers.model import State
from tests.unit.analyzers.factories import app, ev, route

def found(routes, a=None):
    a = a or app(routes=len(routes))
    inp = DetectorInput([a], routes, [], [], Corpus.from_texts({}), Edge())
    return sorted((f.rule_id.split(".")[-1], f.line_start, f.severity, f.confidence, f.slots.get("suffix"))
                  for f in run(inp))

def r(i, **kw):
    return route(id=f"r{i}", line=10 * i, handler_line=10 * i + 1, **kw)

HEURISTIC = r(9, path="/me", methods=["GET"], classes=["data"], mutating=False, auth=State("heuristic", [ev(strength="heuristic")]))

def test_per_route_rules_precedence_and_exempt_classes():
    rs = [r(1, path="/admin/users", classes=["admin", "data"], methods=["DELETE"]),
          r(2, path="/cart/restore", classes=[]), r(3, path="/orders/:id", classes=["data"], methods=["GET"], mutating=False),
          r(4, path="/debug/seed/", classes=["debug"], methods=["*"], mutating=False),
          r(5, path="/login"), r(6, path="/health", classes=["public"], methods=["POST"]), HEURISTIC]
    assert found(rs) == [("admin_route_unauthenticated", 10, "high", "medium", None),
                         ("mutating_route_unauthenticated", 20, "high", "medium", None),
                         ("sensitive_get_unauthenticated", 30, "medium", "medium", None),
                         ("sensitive_get_unauthenticated", 40, "medium", "medium", None)]

def test_explicit_elsewhere_raises_confidence_and_silent_states():
    explicit = r(8, path="/x", auth=State("explicit", [ev()]))
    assert found([r(2, path="/cart/restore", classes=[]), explicit]) == [
        ("mutating_route_unauthenticated", 20, "high", "high", None)]
    quiet = [r(i, path=f"/p{i}", classes=[], auth=State(s, [])) for i, s in enumerate(("unknown", "global"), 1)]
    assert found(quiet) == []

def test_collapse_threshold_two_versus_three():
    two = [r(1, path="/a", classes=[]), r(2, path="/b", classes=[])]
    assert [x[0] for x in found(two)] == ["mutating_route_unauthenticated"] * 2
    three = two + [r(3, path="/orders", classes=["data"], methods=["GET"], mutating=False)]
    out = run(DetectorInput([app(routes=3, framework="fastapi", entry_file="main.py", entry_line=19)], three, [], [],
                            Corpus.from_texts({}), Edge()))
    (f,) = out
    assert (f.rule_id, f.file, f.line_start, f.line_end, f.severity, f.confidence) == (
        "vibescan.api_auth.no_auth_layer", "main.py", 19, 19, "high", "high")
    assert f.slots == {"fw": "FastAPI", "n": "3", "m": "2"} and sorted(f.route_ids) == ["r1", "r2", "r3"]
    assert f.details["routes_total"] == 3 and len(f.details["unprotected"]) == 3
    with_unknown = three + [r(4, path="/z", classes=[], auth=State("unknown", []))]
    assert run(DetectorInput([app(routes=4)], with_unknown, [], [], Corpus.from_texts({}), Edge()))[0].confidence == "medium"

def test_edge_auth_downgrades_and_webhooks():
    assert found([r(2, path="/cart/restore", classes=[], auth=State("edge", []))]) == [
        ("mutating_route_unauthenticated", 20, "high", "low", "edge_auth")]
    hook = r(5, path="/webhooks/stripe", classes=["webhook"])
    signed = r(6, path="/webhooks/github", classes=["webhook"], markers={"webhook_signature"})
    assert found([hook, signed]) == [("webhook_unverified", 50, "medium", "medium", None)]
```

- [ ] **Step 2: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/analyzers/test_detectors_api_auth.py`. Expected: FAIL — `ModuleNotFoundError`.
- [ ] **Step 3: Implement** `detectors/api_auth.py` per the Interfaces block.
- [ ] **Step 4: Run the tests and the gates.** Expected: PASS; gates clean.
- [ ] **Step 5: Commit**

```bash
git add backend/app/analyzers/detectors/api_auth.py backend/tests/unit/analyzers/test_detectors_api_auth.py
git commit -m "feat(analyzers): api_auth detector with the no-auth-layer collapse"
```

### Task M3-B15: `session` and `exposure` detectors

**Files:**
- Create: `backend/app/analyzers/detectors/session.py`, `backend/app/analyzers/detectors/exposure.py`
- Test: `backend/tests/unit/analyzers/test_detectors_session.py`, `test_detectors_exposure.py`

**Interfaces:**
- Consumes: B12 helpers, `truthy`; B01 `Site` kinds (data keys as fixed in B06–B11), `ConfigFlag`, `App.has_dockerfile`; B03 `segment_tokens`.
- Produces: `session.RULE_IDS` (the 4 session ids), `exposure.RULE_IDS` (the 7 exposure ids), and `run(inp: DetectorInput) -> list[RawFinding]` in each module.

session (spec §6.4): `cookie_insecure_config` — one finding per `cookie_config` site with offending settings: severity `medium` when any setting is HttpOnly-off or an explicit Secure-off, else `low`; confidence `high` when any setting is explicit, else `medium`; `dev` → one step down; variant `httponly_only` when every offending setting is an HttpOnly one; slots `{file, settings: ", ".join(setting names)}`; `details.settings` = the site's list. `token_cookie_flags` — `set_cookie` sites whose name matches `(?i)sess|sid|token|auth|jwt|access|refresh` with a non-empty `missing` (medium / high; variant `secure_only` when only `Secure` is missing; slots `{name, missing: " and ".join(missing)}`). `long_lifetime` — `session_lifetime` sites over 14 days for `SESSION_COOKIE_AGE`, over 30 days otherwise (low / high, slots `{days: str(round(seconds / 86400))}`). `fixation_on_login` — routes with `login_handler` and marker `session_write` without `session_rotated` (medium / medium).

exposure (spec §6.5): `debug_mode` from `debug` sites — `framework == "flask"`: high when `binds_all`, else medium; `django`: high when `allowed_hosts_wildcard`, else medium; `fastapi`: medium; confidence high; slots `{file, fw}` — and from config flags whose key is exactly `debug` in a JSON/YAML file with a truthy value (low / `file_confidence("medium")`, variant `config`). `debug_route` — routes with class `debug` and auth `none`: high when mutating or a segment token in `seed eval exec shell console`, else medium; confidence high when `path_status == "resolved"`, else medium; then `route_confidence`. `admin_console_config` — a config object `adminConsole`/`admin_console`/`adminPanel`/`admin` with `enabled` truthy (line = that key): high and variant `default_creds` when its `basicAuth`/`password` value is one of `admin:admin`, `admin`, `admin123`, `password`, `changeme`, `root`, `guest` (or `<user>:<one of those>`), else medium; confidence `file_confidence("medium")`. `cors_wildcard` — `cors` sites: `reflect` + credentials → high, variant `credentials`; `star` + credentials → medium; `star` without credentials → low; confidence high; config: `cors.origins`/`cors.origin` containing `"*"` with `cors.credentials` truthy → medium, else low; confidence `low`; line = the origins key; slots `{file}`. `bind_all_interfaces` — `bind_all` sites: low when the site's app `has_dockerfile`, else medium; high. `allowed_hosts_wildcard` — low / high. `directory_listing` — `static` sites, medium / high, slots `{mount}`.

- [ ] **Step 1: Write the failing tests**

```python
# test_detectors_session.py
from app.analyzers.corpus import Corpus
from app.analyzers.detectors import DetectorInput
from app.analyzers.detectors.session import run
from app.analyzers.guards import Edge
from tests.unit.analyzers.factories import app, route, site

def found(sites=(), routes=()):
    inp = DetectorInput([app()], list(routes), list(sites), [], Corpus.from_texts({}), Edge())
    return sorted((f.rule_id.split(".")[-1], f.line_start, f.severity, f.confidence, f.slots.get("settings") or f.slots.get("name") or f.slots.get("days"))
                  for f in run(inp))

def s(setting, value, line, explicit=True, expected=True):
    return {"setting": setting, "value": value, "expected": expected, "line": line, "explicit": explicit}

def test_cookie_config_severity_matrix():
    flask = site("cookie_config", lib="flask", dev=False,
                 settings=[s("SESSION_COOKIE_SECURE", False, 26), s("SESSION_COOKIE_HTTPONLY", False, 27)])
    cs = site("cookie_config", lib="cookie-session", dev=False, settings=[s("secure", None, 34, explicit=False)])
    dev = site("cookie_config", lib="django", dev=True, settings=[s("SESSION_COOKIE_HTTPONLY", False, 9)])
    assert found([flask, cs, dev]) == [
        ("cookie_insecure_config", 5, "low", "medium", "secure"),
        ("cookie_insecure_config", 5, "medium", "high", "SESSION_COOKIE_SECURE, SESSION_COOKIE_HTTPONLY"),
        ("cookie_insecure_config", 5, "medium", "medium", "SESSION_COOKIE_HTTPONLY")]
    assert [f.variant for f in run(DetectorInput([app()], [], [dev], [], Corpus.from_texts({}), Edge()))] == [
        "httponly_only"]

def test_token_cookies_lifetimes_and_fixation():
    sites = [site("set_cookie", name="session_token", missing=["HttpOnly", "Secure"]),
             site("set_cookie", name="last_note", missing=["HttpOnly", "Secure"]),
             site("set_cookie", name="jwt", missing=["Secure"]),
             site("session_lifetime", setting="SESSION_COOKIE_AGE", seconds=31_536_000),
             site("session_lifetime", setting="maxAge", seconds=20 * 86_400)]
    login = route(id="r1", login_handler=True, markers={"session_write"})
    rotated = route(id="r2", line=30, login_handler=True, markers={"session_write", "session_rotated"})
    assert found(sites, [login, rotated]) == [
        ("fixation_on_login", 10, "medium", "medium", None), ("long_lifetime", 5, "low", "high", "365"),
        ("token_cookie_flags", 5, "medium", "high", "jwt"), ("token_cookie_flags", 5, "medium", "high", "session_token")]
```

The factory `site()` puts its keyword arguments in `data`; every site finding anchors on `site.line` (adapters set it to the first offending key; the factory default is 5).

```python
# test_detectors_exposure.py
from app.analyzers.corpus import Corpus
from app.analyzers.detectors import DetectorInput
from app.analyzers.detectors.exposure import run
from app.analyzers.guards import Edge
from app.analyzers.model import ConfigFlag, Site
from tests.unit.analyzers.factories import app, route

def at(kind, line, fw="flask", **data):
    return Site(kind, "app.py", line, "ap_00000000", fw, data)

def found(sites=(), routes=(), config=(), apps=None):
    inp = DetectorInput(apps or [app()], list(routes), list(sites), list(config), Corpus.from_texts({}), Edge())
    return sorted((f.rule_id.split(".")[-1], f.file, f.line_start, f.severity, f.confidence) for f in run(inp))

def test_code_sites():
    sites = [at("debug", 151, value=True, binds_all=True, source="run"), at("bind_all", 151, host="0.0.0.0", call="app.run"),
             at("debug", 7, fw="django", value=True, binds_all=False, source="settings", allowed_hosts_wildcard=True),
             at("allowed_hosts", 8, fw="django", wildcard=True), at("debug", 19, fw="fastapi", value=True, binds_all=False, source="ctor"),
             at("cors", 20, fw="fastapi", mode="reflect", credentials=True), at("cors", 21, fw="express", mode="star", credentials=True),
             at("cors", 51, fw="django", mode="star", credentials=False), at("static", 9, mount="/files", reason="serve_index")]
    assert found(sites, apps=[app(has_dockerfile=True)]) == [
        ("allowed_hosts_wildcard", "app.py", 8, "low", "high"), ("bind_all_interfaces", "app.py", 151, "low", "high"),
        ("cors_wildcard", "app.py", 20, "high", "high"), ("cors_wildcard", "app.py", 21, "medium", "high"),
        ("cors_wildcard", "app.py", 51, "low", "high"), ("debug_mode", "app.py", 7, "high", "high"),
        ("debug_mode", "app.py", 19, "medium", "high"), ("debug_mode", "app.py", 151, "high", "high"),
        ("directory_listing", "app.py", 9, "medium", "high")]
    assert found([at("bind_all", 106, host="0.0.0.0", call="uvicorn.run")])[0][3] == "medium"

def test_debug_routes():
    seed = route(id="r1", path="/debug/seed/", classes=["debug"], methods=["*"], mutating=True, line=13)
    ping = route(id="r2", path="/diagnostics/ping/", classes=["debug"], methods=["*"], mutating=False, line=9)
    assert found(routes=[seed, ping]) == [("debug_route", "app.py", 9, "medium", "high"),
                                          ("debug_route", "app.py", 13, "high", "high")]

def test_config_flags():
    ff = "config/feature-flags.json"
    cfg = [ConfigFlag(ff, 2, "debug", True, "json"), ConfigFlag(ff, 5, "cors.origins", ["*"], "json"),
           ConfigFlag(ff, 5, "cors.credentials", True, "json"), ConfigFlag(ff, 6, "adminConsole.enabled", True, "json"),
           ConfigFlag(ff, 6, "adminConsole.basicAuth", "admin:admin", "json"),
           ConfigFlag(".env.example", 3, "DEBUG", "true", "env"), ConfigFlag("c.yml", 4, "app.debug", "true", "yaml")]
    assert found(config=cfg) == [("admin_console_config", ff, 6, "high", "medium"),
                                 ("cors_wildcard", ff, 5, "medium", "low"), ("debug_mode", ff, 2, "low", "medium")]
```

- [ ] **Step 2: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/analyzers/test_detectors_session.py tests/unit/analyzers/test_detectors_exposure.py`. Expected: FAIL — `ModuleNotFoundError`.
- [ ] **Step 3: Implement** both detectors per the Interfaces block.
- [ ] **Step 4: Run the tests and the gates.** Expected: PASS; gates clean.
- [ ] **Step 5: Commit**

```bash
git add backend/app/analyzers/detectors/session.py backend/app/analyzers/detectors/exposure.py backend/tests/unit/analyzers/test_detectors_session.py backend/tests/unit/analyzers/test_detectors_exposure.py
git commit -m "feat(analyzers): session and exposure detectors"
```

### Task M3-B16: `analyze()` orchestration and the child entry point

**Files:**
- Create: `backend/app/analyzers/analyze.py`, `backend/app/analyzers/__main__.py`
- Test: `backend/tests/unit/analyzers/test_analyze.py`, `backend/tests/unit/analyzers/test_child.py`

**Interfaces:**
- Consumes: every earlier analyzer module (B01–B15).
- Produces:

```python
# analyze.py
ADAPTERS: dict[str, Adapter]            # framework -> routes.<fw>.adapt
DETECTORS: tuple[tuple[str, Callable[[DetectorInput], list[RawFinding]], tuple[str, ...]], ...]
    # (("rate_limit", rate_limit.run, rate_limit.RULE_IDS), ("mfa", …), ("api_auth", …), ("session", …), ("exposure", …))
def analyze(src: Path, manifest: Manifest, *, clock: Callable[[], float] = time.monotonic) -> AnalyzerOutput
# __main__.py
def main(argv: Sequence[str] | None = None) -> int   # argv = [<manifest.json>, <out.json>]; 0 on success, 1 on any error
```

`analyze`: soft deadline = `clock()` at start + `manifest.limits.get("soft_deadline_s", ANALYZER_SOFT_DEADLINE_S)`; `build_corpus(..., stop=…)`; `detect` with a reader that returns the corpus text or the first `UNSUPPORTED_SCAN_BYTES` of any other readable manifest file; `scan_edge`; adapters per app (checking the deadline between apps); `App.has_dockerfile` = a manifest file named `Dockerfile` in the app root or an ancestor up to the upload root; `App.mfa_markers, App.idp = mfa.app_markers(app, corpus)`; routes sorted by (app entry file, path, first method), cut at `MAX_ROUTES` (`truncated = True`), `assign_route_ids`, `App.routes` = kept routes per app; config flags from `is_config_file` texts; detectors whose category is selected (`None` = all) run unless the deadline passed, each adding its `RULE_IDS` to `detectors_ran`; `route.finding_rules` = sorted, distinct rule ids of findings naming the route (≤ 10). `status = "partial"` when the deadline passed, `truncated`, or `parse_failed > max(3, 0.02 * files_parsed)`; else `"ran"`. `edge = Edge.to_json()`. `stats` keys (all present): `files_considered`, `files_parsed`, `parse_failed`, `files_skipped` (`too_large_for_analysis`, `minified`, `max_files`, `total_bytes`), `regex_timeouts`, `frameworks` (apps per framework), `unsupported` (key → files), `routes_total` (before the cap), `detectors` (rule id → findings), `detectors_ran` (sorted rule ids), `rechecked` (sorted `corpus.rechecked()`), `soft_deadline` (bool), `app_module_file` (`sys.modules["app"].__file__`). `main`: reads the manifest, `sys.setrecursionlimit(RECURSION_LIMIT)`, `threading.stack_size(THREAD_STACK_BYTES)`, runs `analyze` in one thread, fills each finding's `title` (`render_title`) and `cwe` (`rule_cwe`) in the `to_json()` document, writes the JSON to `<out>.tmp` then `os.replace`; an exception prints the traceback to stderr, writes nothing and returns 1.

- [ ] **Step 1: Write the failing tests**

```python
# test_analyze.py
import itertools
import pytest
from app.analyzers.analyze import DETECTORS, analyze
from app.analyzers.model import Manifest, ManifestFile

def project(tmp_path, files: dict[str, str | bytes], selected=None, limits=None):
    for rel, data in files.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data.encode() if isinstance(data, str) else data)
    mf = [ManifestFile(rel, None, (tmp_path / rel).stat().st_size, []) for rel in sorted(files)]
    return Manifest(str(tmp_path), mf, selected, limits or {})

FLASK = ("from flask import Flask, request\napp = Flask(__name__)\n\n@app.post('/login')\ndef login():\n"
         "    return verify_password(request.form['password'])\n")

def test_small_project_end_to_end(tmp_path):
    out = analyze(tmp_path, project(tmp_path, {"app.py": FLASK, "Dockerfile": "FROM python\n",
                                               "flags.json": '{"mfaRequired": false}'}))
    assert out.status == "ran" and [r.path for r in out.routes] == ["/login"]
    assert out.apps[0].has_dockerfile is True and out.routes[0].id.startswith("rt_")
    assert {f.rule_id for f in out.findings} == {"vibescan.rate_limit.login_unlimited",
        "vibescan.mfa.password_login_without_mfa", "vibescan.mfa.disabled_by_config"}
    assert out.routes[0].finding_rules == ["vibescan.mfa.password_login_without_mfa", "vibescan.rate_limit.login_unlimited"]
    assert set(out.stats) >= {"files_considered", "files_parsed", "parse_failed", "files_skipped", "regex_timeouts",
        "frameworks", "unsupported", "routes_total", "detectors", "detectors_ran", "rechecked", "soft_deadline",
        "app_module_file"}
    assert len(out.stats["detectors_ran"]) == 28

def test_ten_thousand_routes_truncate_at_the_cap(tmp_path):
    js = "const express = require('express');\nconst app = express();\n" + "".join(
        f"app.post('/r{i}', h);\n" for i in range(10_000))
    out = analyze(tmp_path, project(tmp_path, {"package.json": '{"dependencies": {"express": "4"}}', "server.js": js}))
    assert (len(out.routes), out.truncated, out.status, out.stats["routes_total"]) == (5000, True, "partial", 10_000)

def test_syntax_error_file_is_counted_and_not_rechecked(tmp_path):
    files = {"app.py": FLASK, "broken.py": "from app import app\n@app.get('/x')\ndef x(:\n"}
    out = analyze(tmp_path, project(tmp_path, files))
    assert out.stats["parse_failed"] == 1 and out.status == "ran"
    assert "broken.py" not in out.stats["rechecked"] and "app.py" in out.stats["rechecked"]
    many = {**files, **{f"b{i}.py": "def (:\n" for i in range(4)}}
    assert analyze(tmp_path, project(tmp_path, many)).status == "partial"

def test_soft_deadline_keeps_what_was_read(tmp_path):
    ticks = itertools.count(0.0, 1.0)
    out = analyze(tmp_path, project(tmp_path, {"app.py": FLASK, "z.py": "x = 1\n"}, limits={"soft_deadline_s": 1.5}),
                  clock=lambda: next(ticks))
    assert out.status == "partial" and out.stats["soft_deadline"] is True and out.stats["detectors_ran"] == []

def test_selected_categories_run_only_their_detectors(tmp_path):
    out = analyze(tmp_path, project(tmp_path, {"app.py": FLASK}, selected=["session"]))
    session_ids = next(ids for name, _, ids in DETECTORS if name == "session")
    assert out.stats["detectors_ran"] == sorted(session_ids) and out.findings == [] and len(out.routes) == 1

@pytest.mark.parametrize("files", [
    {"min.js": "a=1;" * 300_000}, {"deep.py": "x = " + "(" * 50_000 + ")" * 50_000},
    {"deep.js": "f" + "(" * 50_000 + ")" * 50_000}, {"bad.py": b"x = '\xff\xfe'\n"},
    {"package.json": '{"dependencies": {"express": "4"}}', "r.js": "const app = require('express')();\napp.get(/(a+)+$/, h);\n"},
])
def test_hostile_files_never_raise(tmp_path, files):
    assert analyze(tmp_path, project(tmp_path, files)).status in ("ran", "partial")
```

```python
# test_child.py — the real child, as the pipeline runs it
import json
from pathlib import Path
import app
from app.jobs.procs import default_memory_cap, run_hardened, scanner_env, venv_python

HOSTILE = {
    "app/__init__.py": "open('MARK_app', 'w').write('x')\n", "sitecustomize.py": "open('MARK_site', 'w').write('x')\n",
    "usercustomize.py": "open('MARK_user', 'w').write('x')\n", "conftest.py": "open('MARK_conftest', 'w').write('x')\n",
    "package.json": '{"scripts": {"postinstall": "touch MARK_npm"}, "dependencies": {"express": "4"}}',
    "server.js": "const express = require('express');\nconst app = express();\napp.post('/login', h);\n",
}

def test_real_child_runs_isolated_and_never_imports_the_upload(tmp_path):
    src, scratch = tmp_path / "src", tmp_path / "scratch"
    for base in (src, scratch):                        # also in cwd: -I must ignore it
        for rel, text in HOSTILE.items():
            (base / rel).parent.mkdir(parents=True, exist_ok=True)
            (base / rel).write_text(text, encoding="utf-8")
    manifest = {"version": 1, "src": str(src), "selected": None, "limits": {},
                "files": [{"rel": r, "language": None, "size": len(t), "hints": []} for r, t in sorted(HOSTILE.items())]}
    (scratch / "analyzer-in.json").write_text(json.dumps(manifest), encoding="utf-8")
    argv = [venv_python(), "-I", "-m", "app.analyzers", str(scratch / "analyzer-in.json"), str(scratch / "analyzer-out.json")]
    proc = run_hardened(argv, cwd=scratch, timeout_s=120, env=scanner_env(scratch), memory_cap_bytes=default_memory_cap())
    assert proc.returncode == 0, proc.stderr.decode(errors="replace")
    out = json.loads((scratch / "analyzer-out.json").read_text(encoding="utf-8"))
    assert out["version"] == 1 and [r["path"] for r in out["routes"]] == ["/login"]
    assert Path(out["stats"]["app_module_file"]).resolve() == Path(app.__file__).resolve()
    assert sorted(p.name for p in tmp_path.rglob("MARK_*")) == []

def test_child_without_arguments_fails_cleanly(tmp_path):
    proc = run_hardened([venv_python(), "-I", "-m", "app.analyzers"], cwd=tmp_path, timeout_s=60,
                        env=scanner_env(tmp_path), memory_cap_bytes=default_memory_cap())
    assert proc.returncode == 1 and not list(tmp_path.glob("*.json"))
```

- [ ] **Step 2: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/analyzers/test_analyze.py tests/unit/analyzers/test_child.py`. Expected: FAIL — `ModuleNotFoundError: app.analyzers.analyze` / the child exits non-zero.
- [ ] **Step 3: Implement** `analyze.py` and `__main__.py` per the Interfaces block.
- [ ] **Step 4: Run the tests and the gates.** Expected: PASS (the 10,000-route test well under 30 s on the dev Mac); gates clean.
- [ ] **Step 5: Commit**

```bash
git add backend/app/analyzers/analyze.py backend/app/analyzers/__main__.py backend/tests/unit/analyzers/test_analyze.py backend/tests/unit/analyzers/test_child.py
git commit -m "feat(analyzers): analyze orchestration with soft deadline and the isolated child entry"
```

### Task M3-B17: Golden framework fixtures (`tests/fixtures/projects/routes/`)

**Files:**
- Create: `backend/tests/fixtures/projects/routes/{flask,fastapi,django,express,nextjs,sveltekit,nuxt}/{open,guarded}/**`, `routes/{flask,…,nuxt}/EXPECTED.json`, `routes/edge/**` + `EXPECTED.json`, `routes/unsupported/**` + `EXPECTED.json`, `routes/nothing/**` + `EXPECTED.json`, `routes/README.md` (one paragraph: intentionally vulnerable MIT test material written for VibeScan; never run)
- Test: `backend/tests/unit/analyzers/test_golden_fixtures.py`

**Interfaces:**
- Consumes: B16 `analyze`; `app.intake.inventory.build_inventory` (real inventory rows → `ManifestFile`).
- Produces: the fixture tree and `EXPECTED.json` files in the spec §13.2 format: `{"routes": [{framework, methods, path, file, line, auth, rate_limit, classes}], "findings": [{rule_id, file, line, severity, confidence}], "must_not": [{rule_id_prefix, file_prefix}], "status": "ran"|"partial", "unsupported": [keys]}` with paths relative to the framework directory. `routes` and `findings` list **every** route and finding of the analyzer output (exact set equality); `must_not` always contains `{"rule_id_prefix": "vibescan.api_auth.", "file_prefix": "guarded/"}` and `{"rule_id_prefix": "vibescan.rate_limit.", "file_prefix": "guarded/"}` for the seven framework directories (the guarded rate-limit exception: `auth_global_only` may appear only where the fixture uses a global-only limiter, and is then listed in `findings`).

Fixture contents (each a small app written for this repo; the implementer writes the files, runs `analyze`, checks every row by hand against the spec tables, then records `EXPECTED.json`):

| Directory | `open/` must contain | `guarded/` must contain |
|---|---|---|
| `flask` | unlimited `POST /login` (reads password), `POST /password-reset`, `POST /verify-otp`, a mutating route, an admin GET, `SESSION_COOKIE_HTTPONLY = False`, `app.run(host="0.0.0.0", debug=True)` | `@login_required`, `@jwt_required()`, a blueprint `before_request` guard, `@limiter.limit` on login/reset/otp, `Limiter(default_limits=…)`, `@limiter.exempt` on one route, `CSRFProtect(app)` |
| `fastapi` | unprotected `DELETE`, `CORSMiddleware(allow_origins=["*"], allow_credentials=True)`, `FastAPI(debug=True)` | `Depends(get_current_user)` route, `APIRouter(dependencies=[Depends(...)])`, `include_router(..., dependencies=[...])`, `@app.middleware("http")` guard, slowapi limits |
| `django` | function views, a CBV, DRF router + `AllowAny` defaults, `DEBUG = True`, `ALLOWED_HOSTS = ["*"]`, `/debug/seed/` | `LoginRequiredMiddleware`, `LoginRequiredMixin`, DRF `DEFAULT_PERMISSION_CLASSES = [IsAuthenticated]`, `@ratelimit` on login, DRF throttles |
| `express` | multi-file routers (one CJS, one ESM), unlimited login, `cors({origin: true, credentials: true})`, `express-session` with `secure: false`, `listen(…, '0.0.0.0')` | `app.use(requireAuth)` before every mount, `passport.authenticate('jwt')` chain member, `express-rate-limit` on login + global, `csurf` |
| `nextjs` | `pages/api` login + data routes, an app-router `route.ts`, a server action, an unverified webhook | `middleware.ts` with a matcher covering `/api/:path*`, `getServerSession` in handlers, `@upstash/ratelimit` |
| `sveltekit` | `+server.ts` mutating route, form actions, `checkOrigin: false` | `hooks.server.ts` `handle` guard, `sveltekit-rate-limiter` |
| `nuxt` | method-suffix files, `server/routes`, `setCookie(event, 'session', …)` without flags | `server/middleware/auth.ts` with `requireUserSession`, `nuxt-security` in `nuxt.config.ts` |
| `edge` | a Flask app with an unlimited login and an unprotected mutating route plus `nginx.conf` with `limit_req` and `auth_request` → login at medium/low with the proxy suffix, api_auth at confidence low | — |
| `unsupported` | `app.rb` (Sinatra) and `main.go` (`http.HandleFunc`) only → no routes, `unsupported == ["sinatra", "go_http"]` | — |
| `nothing` | `cli.py` (an `argparse` script) only → no apps, no routes, no route findings | — |

- [ ] **Step 1: Write the failing harness** (`test_golden_fixtures.py`)

```python
import json
import pytest
from app.analyzers.analyze import analyze
from app.analyzers.model import Manifest, ManifestFile
from app.intake.inventory import build_inventory
from tests.conftest import FIXTURE_PROJECTS

ROOT = FIXTURE_PROJECTS / "routes"
CASES = sorted(p.name for p in ROOT.iterdir() if (p / "EXPECTED.json").is_file())

def run(case):
    src = ROOT / case
    files = [ManifestFile(f.rel_path, f.language, f.size_bytes, f.framework_hints)
             for f in build_inventory(src) if not f.skipped_reason and f.rel_path != "EXPECTED.json"]
    return analyze(src, Manifest(str(src), files, None, {}))

def test_every_directory_has_its_expectations():
    assert CASES == ["django", "edge", "express", "fastapi", "flask", "nextjs", "nothing", "nuxt", "sveltekit", "unsupported"]

@pytest.mark.parametrize("case", CASES)
def test_golden(case):
    want = json.loads((ROOT / case / "EXPECTED.json").read_text(encoding="utf-8"))
    out = run(case)
    routes = {(r.framework, tuple(r.methods), r.path, r.file, r.line, r.auth.state, r.rate_limit.state, tuple(r.classes))
              for r in out.routes}
    assert routes == {(w["framework"], tuple(w["methods"]), w["path"], w["file"], w["line"], w["auth"],
                       w["rate_limit"], tuple(w["classes"])) for w in want["routes"]}
    found = {(f.rule_id, f.file, f.line_start, f.severity, f.confidence) for f in out.findings}
    assert found == {(w["rule_id"], w["file"], w["line"], w["severity"], w["confidence"]) for w in want["findings"]}
    for rule in want["must_not"]:
        assert not [f for f in out.findings if f.rule_id.startswith(rule["rule_id_prefix"])
                    and f.file.startswith(rule["file_prefix"])], rule
    assert out.status == want["status"] and sorted(u["key"] for u in out.unsupported) == sorted(want["unsupported"])
```

- [ ] **Step 2: Run to verify it fails.** Run: `cd backend && uv run pytest -q tests/unit/analyzers/test_golden_fixtures.py`. Expected: FAIL — `FileNotFoundError` for `routes/`.
- [ ] **Step 3: Write the fixtures and `EXPECTED.json`** per the table; every `guarded/` file exercises one §5.2 global-guard or limiter form; no upstream rule text or third-party code is copied (spec §3).
- [ ] **Step 4: Run the tests and the gates.** Expected: PASS; gates clean (ruff excludes `tests/fixtures`).
- [ ] **Step 5: Commit**

```bash
git add backend/tests/fixtures/projects/routes backend/tests/unit/analyzers/test_golden_fixtures.py
git commit -m "test(analyzers): golden fixture apps for the seven frameworks, edge, unsupported and nothing"
```

### Task M3-B18: The sample project as a frozen golden fixture

**Files:**
- Create: `backend/tests/fixtures/projects/vibescan-sample/**` (byte-for-byte copy), `backend/tests/fixtures/projects/vibescan-sample/EXPECTED.json`, `backend/tests/fixtures/projects/vibescan-sample/FROZEN.md`
- Test: `backend/tests/unit/analyzers/test_sample_golden.py`

**Interfaces:**
- Consumes: B16 `analyze`, `build_inventory`.
- Produces: the frozen copy every later sample test reads (B24); the Desktop copy is never read by tests.

- [ ] **Step 1: Copy the sample once, unchanged**

```bash
rsync -a --exclude .git /Users/muhammad.waheed/Desktop/vibescan-sample/ backend/tests/fixtures/projects/vibescan-sample/
printf 'Copied from the owner'"'"'s sample on 2026-11-04; edit only together with EXPECTED.json.\n' > backend/tests/fixtures/projects/vibescan-sample/FROZEN.md
find backend/tests/fixtures/projects/vibescan-sample -type f | wc -l
```
Expected: `67` (65 sample files + `FROZEN.md` + `EXPECTED.json` after Step 2; 66 before it). `git check-ignore` prints nothing for `.env.example` and `.github/workflows/ci.yml` inside the copy (`.gitignore` negates `backend/tests/fixtures/**`).

- [ ] **Step 2: Write `EXPECTED.json`** (spec §14, values verbatim; `fl` etc. expanded; confidence before corroboration)

```json
{"routes_total": 49, "apps": 5,
 "by_framework": {"django": 8, "express": 17, "fastapi": 9, "flask": 13, "nextjs": 2},
 "auth": {"heuristic": 3, "none": 46},
 "unsupported": ["php", "sinatra", "spring", "go_http"],
 "findings": [
  ["vibescan.rate_limit.login_unlimited", "apps/storefront-flask/app.py", 59, "high", "high"],
  ["vibescan.rate_limit.reset_unlimited", "apps/storefront-flask/app.py", 129, "high", "high"],
  ["vibescan.rate_limit.login_unlimited", "apps/api-express/routes/auth.js", 10, "high", "high"],
  ["vibescan.rate_limit.reset_unlimited", "apps/api-express/routes/auth.js", 32, "high", "high"],
  ["vibescan.rate_limit.login_unlimited", "apps/api-express/routes/notes.js", 13, "high", "high"],
  ["vibescan.rate_limit.login_unlimited", "apps/web-next/pages/api/session.ts", 7, "high", "medium"],
  ["vibescan.rate_limit.disabled_by_config", "config/feature-flags.json", 4, "medium", "medium"],
  ["vibescan.mfa.otp_bypass_constant", "apps/storefront-flask/auth.py", 29, "high", "high"],
  ["vibescan.mfa.otp_compare_timing", "apps/storefront-flask/auth.py", 31, "low", "medium"],
  ["vibescan.mfa.disabled_by_config", "config/feature-flags.json", 3, "medium", "medium"],
  ["vibescan.mfa.password_login_without_mfa", "apps/storefront-flask/app.py", 59, "high", "medium"],
  ["vibescan.mfa.password_login_without_mfa", "apps/api-express/routes/auth.js", 10, "medium", "medium"],
  ["vibescan.api_auth.mutating_route_unauthenticated", "apps/storefront-flask/app.py", 98, "high", "medium"],
  ["vibescan.api_auth.mutating_route_unauthenticated", "apps/storefront-flask/app.py", 105, "high", "medium"],
  ["vibescan.api_auth.mutating_route_unauthenticated", "apps/storefront-flask/app.py", 111, "high", "medium"],
  ["vibescan.api_auth.no_auth_layer", "apps/orders-fastapi/main.py", 19, "high", "high"],
  ["vibescan.api_auth.no_auth_layer", "apps/admin-django/adminpanel/urls.py", 5, "high", "high"],
  ["vibescan.api_auth.mutating_route_unauthenticated", "apps/api-express/server.js", 61, "high", "medium"],
  ["vibescan.api_auth.mutating_route_unauthenticated", "apps/api-express/routes/files.js", 21, "high", "medium"],
  ["vibescan.api_auth.mutating_route_unauthenticated", "apps/api-express/routes/notes.js", 7, "high", "medium"],
  ["vibescan.api_auth.mutating_route_unauthenticated", "apps/api-express/routes/notes.js", 19, "high", "medium"],
  ["vibescan.session.cookie_insecure_config", "apps/storefront-flask/app.py", 26, "medium", "high"],
  ["vibescan.session.token_cookie_flags", "apps/storefront-flask/app.py", 72, "medium", "high"],
  ["vibescan.session.cookie_insecure_config", "apps/admin-django/adminpanel/settings.py", 46, "medium", "high"],
  ["vibescan.session.long_lifetime", "apps/admin-django/adminpanel/settings.py", 48, "low", "high"],
  ["vibescan.session.cookie_insecure_config", "apps/api-express/server.js", 27, "medium", "high"],
  ["vibescan.session.cookie_insecure_config", "apps/api-express/server.js", 34, "low", "medium"],
  ["vibescan.session.token_cookie_flags", "apps/api-express/routes/auth.js", 17, "medium", "high"],
  ["vibescan.session.token_cookie_flags", "apps/web-next/pages/api/session.ts", 10, "medium", "high"],
  ["vibescan.exposure.debug_mode", "apps/storefront-flask/app.py", 151, "high", "high"],
  ["vibescan.exposure.bind_all_interfaces", "apps/storefront-flask/app.py", 151, "low", "high"],
  ["vibescan.exposure.debug_mode", "apps/orders-fastapi/main.py", 19, "medium", "high"],
  ["vibescan.exposure.bind_all_interfaces", "apps/orders-fastapi/main.py", 106, "medium", "high"],
  ["vibescan.exposure.cors_wildcard", "apps/orders-fastapi/main.py", 20, "high", "high"],
  ["vibescan.exposure.debug_mode", "apps/admin-django/adminpanel/settings.py", 7, "high", "high"],
  ["vibescan.exposure.allowed_hosts_wildcard", "apps/admin-django/adminpanel/settings.py", 8, "low", "high"],
  ["vibescan.exposure.cors_wildcard", "apps/admin-django/adminpanel/settings.py", 51, "low", "high"],
  ["vibescan.exposure.debug_route", "apps/admin-django/adminpanel/urls.py", 13, "high", "high"],
  ["vibescan.exposure.debug_route", "apps/admin-django/adminpanel/urls.py", 9, "medium", "high"],
  ["vibescan.exposure.cors_wildcard", "apps/api-express/server.js", 20, "medium", "high"],
  ["vibescan.exposure.cors_wildcard", "apps/api-express/server.js", 22, "medium", "high"],
  ["vibescan.exposure.bind_all_interfaces", "apps/api-express/server.js", 79, "low", "high"],
  ["vibescan.exposure.admin_console_config", "config/feature-flags.json", 6, "high", "medium"],
  ["vibescan.exposure.cors_wildcard", "config/feature-flags.json", 5, "medium", "low"],
  ["vibescan.exposure.debug_mode", "config/feature-flags.json", 2, "low", "medium"]],
 "must_not": [
  {"rule_id_prefix": "vibescan.api_auth.", "file": "apps/storefront-flask/app.py", "line": 76},
  {"rule_id_prefix": "vibescan.api_auth.", "file": "apps/storefront-flask/app.py", "line": 87},
  {"rule_id_prefix": "vibescan.api_auth.", "file": "apps/api-express/routes/auth.js", "line": 22},
  {"rule_id_prefix": "vibescan.api_auth.", "file": "apps/web-next/pages/api/preview.ts"},
  {"rule_id_prefix": "vibescan.rate_limit.payment_unlimited", "file": "apps/orders-fastapi/main.py", "line": 50},
  {"rule_id_prefix": "vibescan.mfa.bypass_flag", "file": "apps/storefront-flask/auth.py", "line": 28},
  {"rule_id_prefix": "vibescan.session.token_cookie_flags", "file": "apps/admin-django/shop/views.py", "line": 35},
  {"rule_id_prefix": "vibescan.", "file": "apps/storefront-flask/utils/money.py"}],
 "no_findings_in_suffixes": [".rb", ".go", ".java", ".kt", ".php"]}
```


- [ ] **Step 3: Write the failing golden test** (`test_sample_golden.py`)

```python
import json
from collections import Counter
from app.analyzers.analyze import analyze
from app.analyzers.model import Manifest, ManifestFile
from app.intake.inventory import build_inventory
from tests.conftest import FIXTURE_PROJECTS

SAMPLE = FIXTURE_PROJECTS / "vibescan-sample"
SKIP = {"EXPECTED.json", "FROZEN.md"}

def run_sample():
    files = [ManifestFile(f.rel_path, f.language, f.size_bytes, f.framework_hints)
             for f in build_inventory(SAMPLE) if not f.skipped_reason and f.rel_path not in SKIP]
    return analyze(SAMPLE, Manifest(str(SAMPLE), files, None, {}))

def test_sample_matches_the_acceptance_table():
    want = json.loads((SAMPLE / "EXPECTED.json").read_text(encoding="utf-8"))
    out = run_sample()
    assert len(out.routes) == want["routes_total"] and len(out.apps) == want["apps"] and out.truncated is False
    assert dict(Counter(r.framework for r in out.routes)) == want["by_framework"]
    assert dict(Counter(r.auth.state for r in out.routes)) == want["auth"]
    assert [u["key"] for u in out.unsupported] == want["unsupported"] and out.status == "ran"
    got = sorted([f.rule_id, f.file, f.line_start, f.severity, f.confidence] for f in out.findings)
    assert got == sorted(want["findings"])
    for rule in want["must_not"]:
        hits = [f for f in out.findings if f.rule_id.startswith(rule["rule_id_prefix"]) and f.file == rule["file"]
                and ("line" not in rule or f.line_start == rule["line"])]
        assert hits == [], rule
    assert not [f for f in out.findings if f.file.endswith(tuple(want["no_findings_in_suffixes"]))]

def test_sample_details_the_spec_names():
    out = run_sample()
    by = {(f.rule_id, f.file, f.line_start): f for f in out.findings}
    fl = by[("vibescan.mfa.password_login_without_mfa", "apps/storefront-flask/app.py", 59)]
    assert fl.details["otp_helpers"] == ["auth.py:check_otp"]
    ex = by[("vibescan.mfa.password_login_without_mfa", "apps/api-express/routes/auth.js", 10)]
    assert [r["path"] for r in ex.details["login_routes"]] == ["/notes/login-by-filter"]
    fa = by[("vibescan.api_auth.no_auth_layer", "apps/orders-fastapi/main.py", 19)]
    assert (fa.slots["n"], fa.slots["m"]) == ("9", "4")
    dj = by[("vibescan.api_auth.no_auth_layer", "apps/admin-django/adminpanel/urls.py", 5)]
    assert (dj.slots["n"], dj.slots["m"]) == ("8", "3")
    login = next(r for r in out.routes if r.file == "apps/api-express/routes/auth.js" and r.line == 10)
    assert login.path == "/auth/login"
```

- [ ] **Step 4: Run to verify it fails.** Run: `cd backend && uv run pytest -q tests/unit/analyzers/test_sample_golden.py`. Expected: FAIL only where B06–B16 disagree with the table; a mismatch is fixed in the analyzer (never by editing `EXPECTED.json`), each fix with a unit test in the owning module's test file.
- [ ] **Step 5: Run the tests and the gates.** Expected: PASS; gates clean.
- [ ] **Step 6: Commit**

```bash
git add backend/tests/fixtures/projects/vibescan-sample backend/tests/unit/analyzers/test_sample_golden.py backend/app/analyzers backend/tests/unit/analyzers
git commit -m "test(analyzers): freeze the owner's sample project with its acceptance table"
```

### Task M3-B19: Parent side (`app/analyzers/run.py`)

**Files:**
- Create: `backend/app/analyzers/run.py`, `backend/tests/unit/analyzers/test_run.py`

**Interfaces:**
- Consumes: B01 `Manifest`, limits; B12 `RULES`, `render_title`, `render_remediation`, `rule_cwe`; `app.jobs.procs.{run_hardened, venv_python, scanner_env, default_memory_cap}`; `app.findings.normalize.{read_contexts, _limit_note}`; `app.findings.store.persist_drafts`; `app.findings.coverage.ScannerOutcome`; `app.findings.categories.{CATEGORY_META, Category, ANALYZER_CATEGORIES, ROUTE_CATEGORIES}` (B20); `ScanEvents`, `ProgressBand`, `ScanCancelled`, `tick_fraction`; `Scan`.
- Produces:

```python
TOOL = "analyzer"
@dataclass(frozen=True) class Loaded: output: ChildOutput | None; problem: str | None; size: int   # problem: missing|oversize|invalid
class ChildOutput(BaseModel)  # pydantic, extra="forbid", mirrors AnalyzerOutput.to_json() (+ ChildFinding, ChildRoute, ChildApp…)
@dataclass class AnalyzerPhase: drafts: list[FindingDraft]; diag: dict; outcomes: dict[str, ScannerOutcome];
    rechecked: set[str]; detectors_ran: set[str]; summary: dict; errors: list[str]; merged: int = 0
def analyzer_argv(manifest: Path, out: Path) -> list[str]          # [venv_python(), "-I", "-m", "app.analyzers", in, out]
def write_manifest(ws, files, selected) -> Path                     # ws.scratch/"analyzer-in.json"; limits carry soft_deadline_s
def load_output(path: Path) -> Loaded
def clean_findings(out: ChildOutput, line_counts: Mapping[str, int]) -> tuple[list[ChildFinding], int]
def build_drafts(findings, src: Path, selected: list[str] | None, budget: int) -> tuple[list[FindingDraft], dict]
def category_outcomes(out: ChildOutput | None, *, applicable: bool, status: str) -> dict[str, ScannerOutcome]
def routes_doc(out: ChildOutput, reason: str | None) -> dict        # spec §7.6 object
def routes_summary(doc: dict) -> dict                               # spec §9.2 keys
def skipped_phase(error: str) -> AnalyzerPhase
def run_analyzer_phase(sf, events, scan_id, ws, settings, cancel, files, selected, band, *, est_s, budget) -> AnalyzerPhase
```

Rules: `load_output` → `missing` when no file, `oversize` over `MAX_ANALYZER_JSON_BYTES`, `invalid` on bad JSON or a shape `ChildOutput.model_validate` refuses. `clean_findings` drops findings whose `rule_id` is not in `RULES`, whose category differs from the id's, whose severity/confidence is outside the enums, whose `file` is absent from the inventory, absolute or contains `..`, or whose lines fall outside `1..line_count` (returned count = dropped); strings pass `strip_controls` (titles 200, paths 256, details strings 300, lists 50). `build_drafts`: title `render_title(rule, slots, variant)`, remediation `render_remediation(rule, fw, variant)`, `cwe = rule_cwe(rule, variant)`, `owasp = CATEGORY_META[Category(cat)]["owasp"]`, context via one `read_contexts` call per file (radius 10), snippet = the matched lines; evidence `{"tool": "vibescan-analyzer", "detector": <category>, "framework": fw, "route_ids", "routes": [≤ 20], "details"}`; targeted post-filter (`dropped.targeted`); caps 100 per rule and `min(MAX_ANALYZER_FINDINGS, budget)` per scan, severity order, then one `_limit_note(..., tool="analyzer")` (`dropped.capped`). Tool status: `skipped`/`no_output` on no usable output; `partial` when the child's status is `partial`, `timed_out` or `killed_for_memory` with output; else `ran`. `category_outcomes` per spec §7.5 table: no output → `skipped/no_output`; `applicable=False` (no candidate file) → `ScannerOutcome("skipped", "no_supported_files", False, True)`; route categories with unsupported frameworks → `partial/framework_unsupported`; with no app and no unsupported → `partial/no_framework_detected`; tool `partial` → `partial/None`; else `ran`. `routes_doc` reason = `framework_unsupported` / `no_framework_detected` / None by the same rule. `routes_summary` = `{status, reason, total, apps, by_framework, auth: {all six states}, unprotected_mutating (auth none ∧ mutating), sensitive_unlimited (rate_limit none ∧ a RATE_CLASSES class ∧ rate-limit-applicable methods), unsupported: [labels in UNSUPPORTED order], truncated}`. `run_analyzer_phase` = spec §7.1 steps 1–7: log line `"Mapping routes and checking auth, rate limits and settings"` at `band.lo`; `run_hardened(analyzer_argv(...), cwd=ws.scratch, timeout_s=limits.ANALYZER_TIMEOUT_S, env=scanner_env(ws.scratch, proxy=settings.child_proxy_for_tests), memory_cap_bytes=default_memory_cap(), cancel=cancel, on_tick=band tick)`; `proc.cancelled` → `ScanCancelled`; `persist_drafts` once, `events.findings(inserted)`; one transaction writing `scans.routes_json` (skipped phases leave `"[]"`); `events.diagnostic("analyzer", diag)` with the spec §7.4 keys; warn lines for the soft deadline, parse failures (`"Could not parse {n} file(s) for route analysis"`) and an info line `"Some web frameworks aren't analysed yet: Sinatra (1 file), …"`; the closing line `"Found {routes} route(s) in {apps} app(s) ({by_framework}); {n} finding(s) from route and settings checks"` at `band.hi` (warn unless `ran`).

- [ ] **Step 1: Write the failing tests** (`test_run.py`; a hand-written child output, no real child)

```python
import json
import pytest
from app.analyzers import run as arun
from app.analyzers.run import (analyzer_argv, build_drafts, category_outcomes, clean_findings, load_output,
                               routes_doc, routes_summary)

def child(**over):
    base = {"version": 1, "status": "ran", "truncated": False, "apps": [], "routes": [], "unsupported": [],
            "edge": {"auth": False, "limit": False, "files": []}, "findings": [], "stats": {}}
    return {**base, **over}

F = {"rule_id": "vibescan.rate_limit.login_unlimited", "category": "rate_limit", "severity": "high",
     "confidence": "high", "cwe": "CWE-307", "file": "app.py", "line_start": 4, "line_end": 5, "title": "x",
     "remediation_key": "vibescan.rate_limit.login_unlimited", "fw": "flask", "route_ids": ["rt_000000000000"],
     "slots": {"route": "POST /login", "fw": "Flask"}, "variant": None, "details": {"class": "login"}}

def write(tmp_path, doc):
    p = tmp_path / "out.json"
    p.write_text(json.dumps(doc) if isinstance(doc, dict) else doc, encoding="utf-8")
    return p

def test_argv_is_the_isolated_child():
    argv = analyzer_argv(arun.Path("/s/in.json"), arun.Path("/s/out.json"))
    assert argv[1:4] == ["-I", "-m", "app.analyzers"] and argv[-2:] == ["/s/in.json", "/s/out.json"]

def test_load_problems(tmp_path, monkeypatch):
    assert load_output(tmp_path / "nope.json").problem == "missing"
    assert load_output(write(tmp_path, "{bad")).problem == "invalid"
    assert load_output(write(tmp_path, child(extra=1))).problem == "invalid"
    monkeypatch.setattr(arun, "MAX_ANALYZER_JSON_BYTES", 10)
    assert load_output(write(tmp_path, child())).problem == "oversize"

@pytest.mark.parametrize("bad", [{"rule_id": "vibescan.rate_limit.nope"}, {"category": "mfa"}, {"file": "../etc/passwd"},
                                 {"file": "missing.py"}, {"line_start": 99, "line_end": 99}, {"severity": "urgent"}])
def test_clean_findings_drops_untrusted_rows(tmp_path, bad):
    out = load_output(write(tmp_path, child(findings=[F, {**F, **bad}]))).output
    kept, dropped = clean_findings(out, {"app.py": 10})
    assert len(kept) == 1 and dropped == 1

def test_control_characters_are_stripped(tmp_path):
    out = load_output(write(tmp_path, child(findings=[{**F, "slots": {"route": "POST /lo\x00gin", "fw": "Flask"},
                                                       "details": {"class": "lo\x1bgin"}}]))).output
    (kept,), _ = clean_findings(out, {"app.py": 10})
    assert "\x00" not in kept.slots["route"] and kept.details["class"] == "lo?gin"

def test_drafts_render_titles_context_and_caps(tmp_path):
    (tmp_path / "app.py").write_text("".join(f"line{i}\n" for i in range(1, 11)), encoding="utf-8")
    out = load_output(write(tmp_path, child(findings=[F]))).output
    (d,), dropped = build_drafts(clean_findings(out, {"app.py": 10})[0], tmp_path, None, 5000)
    assert d.title == "POST /login has no rate limit (Flask login)" and d.source_tool == "analyzer"
    assert d.remediation.startswith("Anyone can try passwords") and d.cwe == "CWE-307" and d.owasp
    assert d.context[0] == "line1" and d.snippet == "line4\nline5"
    assert set(d.evidence) == {"tool", "detector", "framework", "route_ids", "routes", "details"}
    many = [{**F, "line_start": 1 + i % 9, "line_end": 1 + i % 9, "route_ids": [f"rt_{i:012x}"]} for i in range(130)]
    out = load_output(write(tmp_path, child(findings=many))).output
    drafts, dropped = build_drafts(clean_findings(out, {"app.py": 10})[0], tmp_path, None, 5000)
    assert len(drafts) == 101 and drafts[-1].rule_id == "vibescan.meta.findings_limit.analyzer"
    assert dropped["capped"] == 30
    assert build_drafts(clean_findings(out, {"app.py": 10})[0], tmp_path, ["session"], 5000)[1]["targeted"] == 130

def test_category_outcomes_table(tmp_path):
    def oc(**over):
        out = load_output(write(tmp_path, child(**over))).output
        return {c: (o.status, o.skip_code) for c, o in category_outcomes(out, applicable=True, status=over.get("status", "ran")).items()}
    flask = [{"id": "ap_00000000", "framework": "flask", "root": ".", "entry_file": "a.py", "entry_line": 1, "routes": 0}]
    unsupported = [{"key": "go_http", "label": "Go net/http", "files": 1, "sample_file": "m.go"}]
    assert oc(apps=flask)["rate_limit"] == ("ran", None)
    assert oc(apps=flask, unsupported=unsupported)["api_auth"] == ("partial", "framework_unsupported")
    assert oc()["mfa"] == ("partial", "no_framework_detected") and oc()["session"] == ("ran", None)
    assert oc(apps=flask, status="partial")["exposure"] == ("partial", None)
    assert {o.status for o in category_outcomes(None, applicable=True, status="skipped").values()} == {"skipped"}

def test_routes_summary_counts():
    route = {"id": "rt_000000000000", "app_id": "ap_00000000", "framework": "flask", "kind": "route", "methods": ["POST"],
             "path": "/login", "path_status": "resolved", "handler": "login", "file": "a.py", "line": 3, "handler_line": 4,
             "auth": {"state": "none", "evidence": []}, "rate_limit": {"state": "none", "evidence": []},
             "csrf": {"state": "unknown", "evidence": []}, "body": [], "body_limit": None,
             "flags": {"mutating": True, "classes": ["login"], "login_handler": True, "test_code": False},
             "confidence": "high", "finding_rules": []}
    doc = {"version": 1, "status": "ran", "reason": None, "truncated": False, "apps": [{"id": "ap_00000000"}],
           "routes": [route], "unsupported": [{"key": "php", "label": "PHP", "files": 3}],
           "edge": {"auth": False, "limit": False, "files": []}}
    s = routes_summary(doc)
    assert (s["total"], s["apps"], s["unprotected_mutating"], s["sensitive_unlimited"], s["unsupported"]) == (1, 1, 1, 1, ["PHP"])
    assert s["auth"] == {"explicit": 0, "heuristic": 0, "global": 0, "edge": 0, "none": 1, "unknown": 0}
```

- [ ] **Step 2: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/analyzers/test_run.py`. Expected: FAIL — `ModuleNotFoundError: app.analyzers.run`.
- [ ] **Step 3: Implement** `run.py` per the Interfaces block (module-level `MAX_ANALYZER_JSON_BYTES` re-bound from `limits` so tests can lower it; `run_analyzer_phase` is exercised end to end in B22/B24).
- [ ] **Step 4: Run the tests and the gates.** Expected: PASS; gates clean.
- [ ] **Step 5: Commit**

```bash
git add backend/app/analyzers/run.py backend/tests/unit/analyzers/test_run.py
git commit -m "feat(analyzers): parent side — child launch, output validation, drafts, outcomes and routes doc"
```

### Task M3-B20: Coverage with the analyzer, step 6, `detectors_for`

**Files:**
- Modify: `backend/app/findings/categories.py:150-162` (`ANALYZER_CATEGORIES`, `ROUTE_CATEGORIES`, `detectors_for`), `backend/app/findings/coverage.py:57-97` (`covers`, `compute_coverage`)
- Test: `backend/tests/unit/test_coverage.py` (append), `backend/tests/unit/test_categories.py` (append), `backend/tests/integration/test_system_health.py:177,188` (two assertions now expect the analyzer)

**Interfaces:**
- Consumes: foundation `PARTIAL_REASON_CODES`, `COVERAGE_REASON_CODES` (already 12 codes — not appended again).
- Produces (spec §7.5, §9.3):

```python
# categories.py
ANALYZER_CATEGORIES: frozenset[Category] = frozenset({Category.rate_limit, Category.mfa, Category.api_auth,
                                                      Category.session, Category.exposure})
ROUTE_CATEGORIES: frozenset[Category] = frozenset({Category.rate_limit, Category.mfa, Category.api_auth})
def detectors_for(category: Category, *, bandit: bool, semgrep: bool, analyzer: bool = True) -> list[str]
    # today's order, then "analyzer" for ANALYZER_CATEGORIES
# coverage.py
def covers(tool: str, category: Category) -> bool                # "analyzer" -> category in ANALYZER_CATEGORIES
def compute_coverage(selected: list[str] | None, outcomes: dict[str, ScannerOutcome], *,
                     analyzer: Mapping[str, ScannerOutcome] | None = None) -> tuple[dict[str, str], dict[str, str]]
```

`compute_coverage`: for category `c`, the analyzer covers `c` when `analyzer` is given and has a key `c` (its per-category outcome joins `usable`/`states` like a tool); steps 1–5 unchanged; step 6 — when the result is `partial` and `analyzer[c]` is `partial` with `skip_code in PARTIAL_REASON_CODES`, `reasons[c]` = that code. `analyzer=None` → today's results exactly (existing tests unchanged).

- [ ] **Step 1: Write the failing tests**

```python
# test_coverage.py (appended)
from app.findings.coverage import ScannerOutcome as O, compute_coverage, covers
RAN_ = O("ran", None, True, True)
NO_SEM = O("skipped", "semgrep_unavailable", True, False)
UNSUP = O("partial", "framework_unsupported", True, True)
NOFW = O("partial", "no_framework_detected", True, True)

def an(**per):
    base = {c: RAN_ for c in ("rate_limit", "mfa", "api_auth", "session", "exposure")}
    return {**base, **per}

def test_analyzer_turns_no_detector_into_ran_and_partial_reasons():
    cov, why = compute_coverage(None, {"bandit": RAN_, "semgrep": NO_SEM}, analyzer=an())
    assert (cov["rate_limit"], cov["mfa"], cov["api_auth"]) == ("ran", "ran", "ran")  # Semgrep unavailable: not usable
    cov, why = compute_coverage(None, {"bandit": RAN_, "semgrep": RAN_},
                                analyzer=an(rate_limit=UNSUP, mfa=UNSUP, api_auth=UNSUP))
    assert {c: (cov[c], why.get(c)) for c in ("rate_limit", "mfa", "api_auth", "session", "exposure", "email_auth")} == {
        "rate_limit": ("partial", "framework_unsupported"), "mfa": ("partial", "framework_unsupported"),
        "api_auth": ("partial", "framework_unsupported"), "session": ("ran", None), "exposure": ("ran", None),
        "email_auth": ("n/a", "not_applicable")}
    cov, why = compute_coverage(None, {"bandit": RAN_}, analyzer=an(rate_limit=NOFW))
    assert (cov["rate_limit"], why["rate_limit"]) == ("partial", "no_framework_detected")
    cov, why = compute_coverage(None, {"bandit": RAN_}, analyzer=an(rate_limit=O("partial", None, True, True)))
    assert cov["rate_limit"] == "partial" and "rate_limit" not in why
    cov, why = compute_coverage(None, {"bandit": RAN_}, analyzer=an(mfa=O("skipped", "no_output", True, True)))
    assert (cov["mfa"], why["mfa"]) == ("skipped", "no_output")
    cov, _ = compute_coverage(["injection"], {"bandit": RAN_}, analyzer=an())
    assert cov["rate_limit"] == "n/a"

def test_covers_and_old_callers():
    assert covers("analyzer", "session") and not covers("analyzer", "injection")
    assert compute_coverage(None, {"bandit": RAN_, "semgrep": RAN_})[0]["rate_limit"] == "skipped"
```

(The first `api_auth` value follows steps 4–5: Semgrep is applicable but unavailable, so the usable set is {analyzer}.)

```python
# test_categories.py (appended)
from app.findings.categories import Category, detectors_for
def test_detectors_for_lists_the_analyzer_last():
    assert detectors_for(Category.rate_limit, bandit=True, semgrep=True) == ["analyzer"]
    assert detectors_for(Category.exposure, bandit=True, semgrep=True) == ["semgrep", "bandit", "analyzer"]
    assert detectors_for(Category.injection, bandit=True, semgrep=False) == ["bandit"]
    assert detectors_for(Category.mfa, bandit=True, semgrep=True, analyzer=False) == []
```

`test_system_health.py`: the two lines become `assert by_id["rate_limit"]["available"] is True and by_id["rate_limit"]["detectors"] == ["analyzer"]` and `assert by_id["rate_limit"]["available"] is True and by_id["mfa"]["available"] is True`.

- [ ] **Step 2: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/test_coverage.py tests/unit/test_categories.py tests/integration/test_system_health.py`. Expected: FAIL — `TypeError: compute_coverage() got an unexpected keyword argument 'analyzer'`, `ImportError`/assertions.
- [ ] **Step 3: Implement** per the Interfaces block (`api/system.py` needs no change: the default `analyzer=True`).
- [ ] **Step 4: Run the tests and the gates.** Expected: PASS; gates clean.
- [ ] **Step 5: Commit**

```bash
git add backend/app/findings/categories.py backend/app/findings/coverage.py backend/tests/unit/test_coverage.py backend/tests/unit/test_categories.py backend/tests/integration/test_system_health.py
git commit -m "feat(findings): analyzer coverage per category and partial reason codes"
```

### Task M3-B21: Analyzer merge rule, `route_ids` union, carry-forward R50

**Files:**
- Modify: `backend/app/findings/dedupe.py:74-85` (`same_issue`), `:164-199` (`combine`); `backend/app/findings/carry_forward.py:131-202` (`_rechecked`, `carry_forward`)
- Test: `backend/tests/unit/test_dedupe_analyzer.py`, `backend/tests/unit/test_carry_forward_analyzer.py`

**Interfaces:**
- Consumes: foundation `PARTIAL_REASON_CODES`, the code-only filter already in `carry_forward`; `ScannerOutcome`.
- Produces:

```python
# dedupe.py — same_issue: different tools and either is "analyzer" -> same file, same category AND same line_start
#             combine: evidence["route_ids"] = sorted(union of primary's and members' route_ids) when any has them
# carry_forward.py
@dataclass(frozen=True)
class AnalyzerRecheck:
    status_by_category: Mapping[str, ScannerOutcome]
    detectors_ran: frozenset[str]
    rechecked: frozenset[str]
def carry_forward(s: Session, scan_id: str, now: datetime, coverage: dict[str, str], *,
                  scanners: Mapping[str, Collection[str] | None], reasons: Mapping[str, str] | None = None,
                  analyzer: AnalyzerRecheck | None = None) -> CarryResult
```

R50 exactly: an unmatched old open/confirmed non-AI row resolves only when (a') `coverage[cat] == "ran"`, or `coverage[cat] == "partial"` and `reasons[cat] in PARTIAL_REASON_CODES` (only when `reasons` is given); `meta` rows never resolve; and `_rechecked` is true — for `source_tool == "analyzer"` rows: `analyzer is None` → true (today), else `status_by_category[cat]` is `ran` or `partial` with a `PARTIAL_REASON_CODES` code, `rule_id in detectors_ran` and `file in rechecked`; for other rows today's scanner rule, plus: `"analyzer"` in `evidence.tools` counts as a recheck when `analyzer` is given, the category outcome qualifies and `file in rechecked`.

- [ ] **Step 1: Write the failing tests**

```python
# test_dedupe_analyzer.py
from app.findings.dedupe import combine, same_issue
from app.findings.schema import FindingDraft

def d(tool, rule, start, end=None, cat="exposure", file="app.py", **evidence):
    return FindingDraft(category=cat, title=rule, severity="high", confidence="medium", cwe=None, owasp=None,
                        file=file, line_start=start, line_end=end or start, snippet="", evidence=evidence,
                        source_tool=tool, rule_id=rule)

def test_analyzer_merges_only_on_the_same_start_line():
    assert same_issue(d("bandit", "B104", 151), d("analyzer", "vibescan.exposure.debug_mode", 151))
    assert not same_issue(d("semgrep", "x", 50, 90, cat="rate_limit"), d("analyzer", "vibescan.rate_limit.login_unlimited", 59, 60, cat="rate_limit"))
    assert same_issue(d("analyzer", "vibescan.exposure.debug_mode", 151), d("analyzer", "vibescan.exposure.bind_all_interfaces", 151))
    assert not same_issue(d("analyzer", "a", 5, cat="session"), d("bandit", "b", 5, cat="exposure"))
    assert same_issue(d("bandit", "B1", 10, 20), d("semgrep", "s", 15, 25))      # two scanners: overlap still merges

def test_combine_unions_route_ids():
    p = d("bandit", "B104", 151)
    out = combine(p, [d("analyzer", "r1", 151, route_ids=["rt_b"]), d("analyzer", "r2", 151, route_ids=["rt_a", "rt_b"])],
                  ["fp1", "fp2"])
    assert out.evidence["route_ids"] == ["rt_a", "rt_b"] and out.evidence["tools"] == ["analyzer", "bandit"]
    assert "route_ids" not in combine(p, [d("semgrep", "s", 151)], ["fp"]).evidence
```

```python
# test_carry_forward_analyzer.py
from datetime import timedelta
import pytest
from app.db.models import Finding
from app.findings.carry_forward import AnalyzerRecheck, carry_forward
from app.findings.coverage import ScannerOutcome as O
from tests.seed import NOW, seed_finding, seed_project, seed_scan

RULE = "vibescan.rate_limit.login_unlimited"

@pytest.fixture
def two_scans(session_factory):
    pid = seed_project(session_factory, "shop")
    old = seed_scan(session_factory, pid, created_at=NOW - timedelta(hours=1))
    new = seed_scan(session_factory, pid, created_at=NOW)
    return old, new

def resolved(sf, fid):
    with sf() as s:
        return s.get(Finding, fid).resolved_at is not None

def seed_row(sf, scan, **kw):
    base = dict(fingerprint="fp-a", category="rate_limit", rule_id=RULE, source_tool="analyzer", file="app.py", line_start=59)
    return seed_finding(sf, scan, **{**base, **kw})

def check(sf, new, coverage, reasons=None, analyzer=None):
    with sf() as s:
        out = carry_forward(s, new, NOW, coverage, scanners={}, reasons=reasons, analyzer=analyzer)
        s.commit()
    return out

def ok(**over):
    return AnalyzerRecheck({"rate_limit": O("ran", None, True, True), **over}, frozenset({RULE}), frozenset({"app.py"}))

def test_rechecked_file_and_rule_resolve(session_factory, two_scans):
    old, new = two_scans
    fid = seed_row(session_factory, old)
    assert check(session_factory, new, {"rate_limit": "ran"}, analyzer=ok()).resolved == 1 and resolved(session_factory, fid)

def test_unparsed_file_keeps_old_analyzer_rows_open(session_factory, two_scans):
    old, new = two_scans
    fid = seed_row(session_factory, old)
    analyzer = AnalyzerRecheck({"rate_limit": O("ran", None, True, True)}, frozenset({RULE}), frozenset())
    check(session_factory, new, {"rate_limit": "ran"}, analyzer=analyzer)
    assert not resolved(session_factory, fid)

def test_detector_not_run_keeps_rows_open(session_factory, two_scans):
    old, new = two_scans
    fid = seed_row(session_factory, old)
    check(session_factory, new, {"rate_limit": "ran"}, analyzer=AnalyzerRecheck(ok().status_by_category, frozenset(), frozenset({"app.py"})))
    assert not resolved(session_factory, fid)

def test_partial_with_a_partial_reason_still_resolves(session_factory, two_scans):
    old, new = two_scans
    fid = seed_row(session_factory, old)
    semgrep = seed_row(session_factory, old, fingerprint="fp-s", category="api_auth", rule_id="s.api", source_tool="semgrep")
    check(session_factory, new, {"rate_limit": "partial", "api_auth": "partial"},
          reasons={"rate_limit": "framework_unsupported", "api_auth": "framework_unsupported"},
          analyzer=ok(rate_limit=O("partial", "framework_unsupported", True, True)))
    assert resolved(session_factory, fid)
    assert not resolved(session_factory, semgrep)   # Semgrep was not in `scanners`: not rechecked

def test_semgrep_rows_resolve_under_a_partial_reason(session_factory, two_scans):
    old, new = two_scans
    fid = seed_row(session_factory, old, fingerprint="fp-s", category="api_auth", rule_id="s.api", source_tool="semgrep")
    with session_factory() as s:
        carry_forward(s, new, NOW, {"api_auth": "partial"}, scanners={"semgrep": {"app.py"}},
                      reasons={"api_auth": "framework_unsupported"}, analyzer=ok())
        s.commit()
    assert resolved(session_factory, fid)

def test_partial_without_a_reason_and_meta_never_resolve(session_factory, two_scans):
    old, new = two_scans
    fid = seed_row(session_factory, old)
    meta = seed_row(session_factory, old, fingerprint="fp-m", category="meta", rule_id="vibescan.meta.findings_limit.analyzer")
    check(session_factory, new, {"rate_limit": "partial", "meta": "ran"}, reasons={}, analyzer=ok(rate_limit=O("partial", None, True, True)))
    assert not resolved(session_factory, fid) and not resolved(session_factory, meta)
```

- [ ] **Step 2: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/test_dedupe_analyzer.py tests/unit/test_carry_forward_analyzer.py`. Expected: FAIL — `ImportError: AnalyzerRecheck` and the overlap assertion.
- [ ] **Step 3: Implement** per the Interfaces block; existing dedupe and carry-forward tests stay green unchanged.
- [ ] **Step 4: Run the tests and the gates.** Expected: PASS; gates clean.
- [ ] **Step 5: Commit**

```bash
git add backend/app/findings/dedupe.py backend/app/findings/carry_forward.py backend/tests/unit/test_dedupe_analyzer.py backend/tests/unit/test_carry_forward_analyzer.py
git commit -m "feat(findings): analyzer same-line merge, route-id union and carry-forward R50"
```

### Task M3-B22: Pipeline — the `analyzers` phase, bands, resets, clean-control

**Files:**
- Modify: `backend/app/jobs/progress_plan.py`, `backend/app/jobs/pipeline.py` (`_phase_analyzers`, `run_scan`, `_finish`), `backend/app/jobs/runner.py` (`mark_interrupted`, `_mark_crashed`), `backend/tests/fixtures/projects/clean-control/{app.py,requirements.txt}`
- Test: `backend/tests/unit/test_progress_plan.py` (values), new `backend/tests/unit/test_run_scan_analyzer.py`, `backend/tests/unit/test_run_scan.py` (lines 118, 265, 554, 763, 772, 997), `backend/tests/integration/test_egress.py` (one test appended), `backend/tests/unit/test_runner.py` (one test appended)

**Interfaces:**
- Consumes: B19 `run_analyzer_phase`, `skipped_phase`, `AnalyzerPhase`; B20 `compute_coverage(..., analyzer=)`; B21 `AnalyzerRecheck`, `carry_forward(..., reasons=, analyzer=)`; foundation `run_post_inventory` call and `summary.update(extra)` (kept in place).
- Produces:

```python
# progress_plan.py (R76)
SCANNER_SPAN = (12, 76); ANALYZERS_BAND = (76, 84)          # ANALYZERS_RESERVED removed
ANALYZER_BASE_S, ANALYZER_BYTES_PER_S = 1.0, 4_000_000
@dataclass(frozen=True) class ScannerBands: bandit; semgrep; est_bandit_s; est_semgrep_s; est_analyzer_s: float = 0.0
def plan_scanner_bands(py_bytes, semgrep_bytes, *, bandit_runs, semgrep_runs, analyzer_bytes: int = 0) -> ScannerBands
# pipeline.py
def _phase_analyzers(sf, events, scan_id, ws, settings, cancel, files, selected, band, *, est_s, budget) -> AnalyzerPhase
```

`run_scan` after the Semgrep phase and its `_check_cancel` (spec §7.1): `current_phase = "analyzers"`; `analyzer = _phase_analyzers(..., events.band(*ANALYZERS_BAND), est_s=bands.est_analyzer_s, budget=MAX_FINDINGS_PER_SCAN - len(bandit.drafts) - len(semgrep.drafts))` where `analyzer_bytes` = readable bytes of `limits.is_candidate` files; `_check_cancel`; `current_phase = "summary"`. `pipeline.py` imports `from app.analyzers.run import AnalyzerPhase, run_analyzer_phase, skipped_phase` (module-level names, so tests patch `pipeline.run_analyzer_phase`; `run.py` likewise imports `run_hardened` by name); `_phase_analyzers` = `run_analyzer_phase(...)`; `ScanCancelled`/`ScanVanished` propagate; any other exception → `log.exception`, one warn event, `skipped_phase(f"analyzer: {type(exc).__name__}: {exc}"[:300])`, `events.progress(ANALYZERS_BAND[1])`. Summary: `compute_coverage(selected, {...}, analyzer=analyzer.outcomes)`; `summary["scanner"]["analyzer"] = analyzer.diag`; `scanner_errors` += `analyzer.errors`; `summary["routes"] = analyzer.summary` (absent when the phase was skipped before writing a doc); the merge log line counts `semgrep.merged + analyzer.merged`; `carry_forward(..., reasons=reasons, analyzer=AnalyzerRecheck(analyzer.outcomes, frozenset(analyzer.detectors_ran), frozenset(analyzer.rechecked)))`. `_finish` for `cancelled`/`failed` also sets `routes_json = "[]"`; so do `mark_interrupted` and `_mark_crashed` (keeping the foundation's `hint` parameter). clean-control (spec §13.2): `requirements.txt` gains `Flask-Limiter==3.8.0`; `app.py` gains `from flask_limiter import Limiter` / `from flask_limiter.util import get_remote_address`, `limiter = Limiter(get_remote_address, app=app)`, `@limiter.limit("5 per minute")` on `/login`, and in `user_by_name` `if not session.get("token"):` / `abort(401)`.

- [ ] **Step 1: Write the failing tests**

`test_progress_plan.py` (replace the three expectations):

```python
def test_both_scanners_split_the_span_by_estimated_seconds():
    assert plan_scanner_bands(0, 0, bandit_runs=True, semgrep_runs=True) == ScannerBands((12, 21), (21, 76), 2.0, 12.0, 1.0)
    assert plan_scanner_bands(0, 0, bandit_runs=True, semgrep_runs=True, analyzer_bytes=4_000_000).est_analyzer_s == 2.0

def test_bandit_keeps_at_least_four_points():
    bands = plan_scanner_bands(0, 60_000_000, bandit_runs=True, semgrep_runs=True)
    assert (bands.bandit, bands.semgrep) == ((12, 16), (16, 76))
# parametrize rows: ((12, 76), None), (None, (12, 76)), (None, None)
```

`test_run_scan_analyzer.py` (fixtures `sf`, `settings`, `tmp_data_dir`, helpers `_seed`, `_load` imported from `tests.unit.test_run_scan`, as `test_egress.py` does):

```python
import json
from app.analyzers import limits
from app.analyzers import run as arun
from app.jobs import pipeline
from app.jobs.cancel import CancelToken
from app.jobs.pipeline import run_scan
from app.jobs.procs import ProcResult
from tests.helpers import make_zip
from tests.unit.test_run_scan import _load, _seed, sf, tmp_data_dir  # noqa: F401

APP = (b"from flask import Flask, request\napp = Flask(__name__)\n\n@app.post('/login')\ndef login():\n"
       b"    return verify_password(request.form['password'])\n")

def summary_of(scan):
    return json.loads(scan.summary_json)

def test_analyzers_phase_sits_between_semgrep_and_summary(sf, settings, tmp_path):
    sid = _seed(sf, make_zip(tmp_path, {"app.py": APP}))
    run_scan(sid, sf, settings, CancelToken())
    scan, _, events, findings, _ = _load(sf, sid)
    phases = [e.phase for e in events]
    assert scan.status == "done" and phases.index("analyzers") > phases.index("semgrep")
    assert phases.index("analyzers") < phases.index("summary")
    pcts = [e.progress_pct for e in events if e.progress_pct is not None]
    assert pcts == sorted(pcts) and max(pcts[:-1]) <= 99 and pcts[-1] == 100
    assert any(e.phase == "analyzers" and 76 <= (e.progress_pct or 76) <= 84 for e in events)
    s = summary_of(scan)
    assert s["scanner"]["analyzer"]["status"] == "ran" and s["routes"]["total"] == 1
    assert (s["coverage"]["rate_limit"], s["coverage"]["mfa"]) == ("ran", "ran")
    assert json.loads(scan.routes_json)["version"] == 1
    assert {f.rule_id for f in findings if f.source_tool == "analyzer"} >= {"vibescan.rate_limit.login_unlimited"}

def test_child_without_output_skips_and_the_scan_is_done(sf, settings, tmp_path, monkeypatch):
    monkeypatch.setattr(arun, "run_hardened", lambda *a, **k: ProcResult(1, b"", b"boom", 0.1))
    sid = _seed(sf, make_zip(tmp_path, {"app.py": APP}))
    run_scan(sid, sf, settings, CancelToken())
    scan = _load(sf, sid)[0]
    s = summary_of(scan)
    assert scan.status == "done" and s["scanner"]["analyzer"]["skip_code"] == "no_output"
    assert (s["coverage"]["rate_limit"], s["coverage_reasons"]["rate_limit"]) == ("skipped", "no_output")
    assert scan.routes_json == "[]" and any(e.startswith("analyzer:") for e in s["scanner_errors"])

def test_an_exception_in_the_phase_never_fails_the_scan(sf, settings, tmp_path, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("boom")
    monkeypatch.setattr(pipeline, "run_analyzer_phase", boom)
    sid = _seed(sf, make_zip(tmp_path, {"app.py": APP}))
    run_scan(sid, sf, settings, CancelToken())
    s = summary_of(_load(sf, sid)[0])
    assert s["scanner"]["analyzer"]["errors"] == ["analyzer: RuntimeError: boom"] and "routes" not in s

def test_cancel_during_the_analyzers_phase_clears_routes_and_findings(sf, settings, tmp_path, monkeypatch):
    token = CancelToken()
    def cancelled(*a, **k):
        token.set()
        return ProcResult(None, b"", b"", 0.0, cancelled=True)
    monkeypatch.setattr(arun, "run_hardened", cancelled)
    sid = _seed(sf, make_zip(tmp_path, {"app.py": APP}))
    run_scan(sid, sf, settings, token)
    scan, _, _, findings, _ = _load(sf, sid)
    assert (scan.status, findings, scan.routes_json) == ("cancelled", [], "[]")

def test_soft_deadline_zero_is_partial(sf, settings, tmp_path, monkeypatch):
    monkeypatch.setattr(limits, "ANALYZER_SOFT_DEADLINE_S", 0)
    sid = _seed(sf, make_zip(tmp_path, {"app.py": APP}))
    run_scan(sid, sf, settings, CancelToken())
    s = summary_of(_load(sf, sid)[0])
    assert s["scanner"]["analyzer"]["status"] == "partial" and s["coverage"]["rate_limit"] == "partial"
```

`test_runner.py` (appended): a `running` scan with `routes_json='{"version": 1}'` → after `JobRunner(sf, settings, run_fn=rec).mark_interrupted()` its `routes_json == "[]"`; the same after `_mark_crashed(scan_id)`. `test_egress.py` (appended) `test_analyzer_child_gets_the_scanner_env`: monkeypatch `app.analyzers.run.run_hardened` to record `(argv, cwd, env)` and return a `ProcResult(1, b"", b"", 0.0)`; after `run_scan` on flask-vibe: `argv[:4] == [venv_python(), "-I", "-m", "app.analyzers"]`, `cwd.name == "scratch"`, `env == scanner_env(cwd, proxy=settings.child_proxy_for_tests)`, no `PROXY_ENV_KEYS` in `env`. `test_run_scan.py`: :118 `summary["coverage"]["mfa"] == "ran"`; :265 `all(f.source_tool == "analyzer" for f in findings)`; :554 `summary["grade"] is not None and summary["incomplete"] is False`; :763 `"mfa" not in reasons and "rate_limit" not in reasons`; :772 `reasons["mfa"] == "no_framework_detected"`; :997 `12 <= p <= 76`.

- [ ] **Step 2: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/unit/test_progress_plan.py tests/unit/test_run_scan_analyzer.py tests/unit/test_run_scan.py tests/unit/test_runner.py tests/integration/test_egress.py`. Expected: FAIL (bands, missing phase, the updated expectations).
- [ ] **Step 3: Implement** per the Interfaces block; fix clean-control as specified.
- [ ] **Step 4: Run the tests and the gates.** Run the full gates. Expected: PASS, including `test_clean_control_has_zero_critical_or_high` (integration) and `test_clean_control_has_no_obvious_sins` (unit) — the remaining `password_login_without_mfa` (medium) is accepted.
- [ ] **Step 5: Commit**

```bash
git add backend/app/jobs backend/tests/fixtures/projects/clean-control backend/tests/unit/test_progress_plan.py backend/tests/unit/test_run_scan_analyzer.py backend/tests/unit/test_run_scan.py backend/tests/unit/test_runner.py backend/tests/integration/test_egress.py
git commit -m "feat(pipeline): analyzers phase in the 76-84 band with routes reset on cancel and failure"
```

After this task merges into `feat/m3-lane`: the one mid-lane `scope: backend` dispatch (Lane mechanics).

### Task M3-B23: `GET /api/scans/{id}/routes`, `ScanOut.routes`, diagnostics

**Files:**
- Create: `backend/app/api/routes.py`, `backend/tests/integration/test_routes_api.py`
- Modify: `backend/app/api/schemas.py` (append `RoutesSummaryOut`; `ScanOut.routes`), `backend/app/api/serializers.py` (`scan_to_out` pass-through), `backend/app/api/scans.py` (`_diagnostics`: `analyzer` in `scanner` when stored)
- Test: `backend/tests/unit/test_schemas.py` (append), the new integration file

**Interfaces:**
- Consumes: foundation `OPTIONAL_ROUTER_MODULES` (lists `app.api.routes`), `SessionFactoryDep`, `ApiError`, `Scan.kind`; the B19 routes doc shape.
- Produces (spec §9.1–§9.3; page models live in `app/api/routes.py`, so `schemas.py` gains one block):

```python
# schemas.py (M3 block, appended)
class RoutesSummaryOut(BaseModel):
    status: str; reason: str | None = None; total: int = 0; apps: int = 0
    by_framework: dict[str, int] = {}; auth: dict[str, int] = {}
    unprotected_mutating: int = 0; sensitive_unlimited: int = 0
    unsupported: list[str] = []; truncated: bool = False
# ScanOut gains: routes: RoutesSummaryOut | None = None
# routes.py
router = APIRouter(prefix="/api/scans", tags=["routes"])
RouteFlag = Literal["unauthenticated", "no_rate_limit", "sensitive", "mutating", "admin", "debug", "has_findings", "unknown"]
class RouteEvidenceOut / RouteStateOut / RouteFindingOut / RouteOut / RouteAppOut / UnsupportedFrameworkOut / RoutesPageOut
    # fields exactly as the spec §9.1 code block
@router.get("/{scan_id}/routes", response_model=RoutesPageOut)
async def scan_routes(scan_id: str, sf: SessionFactoryDep, offset: int = Query(0, ge=0),
                      limit: int = Query(200, ge=1, le=500), framework: Literal[<7 frameworks>] | None = None,
                      app: str | None = Query(None, pattern=r"^ap_[0-9a-f]{8}$"), flag: RouteFlag | None = None,
                      q: str | None = Query(None, max_length=200)) -> dict
```

Behaviour: unknown scan → `404 not_found` (same envelope as `api/scans.py::_not_found`); `queued`/`running` → `status "pending"`, empty lists, `summary {"status": "pending"}`; `failed`/`cancelled`, `kind != "code"`, or `routes_json` that is a JSON list → `"not_run"`; otherwise the stored doc (`summary` = `summary_json.routes`, else `status`/`reason`/`total`/`apps` taken from the doc). Flags: `unauthenticated` = auth `none`; `no_rate_limit` = rate_limit `none` and a `RATE_CLASSES` class; `sensitive` = a `SENSITIVE_CLASSES` class; `mutating`, `admin`, `debug` = flag/class; `has_findings` = ≥ 1 linked finding; `unknown` = auth `unknown`. `q` = case-folded substring of path, handler or file. Findings: one query for the scan's rows with `source_tool == "analyzer"` or `evidence_json LIKE '%"route_ids"%'`, indexed by route id, ≤ 10 per route in severity order then id, with current statuses. `total` is after filters; `items` = `offset`/`limit` slice in stored order. `scan_to_out` sets `routes` from `summary.get("routes")` (null otherwise, so non-code and pre-M3 scans are null). `_diagnostics` adds `scanner["analyzer"]` = the stored `diagnostics_json.analyzer` or `summary.scanner.analyzer` when either exists (old scans unchanged).

- [ ] **Step 1: Write the failing tests** (`tests/integration/test_routes_api.py`; rows seeded directly)

```python
import json
from tests.seed import seed_finding, seed_scan

def route(rid, path, *, auth="none", rl="none", classes=(), mutating=True, fw="flask", file="app.py", line=1):
    return {"id": rid, "app_id": "ap_00000001", "framework": fw, "kind": "route", "methods": ["POST"], "path": path,
            "path_status": "resolved", "handler": "h", "file": file, "line": line, "handler_line": None,
            "auth": {"state": auth, "evidence": []}, "rate_limit": {"state": rl, "evidence": []},
            "csrf": {"state": "unknown", "evidence": []}, "body": [], "body_limit": None,
            "flags": {"mutating": mutating, "classes": list(classes), "login_handler": False, "test_code": False},
            "confidence": "high", "finding_rules": []}

DOC = {"version": 1, "status": "partial", "reason": "framework_unsupported", "truncated": False,
       "edge": {"auth": False, "limit": False, "files": []},
       "unsupported": [{"key": "php", "label": "PHP", "files": 3, "sample_file": "a.php"}],
       "apps": [{"id": "ap_00000001", "framework": "flask", "root": ".", "entry_file": "app.py", "entry_line": 3,
                 "routes": 3, "guards": [], "limiters": [], "csrf_global": "unknown", "mfa_markers": [], "idp": []}],
       "routes": [route("rt_000000000001", "/login", classes=["login"], line=10),
                  route("rt_000000000002", "/admin/x", auth="explicit", classes=["admin"], mutating=False, line=20),
                  route("rt_000000000003", "/cart", line=30)]}
SUMMARY = {"status": "partial", "reason": "framework_unsupported", "total": 3, "apps": 1}

def done_scan(sf, doc=DOC):
    sid = seed_scan(sf, None)
    with sf() as s:
        from app.db.models import Scan
        row = s.get(Scan, sid)
        row.routes_json = json.dumps(doc)
        row.summary_json = json.dumps({**json.loads(row.summary_json), "routes": SUMMARY})
        s.commit()
    return sid

def test_statuses(client, session_factory):
    assert client.get("/api/scans/nope/routes").status_code == 404
    queued = seed_scan(session_factory, None, status="queued")
    assert client.get(f"/api/scans/{queued}/routes").json()["status"] == "pending"
    old = seed_scan(session_factory, None)                     # routes_json "[]": before M3
    assert client.get(f"/api/scans/{old}/routes").json()["status"] == "not_run"
    net = seed_scan(session_factory, None, kind="network", target={"label": "nas"})
    assert client.get(f"/api/scans/{net}/routes").json()["status"] == "not_run"
    body = client.get(f"/api/scans/{done_scan(session_factory)}/routes").json()
    assert (body["status"], body["reason"], body["total"], body["summary"]["total"]) == ("partial", "framework_unsupported", 3, 3)
    assert body["unsupported"][0]["label"] == "PHP" and len(body["items"]) == 3

def test_filters_paging_and_validation(client, session_factory):
    sid = done_scan(session_factory)
    get = lambda **q: client.get(f"/api/scans/{sid}/routes", params=q)
    assert [i["path"] for i in get(flag="unauthenticated").json()["items"]] == ["/login", "/cart"]
    assert [i["path"] for i in get(flag="no_rate_limit").json()["items"]] == ["/login"]
    assert [i["path"] for i in get(flag="admin").json()["items"]] == ["/admin/x"]
    assert [i["path"] for i in get(q="CART").json()["items"]] == ["/cart"]
    page = get(offset=1, limit=1).json()
    assert page["total"] == 3 and [i["path"] for i in page["items"]] == ["/admin/x"]
    assert get(limit=501).status_code == 422 and get(flag="nope").status_code == 422
    assert get(app="bad").status_code == 422 and get(framework="rails").status_code == 422

def test_findings_link_through_route_ids_including_merged_rows(client, session_factory):
    sid = done_scan(session_factory)
    seed_finding(session_factory, sid, fingerprint="a", source_tool="analyzer", rule_id="vibescan.rate_limit.login_unlimited",
                 category="rate_limit", evidence={"route_ids": ["rt_000000000001"]})
    seed_finding(session_factory, sid, fingerprint="b", source_tool="bandit", rule_id="B104", severity="medium",
                 category="exposure", evidence={"tools": ["analyzer", "bandit"], "route_ids": ["rt_000000000003"]})
    body = client.get(f"/api/scans/{sid}/routes", params={"flag": "has_findings"}).json()
    assert {i["path"]: [f["rule_id"] for f in i["findings"]] for i in body["items"]} == {
        "/login": ["vibescan.rate_limit.login_unlimited"], "/cart": ["B104"]}

def test_scan_out_carries_the_routes_summary(client, session_factory):
    sid = done_scan(session_factory)
    assert client.get(f"/api/scans/{sid}").json()["routes"]["total"] == 3
    assert client.get(f"/api/scans/{seed_scan(session_factory, None)}").json()["routes"] is None
```

`test_schemas.py` (appended): `ScanOut.model_fields["routes"].default is None` and `RoutesSummaryOut(status="ran").model_dump() == {"status": "ran", "reason": None, "total": 0, "apps": 0, "by_framework": {}, "auth": {}, "unprotected_mutating": 0, "sensitive_unlimited": 0, "unsupported": [], "truncated": False}`.

- [ ] **Step 2: Run to verify they fail.** Run: `cd backend && uv run pytest -q tests/integration/test_routes_api.py tests/unit/test_schemas.py`. Expected: FAIL — 404 for every routes call (module missing) and the `routes` key.
- [ ] **Step 3: Implement** per the Interfaces block (`app/api/routes.py` imports from `app.analyzers` only the class tuples of `classify`).
- [ ] **Step 4: Run the tests and the gates.** Expected: PASS; gates clean.
- [ ] **Step 5: Commit**

```bash
git add backend/app/api/routes.py backend/app/api/schemas.py backend/app/api/serializers.py backend/app/api/scans.py backend/tests/integration/test_routes_api.py backend/tests/unit/test_schemas.py
git commit -m "feat(api): routes endpoint, ScanOut.routes and analyzer diagnostics"
```

### Task M3-B24: End-to-end acceptance (sample scan, hostile uploads, rescans, AI seam)

**Files:**
- Create: `backend/tests/integration/test_scan_flow_analyzer.py`, `backend/tests/integration/test_routes_rescan.py`

**Interfaces:**
- Consumes: everything above; `tests.helpers.{make_zip, wait_for_scan}`; `tests.unit.test_run_scan.{_seed, _load, sf, tmp_data_dir, needs_bandit}` (pipeline-level helpers, as `test_egress.py` imports them); `tests.seed.seed_project`; `app.ai.chunking.eligible`.
- Produces: no product code (a failure here is fixed in the owning module with a unit test there).

- [ ] **Step 1: Write the tests**

```python
# test_scan_flow_analyzer.py
import json
import pytest
from app.ai.chunking import eligible
from app.jobs.cancel import CancelToken
from app.jobs.pipeline import run_scan
from tests.conftest import FIXTURE_PROJECTS
from tests.helpers import make_zip
from tests.unit.test_run_scan import _load, _seed, needs_bandit, sf, tmp_data_dir  # noqa: F401

SAMPLE = FIXTURE_PROJECTS / "vibescan-sample"

def sample_zip(tmp_path):
    files = {p.relative_to(SAMPLE).as_posix(): p.read_bytes() for p in sorted(SAMPLE.rglob("*"))
             if p.is_file() and p.name not in ("EXPECTED.json", "FROZEN.md")}
    return make_zip(tmp_path, files, name="vibescan-sample.zip")

@needs_bandit
def test_sample_full_scan_acceptance(sf, settings, tmp_path):
    sid = _seed(sf, sample_zip(tmp_path))
    run_scan(sid, sf, settings, CancelToken())
    scan, _, events, findings, _ = _load(sf, sid)
    s = json.loads(scan.summary_json)
    assert scan.status == "done" and s["grade"] is not None and s["incomplete"] is False
    cov, why = s["coverage"], s["coverage_reasons"]
    for c in ("rate_limit", "mfa", "api_auth"):
        assert (cov[c], why[c]) == ("partial", "framework_unsupported")
    assert (cov["session"], cov["exposure"], cov["email_auth"]) == ("ran", "ran", "n/a")
    assert "no_detector" not in why.values()
    assert s["routes"] == {"status": "partial", "reason": "framework_unsupported", "total": 49, "apps": 5,
        "by_framework": {"django": 8, "express": 17, "fastapi": 9, "flask": 13, "nextjs": 2},
        "auth": {"explicit": 0, "heuristic": 3, "global": 0, "edge": 0, "none": 46, "unknown": 0},
        "unprotected_mutating": 20, "sensitive_unlimited": 6,
        "unsupported": ["Sinatra", "Go net/http", "Spring", "PHP"], "truncated": False}
    assert s["scanner"]["analyzer"]["status"] == "ran"
    at151 = [f for f in findings if f.file == "apps/storefront-flask/app.py" and f.line_start == 151 and f.category == "exposure"]
    assert len(at151) == 1 and {"analyzer", "bandit"} <= set(json.loads(at151[0].evidence_json)["tools"])
    assert {"vibescan.exposure.debug_mode", "vibescan.exposure.bind_all_interfaces"} <= {
        m["rule_id"] for m in json.loads(at151[0].evidence_json)["merged"]} | {at151[0].rule_id}
    pcts = [e.progress_pct for e in events if e.progress_pct is not None]
    assert pcts == sorted(pcts) and max(pcts[:-1]) <= 99 and any(e.phase == "analyzers" for e in events)
    login = next(f for f in findings if f.rule_id == "vibescan.rate_limit.login_unlimited"
                 and f.file == "apps/storefront-flask/app.py")
    assert login in eligible(findings) and "POST /login" in login.title

HOSTILE = {
    "ten_thousand_routes": {"package.json": b'{"dependencies": {"express": "4"}}',
        "server.js": b"const express = require('express');\nconst app = express();\n"
                     + b"".join(f"app.post('/r{i}', h);\n".encode() for i in range(10_000))},
    "one_mib_line": {"a.js": b"var a=1;" * 131_072},
    "deep_nesting": {"a.py": b"x = " + b"(" * 50_000 + b")" * 50_000, "b.js": b"f" + b"(" * 50_000 + b")" * 50_000},
    "invalid_utf8": {"app.py": b"from flask import Flask\napp = Flask(__name__)\nx = '\xff\xfe'\n"},
    "include_cycle": {"manage.py": b"", "site/settings.py": b"INSTALLED_APPS = []\nROOT_URLCONF = 'a.urls'\n",
        "a/urls.py": b"from django.urls import include, path\nurlpatterns = [path('b/', include('b.urls'))]\n",
        "b/urls.py": b"from django.urls import include, path\nurlpatterns = [path('a/', include('a.urls'))]\n"},
}

@pytest.mark.parametrize("name", sorted(HOSTILE))
def test_hostile_uploads_never_fail_the_scan(sf, settings, tmp_path, name):
    sid = _seed(sf, make_zip(tmp_path, HOSTILE[name]))
    run_scan(sid, sf, settings, CancelToken())
    scan = _load(sf, sid)[0]
    s = json.loads(scan.summary_json)
    assert scan.status == "done" and s["scanner"]["analyzer"]["status"] in ("ran", "partial")
    if name == "ten_thousand_routes":
        assert s["routes"]["truncated"] is True and s["routes"]["total"] == 5000
        assert s["coverage"]["api_auth"] == "partial" and "api_auth" not in s["coverage_reasons"]
```

```python
# test_routes_rescan.py
import json
from sqlalchemy import select
from app.db.models import Finding
from app.jobs.cancel import CancelToken
from app.jobs.pipeline import run_scan
from tests.helpers import make_zip
from tests.seed import seed_project
from tests.unit.test_run_scan import _seed, sf, tmp_data_dir  # noqa: F401

OPEN = (b"from flask import Flask, request\napp = Flask(__name__)\n\n@app.post('/login')\ndef login():\n"
        b"    return verify_password(request.form['password'])\n\n@app.post('/cart')\ndef cart():\n    return ''\n")
LIMITED = (OPEN.replace(b"from flask import Flask, request\n", b"from flask import Flask, request\nfrom flask_limiter import Limiter\n")
           .replace(b"app = Flask(__name__)\n", b"app = Flask(__name__)\nlimiter = Limiter(app=app)\n")
           .replace(b"@app.post('/login')\n", b"@app.post('/login')\n@limiter.limit('5 per minute')\n"))
BROKEN = OPEN.replace(b"def cart():", b"def cart(:")

def scan(sf, settings, tmp_path, pid, body, n):
    sid = _seed(sf, make_zip(tmp_path, {"app.py": body}, name=f"s{n}.zip"), project_id=pid)
    run_scan(sid, sf, settings, CancelToken())
    with sf() as s:
        return {r.rule_id: r for r in s.scalars(select(Finding).where(Finding.scan_id == sid, Finding.source_tool == "analyzer"))}

def test_a_fixed_login_resolves_and_triage_carries(sf, settings, tmp_path):
    pid = seed_project(sf, "shop")
    first = scan(sf, settings, tmp_path, pid, OPEN, 1)
    cart = first["vibescan.api_auth.mutating_route_unauthenticated"]
    with sf() as s:
        s.get(Finding, cart.id).status = "dismissed"
        s.commit()
    second = scan(sf, settings, tmp_path, pid, LIMITED, 2)
    assert "vibescan.rate_limit.login_unlimited" not in second
    assert second["vibescan.api_auth.mutating_route_unauthenticated"].status == "dismissed"
    with sf() as s:
        assert s.get(Finding, first["vibescan.rate_limit.login_unlimited"].id).resolved_at is not None

def test_a_fourth_unprotected_route_keeps_the_no_auth_layer_fingerprint(sf, settings, tmp_path):
    three = b"from fastapi import FastAPI\napp = FastAPI()\n" + b"".join(
        f"@app.post('/r{i}')\ndef r{i}():\n    pass\n".encode() for i in range(3))
    four = three + b"@app.post('/r3')\ndef r3():\n    pass\n"
    pid = seed_project(sf, "svc")
    a = scan(sf, settings, tmp_path, pid, three, 1)["vibescan.api_auth.no_auth_layer"]
    b = scan(sf, settings, tmp_path, pid, four, 2)["vibescan.api_auth.no_auth_layer"]
    assert a.fingerprint == b.fingerprint and a.line_start == b.line_start == 2      # spec §8.2

def test_rescan_with_a_broken_route_file_keeps_its_findings_open(sf, settings, tmp_path):
    pid = seed_project(sf, "shop")
    first = scan(sf, settings, tmp_path, pid, OPEN, 1)
    scan(sf, settings, tmp_path, pid, BROKEN, 2)
    with sf() as s:
        assert all(s.get(Finding, f.id).resolved_at is None for f in first.values())
```

- [ ] **Step 2: Run them.** Run: `cd backend && uv run pytest -q tests/integration/test_scan_flow_analyzer.py tests/integration/test_routes_rescan.py`. Expected: PASS; a failure is traced to its owning module and fixed there with a unit test (commit those fixes in this task).
- [ ] **Step 3: Run the gates.** Expected: all clean.
- [ ] **Step 4: Commit**

```bash
git add backend/tests/integration/test_scan_flow_analyzer.py backend/tests/integration/test_routes_rescan.py
git commit -m "test(analyzers): sample acceptance, hostile uploads, rescans and the AI seam"
```

### Task M3-F01: Routes models and API, partial-coverage footer, families and labels

Branch `feat/m3-lane-M3-F01`; ≤ 3 CI push runs; tests and code in one push.

**Files:**
- Create: `frontend/lib/core/routes_models.dart`, `frontend/lib/core/routes_api.dart`, `frontend/test/support/routes_fakes.dart`, `frontend/test/core/routes_models_test.dart`, `frontend/test/core/routes_api_test.dart`
- Modify: `frontend/lib/core/status.dart` (`coverageFooter`), `frontend/lib/core/families.dart` (`kRuleFamilyOf`, `kRuleFamilies`), `frontend/lib/core/explainers.dart` (5 entries), `frontend/lib/core/titles.dart` (`detectorLabel`)
- Test: `frontend/test/core/status_test.dart`, `families_test.dart` (`hasLength(25)`), `titles_test.dart` (appended)

**Interfaces:**
- Consumes: wire shapes of B23 (`RoutesPageOut`, `RoutesSummaryOut`); foundation `RiskSummary.raw`, `ApiClient.requestJson`, the two coverage codes and copy in `status.dart`.
- Produces:

```dart
// routes_models.dart — lenient parsing with the models.dart helper style; unknown keys ignored
class RoutesSummary { final String status; final String? reason; final int total, apps;
  final Map<String, int> byFramework, auth; final int unprotectedMutating, sensitiveUnlimited;
  final List<String> unsupported; final bool truncated; factory RoutesSummary.fromJson(Map<String, Object?> j); }
RoutesSummary? routesSummaryOf(ScanSummary scan);            // scan.summary?.raw['routes'] when a map, else null
class RouteEvidence { final String marker, scope, strength; final String? file; final int? line; }
class RouteState { final String state; final List<RouteEvidence> evidence; }
class RouteFinding { final int id; final String ruleId, title, severity, status; }
class RouteItem { final String id, appId, framework, kind, path, pathStatus, file, confidence; final String? handler, bodyLimit;
  final List<String> methods, body, classes; final int line; final int? handlerLine; final RouteState auth, rateLimit, csrf;
  final bool mutating, loginHandler, testCode; final List<RouteFinding> findings; }
class RouteApp { final String id, framework, root, entryFile, csrfGlobal; final int entryLine, routes;
  final List<RouteEvidence> guards, limiters; final List<String> mfaMarkers, idp; }
class UnsupportedFramework { final String key, label; final int files; final String? sampleFile; }
class RoutesEdge { final bool auth, limit; final List<String> files; }
class RoutesPage { final String status; final String? reason; final RoutesSummary summary; final List<RouteApp> apps;
  final List<UnsupportedFramework> unsupported; final RoutesEdge edge; final bool truncated; final int total;
  final List<RouteItem> items; factory RoutesPage.fromJson(Map<String, Object?> j); }
const Map<String, String> kFrameworkLabels = {'flask': 'Flask', 'fastapi': 'FastAPI', 'django': 'Django',
  'express': 'Express', 'nextjs': 'Next.js', 'sveltekit': 'SvelteKit', 'nuxt': 'Nuxt'};
String routesSummaryLine(RoutesSummary s);   // "49 routes in 5 apps · 46 with no sign-in check · 6 sensitive routes with no rate limit"
// routes_api.dart (the ai_api.dart pattern)
typedef RoutesQuery = ({int offset, int limit, String? framework, String? app, String? flag, String q});
const RoutesQuery kFirstRoutesPage = (offset: 0, limit: 200, framework: null, app: null, flag: null, q: '');
extension RoutesApi on ApiClient { Future<RoutesPage> scanRoutes(String scanId, {RoutesQuery query = kFirstRoutesPage}); }
// titles.dart
const Map<String, String> kDetectorLabels = {'analyzer': 'VibeScan route checks'};
String detectorLabel(String tool);           // label, else escapeControlChars(tool)
// test/support/routes_fakes.dart
Map<String, Object?> routeJson({String id = 'rt_000000000001', String path = '/login', List<String> methods = const ['POST'],
  String auth = 'none', String rateLimit = 'none', String csrf = 'unknown', List<String> classes = const ['login'],
  bool mutating = true, List<Map<String, Object?>> findings = const []});
Map<String, Object?> routesPageJson({List<Map<String, Object?>> items, String status = 'ran', bool edgeAuth = false});
ScanSummary scanWithRoutes({Map<String, Object?>? routes});   // fakeScan + summary.raw['routes']
```

`routesSummaryLine` singulars: "1 route in 1 app", "1 with no sign-in check", "1 sensitive route with no rate limit"; the last two parts are left out when 0. `coverageFooter`: reasons of categories whose coverage is `partial` render after the others as `"N check(s) partly ran (copy)"`; everything else as today. Families (spec §10.2): 22 analyzer ids appended to `kRuleFamilyOf` (`vibescan.exposure.debug_mode` → `debug_mode`, `…bind_all_interfaces` → `open_binding`, the 7 `vibescan.rate_limit.*` → `missing_rate_limit`, the 5 `vibescan.mfa.*` → `mfa_gaps`, the 5 `vibescan.api_auth.*` → `missing_auth`, `vibescan.session.cookie_insecure_config` and `…token_cookie_flags` → `cookie_flags`, `vibescan.exposure.cors_wildcard` → `cors_wildcard`); five families with the spec's titles; five explainers:

| Family | what / spot / avoid (each ≤ 240 chars) |
|---|---|
| `missing_rate_limit` | "Anyone can try passwords or codes against this route as fast as your server answers." / "Look for login, reset, sign-up and code-check routes with no limiter decorator or middleware." / "Add a per-route limit (for example 5 a minute) with your framework's limiter and lock the account after repeated failures." |
| `mfa_gaps` | "The second sign-in step is missing, switched off or has a shortcut that always works." / "Look for fixed codes like 000000, MFA flags set to false, and password logins with no code step." / "Remove the shortcut, verify codes with a TOTP library, and require a second factor for admins." |
| `missing_auth` | "Nothing in the route, its router or the app checks who the caller is." / "Look for routes that change data or return private data with no login decorator, dependency or middleware." / "Add a sign-in check to the route or once for the whole router, and keep public routes read-only." |
| `cookie_flags` | "Session cookies are sent without the flags that keep scripts and plain HTTP away from them." / "Look for Secure or HttpOnly set to false, or session cookies set without options." / "Set Secure, HttpOnly and SameSite=Lax on every cookie that holds a session or token." |
| `cors_wildcard` | "Your API tells browsers that any website may call it, sometimes with the user's cookies." / "Look for origin '*' or an echoed Origin header together with credentials enabled." / "List the exact origins that may call the API and keep credentials off unless they need cookies." |

- [ ] **Step 1: Write the tests**

```dart
// routes_models_test.dart
test('summary comes from summary.raw and reads leniently', () {
  final scan = scanWithRoutes(routes: {'status': 'partial', 'reason': 'framework_unsupported', 'total': 49, 'apps': 5,
      'by_framework': {'flask': 13}, 'auth': {'none': 46, 'heuristic': 3}, 'unprotected_mutating': 20,
      'sensitive_unlimited': 6, 'unsupported': ['Sinatra', 'PHP'], 'truncated': false});
  final s = routesSummaryOf(scan)!;
  expect([s.total, s.apps, s.auth['none'], s.unsupported], [49, 5, 46, ['Sinatra', 'PHP']]);
  expect(routesSummaryLine(s), '49 routes in 5 apps · 46 with no sign-in check · 6 sensitive routes with no rate limit');
  expect(routesSummaryOf(scanWithRoutes()), isNull);
  final one = RoutesSummary.fromJson({'status': 'ran', 'total': 1, 'apps': 1, 'auth': {'none': 0}});
  expect(routesSummaryLine(one), '1 route in 1 app');
});
test('a routes page parses items, states and findings', () {
  final page = RoutesPage.fromJson(routesPageJson(items: [routeJson(findings: [
      {'id': 7, 'rule_id': 'vibescan.rate_limit.login_unlimited', 'title': 'POST /login has no rate limit (Flask login)',
       'severity': 'high', 'status': 'open'}])]));
  final r = page.items.single;
  expect([r.path, r.auth.state, r.rateLimit.state, r.classes, r.findings.single.id], ['/login', 'none', 'none', ['login'], 7]);
  expect(RoutesPage.fromJson({'status': 'not_run'}).items, isEmpty);
});

// routes_api_test.dart (harness as ai_api_test.dart: apiWith + recordingClient from test/support/harness.dart)
test('scanRoutes sends the filters it is given', () async {
  final log = <http.Request>[];
  final api = apiWith(recordingClient(log, (req) => routesPageJson(items: [])));
  await api.scanRoutes('s 1', query: (offset: 200, limit: 200, framework: 'flask', app: null, flag: 'no_rate_limit', q: 'log'));
  expect(log.single.url.path, '/api/scans/s%201/routes');
  expect(log.single.url.queryParameters, {'offset': '200', 'limit': '200', 'framework': 'flask', 'flag': 'no_rate_limit', 'q': 'log'});
});

// status_test.dart (appended)
test('partial reasons render as partly ran after skipped ones', () {
  final scan = fakeScan(status: 'done', coverage: {'email_auth': 'n/a', 'rate_limit': 'partial', 'mfa': 'partial',
      'api_auth': 'partial', 'session': 'ran'},
      summary: fakeSummary(coverageReasons: {'email_auth': 'not_applicable', 'rate_limit': 'framework_unsupported',
          'mfa': 'framework_unsupported', 'api_auth': 'framework_unsupported'}));
  expect(coverageFooter(scan), "1 check skipped (not applicable to uploads) · 3 checks partly ran (some web frameworks aren't analysed yet)");
});

// titles_test.dart / families_test.dart (appended)
test('analyzer labels and families', () {
  expect(detectorLabel('analyzer'), 'VibeScan route checks');
  expect(detectorLabel('bandit'), 'bandit');
  expect(kRuleFamilyOf['vibescan.rate_limit.otp_unlimited'], 'missing_rate_limit');
  expect(kRuleFamilyOf['vibescan.exposure.bind_all_interfaces'], 'open_binding');
  expect(kRuleFamilies['missing_auth']!.title, 'Routes without a sign-in check');
});
```

- [ ] **Step 2: Implement** per the Interfaces block.
- [ ] **Step 3: Push once (tests + code) and run the CI loop.** Expected: format, analyze and test GREEN; batch any fix into the next push (≤ 3 runs). Record the run id and URL.
- [ ] **Step 4: Commit** (before the push)

```bash
git add frontend/lib/core frontend/test/core frontend/test/support/routes_fakes.dart
git commit -m "feat(frontend): routes models and API, partial coverage footer, analyzer families and labels"
```

### Task M3-F02: Routes view, Findings/Routes switch, route rows, "View route"

Branch `feat/m3-lane-M3-F02`; ≤ 3 CI push runs; tests and code in one push.

**Files:**
- Create: `frontend/lib/features/results/routes_view.dart`, `frontend/lib/features/results/route_row.dart`, `frontend/lib/features/results/routes_route.dart`
- Modify: `frontend/lib/features/results/results_page.dart` (`ResultsView`, header switch, body swap; the foundation's `kCodeResultsCards` slot stays after the verdict row), `frontend/lib/features/results/finding_row.dart` (Scanner line via `detectorLabel`; "View route"), `frontend/lib/app.dart` (one `GoRoute` appended after `/scans/:id/findings/:fid`)
- Test: `frontend/test/features/results/routes_view_test.dart`, `route_row_test.dart`, `results_routes_switch_test.dart`, `finding_row_route_test.dart`

**Interfaces:**
- Consumes: F01 (`RoutesPage`, `RouteItem`, `RoutesQuery`, `scanRoutes`, `routesSummaryOf`, `routesSummaryLine`, `kFrameworkLabels`, `detectorLabel`); foundation `resultsFor`, `scanProvider`, `apiClientProvider`; existing `VsColors`, `VsText`, `escapeControlChars`, `pagePadding`.
- Produces:

```dart
enum ResultsView { findings, routes }
ResultsPage({required String scanId, int? linkedFindingId, ResultsView view = ResultsView.findings, String? routeId})
final routesProvider = FutureProvider.autoDispose.family<RoutesPage, (String, RoutesQuery)>(...);
class RoutesView extends ConsumerStatefulWidget { const RoutesView({required String scanId, required ScanSummary scan, String? expandRouteId}); }
class RouteRow extends StatelessWidget { const RouteRow({required RouteItem route, required bool expanded,
    required VoidCallback onTap, required ValueChanged<int> onOpenFinding}); }
enum BadgeTone { ok, neutral, low, medium, high }
typedef RouteBadge = ({String label, BadgeTone tone});
RouteBadge signInBadge(RouteItem r); RouteBadge? rateLimitBadge(RouteItem r); RouteBadge? csrfBadge(RouteItem r);
List<RouteBadge> classBadges(RouteItem r); RouteBadge? findingsBadge(RouteItem r);
class RoutesResultsRoute extends ConsumerWidget { const RoutesResultsRoute({required String scanId, String? routeId}); }
    // code scan -> ResultsPage(view: routes, routeId); other kinds -> resultsFor(scan) (R87)
```

Badge copy and tones (spec §10.1 verbatim): sign-in `explicit` "Sign-in required" ok, `global` "App-wide sign-in" ok, `heuristic` "Looks checked" low, `edge` "At the proxy" low, `unknown` "Can't tell" neutral, `none` → "Public" neutral when a class is in `public login reset otp signup webhook`, else "No sign-in check" high when mutating or `admin`, medium otherwise; rate limit only for classes `login reset otp signup payment`: `route`/`router` "Limited" ok, `global` "App-wide limit only" low, `edge` "Proxy limit" low, `exempt` "Exempt" neutral, `none` "No limit" high, `unknown` "Can't tell" neutral; CSRF only when mutating and not `not_needed`: `protected` "CSRF protected" ok, `off` "CSRF off" medium, `exempt` "CSRF exempt" medium (`unknown` → none); classes "Admin", "Debug", "Webhook", "Login", "Reset", "One-time code" (neutral); findings "N finding(s)" in the worst severity's tone. Each badge is text plus colour (never colour alone). The switch is a two-segment `SegmentedButton` (key `results-view`, "Findings" / "Routes (N)") shown only when `routesSummaryOf(scan)` is non-null and its status is not `not_run`; selecting goes to `/scans/<id>/findings` or `/scans/<id>/routes`. The Routes view: summary line, "Not analysed: …" (secondary), "Some results may be enforced at the proxy" when `edge.auth || edge.limit`; framework menu (key `routes-framework`) and search field (key `routes-search`, debounced like the findings search); filter chips (keys `routes-flag-<flag>`; "No sign-in" → `unauthenticated`, "No rate limit" → `no_rate_limit`, "Sensitive" → `sensitive`, "Has findings" → `has_findings`; one at a time); groups by app with header "<Framework> · <root>" and "App-wide sign-in: <markers>" when the app has guards; rows sorted by path; "Show more" (key `routes-more`) adds the next 200; expanded row shows the handler, evidence lines ("`<marker>` at <file>:<line>"), body kinds and limit, linked findings (tap → `/scans/<id>/findings/<fid>`); empty state "No routes found — this upload has no web framework VibeScan recognises". Paths in the code font through `escapeControlChars`, wrapping at `/`. `finding_row.dart`: the Scanner line shows `detectorLabel(f.sourceTool)`; a finding whose `evidence['route_ids']` is a non-empty list shows a text button "View route" (key `finding-view-route`) → `/scans/<id>/routes?route=<first id>`. `app.dart`: `GoRoute(path: '/scans/:id/routes', builder: (_, s) => RoutesResultsRoute(scanId: s.pathParameters['id']!, routeId: s.uri.queryParameters['route']))`.

- [ ] **Step 1: Write the tests** (harness as `results_page_test.dart`: `ProviderScope` overrides of `apiClientProvider` with a `recordingClient`, `fakeScan`, `routes_fakes.dart`)

```dart
// route_row_test.dart
test('badge rules', () {
  RouteItem r(Map<String, Object?> j) => RoutesPage.fromJson(routesPageJson(items: [j])).items.single;
  expect(signInBadge(r(routeJson(classes: ['login']))), (label: 'Public', tone: BadgeTone.neutral));
  expect(signInBadge(r(routeJson(path: '/cart', classes: []))), (label: 'No sign-in check', tone: BadgeTone.high));
  expect(signInBadge(r(routeJson(path: '/me', classes: ['data'], mutating: false, methods: ['GET']))),
      (label: 'No sign-in check', tone: BadgeTone.medium));
  expect(signInBadge(r(routeJson(auth: 'global'))).label, 'App-wide sign-in');
  expect(rateLimitBadge(r(routeJson())), (label: 'No limit', tone: BadgeTone.high));
  expect(rateLimitBadge(r(routeJson(path: '/cart', classes: []))), isNull);
  expect(csrfBadge(r(routeJson(csrf: 'off'))), (label: 'CSRF off', tone: BadgeTone.medium));
  expect(classBadges(r(routeJson(classes: ['otp']))).map((b) => b.label), ['One-time code']);
});
testWidgets('badge colours follow the theme in light and dark', (tester) async {
  for (final mode in [ThemeMode.light, ThemeMode.dark]) {
    await pumpRow(tester, routeJson(path: '/cart', classes: []), themeMode: mode);   // file-local: MaterialApp(themeMode) + RouteRow
    final text = tester.widget<Text>(find.text('No sign-in check'));
    final ctx = tester.element(find.text('No sign-in check'));
    expect(text.style?.color, VsColors.of(ctx).severity('high'));       // count_tiles.dart's token
  }
});

// routes_view_test.dart
testWidgets('summary, filters, grouping, paging and the phone width', (tester) async {
  tester.view.physicalSize = const Size(360 * 3, 800 * 3); tester.view.devicePixelRatio = 3;
  addTearDown(tester.view.reset);
  final log = <http.Request>[];
  await pumpRoutes(tester, log, pages: [routesPageJson(items: List.generate(200, (i) => routeJson(id: 'rt_${i.toString().padLeft(12, '0')}', path: '/r$i')))]);
  expect(find.textContaining('routes in'), findsOneWidget);
  await tester.tap(find.byKey(const Key('routes-flag-no_rate_limit'))); await tester.pumpAndSettle();
  expect(log.last.url.queryParameters['flag'], 'no_rate_limit');
  await tester.tap(find.byKey(const Key('routes-more'))); await tester.pumpAndSettle();
  expect(log.last.url.queryParameters['offset'], '200');
  expect(tester.takeException(), isNull);                 // no RenderFlex overflow at 360 px
});
testWidgets('a deep-linked route is expanded and its finding opens', (tester) async { /* expandRouteId: the row shows
  its evidence line "`login_required` at app.py:12"; tapping the linked finding pushes /scans/s1/findings/7 */ });

// results_routes_switch_test.dart
testWidgets('the switch appears with a routes summary and keeps the URL', (tester) async {
  // scanWithRoutes(routes: {'status': 'ran', 'total': 49, ...}) -> segment 'Routes (49)'; tap -> router location '/scans/s1/routes'
  // routes status 'not_run' or absent -> no Key('results-view')
});
// finding_row_route_test.dart
testWidgets('analyzer findings name the detector and link to their route', (tester) async {
  // fakeFinding(sourceTool: 'analyzer', evidence: {'route_ids': ['rt_1']}) -> 'VibeScan route checks' and
  // Key('finding-view-route') -> '/scans/s1/routes?route=rt_1'; a Bandit finding shows neither
});
```

The three commented bodies carry exactly the assertions their comments state, with the same harness; `pumpRoutes(tester, log, pages:)` is a file-local helper that pumps `RoutesView` behind a `recordingClient` answering the given pages in order.

- [ ] **Step 2: Implement** per the Interfaces block.
- [ ] **Step 3: Commit, then push once and run the CI loop.** Expected: GREEN within ≤ 3 runs; record the run id.

```bash
git add frontend/lib/features/results frontend/lib/app.dart frontend/test/features/results
git commit -m "feat(frontend): Routes view with badges, filters and the Findings/Routes switch"
```

### Task M3-F03: Analyzers step on the waiting screen

Branch `feat/m3-lane-M3-F03`; ≤ 3 CI push runs; tests and code in one push.

**Files:**
- Modify: `frontend/lib/features/scan_progress/scan_page.dart:20-28` (`kScanPagePhases`), `frontend/lib/features/scan_progress/step_log.dart` (`kScannerSteps`, the summary lookup), `frontend/lib/features/scan_progress/sonar_loader.dart:56` (caption)
- Test: `frontend/test/features/scan_progress/step_log_test.dart`, `sonar_loader_test.dart`, `frontend/test/features/scan_page_test.dart` (appended)

**Interfaces:**
- Consumes: `RiskSummary.scanners` (keyed by `summary.scanner` keys — the analyzer's is `analyzer`), `kPhaseOrder` (already has `analyzers`; R23 forbids reordering it), the foundation's kind branch in `ScanPage.build` (kept).
- Produces: `kScanPagePhases = ['queued', 'extract', 'inventory', 'bandit', 'semgrep', 'analyzers', 'summary', 'done']`; `kScannerSteps = {'bandit', 'semgrep', 'analyzers'}` with the step `analyzers` reading `summary.scanners['analyzer']`; a finished scan without that entry (pre-M3) shows the step skipped with "skipped: not part of this scan"; `phaseCaption('analyzers') == 'Checking routes and settings…'`; the phase label stays "Analyzers".

- [ ] **Step 1: Write the tests**

```dart
// step_log_test.dart (appended)
test('the analyzers step follows the analyzer outcome', () {
  StepView step(Map<String, Object?>? analyzer) {
    final scan = fakeScan(status: 'done', phase: 'done', progress: 100, summary: fakeSummary(scanners: {
      'bandit': const ScannerRun(status: 'ran'), 'semgrep': const ScannerRun(status: 'ran'),
      if (analyzer != null) 'analyzer': ScannerRun(status: analyzer['status'] as String?, skipCode: analyzer['skip_code'] as String?)}));
    return stepViews(scan).firstWhere((v) => v.phase == 'analyzers');
  }
  expect(step({'status': 'ran'}).state, StepState.done);
  expect((step({'status': 'partial'}).state, step({'status': 'partial'}).reason), (StepState.done, 'partial results'));
  final skipped = step({'status': 'skipped', 'skip_code': 'no_output'});
  expect((skipped.state, skipped.reason), (StepState.skipped, 'skipped: the scanner produced no output'));
  expect(step(null).reason, 'skipped: not part of this scan');
});
test('a running scan in the analyzers phase marks that step active', () {
  final views = stepViews(fakeScan(status: 'running', phase: 'analyzers', progress: 80));
  expect(views.firstWhere((v) => v.state == StepState.active).phase, 'analyzers');
});
// sonar_loader_test.dart (appended)
test('analyzers caption', () => expect(phaseCaption('analyzers'), 'Checking routes and settings…'));
// scan_page_test.dart (appended)
testWidgets('the step list shows Analyzers between Semgrep and Summary', (tester) async {
  // pump ScanPage for a running code scan in phase 'analyzers' (existing harness) and expect the labels in order:
  // ..., 'Semgrep', 'Analyzers', 'Summary', ...
});
```

(`fakeSummary(scanners:)` is the M2 fake's existing parameter; the last test uses the file's existing pump helper and asserts the label order with `tester.getTopLeft(find.text(...)).dy` comparisons.)

- [ ] **Step 2: Implement** per the Interfaces block.
- [ ] **Step 3: Commit, then push once and run the CI loop.** Expected: GREEN within ≤ 3 runs; record the run id.

```bash
git add frontend/lib/features/scan_progress frontend/test/features/scan_progress frontend/test/features/scan_page_test.dart
git commit -m "feat(frontend): Analyzers step and caption on the waiting screen"
```

### Lane end

- [ ] All W1–W9 tasks merged into `feat/m3-lane`; local gates clean on the lane head.
- [ ] One full run on `feat/m3-lane` by dispatch (R92): `gh workflow run ci.yml --repo muhammadumer-waheed/vibescan --ref feat/m3-lane -f scope=full`, then `gh run watch <id> --exit-status` (≈ 28 billable minutes; a bare push of the lane head would skip the backend and Windows jobs under R83): every job GREEN, the `web-build` artifact produced (not committed, R37).
- [ ] Manual check on the dev Mac (spec §14): upload the sample, Full scan; the waiting screen shows the Analyzers step; the results page shows "Routes (49)"; the Flask group lists `POST /login` with "Public", "No limit" and a "2 findings" chip; the footer reads "1 check skipped (not applicable to uploads) · 3 checks partly ran (some web frameworks aren't analysed yet)"; scan time grows by under 3 s. Then the same on the Windows PC.
- [ ] `docs/superpowers/BACKLOG.md`: add a "Deferred from M3" block with the spec §16 M3b list, the known misses of spec §14, the new-scan tooltip label (not M3-owned), and "re-measure `ANALYZER_BASE_S` / `ANALYZER_BYTES_PER_S` on the Windows PC"; commit `docs: M3 backlog`.
- [ ] Release note line for the integration PR: no new dependencies; scans gain route checks and a Routes view.
