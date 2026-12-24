# VibeScan M3: route intelligence and custom detectors (design)

Status: draft for owner review. The owner skipped the brainstorm questions, so this spec comes
from the approved product spec `2026-10-16-vibescan-design.md` (§8.9, §9 categories 5, 6, 8, 10
and 11, §10 route inventory, §14 scoring, §18 M3, §20–§21), the M2 and M4 specs
(`2026-10-30-vibescan-m2-semgrep-progress-design.md`, `2026-10-30-vibescan-m4-ai-layer-design.md`),
the contracts `plans/2026-10-16-00-interface-contract.md`, `plans/2026-10-29-00-design-pass-contract.md`
and `plans/2026-10-30-00-m2-m4-contract.md` (R1–R49), `BACKLOG.md`, the code on
`plan/m3-m5-m6` (= `main`, v0.3.0, `d1ca880`), and the sample project
`/Users/muhammad.waheed/Desktop/vibescan-sample` (read-only; it is the owner's own test material).

Milestones M5 (network module) and M6 (email module) are designed and built **in parallel** as
separate lanes after one shared FOUNDATION task (schema v4, scan `kind`, API/UI shell for the
new kinds). §11 and §12 are binding for all three lanes.

## 1. Intent and why

VibeScan v0.3.0 runs Bandit and Semgrep (vendored `p/default` + `p/nodejsscan`). Neither knows
what a *route* is. They match patterns inside one function, so they cannot say "this login
endpoint accepts unlimited attempts", "this app has no authentication layer at all", or "this
OTP check accepts a fixed code". Those are the holes vibe-coded apps ship most often, and the
product spec's headline examples ("routes without auth, no rate limiting, debug consoles left
open").

The scan of the sample project shows the gap directly:

- `summary.coverage.rate_limit` and `summary.coverage.mfa` are `skipped` with
  `no_detector` (`findings/categories.py:150-152` `NO_SEMGREP_RULES`;
  `findings/coverage.py:80-83`). The results footer says "2 checks skipped (no detector yet)".
- `apps/storefront-flask/app.py:59` (`POST /login`, no limiter), `app.py:129`
  (`POST /password-reset`), `apps/api-express/routes/auth.js:10` and `:32`, the OTP bypass in
  `apps/storefront-flask/auth.py:29` (`if supplied == "000000": return True`) and
  `config/feature-flags.json:3` (`"mfaRequired": false`) produce no finding at all.
- `api_auth` is reported `ran` because Semgrep has a handful of generic rules for it, but no
  finding says that `DELETE /orders/{order_id}` in the FastAPI app, or every Django view, is
  reachable by anyone.

M3 adds the missing layer: a **framework-aware route inventory** (regex, `ast`, markers and
file conventions, no tree-sitter, no code execution) stored per scan as `routes_json`, and
**custom detectors built on top of it** for the five categories the scanners cover poorly or not
at all: `rate_limit`, `mfa`, `api_auth`, `session`, `exposure`. Findings are ordinary rows
(`source_tool = "analyzer"`, rule ids `vibescan.<category>.<name>`), so dedupe, fingerprints,
carry-forward, scoring, the AI passes and the results page all work on them unchanged or with
the small amendments in §8. The results page gains a modest **Routes** section.

## 2. Goals, non-goals, anti-goals

**Goals**

1. A route inventory for **Flask, FastAPI, Django, Express, Next.js, SvelteKit and Nuxt**:
   per route the methods, normalised path, handler file and line, framework, the app it belongs
   to, and its auth, rate-limit, CSRF, body-parsing and exposure markers (§5). Stored on
   `scans.routes_json` (the column exists since schema v1, `db/models.py:94`).
2. Global guards are recognised per framework (§5.2) so a route behind app-wide middleware is
   never reported as unprotected.
3. Detectors for `rate_limit`, `mfa`, `api_auth`, `session` and `exposure` (§6), each with a
   rule id, trigger, evidence, severity and confidence rules, a remediation template in the
   existing "why / fix / See:" style (`frontend/lib/core/remediation.dart:36-53`), a CWE, and
   false-positive controls.
4. Coverage: those categories report `ran` when the analyzer ran and applied; `no_detector`
   disappears for `rate_limit` and `mfa`. Two new reason codes say why a route-based category
   is only `partial`: `no_framework_detected` and `framework_unsupported` (§7.5).
5. Everything runs inside a hardened child process (`python -I -m app.analyzers`, product spec
   §8.9) with file, byte, route, output and time caps (§5.6).
6. Integration with fingerprints v2, dedupe (analyzer rows merge into scanner rows only on the
   same start line and category), carry-forward (R44 refined, §8.3), the AI passes and scoring.
7. `GET /api/scans/{id}/routes` plus a `routes` summary on `ScanOut` (§9), and a Routes section
   on the results page with per-route badges (§10).
8. The sample project's missing findings are caught (§14), with golden tests over a frozen copy.

**Non-goals (owned elsewhere or later)**

- The rest of the product spec's M3 list (§18): JWT secret scorer (`jwt_secrets`), SVG
  sanitizer, client-secrets / Supabase / Firebase rules, compose and Dockerfile config exposure,
  protocols and DoS analyzers, the consolidated CSRF posture finding, the BOLA/IDOR heuristic,
  mass assignment, `state-change-via-get`, `duplicate-route-auth-mismatch`, and custom Semgrep
  rules with golden tests. They move to an "M3b" backlog block (§16). M3 records the CSRF state
  per route so the later CSRF detector is a small addition.
- Route adapters for Sinatra, Rails, Spring, Go `net/http`/gin/echo/chi, Laravel/plain PHP,
  NestJS, Fastify, Koa, Hono, aiohttp, Starlette-only apps. M3 *detects* them (so coverage says
  `framework_unsupported` with the framework names) but does not inventory their routes.
- Network and email scans (M5, M6), exports and SARIF (M7), AI prompt changes (M4 owns
  `app/ai/**`; §8.4 lists what M3 relies on and one backlog idea).
- A Semgrep-based Express route extractor. The product spec allowed "Semgrep INFO marker rules
  with regex fallback"; M3 uses only the in-process tokenizer (§5.3.4), so routes look the same
  on ARM64 where Semgrep is absent.

**Anti-goals (must not happen)**

- **Executing or importing the scanned project.** The child never imports, `exec`s, `eval`s,
  `compile`s to code objects, runs `npm`/`node`/`python` on, or `ast.literal_eval`s upload
  content. Python is read with `ast.parse` only; constants are read by our own bounded
  `const_value(node, depth ≤ 8)`. JS/TS is read with our own tokenizer. JSON with `json.loads`
  (size-capped). No YAML library is added (none is installed; `pyproject.toml:11-26`): YAML,
  `.env`, nginx/Caddy/Traefik files are read with line regexes.
- **An uploaded package shadowing ours.** Uploads often contain a top-level `app/` directory.
  The child runs with `-I` and `cwd` = the per-scan scratch dir (`run_hardened`,
  `jobs/procs.py:243`), so neither the upload root nor `PYTHONPATH` is on `sys.path`. A test
  proves it (§13.4).
- **False "unprotected route" claims when a global guard exists.** Every api_auth detector
  fires only on an effective auth state of `none` (§5.2). `unknown` (we could not tell) never
  produces a finding. Global middleware is recognised per framework (§5.2 table). An auth proxy
  config in the upload lowers every api_auth finding to confidence `low` (§6.3).
- **Line-only noise.** At most one api_auth finding per route; at most one rate_limit finding
  per route; consolidated findings for config sites; per-rule caps with a limit note (§6.0).
- **Hostile input hurting the backend.** A pathological file can only slow or kill the child,
  which is bounded by wall clock, soft deadline, memory watchdog and caps (§5.6). The parent
  validates and size-caps the child's JSON before trusting a byte of it (§7.3).
- **Changing `SCHEMA_VERSION`** inside M3 tasks, or editing anything M5/M6 own (§11).

## 3. Constraints

- **Windows first**, then POSIX. The child is launched exactly like Bandit
  (`scanners/bandit_runner.py:56-73`): `[venv_python(), "-I", "-m", "app.analyzers", ...]` under
  `run_hardened(cwd=ws.scratch, env=scanner_env(ws.scratch, proxy=...),
  memory_cap_bytes=default_memory_cap(), cancel=..., on_tick=...)`. The backend package is
  installed into the venv by `uv sync` (`pyproject.toml:41-42` `packages = ["app"]`), so `-I`
  still finds `app.analyzers` through site-packages; the builder verifies this on Windows CI.
- **Stdlib + existing deps only**: `ast`, `json`, `tomllib`, `re`, and the `regex` module (already
  a dependency, `pyproject.toml:24`) for every pattern applied to upload text, always with
  `timeout=`. No new runtime dependency, no YAML parser, no tree-sitter.
- **One scan at a time**, one worker thread, SQLite WAL (unchanged). The analyzer phase is
  synchronous inside `run_scan`, like Bandit and Semgrep.
- **Local only.** The child makes no network call; it inherits `scanner_env()` (no proxies, no
  tokens). The egress test (M2 §10.4) gains the analyzer argv/env assertion.
- **Contracts stay additive** (contract "Constraints both lanes keep"): no field renamed,
  retyped or removed; ISO-8601 UTC `Z`; ruff clean; line length 100.
- **Python 3.13 `ast`** (`.python-version`). Uploads written for Python 2 or with syntax errors
  are counted as `parse_failed`, never retried with another grammar.
- **Results first, AI fills in** (R32). The analyzer phase is static: it finishes before the
  summary commit and `done()`; it never waits for, or writes, AI rows.
- **Our own fixtures only.** Golden fixtures are MIT test material written for VibeScan (the
  sample project is the owner's own code, §13.3); no upstream rule text or third-party code is
  copied into `tests/fixtures/`.

## 4. What exists already (do not re-specify)

Backend on `plan/m3-m5-m6` (`d1ca880`):

| Area | Where | State / what M3 does |
|---|---|---|
| Pipeline phases | `jobs/pipeline.py:846-1017` `run_scan`: extract → inventory → bandit (`:892-908`) → semgrep (`:910-925`) → summary (`:927-989`) → `events.done` → hooks (`:1015`) | M3 inserts `_phase_analyzers` after Semgrep (§7.1). |
| Phase vocabulary | contract "Phases": `… semgrep \| analyzers \| summary \| done`; `frontend/lib/core/format.dart:61-72` `kPhaseOrder` already has `analyzers` | Used as is. |
| Progress bands | `jobs/progress_plan.py:8-12`: `SCANNER_SPAN = (12, 80)`, `ANALYZERS_RESERVED = (80, 84)` ("M3; M2 jumps over it"), `SUMMARY_STEPS = (84, 90, 96)` | Renumbered (§7.2). |
| Events | `jobs/events.py` `ScanEvents.log/band/findings/diagnostic/done` (contract "Progress and events") | Used as is. |
| Finding shape | `findings/schema.py:6-23` `FindingDraft`; `source_tool="analyzer"` is the default | Used as is. |
| Analyzer rows today | `pipeline.py:109-157` `meta_drafts` (`vibescan.meta.scanner_config`, `vibescan.meta.nested_archive`); `normalize.py:231-265` `_limit_note` (`vibescan.meta.findings_limit[.tool]`); M4's `vibescan.meta.prompt_injection` (M4 spec §7) | All `meta` (or `payload_svg` info) rows with `evidence.kind`/`evidence.path`. M3 rows are the first real-category analyzer rows. |
| Persistence | `findings/store.py:81-165` `persist_drafts` (dedupe_exact → merge_drafts → v2 fingerprints, one transaction) | Called once more for analyzer drafts. |
| Dedupe | `findings/dedupe.py:10` `TOOL_ORDER = (bandit, semgrep, analyzer, ai)`; `:74-85` `same_issue` (different tools: overlapping lines); `:164-199` `combine` | `same_issue` tightened for analyzer, `combine` unions `route_ids` (§8.1). |
| Fingerprint v2 | `findings/fingerprint.py:37-41` `_meta` reads `evidence.kind`/`evidence.path` for **every** analyzer row; `:109-112` `_rule_key` = `rule_id\|kind\|path` | M3 evidence must not use top-level `kind`/`path` (§8.2). |
| Carry-forward | `findings/carry_forward.py:131-145` `_rechecked` returns True for any analyzer row; `:192-202` resolve needs `coverage[cat] == "ran"` (R44 "analyzer rows need only (a)") | Refined (§8.3). |
| Coverage | `findings/coverage.py:14-25` reason codes (R26, 10 codes); `:57-62` `covers` (bandit, semgrep); `:65-97` `compute_coverage`; `:111-170` `compute_languages` (footer) | `covers`/`compute_coverage` gain the analyzer (§7.5); footer untouched. |
| Categories | `findings/categories.py:150-152` `NO_SEMGREP_RULES = {rate_limit, mfa, email_auth}`; `:155-162` `detectors_for`; CWE table `:167-237` (307/799 → rate_limit, 308 → mfa) | `ANALYZER_CATEGORIES` and `detectors_for(..., analyzer=True)` added (§7.5, §9.3). |
| Scoring | `findings/scoring.py:39-94` `compute_summary`; `by_tool` already has an `analyzer` key (`:46`) | Unchanged formula. |
| Re-summary | `findings/rescore.py` keeps every summary key it does not produce (`new = {**old, **core}`) | `summary.routes` survives AI rescoring. |
| Normaliser helpers | `findings/normalize.py:26-29` `LOW_CONFIDENCE_PATH`; `:100-165` `read_contexts`/`read_context` (±10 lines, 400 chars); `:43-44` caps | Reused by the parent for analyzer drafts. |
| Inventory | `intake/inventory.py:76-92` `_package_json_hints` (express, nextjs), `:95-113` `_hints_for` (flask, fastapi, django via imports/manifests) | Two hints added (`sveltekit`, `nuxt`, §5.1); M4 shows hints in prompts. |
| Hardened child | `jobs/procs.py:243-…` `run_hardened`; `:70` `scanner_env`; `:46` `venv_python`; `:51` `default_memory_cap` | Used as is. |
| Scan row | `db/models.py:81-106` `Scan.routes_json` (`default="[]"`, never written so far); `db/session.py:11` `SCHEMA_VERSION = 3` | M3 writes `routes_json`; no DDL (§12). |
| Custom Semgrep rules | `backend/rules/custom/` holds only `smoke.yaml`/`smoke.py` | Untouched by M3 (M3b). |
| AI inputs | `ai/chunking.py:46-60` `eligible` (not `ai`, not `meta`, has `file` and `line_start`, open/confirmed, sev ≥ low); `ai/passes.py:138-168` triage ref `message = title`, review ref `title`, `rule_id`, `cwe`; `ai/chunking.py:30-34` `ROUTE_MARKER` | M3 titles and lines are written for these inputs (§8.4). |
| API | `api/scans.py` (no routes endpoint); `api/schemas.py:294-315` `ScanOut`; `:494-498` `DiagnosticsOut.scanner` (`ScannerStatsOut` has `extra="allow"`); `api/system.py:89-106` `/api/categories`; `main.py:36` `OPTIONAL_ROUTER_MODULES = ("app.api.ai",)` | §9. |

Frontend:

| Area | Where | State / what M3 does |
|---|---|---|
| Coverage copy | `core/status.dart:66-91` `kCoverageReasonCodes`, `kCoverageReasonCopy`; `:231-241` `coverageFooter` ("N checks skipped (copy)") | Two codes + a partial line (§10.3). |
| Step list | `features/scan_progress/scan_page.dart:20-28` `kScanPagePhases` (no `analyzers` step); `sonar_loader.dart:56` caption "Running extra checks…" | Step added, caption changed (§10.4). |
| Results page | `features/results/results_page.dart` (header `:221-264`, segments `segments.dart`), `finding_row.dart` (detail lines `:544-551`), `language_footer.dart` | Routes section (§10.1); footer untouched. |
| Titles / families | `core/titles.dart` (Bandit ids only; else backend title), `core/families.dart` `kRuleFamilyOf` | Analyzer ids mapped to families (§10.2). |
| Deep links | `app.dart:44-60` `/scans/:id`, `/scans/:id/findings`, `/scans/:id/findings/:fid` (`linked_finding.dart` pins a finding) | `/scans/:id/routes` added (§10.1). |

The sample project (§14) has sub-apps in Flask (`apps/storefront-flask`), FastAPI
(`apps/orders-fastapi`), Django (`apps/admin-django`), Express (`apps/api-express`), Next.js
pages router (`apps/web-next`), plus Sinatra, Go `net/http`, Spring, plain PHP and Kotlin
(no web framework), and `config/feature-flags.json` with `debug`, `mfaRequired`, `rateLimit`,
`cors` and `adminConsole` keys. `infra/nginx/nginx.conf` has no `limit_req` and no
`auth_request`.

## 5. Route inventory

### 5.0 Package layout and data model

New package `backend/app/analyzers/` (M3-owned):

```
app/analyzers/__init__.py        # no side effects
app/analyzers/__main__.py        # child entry: python -I -m app.analyzers <manifest.json> <out.json>
app/analyzers/limits.py          # every cap in §5.6, module constants
app/analyzers/textutil.py        # safe reads, line index, regex-with-timeout, const_value()
app/analyzers/jstok.py           # JS/TS tokenizer + call-argument splitter (§5.3.4)
app/analyzers/model.py           # App, Route, Evidence dataclasses; to_json()
app/analyzers/detect.py          # frameworks, app roots, unsupported markers (§5.1)
app/analyzers/routes/{flask,fastapi,django,express,nextjs,sveltekit,nuxt}.py
app/analyzers/guards.py          # effective auth / limiter / CSRF resolution (§5.2)
app/analyzers/classify.py        # path classes, login-handler marker (§5.4)
app/analyzers/detectors/{rate_limit,mfa,api_auth,session,exposure}.py   # §6
app/analyzers/configscan.py      # JSON/.env/YAML-line config flags shared by detectors
app/analyzers/remediation.py     # title and remediation templates (§6)
app/analyzers/run.py             # parent side: manifest, run_hardened, parse, drafts (§7)
```

`analyze(src: Path, manifest: Manifest, *, clock) -> AnalyzerOutput` is a pure function in the
child module tree, so unit tests call it in-process; one integration test per platform goes
through the real child (§13).

Route record (`model.Route`), one per (method set, path, handler) registration:

| Field | Type | Meaning |
|---|---|---|
| `id` | `str` | `"rt_" + sha256(framework\|app_id\|path\|sorted methods\|file\|handler)[:12]`, collision suffix `.1`, `.2`; line-insensitive |
| `app_id` | `str` | `"ap_" + sha256(framework\|root)[:8]` |
| `framework` | enum | `flask fastapi django express nextjs sveltekit nuxt` |
| `kind` | enum | `route`, `websocket`, `server_action` (Next `'use server'`), `form_action` (SvelteKit `actions`) |
| `methods` | `list[str]` | upper-case `GET POST PUT PATCH DELETE HEAD OPTIONS`, or `["*"]` when any method reaches the handler |
| `path` | `str` | normalised (§5.5), ≤ 256 printable chars |
| `path_status` | enum | `resolved`, `prefix_unknown` (a router/blueprint prefix could not be resolved; path starts with `…`), `unmounted` (router never mounted), `pattern` (regex / `re_path`) |
| `handler` | `str \| null` | function / export / class name, ≤ 120 chars |
| `file`, `line` | `str`, `int` | registration site (decorator, `path()`, `router.post(` line, or the export line) |
| `handler_line` | `int \| null` | `def` / `function` line when different |
| `auth` | object | `{state, evidence[]}`, state `explicit \| heuristic \| global \| edge \| none \| unknown` (§5.2) |
| `rate_limit` | object | `{state, evidence[]}`, state `route \| router \| global \| edge \| exempt \| none \| unknown` |
| `csrf` | object | `{state, evidence[]}`, state `protected \| exempt \| off \| not_needed \| unknown` |
| `body` | `list[str]` | subset of `json form multipart raw query`; `body_limit: str \| null` from the parser config |
| `flags` | object | `mutating: bool`, `classes: list[str]` (§5.4), `login_handler: bool`, `test_code: bool` |
| `confidence` | enum | `high` (literal path, resolved prefix), `medium` (one heuristic step), `low` (`prefix_unknown`, `unmounted`, `pattern`, test code) |
| `finding_rules` | `list[str]` | analyzer rule ids that fired on this route (filled by §6) |

Evidence item: `{marker: str ≤ 80, scope: route|router|app|middleware|body|config|edge, file,
line, strength: explicit|heuristic}`; at most 6 per field.

App record (`model.App`): `{id, framework, root, entry_file, entry_line, routes: int,
guards: [evidence], limiters: [evidence], csrf_global: state, mfa_markers: [str],
idp: [str], has_dockerfile: bool}`.

### 5.1 Frameworks, app roots and unsupported markers (`detect.py`)

The parent hands the child the inventory rows (`rel_path`, `language`, `size_bytes`,
`skipped_reason`, `framework_hints`), so the child does not walk the tree itself.

| Framework | Recognised by (any) | App root |
|---|---|---|
| Flask | a `.py` file assigning `X = Flask(...)` or `X = Quart(...)` (Flask-compatible API); `Blueprint(` alone gives routes but no app | directory of that file |
| FastAPI | `X = FastAPI(...)`; `APIRouter(` alone gives routes | directory of that file |
| Django | `manage.py`, or a module with `INSTALLED_APPS` and `ROOT_URLCONF`; any `urls.py` with `urlpatterns` | directory of `manage.py`, else parent of the settings package |
| Express | nearest-ancestor `package.json` lists `express` in `dependencies`/`devDependencies`, or the file has `require('express')` / `from 'express'` (inventory hint) and calls `express()` / `Router()` | directory of that `package.json`, else the file's directory |
| Next.js | `package.json` lists `next` | that directory; routes under `pages/api`, `src/pages/api`, `app`, `src/app` below it |
| SvelteKit | `package.json` lists `@sveltejs/kit` | that directory; routes under `src/routes` |
| Nuxt | `package.json` lists `nuxt` (or `nuxt3`) | that directory; routes under `server/api`, `server/routes` |

The inventory gains two hints in `_package_json_hints` (`intake/inventory.py:88-91`):
`@sveltejs/kit → sveltekit`, `nuxt → nuxt` (two lines; intake has no lane owner, smallest
diff rule). The child does not depend on them; they only improve the AI prompt hints.

**Unsupported web frameworks** are detected so coverage can say so (§7.5). Patterns run with
`regex` (`timeout=0.25`) on readable files of the language, first 64 KiB:

| Key | Label | Pattern (file filter) |
|---|---|---|
| `sinatra` | Sinatra | `^\s*require\s+['"]sinatra['"]` and `^\s*(get\|post\|put\|patch\|delete)\s+['"]/` (`.rb`) |
| `rails` | Rails | file `config/routes.rb` containing `Rails.application.routes.draw` |
| `spring` | Spring | `@(Get\|Post\|Put\|Patch\|Delete\|Request)Mapping\b` (`.java`, `.kt`) |
| `go_http` | Go net/http | `\bhttp\.HandleFunc\(\|\bmux\.HandleFunc\(\|\.(GET\|POST\|PUT\|DELETE)\(\s*"/` (`.go`) |
| `php` | PHP | `\$_(GET\|POST\|REQUEST\|COOKIE)\b\|Route::(get\|post\|put\|delete)\(` (`.php`) |
| `nestjs` | NestJS | `@Controller\(` and `@(Get\|Post\|Put\|Patch\|Delete)\(` (`.ts`) |
| `js_other` | Fastify / Koa / Hono / hapi | `package.json` deps `fastify`, `koa`, `hono`, `@hapi/hapi` without `express` |
| `py_other` | aiohttp / Tornado / Sanic / Bottle / Falcon / Starlette | imports `aiohttp.web`, `tornado.web`, `sanic`, `bottle`, `falcon`, or `Starlette(` without `FastAPI(` |

Output `unsupported: [{key, label, files: int, sample_file}]`, sorted by `files` desc.

### 5.2 Effective auth, limiter and CSRF state (`guards.py`)

Effective state of a route = strongest of route-level, router/blueprint-level, app-level and
edge evidence, in this order of preference: `explicit` > `global` > `heuristic` > `edge` >
`none`. A route is `unknown` when its app has a guard whose scope we could not evaluate
(an unparseable Next.js matcher, a `before_request` that branches on `request.endpoint` in a
way we cannot read, a router mounted through a variable we could not resolve). **Only `none`
produces api_auth findings.**

Explicit markers (strength `explicit`) and heuristic markers (strength `heuristic`):

| Framework | Explicit, route/router level | Heuristic | Global guard (state `global`) |
|---|---|---|---|
| Flask | decorators `login_required`, `jwt_required`, `fresh_jwt_required`, `auth_required`, `token_required`, `roles_required`, `roles_accepted`, `permission_required`, `admin_required`, `requires_auth`, `<x>.login_required` (Flask-HTTPAuth); body calls `verify_jwt_in_request(`, `current_user.is_authenticated` followed by `abort(401\|403)` / redirect | decorator or body call whose name matches `AUTH_WORD` (below); body `jwt.decode(`, `request.headers.get("Authorization")` | `@X.before_request` / `@bp.before_request` function whose body has an explicit or heuristic marker, or `abort(401\|403)`, or `redirect(url_for("login"…))`; applies to X's (or bp's) routes. `login_manager` alone is not a guard |
| FastAPI | parameter default or `Annotated` metadata `Depends(f)` / `Security(f)` with `f` in `get_current_user`, `get_current_active_user`, `current_user`, `oauth2_scheme`, `verify_token`, `require_user`, `require_admin`, `HTTPBearer(`, `HTTPBasic(`, `APIKeyHeader(`, `APIKeyCookie(`, `OAuth2PasswordBearer(` instances; `dependencies=[Depends(f)]` on the decorator or `APIRouter(...)` or `include_router(...)` | dependency name matches `AUTH_WORD` | `FastAPI(dependencies=[Depends(f)])` with an auth `f`; `add_middleware(AuthenticationMiddleware, …)`; `@app.middleware("http")` whose body raises/returns 401/403 or reads `Authorization` |
| Django | `login_required`, `permission_required`, `user_passes_test`, `staff_member_required`, `superuser_required` (decorator or wrapping `path(..., login_required(view))`); mixins `LoginRequiredMixin`, `PermissionRequiredMixin`, `UserPassesTestMixin`; DRF `permission_classes` with anything but `AllowAny` | body `request.user.is_authenticated` / `is_staff` / `is_superuser` checks | `MIDDLEWARE` contains `django.contrib.auth.middleware.LoginRequiredMiddleware` (Django 5.1) or `login_required.middleware.LoginRequiredMiddleware` (function views; `@login_not_required` opts out); DRF `DEFAULT_PERMISSION_CLASSES` without `AllowAny` (DRF views only) |
| Express | chain member `passport.authenticate(...)` (strategy other than `'local'`), `expressjwt(`, `jwt({secret…})` from `express-jwt`, `requiresAuth(`, `auth(` from `express-oauth2-jwt-bearer`, `ClerkExpressRequireAuth(`, `requireAuth`, `ensureAuthenticated`, `ensureLoggedIn`, `isAuthenticated`, `checkJwt`, `verifyToken`, `authenticate` | chain identifier matches `AUTH_WORD`; handler body `jwt.verify(`, `req.user` / `req.session.user` checked before `res.status(401\|403)` | `app.use(mw)` / `router.use(mw)` **registered before** the route (source order in the file; for mounted routers, before the `app.use(prefix, router)` call) where `mw` is explicit/heuristic or an inline function whose body sends 401/403 and reads `authorization`/`cookies`/`session`/`jwt`; `app.use('/p', mw)` scopes to `/p` |
| Next.js | handler calls `getServerSession(`, `auth()` (next-auth v5), `getToken(`, `currentUser(` / `auth()` from `@clerk/nextjs`, `supabase.auth.getUser(`, `withApiAuthRequired(` / `withAuth(` wrapping the export | handler identifier/call matches `AUTH_WORD`; `jwt.verify(` on a cookie/header | `middleware.(js\|ts)` at the app root or `src/` that calls an auth marker or redirects to a login path, or `export { default } from "next-auth/middleware"`, `clerkMiddleware(`, `authMiddleware(`; scope from `config.matcher` (§5.3.5) |
| SvelteKit | handler checks `locals.user` / `locals.session` / `await locals.auth()` / `locals.getSession()` and calls `error(401\|403` or `redirect(` | identifier matches `AUTH_WORD` | `src/hooks.server.(js\|ts)` `export const handle` (or `sequence(...)` members) with an auth marker; a guard inside `if (event.url.pathname.startsWith('<lit>'))` scopes to that prefix |
| Nuxt | `requireUserSession(event)` (nuxt-auth-utils), `getServerSession(event)` (`#auth`) followed by a 401 `createError` | `getUserSession(`, `getCookie(event, '<token-ish>')` with 401 | any `server/middleware/*.(js\|ts)` with an auth marker (Nitro runs it for every request); `if (event.path.startsWith('<lit>'))` scopes it |

`AUTH_WORD = (?i)auth|login|logged|session|token|jwt|guard|protect|verify|permission|role|admin_?required|require_?(user|admin)|current_?user|api_?key`
applied to identifiers only (never to string contents or comments), and never to `get_db`,
`db`, `limiter`, `cors`, `csrf`.

**Edge auth**: any `*.conf` with `auth_request` / `auth_basic`, a Caddyfile `basicauth` /
`forward_auth`, or Traefik `forwardAuth` / `basicAuth` middleware in the upload sets
`edge_auth = true`; routes whose state would be `none` become `edge`, and api_auth findings for
them are emitted at confidence `low` with "may be enforced at the proxy" in the title.

**Limiters** (`rate_limit.state`):

| Framework | Route / router | Global (`global`) |
|---|---|---|
| Flask | `@limiter.limit(…)`, `@limiter.shared_limit(…)`; `@limiter.exempt` → `exempt` | `Limiter(...)` (or `init_app`) **with** `default_limits=` / `application_limits=` |
| FastAPI | slowapi `@limiter.limit(…)`; `Depends(RateLimiter(times=…))` (fastapi-limiter) | `SlowAPIMiddleware` added and `Limiter(default_limits=…)` |
| Django | `@ratelimit(…)` (django-ratelimit); DRF `throttle_classes`; `axes` in `INSTALLED_APPS` with `AxesMiddleware` (login routes only) | DRF `DEFAULT_THROTTLE_CLASSES` + `DEFAULT_THROTTLE_RATES` (DRF views) |
| Express | chain member whose binding is `rateLimit(…)` / `slowDown(…)` / `new RateLimiterMemory(…)` wrapper / `brute.prevent`, or identifier matching `(?i)limit\|throttle\|brute` | `app.use(<limiter>)` before the route or mount (scoped by prefix) |
| Next.js / Nuxt / SvelteKit | handler calls `ratelimit.limit(` (`@upstash/ratelimit`), `limiter.check(` / `isLimited(` (sveltekit-rate-limiter), `rateLimit(` / identifiers matching the same word list | Next `middleware` calling a limiter; Nuxt `nuxt-security` in `modules` (its `rateLimiter` is on by default) or `nuxt-rate-limit`; SvelteKit `handle` calling a limiter |

Edge limiters: nginx `limit_req_zone` / `limit_req`, Caddy `rate_limit`, Traefik `rateLimit`
middleware, Kong `rate-limiting`, AWS API Gateway `throttling_rate_limit` /
`ThrottlingRateLimit` (Terraform/CloudFormation/serverless) set `edge_limit = true` → routes
that would be `none` become `edge`.

**CSRF** (`csrf.state`, recorded now, used by the M3b CSRF detector): Flask `CSRFProtect(app)`
→ `protected`, `@csrf.exempt` → `exempt`, `WTF_CSRF_ENABLED = False` → `off`; Django
`CsrfViewMiddleware` in `MIDDLEWARE` → `protected`, absent → `off`, `@csrf_exempt` → `exempt`;
Express `csurf` / `lusca.csrf` / `doubleCsrfProtection` → `protected`; SvelteKit form actions
→ `protected` unless `kit.csrf.checkOrigin: false` in `svelte.config.*` → `off`; routes whose
only auth is a bearer header (no cookie/session read) → `not_needed`; else `unknown`.

### 5.3 Adapters per framework

Python adapters share one pass: each readable `.py` file (caps §5.6) is parsed once with
`ast.parse(text, filename=rel, type_comments=False)`; `SyntaxError`, `ValueError` (NUL),
`RecursionError` and `MemoryError` mark the file `parse_failed`. A module fact table is built
(imports, top-level assignments of constructor calls, decorated functions, classes, calls at
module level), then adapters read the table. Imports are resolved by `resolve_module(name,
importing_file)`: try `<dir>/<a>/<b>.py` and `<dir>/<a>/<b>/__init__.py` for `dir` walking
from the importing file's directory up to the app root, then the upload root; relative imports
by dots; at most 4 hops of re-export following. Unresolved → the dependent route gets
`path_status = prefix_unknown` or `unmounted`.

#### 5.3.1 Flask (`routes/flask.py`)

| Construct | Reading |
|---|---|
| `X = Flask(...)` / `Quart(...)` | app variable; `X.config["K"] = v`, `X.config.update(K=v)`, `X.config.from_mapping(...)`, `X.debug = v`, `X.secret_key = v` recorded for §6 |
| `B = Blueprint(name, import_name, url_prefix="/p")` | blueprint with prefix |
| `@X.route(path, methods=[...])`, `@X.get/post/put/patch/delete(path)` | route; `methods` default `["GET"]` (`HEAD`/`OPTIONS` implicit, not listed) |
| `X.add_url_rule(path, endpoint, view_func, methods=)` | route; `view_func=Cls.as_view("n")` → methods = the class's `get/post/put/patch/delete` defs (MethodView), else `["*"]` |
| `X.register_blueprint(B, url_prefix="/p")` | prefix = `url_prefix` kwarg, else the blueprint's; nested `B.register_blueprint` joined |
| `@X.before_request` / `@B.before_request` | global guard candidate (§5.2) |
| `@X.errorhandler`, `@X.teardown_*` | ignored |
| Body parsing | handler reads `request.form` → `form`, `request.json` / `get_json(` → `json`, `request.files` → `multipart`, `request.data` / `get_data(` → `raw`, `request.args` → `query`; `MAX_CONTENT_LENGTH` config → `body_limit` |

Path conversion: `<int:id>` → `:id`, `<path:p>` → `*p`, `<x>` → `:x`.

#### 5.3.2 FastAPI (`routes/fastapi.py`)

| Construct | Reading |
|---|---|
| `X = FastAPI(..., dependencies=[...], debug=..., docs_url=..., openapi_url=...)` | app; kwargs recorded |
| `R = APIRouter(prefix="/p", dependencies=[...])` | router |
| `@X.get/post/put/patch/delete/options/head(path, dependencies=[...])`, `@X.api_route(path, methods=[...])`, `X.add_api_route(path, fn, methods=)` | route |
| `@X.websocket(path)` | `kind = websocket`, method `GET` |
| `X.include_router(R, prefix="/q", dependencies=[...])` | prefix joined `/q` + `/p`; dependencies added at router scope; `R` resolved through imports (`from .routers import users` → `users.router`) |
| `X.mount("/static", StaticFiles(directory=...))` | recorded for exposure (§6.5 `directory_listing`) |
| `X.add_middleware(Cls, **kw)`, `@X.middleware("http")` | CORS, sessions, auth middleware (§5.2, §6) |
| Body parsing | a parameter annotated with a class defined as `BaseModel` subclass, or `Body(` → `json`; `Form(` → `form`; `File(` / `UploadFile` → `multipart`; `await request.json()` / `.body()` / `.form()` |

Path params `{id}` → `:id`, `{p:path}` → `*p`.

#### 5.3.3 Django (`routes/django.py`)

| Construct | Reading |
|---|---|
| `urlpatterns = [...]` (also `+=`, `.append`, `.extend`) in any module | entries `path(route, view, ...)`, `re_path(regex, view)`, `url(regex, view)` |
| `include("app.urls")` / `include(module)` / `include((patterns, "ns"))` | prefix joined; module resolved by `resolve_module`; cycle guard; ≤ 8 levels |
| View `views.fn`, `fn`, `login_required(views.fn)`, `Cls.as_view()` | function → `methods ["*"]` unless `@require_http_methods([...])`, `@require_POST`, `@require_GET`, `@require_safe`, DRF `@api_view([...])`; class → its defined `get/post/put/patch/delete`, or the generic base's (`TemplateView`/`ListView`/`DetailView` GET; `CreateView`/`FormView`/`UpdateView` GET+POST; `DeleteView` GET+POST; DRF `APIView` its defs) |
| DRF `router = DefaultRouter(); router.register(r"users", ViewSet)` + `path("api/", include(router.urls))` | `ModelViewSet` → list/create (`/users/`), retrieve/update/partial/destroy (`/users/:pk/`); `ReadOnlyModelViewSet` → GET only; `@action(detail=…, methods=[…])` extras |
| `admin.site.urls` | one route `admin/*` with `auth = explicit` (`staff_member_required` semantics) and class `admin`; not a finding |
| Settings module (`INSTALLED_APPS` present) | `DEBUG`, `ALLOWED_HOSTS`, `MIDDLEWARE`, `SESSION_COOKIE_*`, `CSRF_COOKIE_*`, `CORS_*`, `REST_FRAMEWORK`, `INSTALLED_APPS` read with `const_value` |

`methods ["*"]` views are `mutating` when the body reads `request.POST`, `request.body`,
`request.FILES`, `json.loads(request.body…)`, or calls `.save(`, `.delete(`, `.create(`,
`.create_user(`, `.update(`, `.bulk_create(` (§5.4). Path: `<int:pk>` → `:pk`, `re_path`
regexes are kept verbatim with `path_status = pattern`.

#### 5.3.4 Express (`routes/express.py`, `jstok.py`)

`jstok.tokenize(text)` is a linear, allocation-bounded lexer for JS/TS/JSX/TSX: identifiers,
numbers, punctuation, `'…'`/`"…"` strings, template literals (nested `${…}` tracked by depth,
contents kept only when there is no substitution), comments dropped, and the usual regex-literal
rule (`/` starts a regex after `( , = : [ ! & | ? { } ; return typeof case do else`). Tokens
carry line numbers. JSX/TS types are tolerated (they only add tokens). A file over
`JS_MAX_TOKENS` stops tokenizing and is `truncated`. `split_call(tokens, i)` returns the
top-level comma-separated argument token ranges of the call whose `(` is at `i`.

| Construct | Reading |
|---|---|
| `const X = express()` / `express.Router()` / `Router()` (when `Router` is bound from `express`) | app or router variable |
| `X.get/post/put/patch/delete/all/options/head(path, ...mw, handler)` | route; `all` → `["*"]`; path must be a string literal, template literal without substitutions, array of literals, or a regex literal (`pattern`) |
| `X.route(path).get(h).post(h2)` | one route per verb |
| `X.use(mw)`, `X.use(path, ...mw)`, `X.use(path, router)` | middleware in source order; mounting resolves `router` through `require('./r')` / `import r from './r'` (extensions `.js .ts .mjs .cjs`, then `/index.*`) and the module's `module.exports = R` / `export default R` / `module.exports = { R }` |
| Inline middleware `function (req, res, next) {…}` / arrow | body inspected for guard markers (§5.2) and CORS headers (§6.5) |
| `X.listen(port, host)` | exposure `bind_all_interfaces` (§6.5) |
| Body parsing | `express.json(opts)` / `bodyParser.json(opts)` → `json` + `limit`; `urlencoded` → `form`; `multer(` / `upload.single(` in the chain → `multipart`; `express.raw` / `text` → `raw`; handler reads `req.body` / `req.files` / `req.query` |

Routers never mounted are kept with `path_status = unmounted`, `confidence = low`.

#### 5.3.5 Next.js (`routes/nextjs.py`)

| Construct | Reading |
|---|---|
| `pages/api/**/*.{js,jsx,ts,tsx}` (and `src/pages/api`) | route `/api/<segments>`; `index` collapses; `[id]` → `:id`, `[...slug]` → `*slug`, `[[...slug]]` → `*slug?`; handler = the default export |
| `app/**/route.{js,ts}` (and `src/app`) | route per exported `GET POST PUT PATCH DELETE HEAD OPTIONS` (function or `const`); `(group)` segments dropped; `@slot` and `_private` folders skipped |
| Methods in a pages-router handler | comparisons `req.method === 'POST'`, `req.method !== 'GET'`, `switch (req.method) case 'POST'` → listed methods; with no comparison → `["*"]`; methods compared but code after them not guarded → listed methods plus `"*"` |
| `'use server'` as the first statement of a file (or of an exported async function) | each exported async function → `kind = server_action`, method `POST`, path `action:<file>#<name>`, `path_status = resolved` |
| `middleware.{js,ts}` | guard / limiter candidate; `export const config = { matcher: [...] }` string literals translated: `:p*` → `(?:/.*)?`, `:p+` → `/.+`, `:p` → `/[^/]+`, `(.*)` kept, the common `/((?!api\|_next/static\|_next/image\|favicon.ico).*)` kept; compiled with `regex` (`timeout=0.05` per match); anything else → guard scope `unknown` |
| Pages (`pages/**` outside `api`, `app/**/page.*`) | not inventoried (render-only GETs) |

#### 5.3.6 SvelteKit (`routes/sveltekit.py`)

`src/routes/**/+server.{js,ts}` → route per exported `GET POST PUT PATCH DELETE OPTIONS HEAD`
(and `fallback` → `["*"]`); `+page.server.{js,ts}` with `export const actions = { default, x }`
→ `kind = form_action`, `POST`, path `<route>` (`default`) or `<route>?/x`. Segments: `(group)`
dropped, `[id]` / `[id=matcher]` → `:id`, `[[opt]]` → `:opt?`, `[...rest]` → `*rest`. Guards in
`src/hooks.server.*` (§5.2); `svelte.config.*` read for `csrf.checkOrigin`.

#### 5.3.7 Nuxt (`routes/nuxt.py`)

`server/api/**` → `/api/...`, `server/routes/**` → `/...`; file name method suffix
`users.post.ts` → `POST`, `[id].get.ts` → `GET`; no suffix → `["*"]` unless the handler calls
`assertMethod(event, 'POST')` or compares `event.method` / `getMethod(event)`; `index`
collapses; `[id]` → `:id`, `[...slug]` → `*slug`. Handler = `export default
defineEventHandler(...)` / `eventHandler(...)`. Body: `readBody(` → `json`,
`readMultipartFormData(` → `multipart`, `readFormData(` → `form`, `getQuery(` → `query`.
`server/middleware/*` are guard/limiter candidates; `nuxt.config.*` `modules` list read with
the tokenizer for `nuxt-security`, `nuxt-rate-limit`, `nuxt-csurf`, `@sidebase/nuxt-auth`,
`nuxt-auth-utils`.

### 5.4 Route classes and the login-handler marker (`classify.py`)

Classes are computed on the normalised, lower-cased path. A *segment token* is a path segment
split on `-`, `_` and `.`; `T(x)` below means "some segment, or some token of a segment,
equals one of x". Patterns are anchored to segments, so `/catalog` never matches `log`.

| Class | Matches | Notes |
|---|---|---|
| `login` | `T(login, signin, sign-in, logon, authenticate, token, jwt, refresh)`, `oauth/token`, and `T(session, sessions)` for POST only | `/auth` alone is not `login` (it is usually a prefix) |
| `reset` | `T(forgot, reset, recover, recovery)`, `password-reset`, `reset-password`, `change-password` | |
| `otp` | `T(otp, 2fa, mfa, totp, two-factor, twofactor, passcode, magic-link, magiclink)`, `verify-code`, `verify-otp`, `confirm-code`, `sms-code` | |
| `signup` | `T(signup, sign-up, register, registration, join)`, `create-account` | |
| `payment` | `T(pay, payment, payments, checkout, charge, card, cards, refund, transfer, withdraw, payout, redeem, coupon, promo, giftcard, gift-card, topup)` | **excluded** when `T(webhook, webhooks, hook, callback, notify, ipn)` |
| `admin` | `T(admin, administrator, superuser, staff, backoffice, back-office, internal, ops, manage, management)`, `__admin`, `_admin` | Django `admin.site.urls` is `admin` with explicit auth |
| `debug` | `T(debug, _debug, __debug__, test, testing, seed, seeds, dev, devtools, diagnostics, phpinfo, actuator, console, shell, eval, exec, graphiql, playground)` | `docs`/`swagger` are not `debug` |
| `data` | `T(user, users, me, account, accounts, customer, customers, order, orders, export, exports, invoice, invoices, billing, metrics, config, logs, secrets, keys, tokens)` (not `profile`: it is usually a rendered page) | used for sensitive GETs |
| `public` | `T(health, healthz, ready, readyz, live, status, ping, public, contact, subscribe, newsletter, waitlist, feedback, logout, signout, csp-report, track, analytics, beacon)` | allowlisted for api_auth |
| `webhook` | `T(webhook, webhooks, hook, hooks)` | checked for signature verification instead |

**`mutating`** = methods contain `POST PUT PATCH DELETE`, or `["*"]` with a body write marker
(§5.3.3) or a request body read (`body` contains `json form multipart raw`).

**`login_handler`** = the handler (or a function it calls in the same file) reads a password
field (`request.form["password"]`, `request.json["password"]`, `.get("password")`,
`req.body.password`, `body.password`, a pydantic/zod model field named `password` / `passwd` /
`pass`) **or** calls `check_password(`, `checkpw(`, `bcrypt.compare(`, `verify_password(`,
`authenticate(`, `pwd_context.verify(`, `argon2.verify(`, `login_user(`,
`signInWithPassword(`, `passport.authenticate('local'`.

`test_code` = `normalize.LOW_CONFIDENCE_PATH` matches the route's file (`normalize.py:26-29`).

### 5.5 Path normalisation

Join prefixes with exactly one `/`; collapse `//`; keep a trailing `/` only for Django (it is
significant there); params as `:name`, catch-alls as `*name`, optional as `:name?`; unknown
prefixes as a leading `…`. Strip control characters (`\x00-\x1f\x7f` → `?`) and cap at 256
chars. The same function normalises Next.js matcher input so guard scopes compare like with like.

### 5.6 Limits (`limits.py`)

| Constant | Value | Effect when hit |
|---|---|---|
| `ANALYZER_TIMEOUT_S` | 180 | `run_hardened` wall clock; the child is killed; status `partial` if output exists, else `skipped` / `no_output` |
| `ANALYZER_SOFT_DEADLINE_S` | 120 | the child stops starting new files and new detectors, writes what it has, `truncated = true`, status `partial` |
| `ANALYZER_MAX_FILES` | 6,000 | candidate files (py, js, jsx, mjs, cjs, ts, tsx, svelte config, json, yaml, env, conf, toml, Caddyfile); extras counted in `files_skipped.max_files` |
| `ANALYZER_FILE_MAX_BYTES` | 512 KiB | larger files skipped with `too_large_for_analysis` (inventory already skips > 1 MiB) |
| `ANALYZER_TOTAL_MAX_BYTES` | 64 MiB | later files skipped with `total_bytes` |
| `MINIFIED_AVG_LINE` | 400 chars | JS/TS files over 20 KiB whose mean line exceeds it are skipped as `minified` |
| `JS_MAX_TOKENS` | 400,000 per file | tokenizer stops, file `truncated` |
| `PY_MAX_NODES` | 2,000,000 per file (counted while walking) | walk stops, file `truncated` |
| `REGEX_TIMEOUT_S` | 0.25 per call | `regex.TimeoutError` → pattern counted in `regex_timeouts`, file continues |
| `IMPORT_HOPS` / `INCLUDE_DEPTH` | 4 / 8 | unresolved → `prefix_unknown` |
| `MAX_ROUTES` | 5,000 per scan | later routes dropped, `truncated = true` |
| `MAX_APPS` | 200 | later apps dropped |
| `MAX_ANALYZER_FINDINGS` | 1,000 per scan, 100 per rule | excess → one `vibescan.meta.findings_limit.analyzer` note (`normalize._limit_note(..., tool="analyzer")`) |
| `MAX_ANALYZER_JSON_BYTES` | 16 MiB | parent refuses larger output: `skipped` / `no_output` with an error line |
| Memory | `default_memory_cap()` | watchdog kill → `partial` / `skipped` like Bandit |

Recursion: the child sets `sys.setrecursionlimit(6000)` and runs `analyze` in a
`threading.Thread` with `threading.stack_size(64 MiB)`, so deep but legal ASTs walk; deeper
ones raise `RecursionError` → `parse_failed` for that file.

Expected cost (to measure in M3, then fixed as `ANALYZER_BASE_S` / `ANALYZER_BYTES_PER_S` in
`progress_plan.py`): about 1 s + 4 MB/s on the dev Mac, so the sample (≈ 70 files) takes under
2 s and a 20 MB upload about 6 s.

## 6. Detectors

### 6.0 Rules shared by every detector

- **Rule ids** `vibescan.<category>.<name>`; the category in the id is the finding's category
  (set explicitly, never derived from the CWE table). `source_tool = "analyzer"`.
- **Location**: `file` and `line_start` always set (the AI needs both, `ai/chunking.py:46-60`).
  Route findings: `line_start` = registration line, `line_end` = `handler_line` when it is
  within 15 lines below, else `line_start`. Config findings: the line of the first offending
  key. App-level findings: the app constructor line (`Flask(`, `FastAPI(`, `express()`,
  `urlpatterns =`), or line 1 of the first route file for file-convention frameworks.
- **Title** (≤ 200 chars, plain language, the route spelled out because it is the triage
  `message`): templates below; `{route}` = `METHOD /path` (methods joined with `/`, `ANY` for
  `*`), `{fw}` = framework label.
- **Evidence** (`evidence_json`): `{"tool": "vibescan-analyzer", "detector": "<name>",
  "framework": "<fw>", "route_ids": [...], "routes": [{method, path, file, line}] (≤ 20),
  "details": {...}}`. Never a top-level `kind` or `path` key (§8.2).
- **Snippet and context**: read by the parent with `normalize.read_contexts` from the
  workspace, exactly like Bandit/Semgrep rows (±10 lines, 400 chars per line).
- **Confidence steps**: start from the rule's table value; −1 for `test_code` (route) or a
  `LOW_CONFIDENCE_PATH` file; −1 for route `confidence = low`; floor `low`. `edge` states set
  confidence `low` as stated per rule.
- **Remediation** = `"<why>\n\n<fix>\n\nSee: <url>"` from `remediation.py` (renders as Why /
  Fix / link, `frontend/lib/core/remediation.dart:36-53`). Fix text names the framework's own
  tool (Flask-Limiter, slowapi, express-rate-limit, …) using `{fw}`-specific variants.
- **One finding per route per category.** Precedence inside api_auth:
  `no_auth_layer` > `admin_route_unauthenticated` > `mutating_route_unauthenticated` >
  `sensitive_get_unauthenticated`; inside rate_limit: `otp` > `login` > `reset` > `signup` >
  `payment`.
- **Targeted scans**: the inventory always runs; detectors run only for selected categories.

### 6.1 rate_limit (`detectors/rate_limit.py`)

Applies to routes whose methods include `POST PUT PATCH` or `*` (and `GET` for class `otp`),
whose effective `rate_limit.state` is `none`, `global` or `edge`.

| Rule id | Trigger | Severity | Confidence | CWE |
|---|---|---|---|---|
| `vibescan.rate_limit.login_unlimited` | class `login` or `login_handler`, state `none` | high | high when `login_handler` or an exact `login`/`signin`/`token` segment; else medium | CWE-307 |
| `vibescan.rate_limit.reset_unlimited` | class `reset`, state `none` | high | high | CWE-307 |
| `vibescan.rate_limit.otp_unlimited` | class `otp`, state `none` | high | high | CWE-307 |
| `vibescan.rate_limit.signup_unlimited` | class `signup`, state `none` | medium | medium | CWE-799 |
| `vibescan.rate_limit.payment_unlimited` | class `payment`, state `none` | medium | medium | CWE-799 |
| `vibescan.rate_limit.auth_global_only` | class `login`/`reset`/`otp`, state `global` (only an app-wide limit applies) | low | medium | CWE-307 |
| `vibescan.rate_limit.disabled_by_config` | config key (§6.6) `rateLimit.enabled`, `rate_limit.enabled`, `RATE_LIMIT_ENABLED`, `RATELIMIT_ENABLED` = false/0/"false", or `loginAttemptsPerMinute`/`max_login_attempts` = 0 | medium | medium | CWE-799 |

State `edge` (an edge limiter config exists): the `none` rules fire at severity `medium`,
confidence `low`, title suffix " (a proxy may limit it)".

Titles: "`{route}` has no rate limit ({fw} login)", "… (password reset)", "… (one-time code
check)", "… (sign-up)", "… (payment)"; "`{route}` only has the app-wide rate limit";
"Rate limiting is switched off in `{file}`".

Evidence `details`: `{class, limiter_libraries_seen: [...], app_limiter: evidence|null,
edge: bool}`.

Remediation (login variant): Why — "Anyone can try passwords against this endpoint as fast as
the server answers. Automated tools test thousands of leaked passwords per minute, so one
reused password is enough." Fix — framework variant, e.g. Flask: "Add Flask-Limiter and
decorate the route: `@limiter.limit("5 per minute; 20 per hour")`. Also lock or slow the
account after repeated failures, and return the same error for unknown users and wrong
passwords." See: `https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html`.
Reset/OTP/signup/payment variants change the why ("guessing a 6-digit code takes at most a
million tries", "card-testing bots use payment forms to check stolen cards") and keep the fix.

False-positive controls: `exempt` routes never fire; routes in `test_code` drop a confidence
step; a limiter library imported in the app root but not attached to the route drops the
confidence one step and says so in the title ("… limiter imported but not applied"); webhooks
are never `payment`; GET-only `login` routes (OAuth redirects) never fire.

Tests: one fixture per framework with a limited and an unlimited login (route, router and
global limiter variants), a reset and an OTP route, an `exempt` route, an nginx `limit_req`
file (edge), a config-flag JSON; assertions on rule id, line, severity, confidence.

### 6.2 mfa (`detectors/mfa.py`)

| Rule id | Trigger | Severity | Confidence | CWE |
|---|---|---|---|---|
| `vibescan.mfa.otp_bypass_constant` | in a function whose name or a parameter name matches `(?i)otp\|totp\|mfa\|2fa\|two_?factor\|passcode\|verify_?code`, a comparison of a parameter/variable with a string literal of 4–8 digits or one of `bypass master debug test letmein` whose true branch returns `True`/`true`, calls `next()`, or returns a success response. Python via `ast` (`Compare` with `Eq`/`Is` and a `Constant`); JS/TS via tokens (`=== '…'` / `== '…'` inside such a function) | high | high | CWE-287 |
| `vibescan.mfa.otp_compare_timing` | same functions: `==`/`===` comparing two non-literal values whose names match `(?i)otp\|code\|token\|expected\|supplied` (not `hmac.compare_digest`, `secrets.compare_digest`, `crypto.timingSafeEqual`) | low | medium | CWE-208 |
| `vibescan.mfa.disabled_by_config` | config key (§6.6) `mfaRequired`, `requireMfa`, `mfa_required`, `MFA_REQUIRED`, `MFA_ENABLED`, `enforce2fa`, `twoFactorRequired`, `two_factor_required`, `otpEnabled` = false/0/"false" | medium | medium | CWE-308 |
| `vibescan.mfa.bypass_flag` | code reading a request value or env var named `(?i)skip_?mfa\|bypass_?mfa\|mfa_?bypass\|disable_?mfa\|no_?2fa` and branching on it | high | medium | CWE-287 |
| `vibescan.mfa.password_login_without_mfa` | the app has a route with `login_handler` that reads a password field, **and** no MFA marker in the app root, **and** no delegated IdP | medium; high when the app has an `admin` route | medium | CWE-308 |
| same rule, IdP variant | as above but a delegated IdP is present | info | medium | CWE-308 |

MFA markers (any file in the app root): imports/requires of `pyotp`, `django_otp`,
`two_factor`, `allauth.mfa`, `flask_security` with `SECURITY_TWO_FACTOR = True`, `speakeasy`,
`otplib`, `@simplewebauthn/*`, `webauthn`, `fido2`, `@otplib/*`; or the login handler (or a
function it calls in the same file) referencing `otp|totp|mfa|2fa|second_factor`.
Delegated IdP: `auth0`, `@auth0/*`, `@clerk/*`, `aws-amplify` / `amazon-cognito-*`,
`firebase/auth` / `firebase-admin`, `@supabase/*` with `auth.signIn*`, `next-auth` / `@auth/*`
with only OAuth/email providers, `authlib`, `social_django`, `allauth.socialaccount`.
One `password_login_without_mfa` finding per app, on the first login route; `details.login_routes`
lists the rest; `details.otp_helpers` lists OTP functions defined but never called from a
login handler ("auth.py defines check_otp, but no login route calls it").

Titles: "`{func}` accepts the fixed code `{literal}` (MFA bypass)", "One-time code compared with
`==` in `{func}`", "MFA is switched off in `{file}` (`{key}: false`)", "`{route}` logs users in
with a password only — no second factor", IdP: "Sign-in is handled by `{idp}`; check that it
enforces MFA".

Remediation (bypass): Why — "A fixed code that always works turns the second factor off for
anyone who reads the code, the git history or a leaked build." Fix — "Delete the shortcut. For
testing, inject a fake verifier in tests instead of a magic value in production code, and
verify codes with `pyotp.TOTP(secret).verify(code, valid_window=1)` / `otplib.authenticator.check`."
See: `https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html`.

False-positive controls: literals inside test files drop to confidence `low`; a function named
`*_test*`/`fake_*`/`mock_*` is skipped; comments are never read (the sample's
"skip when the flag is set" comment does not fire `bypass_flag`).

Tests: Python and JS bypass/no-bypass pairs; `compare_digest` negative; config flag true/false;
MFA library present → no `password_login_without_mfa`; IdP → info row.

### 6.3 api_auth (`detectors/api_auth.py`)

| Rule id | Trigger (effective `auth.state == none`) | Severity | Confidence | CWE |
|---|---|---|---|---|
| `vibescan.api_auth.no_auth_layer` | an app with **zero** routes in state `explicit`/`heuristic`/`global` and **≥ 3** routes that would get one of the three rules below | high | high (medium if any route is `unknown`) | CWE-306 |
| `vibescan.api_auth.admin_route_unauthenticated` | class `admin`, any method | high | high when the app has `explicit` routes elsewhere; else medium | CWE-862 |
| `vibescan.api_auth.mutating_route_unauthenticated` | `mutating`, not class `public`, `login`, `reset`, `otp`, `signup`, `webhook` (SvelteKit form actions included: the origin check stops CSRF, not anonymous callers) | high | high when the app has `explicit` routes elsewhere; else medium | CWE-306 |
| `vibescan.api_auth.sensitive_get_unauthenticated` | methods `GET`/`*` (not mutating), class `data` or `debug` | medium | medium | CWE-862 |
| `vibescan.api_auth.webhook_unverified` | class `webhook`, mutating, and no signature marker in the handler: `construct_event(`, `constructEvent(`, `Webhook(…).verify`, `hmac.compare_digest(`, `timingSafeEqual(`, `createHmac(`, `verify_signature`, `X-Hub-Signature`, `Stripe-Signature`, `svix`, `jwt.decode(`, `jwt.verify(` | medium | medium | CWE-345 |

`no_auth_layer` replaces the per-route findings of that app (product spec §9 row 11: "when the
ratio is 0 the N HIGHs collapse into one"); its `details` carries `routes_total`,
`unprotected: [{method, path, file, line}]` (≤ 50) and the counts by class. With `edge_auth`
every rule here is confidence `low` and the title ends " (a proxy may require sign-in)".

Titles: "No route of this `{fw}` app checks who is calling ({n} routes, {m} change data)",
"Admin route `{route}` has no sign-in check", "`{route}` changes data without a sign-in
check", "`{route}` returns `{class}` data without a sign-in check", "Webhook `{route}` does not
verify the sender's signature".

Remediation (mutating): Why — "Anyone who finds this URL can call it; nothing in the route,
its router or the app checks who the caller is." Fix — framework variant (Flask
`@login_required`, FastAPI `Depends(get_current_user)` on the route or the `APIRouter`,
Django `@login_required` / `LoginRequiredMiddleware`, Express a `requireAuth` middleware before
the router, Next.js `getServerSession` in the handler or `middleware.ts`), plus "If the route is
public on purpose, say so in a comment and keep it read-only." See:
`https://owasp.org/Top10/A01_2021-Broken_Access_Control/`.

False-positive controls (the anti-goal): only `none` fires; `unknown`, `global`, `edge` never
do (except the edge confidence note); a route behind a recognised global guard is silent even
when the guard has an allowlist we cannot read; `heuristic` evidence (e.g. a body call to
`require_admin(` or `jwt.decode(`) silences the route — the scanners and the JWT rules report
weak checks separately; DRF views take the project's `DEFAULT_PERMISSION_CLASSES`; Django admin
is explicit; routes in tests drop a step.

Tests: per framework a "guarded" fixture (every global-guard form in §5.2) that must yield zero
api_auth findings, an "open" fixture with the expected rules, the collapse threshold (2 vs 3
routes), the edge-auth downgrade, webhook with and without a signature check.

### 6.4 session (`detectors/session.py`)

| Rule id | Trigger | Severity | Confidence | CWE |
|---|---|---|---|---|
| `vibescan.session.cookie_insecure_config` | one finding per **config site** (a Flask app's config, a Django settings module, one `session(...)` / `cookieSession(...)` / `SessionMiddleware` call) listing every offending setting in `details.settings` = `[{setting, value, expected, line}]`. Offending: Flask `SESSION_COOKIE_SECURE False`, `SESSION_COOKIE_HTTPONLY False`, `SESSION_COOKIE_SAMESITE None`/`"None"` without Secure; Django `SESSION_COOKIE_SECURE False` (explicit), `SESSION_COOKIE_HTTPONLY False`, `SESSION_COOKIE_SAMESITE None`, `CSRF_COOKIE_SECURE False` (explicit); express-session `cookie.secure false` or absent, `cookie.httpOnly false`, `sameSite 'none'` without `secure`, `saveUninitialized true`; cookie-session `secure` absent/false, `httpOnly false`; Starlette `SessionMiddleware(https_only=False)` or absent | medium when any HttpOnly-off or explicit Secure-off; low when only defaults are insecure (absent `secure`, `saveUninitialized`) | high (explicit values) / medium (defaults) | CWE-614 (CWE-1004 when only HttpOnly) |
| `vibescan.session.token_cookie_flags` | `resp.set_cookie(name, …)`, `response.set_cookie`, `res.cookie(name, …)`, `cookies().set(name, …)`, `setCookie(event, name, …)`, or a literal `Set-Cookie` header value, where `name` matches `(?i)sess\|sid\|token\|auth\|jwt\|access\|refresh` and HttpOnly or Secure is missing/false | medium | high | CWE-1004 / CWE-614 |
| `vibescan.session.long_lifetime` | Django `SESSION_COOKIE_AGE` > 14 days; Flask `PERMANENT_SESSION_LIFETIME` > 30 days; express-session / cookie-session `maxAge` > 30 days; Starlette `max_age` > 30 days (constant arithmetic like `60 * 60 * 24 * 365` folded by `const_value`) | low | high | CWE-613 |
| `vibescan.session.fixation_on_login` | a `login_handler` route that writes a server-side session value (`req.session.<x> =`, Django `request.session["…"] =`, Flask `session["…"] =` **only** when `flask_session.Session(app)` is configured) and calls no rotation (`req.session.regenerate(`, Django `login(` / `cycle_key(` / `flush(`, Flask `session.clear()` before the write) | medium | medium | CWE-384 |

Titles: "Session cookie settings in `{file}` let the cookie leak (`{settings}`)", "Cookie
`{name}` holds a session token without `{missing}`", "Sessions last `{days}` days",
"`{route}` keeps the pre-login session id (session fixation)".

Remediation (cookie config): Why — "Without HttpOnly any script on the page (one XSS is enough)
can read the session cookie; without Secure it travels over plain HTTP." Fix — framework lines,
e.g. Flask `app.config.update(SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True,
SESSION_COOKIE_SAMESITE="Lax")`. See:
`https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html`.

False-positive controls: Django `SESSION_COOKIE_HTTPONLY` absent is not flagged (default True);
a settings module named `settings/dev.py`, `local.py`, `development.py`, or a block guarded by
`if DEBUG:` drops a step; cookie names not matching the token pattern are ignored (the sample's
`last_note` cookie); Flask's default cookie session never fires `fixation_on_login`.

Tests: Flask, Django, express-session, cookie-session, Starlette fixtures with good/bad
settings; constant folding; cookie name filter.

### 6.5 exposure (`detectors/exposure.py`)

| Rule id | Trigger | Severity | Confidence | CWE |
|---|---|---|---|---|
| `vibescan.exposure.debug_mode` | Flask `app.run(debug=True)`, `X.debug = True`, `config["DEBUG"] = True`; FastAPI/Starlette `debug=True`; Django `DEBUG = True` in a settings module; a config JSON/YAML top-level `debug: true` (§6.6) | Flask/Werkzeug: high when the same call binds `0.0.0.0`, else medium; Django: high with `ALLOWED_HOSTS` containing `"*"`, else medium; FastAPI medium; config file low | high (code) / medium (config) | CWE-489 |
| `vibescan.exposure.debug_route` | route class `debug`, effective auth `none` | high when mutating or `T(seed, eval, exec, shell, console)`; else medium | high for literal paths, medium otherwise | CWE-489 |
| `vibescan.exposure.admin_console_config` | config object under `adminConsole`/`admin_console`/`adminPanel`/`admin` with `enabled: true`; worse with credentials `basicAuth`/`password` equal to a default (`admin:admin`, `admin`, `admin123`, `password`, `changeme`, `root`, `guest`) | high with default credentials; medium otherwise | medium | CWE-1188 (default credentials CWE-1392) |
| `vibescan.exposure.cors_wildcard` | FastAPI/Starlette `CORSMiddleware(allow_origins=["*"], allow_credentials=True)` (Starlette echoes the caller's origin when credentials are allowed); `cors({origin: true})` / origin callback always accepting / `Access-Control-Allow-Origin` set from `req.headers.origin`, with credentials; flask-cors `CORS(app, supports_credentials=True)` with default origins; Django `CORS_ALLOW_ALL_ORIGINS`/`CORS_ORIGIN_ALLOW_ALL = True` with `CORS_ALLOW_CREDENTIALS = True` → **high**. Literal `"*"` together with credentials (Express `cors({origin:'*', credentials:true})`, manual `Access-Control-Allow-Origin: *` + `Allow-Credentials: true`, config `cors.origins ["*"]` + `credentials: true`) → **medium** (browsers refuse it today; one edit to "reflect the origin" makes it exploitable). Wildcard without credentials → **low** | see trigger | high (code) / low (config) | CWE-942 |
| `vibescan.exposure.bind_all_interfaces` | Express/Node `X.listen(port, '0.0.0.0'\|'::')`; Python `app.run(host="0.0.0.0")`, `uvicorn.run(…, host="0.0.0.0")` | low when a `Dockerfile` exists in the app root or an ancestor up to the upload root (containers must bind all interfaces); medium otherwise | high | CWE-1327 |
| `vibescan.exposure.allowed_hosts_wildcard` | Django `ALLOWED_HOSTS` containing `"*"` | low | high | CWE-16 |
| `vibescan.exposure.directory_listing` | `serveIndex(` / `serve-index` mounted; `express.static(…, {dotfiles: 'allow'})`; Django `django.views.static.serve` with `show_indexes=True`; FastAPI `StaticFiles(directory=".")` or the app root | medium | high | CWE-548 |

Titles: "Debug mode is on in `{file}` ({fw})", "Debug route `{route}` is reachable without
sign-in", "Admin console is enabled in `{file}` with default credentials", "CORS lets any site
call this API with the user's cookies (`{file}`)" / "CORS allows every origin (`{file}`)",
"Server listens on every network interface", "Django accepts any Host header", "Directory
listing is switched on for `{mount}`".

Remediation (CORS high): Why — "Any website the user visits can call this API as the logged-in
user and read the answers." Fix — "List the exact origins that may call the API
(`allow_origins=["https://shop.example"]`) and keep `allow_credentials` off unless those
origins need cookies." See: `https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html#cross-origin-resource-sharing`.
Debug mode: Why — "The Werkzeug debugger runs Python typed into the error page; on `0.0.0.0`
anyone on the network can use it." Fix — "Read the flag from the environment and default to
off: `app.run(debug=os.environ.get("FLASK_DEBUG") == "1")`."

Overlap with the scanners is intended and handled by the merge (§8.1): Bandit B104/B201 and
Semgrep's debug/CORS rules on the same line merge into one corroborated row.

### 6.6 Config files (`configscan.py`)

Config flags are read from: `*.json` (`json.loads`, ≤ 1 MiB, nested keys walked ≤ depth 6,
the line found by locating `"key"` in the text), `.env*` (`KEY=value` lines), YAML (`key:
value` lines with indentation tracked to build a dotted key, no anchors/aliases evaluated),
Python/JS constant assignments already in the fact tables. Files under `node_modules/`,
lockfiles (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`), `tsconfig*.json`,
`composer.lock` and `*.map` are skipped. Values recognised as false: `false`, `0`, `"false"`,
`"0"`, `"off"`, `"no"`; true: `true`, `1`, `"true"`, `"on"`, `"yes"`.

## 7. Pipeline integration

### 7.1 Phase placement (`jobs/pipeline.py`)

After the Semgrep phase (`pipeline.py:910-925`) and its `_check_cancel`:

```python
current_phase = "analyzers"
analyzer = _phase_analyzers(
    sf, events, scan_id, ws, settings, cancel, files, selected,
    events.band(*ANALYZERS_BAND), est_s=bands.est_analyzer_s,
    budget=MAX_FINDINGS_PER_SCAN - len(bandit.drafts) - len(semgrep.drafts),
)
_check_cancel(cancel)
current_phase = "summary"
```

`_phase_analyzers` (thin; the work lives in `app/analyzers/run.py`):

1. `events.log("analyzers", "Mapping routes and checking auth, rate limits and settings", pct=band.lo)`.
2. Write `ws.scratch/analyzer-in.json`: `{"version": 1, "src": "<abs src>", "files": [{rel,
   language, size, hints}] (readable inventory rows), "selected": [...] | null, "limits": {...}}`.
3. `run_hardened([venv_python(), "-I", "-m", "app.analyzers", <in>, <out>], cwd=ws.scratch,
   timeout_s=ANALYZER_TIMEOUT_S, env=scanner_env(ws.scratch, proxy=settings.child_proxy_for_tests),
   memory_cap_bytes=default_memory_cap(), cancel=cancel, on_tick=band tick)`; `proc.cancelled`
   → `ScanCancelled`.
4. Parse and validate the output (§7.3), build `FindingDraft`s (contexts via `read_contexts`),
   apply the targeted post-filter and the per-rule/scan caps, `persist_drafts` (one call),
   `events.findings(stored.inserted)`.
5. One transaction: `scans.routes_json = json.dumps(routes_doc)` (§7.6).
6. `events.diagnostic("analyzer", diag)`; final log line
   `"Found {routes} route(s) in {apps} app(s) ({by_framework}); {n} finding(s) from route and settings checks"`
   (warn level when status is not `ran`).
7. Return `AnalyzerPhase(drafts, diag, outcomes: dict[str, ScannerOutcome], rechecked:
   set[str], detectors_ran: set[str], summary: dict, errors: list[str], merged: int)`.

The analyzer never fails the scan: any exception inside steps 2–6 is logged, recorded as
`status = "skipped"`, `skip_code = "no_output"`, error `"analyzer: <Type>: <msg>"[:300]`, and the
pipeline continues to the summary (same rule as Semgrep, M2 §2 anti-goal).

Summary phase additions (`pipeline.py:927-989`): `compute_coverage(selected, {...},
analyzer=analyzer.outcomes)`; `summary["scanner"]["analyzer"] = analyzer.diag`;
`summary["scanner_errors"] += analyzer.errors`; `summary["routes"] = analyzer.summary` (§9.2);
carry-forward gets the analyzer recheck set (§8.3). `languages` and `files_scanned` are
unchanged (the per-language footer stays a scanner footer).

### 7.2 Progress bands (`jobs/progress_plan.py`)

| Constant | Today | M3 |
|---|---|---|
| `SCANNER_SPAN` | `(12, 80)` | `(12, 76)` |
| `ANALYZERS_RESERVED` | `(80, 84)` | renamed `ANALYZERS_BAND = (76, 84)` |
| `SUMMARY_STEPS` | `(84, 90, 96)` | unchanged |
| `done()` | 100 | unchanged (only `ScanEvents.done` writes 100, R15) |

`plan_scanner_bands` keeps its split logic over the narrower span; `ScannerBands` gains
`est_analyzer_s = ANALYZER_BASE_S + analyzable_bytes / ANALYZER_BYTES_PER_S`. Inside the band
the tick uses `tick_fraction(elapsed, est)` like the scanners; the band's `hi` is written when
the phase ends (also when skipped). A skipped Bandit/Semgrep still jumps to 76, never past it.

### 7.3 Child output and validation

The child writes one JSON object, `{"version": 1, "status", "truncated", "apps", "routes",
"unsupported", "findings", "stats"}`; `findings[]` items are
`{rule_id, category, severity, confidence, cwe, file, line_start, line_end, title,
remediation_key, fw, route_ids, details}`. The parent:

- refuses files over `MAX_ANALYZER_JSON_BYTES` and anything that is not that shape
  (pydantic `model_validate` with `extra="forbid"` models in `run.py`);
- accepts only `rule_id` in the registry (`remediation.RULES`), `category` equal to the id's
  category, enums for severity/confidence, `file` present in the inventory (relative, no `..`),
  `1 ≤ line ≤ line_count`;
- strips control characters and caps strings (title 200, path 256, details strings 300,
  lists 50) before they reach the database;
- builds the title and remediation from its own templates (`remediation_key`), so text from the
  upload appears only inside the documented `{route}` / `{file}` / `{key}` slots.

### 7.4 Events and diagnostics

Events: the two `analyzers` log lines above, plus warn lines "Route analysis stopped after
{ANALYZER_SOFT_DEADLINE_S} s; results so far were kept", "Could not parse {n} file(s) for
route analysis", "Some web frameworks aren't analysed yet: Sinatra (1 file), Go net/http (1)…"
(info). Finding events through `events.findings` as for the scanners (caps unchanged).

`diagnostics_json.analyzer` (R17 key, merged) and `summary.scanner.analyzer`:

```json
{"status": "ran|partial|skipped", "skip_code": null, "returncode": 0, "duration_s": 1.42,
 "timed_out": false, "killed_for_memory": false, "truncated": false, "errors": [],
 "files_considered": 71, "files_parsed": 66, "parse_failed": 0,
 "files_skipped": {"too_large_for_analysis": 0, "minified": 0, "max_files": 0, "total_bytes": 0},
 "regex_timeouts": 0, "frameworks": {"flask": 1, "fastapi": 1, "django": 1, "express": 1, "nextjs": 1},
 "unsupported": {"sinatra": 1, "go_http": 1, "spring": 1, "php": 3},
 "routes_total": 49, "detectors": {"vibescan.rate_limit.login_unlimited": 4}, "results_kept": 41,
 "dropped": {"capped": 0, "targeted": 0}}
```

`GET /api/scans/{id}/diagnostics` returns it as `scanner.analyzer` (`ScannerStatsOut` with
`extra="allow"`, `api/schemas.py`), like Semgrep's.

### 7.5 Coverage (`findings/coverage.py`, `findings/categories.py`)

```python
ANALYZER_CATEGORIES = frozenset({rate_limit, mfa, api_auth, session, exposure})
ROUTE_CATEGORIES = frozenset({rate_limit, mfa, api_auth})        # depend on the inventory
COVERAGE_REASON_CODES += ("no_framework_detected", "framework_unsupported")   # appended, R26
PARTIAL_REASON_CODES = ("framework_unsupported", "no_framework_detected")    # may label `partial`

def covers(tool, category):  # "analyzer" -> category in ANALYZER_CATEGORIES
def compute_coverage(selected, outcomes, *, analyzer: Mapping[str, ScannerOutcome] | None = None
                     ) -> tuple[dict[str, str], dict[str, str]]
```

The analyzer reports **one `ScannerOutcome` per category** it covers (the tool-level outcome
is too coarse: a Go-only upload still gets session and exposure checks). For category `c`:

| Situation | `analyzer[c]` |
|---|---|
| child failed / no output | `skipped`, `no_output`, `applicable` true, `available` true |
| `c` in `ROUTE_CATEGORIES`, no recognised framework, no unsupported marker | `partial`, `no_framework_detected` (config, OTP and cookie checks still ran) |
| `c` in `ROUTE_CATEGORIES`, unsupported frameworks found (with or without supported ones) | `partial`, `framework_unsupported` |
| soft deadline, truncation, or `parse_failed > max(3, 2 % of parsed)` | `partial`, reason `null` |
| otherwise (including `session`/`exposure` on any upload with a readable candidate file) | `ran` |
| no candidate file at all | `applicable` false → the category falls back to the other detectors |

`compute_coverage` adds `analyzer` to the covering detectors of `c` (step 3: `rate_limit` and
`mfa` are no longer `no_detector`). Step 5 is unchanged (all usable `ran` → `ran`; any
`ran`/`partial` → `partial`). New step 6: when the result is `partial` and the analyzer's
outcome carries a `PARTIAL_REASON_CODES` code, `reasons[c]` is that code
(`framework_unsupported` wins over `no_framework_detected`). Reasons were only ever set for
`skipped`/`n/a` until now; the frontend change in §10.3 shows partial reasons separately.

Expected for the sample (Semgrep available or not): `rate_limit`, `mfa`, `api_auth` →
`partial` / `framework_unsupported`; `session`, `exposure` → `ran`; `email_auth` → `n/a`;
the grade is given (`incomplete` false).

`detectors_for(category, *, bandit, semgrep, analyzer=True)` appends `"analyzer"` for
`ANALYZER_CATEGORIES`, so `/api/categories` marks `rate_limit` and `mfa` available.

### 7.6 `routes_json` (on `scans`, schema unchanged)

`scans.routes_json` keeps its v1 default `"[]"` (never written before M3). M3 writes a JSON
**object**; readers treat a JSON array (the old default) as "not analysed". Size bound:
5,000 routes × ≈ 700 bytes ≈ 3.5 MB worst case.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "vibescan/routes_json/v1",
  "type": "object",
  "required": ["version", "status", "truncated", "apps", "routes", "unsupported", "edge"],
  "additionalProperties": false,
  "properties": {
    "version": {"const": 1},
    "status": {"enum": ["ran", "partial", "skipped"]},
    "reason": {"type": ["string", "null"]},
    "truncated": {"type": "boolean"},
    "edge": {"type": "object", "additionalProperties": false,
             "properties": {"auth": {"type": "boolean"}, "limit": {"type": "boolean"},
                            "files": {"type": "array", "items": {"type": "string"}, "maxItems": 20}}},
    "unsupported": {"type": "array", "maxItems": 20, "items": {"type": "object",
      "required": ["key", "label", "files"], "additionalProperties": false,
      "properties": {"key": {"type": "string"}, "label": {"type": "string"},
                     "files": {"type": "integer", "minimum": 1}, "sample_file": {"type": "string"}}}},
    "apps": {"type": "array", "maxItems": 200, "items": {"$ref": "#/$defs/app"}},
    "routes": {"type": "array", "maxItems": 5000, "items": {"$ref": "#/$defs/route"}}
  },
  "$defs": {
    "framework": {"enum": ["flask", "fastapi", "django", "express", "nextjs", "sveltekit", "nuxt"]},
    "evidence": {"type": "object", "required": ["marker", "scope", "strength"],
      "additionalProperties": false,
      "properties": {"marker": {"type": "string", "maxLength": 80},
        "scope": {"enum": ["route", "router", "app", "middleware", "body", "config", "edge"]},
        "strength": {"enum": ["explicit", "heuristic"]},
        "file": {"type": "string"}, "line": {"type": "integer", "minimum": 1}}},
    "state": {"type": "object", "required": ["state", "evidence"], "additionalProperties": false,
      "properties": {"state": {"type": "string"},
        "evidence": {"type": "array", "maxItems": 6, "items": {"$ref": "#/$defs/evidence"}}}},
    "app": {"type": "object", "additionalProperties": false,
      "required": ["id", "framework", "root", "entry_file", "entry_line", "routes"],
      "properties": {"id": {"type": "string", "pattern": "^ap_[0-9a-f]{8}$"},
        "framework": {"$ref": "#/$defs/framework"}, "root": {"type": "string"},
        "entry_file": {"type": "string"}, "entry_line": {"type": "integer", "minimum": 1},
        "routes": {"type": "integer", "minimum": 0},
        "guards": {"type": "array", "maxItems": 6, "items": {"$ref": "#/$defs/evidence"}},
        "limiters": {"type": "array", "maxItems": 6, "items": {"$ref": "#/$defs/evidence"}},
        "csrf_global": {"enum": ["protected", "off", "unknown"]},
        "mfa_markers": {"type": "array", "items": {"type": "string"}, "maxItems": 10},
        "idp": {"type": "array", "items": {"type": "string"}, "maxItems": 10},
        "has_dockerfile": {"type": "boolean"}}},
    "route": {"type": "object", "additionalProperties": false,
      "required": ["id", "app_id", "framework", "kind", "methods", "path", "path_status",
                   "file", "line", "auth", "rate_limit", "csrf", "body", "flags", "confidence"],
      "properties": {"id": {"type": "string", "pattern": "^rt_[0-9a-f]{12}(\\.[0-9]+)?$"},
        "app_id": {"type": "string"}, "framework": {"$ref": "#/$defs/framework"},
        "kind": {"enum": ["route", "websocket", "server_action", "form_action"]},
        "methods": {"type": "array", "minItems": 1, "items": {"enum":
          ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "*"]}},
        "path": {"type": "string", "maxLength": 256},
        "path_status": {"enum": ["resolved", "prefix_unknown", "unmounted", "pattern"]},
        "handler": {"type": ["string", "null"], "maxLength": 120},
        "file": {"type": "string"}, "line": {"type": "integer", "minimum": 1},
        "handler_line": {"type": ["integer", "null"]},
        "auth": {"$ref": "#/$defs/state"}, "rate_limit": {"$ref": "#/$defs/state"},
        "csrf": {"$ref": "#/$defs/state"},
        "body": {"type": "array", "items": {"enum": ["json", "form", "multipart", "raw", "query"]}},
        "body_limit": {"type": ["string", "null"], "maxLength": 32},
        "flags": {"type": "object", "additionalProperties": false,
          "required": ["mutating", "classes", "login_handler", "test_code"],
          "properties": {"mutating": {"type": "boolean"}, "login_handler": {"type": "boolean"},
            "test_code": {"type": "boolean"},
            "classes": {"type": "array", "items": {"enum": ["login", "reset", "otp", "signup",
              "payment", "admin", "debug", "data", "public", "webhook"]}}}},
        "confidence": {"enum": ["high", "medium", "low"]},
        "finding_rules": {"type": "array", "items": {"type": "string"}, "maxItems": 10}}}
  }
}
```

State enums per field (validated in code, kept as `string` in the schema for additivity):
`auth.state ∈ explicit|heuristic|global|edge|none|unknown`, `rate_limit.state ∈
route|router|global|edge|exempt|none|unknown`, `csrf.state ∈
protected|exempt|off|not_needed|unknown`. Routes are sorted by app order (entry file), then
path, then first method, so the document is deterministic for golden tests.

### 7.7 Cancel, failure and interruption

- User cancel during the analyzer phase: `run_hardened` stops the child within 0.25 s;
  `ScanCancelled` → `_finish(cancelled)` (`pipeline.py:833-843`) which, besides deleting
  findings (R42), now also resets `routes_json = "[]"`. Same for `failed`, and for
  `JobRunner.mark_interrupted` / `_mark_crashed` (`jobs/runner.py:51-81`), so an unfinished scan
  never shows a route list.
- `SHUTDOWN` → `failed` with `INTERRUPTED_TEXT` (unchanged path).
- `routes_json` is written before the summary transaction; a failure between the two leaves a
  `failed` scan, whose `routes_json` the `_finish` reset clears.

## 8. Dedupe, fingerprints, carry-forward and AI

### 8.1 Dedupe and merge (`findings/dedupe.py`)

`same_issue` (`dedupe.py:74-85`) gains one rule. When the two rows come from **different
tools and either is `analyzer`**, they are the same issue only if they have the same `file`,
the same `category` **and the same `line_start`** (overlap is not enough). Analyzer route
findings span decorator-to-`def`, and Semgrep often reports a whole function, so overlap would
fold "no rate limit on POST /login" into an unrelated SQL-injection row of the same category
family. Everything else is unchanged:

- Analyzer vs analyzer: same `line_start`, different rule, same category → merge (existing
  same-tool rule). In practice this folds `debug_mode` and `bind_all_interfaces` on one
  `app.run(...)` line.
- Primary stays deterministic (`TOOL_ORDER` bandit < semgrep < analyzer < ai), so on the
  sample's `app.py:151` Bandit's B104 is the primary of {B104, B201, analyzer debug_mode,
  analyzer bind_all_interfaces}, severity = max (high), confidence +1 for ≥ 2 tools,
  `evidence.tools = ["analyzer", "bandit"]` (plus `semgrep` when it fires there).
- `combine` (`dedupe.py:164-199`) additionally sets `evidence.route_ids = sorted(union of
  primary and members' route_ids)` so a merged row still links to its routes. Nothing else in
  member evidence is copied (unchanged).
- Rows without `file` or in `meta` never merge (unchanged).

CORS is categorised **`exposure`**, not `api_auth`, because Semgrep's CORS rules map to
`exposure` (`cors` prefix rule, product spec §14 step 2); the same category is what lets an
analyzer CORS row and a Semgrep CORS row on one line merge and corroborate.

`summary.by_tool.analyzer` and `summary.corroborated` need no change (`scoring.py:46-53`).

### 8.2 Fingerprints v2 (`findings/fingerprint.py`)

No code change. Analyzer rows get the standard v2 fingerprint:
`sha256("v2" | "analyzer" | rule_key | file | norm(matched lines))`, where `rule_key` is
`rule_id|kind|path` with `kind`/`path` taken from `evidence` (`fingerprint.py:37-41`,
`:109-112`). M3 therefore **never writes top-level `evidence.kind` or `evidence.path`** (they
stay meta-row keys): M3 rows hash as `rule_id||`, and their identity is the matched source
lines (the route's decorator/`def`, the config line), which survive code moving within the file.
Consolidated rows hash the anchor line (the constructor or first offending key); a test pins
that adding a fourth unprotected route to an app keeps the `no_auth_layer` fingerprint.

### 8.3 Carry-forward (`findings/carry_forward.py`) — R44 refined

R44 says "`analyzer` rows need only (a)" (category `ran`). That was right for the meta-only
analyzer of M2 (meta is never in `coverage`, so those rows never resolve). With real analyzer
findings it is wrong twice over: an analyzer that timed out or could not parse `auth.py` would
"resolve" every old finding in it, and a category that is only `partial` because a Go sub-app
is unsupported would never resolve a fixed Flask route. Proposed contract ruling **R50**:

- (a') the category is `ran`, **or** it is `partial` with reason in
  `PARTIAL_REASON_CODES` (the partiality is about *other* apps, and (b)/(c) still prove the
  row's own file was rechecked). This also applies to Bandit/Semgrep rows, so adding the
  analyzer to `api_auth` cannot stop Semgrep `api_auth` rows from resolving.
- (b'/c') for `analyzer` rows of a real category: the analyzer's outcome for that category is
  `ran` or `partial`-with-a-`PARTIAL_REASON_CODES` code, the row's `rule_id` is in the new
  scan's `detectors_ran`, and the row's `file` is in the analyzer's `rechecked` set (files it
  parsed without error, not truncated). Rows in `meta` are never resolved (unchanged in
  practice; now explicit).
- `carry_forward(s, scan_id, now, coverage, *, scanners, reasons=None, analyzer=None)`:
  `reasons` is `coverage_reasons`, `analyzer` an `AnalyzerRecheck(status_by_category,
  detectors_ran, rechecked)`. Both default to None → today's behaviour, so callers outside the
  code pipeline (M5/M6, if they ever call it) are unaffected.
- `_rechecked` (`carry_forward.py:131-145`) loses its `return True` for analyzer rows and gains
  the (b'/c') test. Matching tiers (`match_previous`, R41) are unchanged; triage statuses carry
  as today (`CARRY_STATUSES`).

### 8.4 AI passes (read-only for M3)

What the AI job does with analyzer rows, from M4's code as it stands:

- **Eligibility**: analyzer rows are eligible for triage like scanner rows (`ai/chunking.py:46-60`:
  not `ai`, not `meta`, has `file` + `line_start`, open/confirmed, severity ≥ low). Info rows
  (the IdP MFA note) are not triaged.
- **Triage input**: `REF n: analyzer rule vibescan.rate_limit.login_unlimited (CWE-307)
  severity high: POST /login has no rate limit (Flask login) at lines 59-60`
  (`ai/prompts.py:141-161`, `ai/passes.py:158-162`). This is why titles spell out the route and
  framework (§6.0). The numbered code window around the lines shows the decorator and handler.
- **Review input**: title, `rule_id`, CWE and lines (`prompts.py:189`); M4's review extras are
  dropped when they overlap an existing finding, so an AI "missing rate limit" extra on the same
  lines never duplicates an analyzer row.
- **Global guards the analyzer missed**: the AI may answer `likely_false_positive` or lower
  severity (it never deletes rows, M4 rules). The analyzer already stays silent on `unknown`.
- **Consolidated rows** (`no_auth_layer`) anchor on the app constructor; the code window shows
  little, so the title carries the counts ("9 routes, 4 change data"). Feeding the route list
  to M4's marker-window planner (`ai/chunking.py:30-34` `ROUTE_MARKER`) is an M4 change (§16).
- `vibescan.meta.prompt_injection` stays M4's; M3 never writes `meta` rows other than the
  findings-limit note.

## 9. API additions

### 9.1 `GET /api/scans/{scan_id}/routes` (new module `app/api/routes.py`)

Router module `app.api.routes`, included through `main.OPTIONAL_ROUTER_MODULES` (§12, foundation
item F3), so M3 never edits `api/scans.py` or `main.py`. Read-only, no `X-VibeScan` header
needed (GET).

Query: `offset` (≥ 0, default 0), `limit` (1..500, default 200), `framework` (one of §5.1),
`app` (an `ap_…` id), `flag` (one of `unauthenticated`, `no_rate_limit`, `sensitive`,
`mutating`, `admin`, `debug`, `has_findings`, `unknown`), `q` (≤ 200 chars, case-folded
substring of path, handler or file).

```python
class RouteEvidenceOut(BaseModel): marker: str; scope: str; strength: str; file: str | None; line: int | None
class RouteStateOut(BaseModel):    state: str; evidence: list[RouteEvidenceOut]
class RouteFindingOut(BaseModel):  id: int; rule_id: str; title: str; severity: str; status: str
class RouteOut(BaseModel):
    id: str; app_id: str; framework: str; kind: str; methods: list[str]; path: str
    path_status: str; handler: str | None; file: str; line: int; handler_line: int | None
    auth: RouteStateOut; rate_limit: RouteStateOut; csrf: RouteStateOut
    body: list[str]; body_limit: str | None
    mutating: bool; classes: list[str]; login_handler: bool; test_code: bool
    confidence: str
    findings: list[RouteFindingOut]          # ≤ 10, severity order; linked through evidence.route_ids
class RouteAppOut(BaseModel):
    id: str; framework: str; root: str; entry_file: str; entry_line: int; routes: int
    guards: list[RouteEvidenceOut]; limiters: list[RouteEvidenceOut]; csrf_global: str
    mfa_markers: list[str]; idp: list[str]
class UnsupportedFrameworkOut(BaseModel): key: str; label: str; files: int; sample_file: str | None
class RoutesPageOut(BaseModel):
    status: Literal["ran", "partial", "skipped", "pending", "not_run"]
    reason: str | None
    summary: RoutesSummaryOut                # §9.2
    apps: list[RouteAppOut]
    unsupported: list[UnsupportedFrameworkOut]
    edge: dict[str, Any]                     # {"auth": bool, "limit": bool, "files": [...]}
    truncated: bool
    total: int                               # after filters
    items: list[RouteOut]
```

- `404 not_found` for an unknown scan.
- `status = "pending"` (200, empty lists) while the scan is `queued`/`running`;
  `"not_run"` for `failed`/`cancelled` scans, scans from before M3 (`routes_json` is a list), and
  scans whose `kind` is not `code` (§11).
- `findings` per route: one query for the scan's findings with `source_tool` analyzer **or**
  `evidence_json LIKE '%"route_ids"%'`, parsed once, indexed by route id; current statuses.
- Parsing `routes_json` is bounded (≤ 3.5 MB); the response for 500 routes is ≈ 400 KB.

### 9.2 `ScanOut.routes` and `summary.routes`

`summary.routes` is written by the pipeline (§7.1) and survives `rescore_summary` (unknown keys
are kept, `rescore.py`). Values are the sample's (§14):

```json
{"status": "partial", "reason": "framework_unsupported", "total": 49, "apps": 5,
 "by_framework": {"django": 8, "express": 17, "fastapi": 9, "flask": 13, "nextjs": 2},
 "auth": {"explicit": 0, "heuristic": 3, "global": 0, "edge": 0, "none": 46, "unknown": 0},
 "unprotected_mutating": 20, "sensitive_unlimited": 6,
 "unsupported": ["Sinatra", "Go net/http", "Spring", "PHP"], "truncated": false}
```

`api/schemas.py` (M3 appends, block-scoped):

```python
class RoutesSummaryOut(BaseModel):
    status: str; reason: str | None = None; total: int = 0; apps: int = 0
    by_framework: dict[str, int] = {}; auth: dict[str, int] = {}
    unprotected_mutating: int = 0; sensitive_unlimited: int = 0
    unsupported: list[str] = []; truncated: bool = False
# ScanOut gains:
    routes: RoutesSummaryOut | None = None   # from summary.routes; null before M3 / non-code
```

`api/serializers.py::scan_to_out` fills `routes` from the already-loaded `summary_json` (no
extra query), on `GET /api/scans`, `GET /api/scans/{id}` and project detail scans.

### 9.3 Small additive changes

- `GET /api/categories`: `detectors` lists `"analyzer"` for `ANALYZER_CATEGORIES`
  (`api/system.py:89-106` via `detectors_for`); `available` becomes true for `rate_limit` and
  `mfa`.
- `GET /api/scans/{id}/diagnostics`: `scanner.analyzer` (§7.4).
- No new error codes. No new mutating endpoint.

## 10. Frontend (results page, modest)

### 10.1 Routes section

- New route `/scans/:id/routes` in `app.dart` (one `GoRoute`, appended after
  `/scans/:id/findings/:fid`), building `ResultsPage(scanId, view: ResultsView.routes)`.
- `results_page.dart` header: a two-item segmented control **Findings · Routes (49)** under
  the title row, shown only when `scan.routes != null && scan.routes.status != "not_run"`;
  selecting it swaps the body and updates the URL (`context.go`). The search field and category
  menu belong to the Findings view; the Routes view has its own search (path / handler / file)
  and a framework filter menu.
- New files `features/results/routes_view.dart`, `features/results/route_row.dart`,
  `core/routes_models.dart`, `core/routes_api.dart` (the `ai_api.dart` pattern), provider
  `routesProvider(scanId, filters)`.
- **Summary line**: "49 routes in 5 apps · 46 with no sign-in check · 6 sensitive routes with
  no rate limit", then, when present, "Not analysed: Sinatra, Go net/http, Spring, PHP" in the
  secondary colour, and "Some results may be enforced at the proxy" when `edge.auth|limit`.
- **Grouping**: by app (header = framework label + `root`, e.g. "Express · apps/api-express",
  with its guards, e.g. "App-wide sign-in: requireAuth"), then routes sorted by path.
- **Route row** (one line on wide screens, two on phones): method chips (`GET` neutral,
  mutating methods tinted), path in the code font (escaped with `escapeControlChars`),
  `file:line` secondary, then badges:

| Badge | Shown when | Copy / colour |
|---|---|---|
| Sign-in | always | `explicit` "Sign-in required" (ok), `global` "App-wide sign-in" (ok), `heuristic` "Looks checked" (low), `edge` "At the proxy" (low), `none` "No sign-in check" (high if mutating/admin, medium otherwise; "Public" (neutral) for classes `public login reset otp signup webhook`), `unknown` "Can't tell" (neutral) |
| Rate limit | classes `login reset otp signup payment` | `route`/`router` "Limited", `global` "App-wide limit only", `edge` "Proxy limit", `exempt` "Exempt", `none` "No limit" (high) |
| CSRF | mutating and `csrf.state` not `not_needed` | "CSRF protected" / "CSRF off" / "CSRF exempt" |
| Class | `admin`, `debug`, `webhook`, `login`/`reset`/`otp` | "Admin", "Debug", "Webhook", "Login", "Reset", "One-time code" |
| Findings | `findings` non-empty | "2 findings", worst severity colour |

- Tapping a row expands it: handler name, the evidence lines ("`@login_required` at
  auth.py:12"), body kinds and limit, and the linked findings; tapping a finding goes to
  `/scans/:id/findings/:fid` (existing deep link, `linked_finding.dart`).
- Filter chips: "No sign-in", "No rate limit", "Sensitive", "Has findings" (map to `flag`).
- Paging: 200 per request, "Show more" button (the findings list's pattern).
- Phone width: 16 px gutter, no horizontal scroll; long paths wrap at `/`.

### 10.2 Finding rows

Analyzer findings render with the existing `finding_row.dart` (title = backend title, Why/Fix
from the remediation, Rule and Source detail lines `:544-551`). Changes:

- `core/families.dart` `kRuleFamilyOf` appends analyzer ids: `vibescan.exposure.debug_mode` →
  `debug_mode`, `vibescan.exposure.bind_all_interfaces` → `open_binding` (both families exist
  for B201/B104), and five new families with titles: `missing_rate_limit` ("No rate limit on
  sign-in and reset routes", all `vibescan.rate_limit.*`), `mfa_gaps` ("Second factor missing
  or bypassable", `vibescan.mfa.*`), `missing_auth` ("Routes without a sign-in check",
  `vibescan.api_auth.*`), `cookie_flags` ("Session cookies without safe flags",
  `vibescan.session.cookie_insecure_config` and `.token_cookie_flags`), `cors_wildcard` ("CORS
  open to every site", `vibescan.exposure.cors_wildcard`).
- Source detail line shows "VibeScan route checks" for `analyzer` (a two-entry label map; other
  tools unchanged).
- A finding with `evidence.route_ids` shows a "View route" text button that opens
  `/scans/:id/routes?route=<id>` with that row expanded.

### 10.3 Coverage copy (`core/status.dart`)

- `kCoverageReasonCodes` appends `no_framework_detected`, `framework_unsupported`;
  `kCoverageReasonCopy`: `no_framework_detected` → "no web framework recognised",
  `framework_unsupported` → "some web frameworks aren't analysed yet".
- `coverageFooter` (`status.dart:231-241`): reasons of `skipped` categories render as today
  ("N checks skipped (copy)"); reasons of `partial` categories render after them as
  "N checks partly ran (copy)". `dominantCoverageReasonCode` already prefers skipped
  categories (`:120-131`), unchanged. With the sample: "1 check skipped (not applicable to
  uploads) · 3 checks partly ran (some web frameworks aren't analysed yet)".
- New-scan category tooltip: "Detectors: semgrep, analyzer" uses the same label map
  ("VibeScan route checks").
- The per-language footer (`language_footer.dart`) is untouched.

### 10.4 Waiting screen

`kScanPagePhases` (`scan_page.dart:20-28`) inserts `analyzers` between `semgrep` and `summary`
(R23 forbids reordering `kPhaseOrder`, which already has it); `step_log.dart` shows the
step as skipped only from an `analyzers` warn line with "no output". Caption
(`sonar_loader.dart:56`) becomes "Checking routes and settings…"; phase label stays
"Analyzers".

## 11. Seams with M5 and M6 (binding for all three lanes)

M3, M5 (network) and M6 (email) branch from the FOUNDATION commit and merge independently; the
lane that merges later rebases.

| Area | M3 owns | M5 / M6 may | Must not |
|---|---|---|---|
| Code-scan pipeline | `jobs/pipeline.py`, `jobs/progress_plan.py`, `jobs/runner.py` `mark_interrupted`/`_mark_crashed` (the `routes_json` reset), `scanners/**` | register their own job kinds through `hooks.register_job_kind` (`jobs/hooks.py:108`) and run in their own packages (`app/network/`, `app/email/`) | touch `pipeline.py`, `progress_plan.py` or the `scan` job kind |
| Findings | `findings/**` (dedupe, coverage, categories, carry_forward, scoring, store, normalize, fingerprint) | **call** `persist_drafts`, `compute_summary`, `rescore_summary`, `compute_coverage`; signatures change only by keyword arguments with defaults | edit any `findings/*.py`; change dedupe, scoring or the reason-code list |
| Analyzers | `app/analyzers/**` (new) | — | import `app.analyzers` |
| Scan columns | writes `scans.routes_json` for `kind = 'code'` only | leave `routes_json` at its default for their kinds | write `routes_json` |
| API | new `app/api/routes.py`; appends `RoutesSummaryOut` + `ScanOut.routes` to `api/schemas.py` and the pass-through in `api/serializers.py` (block-scoped); `/api/categories` detectors | their own router modules; their own appended `ScanOut`/schema blocks | rename or reshape `ScanOut` fields; touch `app/api/routes.py` |
| Coverage vocabulary | appends `no_framework_detected`, `framework_unsupported` to `COVERAGE_REASON_CODES` | use a separate vocabulary for non-code scans (e.g. `summary.network.reason`) | append to `COVERAGE_REASON_CODES` without a contract amendment |
| Phases / progress | `analyzers` phase and `ANALYZERS_BAND` inside the code-scan bands | their own phase names, recorded on their own scans | reuse `analyzers`, or assume code-scan band numbers |
| Frontend results | `features/results/**` (findings view + new Routes view), `core/families.dart`, `core/titles.dart`, the coverage copy in `core/status.dart`, `scan_page.dart` code-scan steps | render non-code scans through the FOUNDATION's generic path (§12 F5), which is a separate widget selected before `ResultsPage` is built | edit `results_page.dart`, `finding_row.dart`, `routes_*` |
| Shared frontend | appends `GoRoute('/scans/:id/routes')` in `app.dart`, `routes_models.dart`, `routes_api.dart` (new files) | append their own routes in `app.dart` | reorder routes or change `/scans/:id/findings*` |
| Tests | its own new files (`tests/unit/analyzers/**`, `tests/integration/test_routes_*.py`, fixtures under `tests/fixtures/projects/routes/` and `vibescan-sample/`) | their own | edit M3 fixtures |

Behaviour M5/M6 can rely on from M3:

- `run_scan` runs only for job kind `scan`; for a scans row whose `kind` is not `code` it logs
  and returns at once (`run_scan` checks the column the FOUNDATION adds). M3 adds that check.
- `same_issue` never merges rows without `file`; network/email rows (no file) are unaffected
  by the analyzer merge rule.
- `carry_forward` keeps its positional signature; the new `reasons=` / `analyzer=` keywords
  default to None.
- `summary.routes` is absent on non-code scans; `ScanOut.routes` is then null and
  `GET /api/scans/{id}/routes` answers `status: "not_run"`.
- Category `exposure` is shared: M5's network findings may use it; M3's analyzer rows of
  `exposure` always have a `file`, M5's never do, so they never merge.

## 12. Shared schema needs (FOUNDATION task, before the lanes branch)

**M3 needs no DDL.** Everything M3 stores fits existing columns:

| Need | Where | Why no DDL |
|---|---|---|
| Route inventory per scan | `scans.routes_json` (VARCHAR, `default="[]"`, schema v1, `db/models.py:94`) | one document per scan, read whole by one endpoint; ≤ 3.5 MB |
| Finding ↔ route link | `findings.evidence_json.route_ids` (+ `combine` union, §8.1) | many-to-many (`no_auth_layer` covers many routes; a route can have 3 findings); no query filters findings by route except the routes endpoint, which loads the scan's findings once |
| Routes summary | `scans.summary_json.routes` | survives `rescore_summary` |
| Analyzer diagnostics | `scans.diagnostics_json.analyzer` (R17 merge) | existing key-merge seam |

What M3 asks of the FOUNDATION (all small; only F1 blocks M3, and without F3 M3 appends
`"app.api.routes"` to the tuple itself, one line):

- **F1 `scans.kind`**: M3 relies on the foundation's `scans.kind` column with value `code`
  for every upload scan (and the backfill `code` for v3 rows). `run_scan` refuses other kinds.
  M3 does not add or change this column; `SCHEMA_VERSION` stays whatever the foundation sets.
- **F2 keep `scans.routes_json`** as is (name, type, default). The v4 migration must not drop
  or rewrite it; non-code kinds leave the default.
- **F3 router slot**: `main.OPTIONAL_ROUTER_MODULES` becomes
  `("app.api.ai", "app.api.routes", <M5 module>, <M6 module>)` in the foundation commit; a
  missing module is skipped (existing rule), so the tuple is safe before each lane lands.
- **F4 vocabulary amendment** in the contract: coverage reason codes append
  `no_framework_detected`, `framework_unsupported` (M3); M5/M6 reason vocabularies are separate.
  Ruling R50 (§8.3) recorded as a contract amendment.
- **F5 generic non-code results path**: the foundation's rendering of non-code scans must be
  chosen before `ResultsPage` is built (e.g. in the `/scans/:id/findings` builder by
  `scan.kind`), so `results_page.dart` stays M3-only.

If the owner prefers a table to the JSON column (more queryable, filterable in SQL), the
fallback DDL for the FOUNDATION is, exactly:

```sql
CREATE TABLE scan_routes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scan_id VARCHAR NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
  route_key VARCHAR NOT NULL,          -- rt_<12 hex>
  app_key VARCHAR NOT NULL,            -- ap_<8 hex>
  framework VARCHAR NOT NULL, kind VARCHAR NOT NULL, methods VARCHAR NOT NULL,
  path VARCHAR NOT NULL, file VARCHAR NOT NULL, line INTEGER NOT NULL,
  auth_state VARCHAR NOT NULL, rate_limit_state VARCHAR NOT NULL, csrf_state VARCHAR NOT NULL,
  mutating BOOLEAN NOT NULL, classes_json VARCHAR NOT NULL DEFAULT '[]',
  data_json VARCHAR NOT NULL DEFAULT '{}'
);
CREATE UNIQUE INDEX ix_scan_routes_key ON scan_routes (scan_id, route_key);
CREATE INDEX ix_scan_routes_scan_fw ON scan_routes (scan_id, framework);
CREATE INDEX ix_scan_routes_scan_auth ON scan_routes (scan_id, auth_state);
```

with apps and `unsupported` still in `routes_json`. This spec assumes the JSON column; §9.1
would only change its loader.

## 13. Testing strategy

### 13.1 Unit tests (`backend/tests/unit/analyzers/`)

- `test_jstok.py`: strings, template literals with `${}`, regex vs division, comments, JSX,
  TS generics, unterminated input, the 400k-token cap; property: tokenizing never raises and is
  linear (10 MB synthetic input < 2 s).
- `test_const_value.py`: literals, lists, dicts, `60 * 60 * 24 * 365`, depth cap, refusal of
  names/calls.
- `test_classify.py`: every class row of §5.4 with positives and near-misses (`/catalog`,
  `/blog/login-tips` GET, `/webhooks/payment`).
- `test_paths.py`: §5.5 normalisation per framework, matcher translation, control chars.
- One `test_<framework>.py` per adapter over small inline sources: methods, prefixes, mounts,
  unresolved imports → `prefix_unknown`, unmounted routers.
- `test_guards.py`: the §5.2 table, row by row, positive and negative; ordering in Express
  (`app.use(auth)` after a route does not protect it).
- `test_detectors_<category>.py`: each rule's trigger, severity/confidence matrix, title,
  CWE, the false-positive controls listed with the rule.
- `test_coverage_analyzer.py`: §7.5 table; step 6; `detectors_for`.
- `test_dedupe_analyzer.py`: same-line merge, overlap-only no-merge, `route_ids` union.
- `test_carry_forward_analyzer.py`: R50 cases — unparsed file keeps old rows open; detector not
  run keeps them open; `partial`/`framework_unsupported` still resolves rechecked files; meta
  rows never resolve; Semgrep `api_auth` rows resolve under `partial` with a partial reason.
- `test_progress_plan.py` (extended): band edges, no value above 99 before `done()`.

### 13.2 Golden fixture apps (`backend/tests/fixtures/projects/routes/`)

One directory per framework, each with `open/` (vulnerable) and `guarded/` (every global-guard
and limiter form, expected zero api_auth and zero rate_limit `*_unlimited` findings) and an
`EXPECTED.json`:

```json
{"routes": [{"framework": "flask", "methods": ["POST"], "path": "/login",
             "file": "open/app.py", "line": 12, "auth": "none", "rate_limit": "none",
             "classes": ["login"]}],
 "findings": [{"rule_id": "vibescan.rate_limit.login_unlimited", "file": "open/app.py",
               "line": 12, "severity": "high", "confidence": "high"}],
 "must_not": [{"rule_id_prefix": "vibescan.api_auth.", "file_prefix": "guarded/"}],
 "coverage": {"rate_limit": "ran"}}
```

Frameworks: `flask`, `fastapi`, `django` (function views, CBV, DRF router + default
permissions), `express` (multi-file routers, ESM and CJS), `nextjs` (pages and app routers,
middleware matcher, server action), `sveltekit` (`+server`, form actions, `hooks.server`),
`nuxt` (method suffixes, `server/middleware`, `nuxt-security`), plus `edge/` (nginx
`limit_req` + `auth_request`), `unsupported/` (one Sinatra and one Go file only →
`framework_unsupported`), `nothing/` (a CLI script → `no_framework_detected`). The existing
`clean-control` fixture must still produce zero critical/high findings with the analyzer on.

`clean-control` today has `POST /login` without a limiter (`clean-control/app.py:37`) and an
unauthenticated `GET /users/<name>` (`:21`), which M3 would report as **high** and medium. A
careful app limits logins, so the fixture is corrected, not the rule: M3 adds
`Flask-Limiter==3.8.0` to its `requirements.txt`, `limiter = Limiter(get_remote_address,
app=app)` and `@limiter.limit("5 per minute")` on `/login`, and a `session.get("token")` check
with `abort(401)` on `/users/<name>`. The remaining `vibescan.mfa.password_login_without_mfa`
(medium) is accepted; the CI rule is "zero critical/high". `flask-vibe` keeps its smoke
expectations (it gains rate_limit and api_auth findings, which only add).

### 13.3 The sample project as a frozen fixture

`/Users/muhammad.waheed/Desktop/vibescan-sample` is the owner's own intentionally insecure test
material (all secrets fake, `.invalid` hostnames, README warning), so it is licence-clean under
the repo's MIT licence. M3 copies it once, unchanged, to
`backend/tests/fixtures/projects/vibescan-sample/` (≈ 70 files, < 200 KB), adds
`EXPECTED.json` (§14) and a `FROZEN.md` line ("copied from the owner's sample on <date>; edit
only together with EXPECTED.json"). Notes:

- `.gitignore` already negates `backend/tests/fixtures/**`, so `.env.example`, `build`-like
  names and `.github/workflows/` inside it are committed (a nested `.github/` is inert).
- pytest's `norecursedirs = ["fixtures"]` (`pyproject.toml:46`) keeps its `tests/` out of
  collection; ruff excludes `tests/fixtures` (`pyproject.toml:58`).
- The frozen copy is the golden source; the Desktop copy is never read by tests.

### 13.4 Child-process and safety tests

- Real child via `run_hardened` on macOS/Linux/Windows CI: output parses; the scratch `cwd` is
  used; argv starts with `[venv_python(), "-I", "-m", "app.analyzers"]`; env equals
  `scanner_env(...)` (egress test assertion).
- **No import, no execution**: a fixture whose `app/__init__.py`, `sitecustomize.py`,
  `usercustomize.py`, `conftest.py` and `package.json` `postinstall` would each write a marker
  file under the scratch dir; after the analyzer runs, no marker exists, and `app.analyzers`
  resolved to the backend package (the child reports `app.__file__` in `stats`).
- Hostile inputs: 1 MiB single-line JS, 50k nested parentheses in Python and JS,
  invalid UTF-8, a regex-bomb path string, a 10k-route Express file (cap → `truncated`), a
  `urls.py` include cycle, a symlinked `node_modules` (inventory already skips symlinks) — the
  scan finishes `done`, the analyzer is `partial` or `ran`, never the scan `failed`.
- Timeouts: a test-only setting lowers `ANALYZER_SOFT_DEADLINE_S` / `ANALYZER_TIMEOUT_S`; soft
  → `partial` with results; hard → `skipped` / `no_output`, the scan still `done`.
- Cancel during the analyzer phase → `cancelled`, findings deleted, `routes_json == "[]"`.
- Parent validation: a hand-written child output with an unknown rule id, a `..` file, a
  line beyond EOF, control characters, or 17 MiB is rejected or cleaned as §7.3 says.

### 13.5 Integration, API and frontend tests

- `tests/integration/test_routes_api.py`: the endpoint's statuses (`pending`, `not_run` for
  old/`failed`/non-code scans, `ran`), filters, paging, `findings` linking (incl. a row merged
  into a Bandit primary, via the `route_ids` union), 404.
- `tests/integration/test_scan_flow_analyzer.py`: full pipeline on `vibescan-sample` with
  Semgrep unavailable (CI default capabilities, `tests/conftest.py`) and, under the `semgrep`
  marker, available: coverage, `summary.routes`, `scanner.analyzer`, progress never above 99
  before `done`, monotonic, `analyzers` events present.
- Rescan of the same project after editing the fixture copy in a temp dir (add a limiter to
  `/login`): the old `login_unlimited` row is resolved, others carried.
- AI seam: with the fake Ollama (`tests/fakes/ollama.py`), analyzer rows are planned for triage
  and their triage prompt contains the route title.
- Frontend widget tests: Routes view renders badges for each state, filter chips map to
  `flag`, the Findings/Routes switch keeps the URL, coverage footer partial line, phone width
  (360 px) has no horizontal overflow; golden for one route row in light and dark.

## 14. Acceptance

All of §13 green on macOS and on CI (ubuntu + windows, with and without the `semgrep` extra);
`uv run ruff check .`, `ruff format --check .`, `flutter analyze` and the widget tests clean.
Then, on the frozen sample (`backend/tests/fixtures/projects/vibescan-sample/`, Full scan):

**Coverage** (`summary.coverage` / `coverage_reasons`): `rate_limit`, `mfa`, `api_auth` →
`partial` / `framework_unsupported`; `session`, `exposure` → `ran`; no category has
`no_detector`; `email_auth` → `n/a` / `not_applicable`; a grade is shown. Footer: "1 check
skipped (not applicable to uploads) · 3 checks partly ran (some web frameworks aren't analysed
yet)".

**Routes** (`summary.routes`): 49 routes in 5 apps — Flask 13, FastAPI 9, Django 8, Express
17, Next.js 2; `unsupported` = Sinatra, Go net/http, Spring, PHP; `truncated` false.

**Analyzer findings** (rule id, file:line, severity/confidence). Paths are relative to the
sample root; `fl` = `apps/storefront-flask`, `fa` = `apps/orders-fastapi`, `dj` =
`apps/admin-django`, `ex` = `apps/api-express`, `nx` = `apps/web-next`, `ff` =
`config/feature-flags.json`.

| # | Rule id (`vibescan.` omitted) | Location | Sev / conf | What |
|---|---|---|---|---|
| 1 | `rate_limit.login_unlimited` | `fl/app.py:59` | high / high | `POST /login` |
| 2 | `rate_limit.reset_unlimited` | `fl/app.py:129` | high / high | `POST /password-reset` |
| 3 | `rate_limit.login_unlimited` | `ex/routes/auth.js:10` | high / high | `POST /auth/login` (prefix from `server.js:71`) |
| 4 | `rate_limit.reset_unlimited` | `ex/routes/auth.js:32` | high / high | `POST /auth/reset` |
| 5 | `rate_limit.login_unlimited` | `ex/routes/notes.js:13` | high / high | `POST /notes/login-by-filter` (reads `req.body.password`) |
| 6 | `rate_limit.login_unlimited` | `nx/pages/api/session.ts:7` | high / medium | `POST /api/session` |
| 7 | `rate_limit.disabled_by_config` | `ff:4` | medium / medium | `rateLimit.enabled: false` |
| 8 | `mfa.otp_bypass_constant` | `fl/auth.py:29` | high / high | `check_otp` accepts `000000` |
| 9 | `mfa.otp_compare_timing` | `fl/auth.py:31` | low / medium | `expected == supplied` |
| 10 | `mfa.disabled_by_config` | `ff:3` | medium / medium | `mfaRequired: false` |
| 11 | `mfa.password_login_without_mfa` | `fl/app.py:59` | high / medium | admin route `/admin/export` exists; `details.otp_helpers` names `auth.py:check_otp` |
| 12 | `mfa.password_login_without_mfa` | `ex/routes/auth.js:10` | medium / medium | `details.login_routes` includes `notes.js:13` |
| 13 | `api_auth.mutating_route_unauthenticated` | `fl/app.py:98` | high / medium | `POST /cart/restore` |
| 14 | same | `fl/app.py:105` | high / medium | `POST /import/catalog` |
| 15 | same | `fl/app.py:111` | high / medium | `POST /import/feed` |
| 16 | `api_auth.no_auth_layer` | `fa/main.py:19` | high / high | 9 routes, 4 change data |
| 17 | `api_auth.no_auth_layer` | `dj/adminpanel/urls.py:5` | high / high | 8 routes, 3 change data |
| 18 | `api_auth.mutating_route_unauthenticated` | `ex/server.js:61` | high / medium | `POST /calc` |
| 19 | same | `ex/routes/files.js:21` | high / medium | `POST /files/thumbnail` |
| 20 | same | `ex/routes/notes.js:7` | high / medium | `POST /notes/find` |
| 21 | same | `ex/routes/notes.js:19` | high / medium | `DELETE /notes/:id` |
| 22 | `session.cookie_insecure_config` | `fl/app.py:26` | medium / high | Secure and HttpOnly off |
| 23 | `session.token_cookie_flags` | `fl/app.py:72` | medium / high | `session_token` |
| 24 | `session.cookie_insecure_config` | `dj/adminpanel/settings.py:46` | medium / high | Secure, HttpOnly, CSRF Secure off |
| 25 | `session.long_lifetime` | `dj/adminpanel/settings.py:48` | low / high | 365 days |
| 26 | `session.cookie_insecure_config` | `ex/server.js:27` | medium / high | express-session |
| 27 | `session.cookie_insecure_config` | `ex/server.js:34` | low / medium | cookie-session defaults |
| 28 | `session.token_cookie_flags` | `ex/routes/auth.js:17` | medium / high | `token` |
| 29 | `session.token_cookie_flags` | `nx/pages/api/session.ts:10` | medium / high | `vs_session` |
| 30 | `exposure.debug_mode` | `fl/app.py:151` | high / high | merged with #31 and Bandit B104/B201 into one row |
| 31 | `exposure.bind_all_interfaces` | `fl/app.py:151` | low / high | Dockerfile present |
| 32 | `exposure.debug_mode` | `fa/main.py:19` | medium / high | `FastAPI(debug=True)` |
| 33 | `exposure.bind_all_interfaces` | `fa/main.py:106` | medium / high | no Dockerfile; merges with B104 |
| 34 | `exposure.cors_wildcard` | `fa/main.py:20` | high / high | `*` + credentials (origin echoed) |
| 35 | `exposure.debug_mode` | `dj/adminpanel/settings.py:7` | high / high | with `ALLOWED_HOSTS = ["*"]` |
| 36 | `exposure.allowed_hosts_wildcard` | `dj/adminpanel/settings.py:8` | low / high | |
| 37 | `exposure.cors_wildcard` | `dj/adminpanel/settings.py:51` | low / high | no credentials |
| 38 | `exposure.debug_route` | `dj/adminpanel/urls.py:13` | high / high | `/debug/seed/` |
| 39 | `exposure.debug_route` | `dj/adminpanel/urls.py:9` | medium / high | `/diagnostics/ping/` |
| 40 | `exposure.cors_wildcard` | `ex/server.js:20` | medium / high | `cors({origin:'*', credentials:true})` |
| 41 | `exposure.cors_wildcard` | `ex/server.js:22` | medium / high | manual headers |
| 42 | `exposure.bind_all_interfaces` | `ex/server.js:79` | low / high | Dockerfile present |
| 43 | `exposure.admin_console_config` | `ff:6` | high / medium | `basicAuth: "admin:admin"` |
| 44 | `exposure.cors_wildcard` | `ff:5` | medium / low | config |
| 45 | `exposure.debug_mode` | `ff:2` | low / medium | config `debug: true` |

Confidence values are before corroboration; rows that merge with a scanner row on the same line
get +1 step (§8.1). The golden test asserts this table exactly (rule id, file, line,
severity, pre-merge confidence) on the analyzer output, and asserts the stored rows after
persistence for #30/#31 (one row, `evidence.tools` ⊇ `{analyzer, bandit}`).

**Must not appear**: any api_auth finding for `fl/app.py:76` (`/me`, heuristic `jwt.decode`),
`fl/app.py:87` (`/admin/export`, `require_admin(`), `ex/routes/auth.js:22` (`/auth/me`,
`jwt.verify`), `nx/pages/api/preview.ts`; per-route api_auth rows inside `fa/` or `dj/`
(collapsed into #16/#17); `rate_limit.payment_unlimited` for `fa/main.py:50` (webhook);
`mfa.bypass_flag` for the comment at `fl/auth.py:28`; `session.token_cookie_flags` for
`dj/shop/views.py:35` (`last_note`); any analyzer finding in `fl/utils/money.py` or in Ruby,
Go, Java, Kotlin or PHP files.

**Known misses (documented, M3b)**: Sinatra `POST /login` (`apps/reviews-ruby/app.rb:46`), Go
`/token`, Spring and PHP login routes (not inventoried); `document.cookie` token in
`nx/lib/auth.ts:14`.

Manual check (dev Mac, then the Windows PC): upload the sample, Full scan; the waiting screen
shows the Analyzers step; the results page shows the Routes switch with 49 routes; the Flask
app group lists `POST /login` with "Public" (login is allowlisted, so no api_auth finding),
"No limit" and a "2 findings" chip; the coverage footer reads as above; the scan time grows by
under 3 s.

## 15. Left to the builder

- Exact module split inside `app/analyzers/` and the fact-table data structures, as long as
  `analyze()` stays pure and in-process testable.
- Measuring `ANALYZER_BASE_S` / `ANALYZER_BYTES_PER_S` on the dev Mac (and later the Windows
  PC, BACKLOG "re-measure") and tuning the soft deadline if real uploads need it.
- The final wording of titles and remediation text within the templates' meaning (plain
  language, the route spelled out, one-sentence why); OWASP/cheat-sheet links checked to
  resolve.
- Whether `jstok` handles `.vue`/`.svelte` `<script>` blocks for config reads (route files are
  `.js`/`.ts` in all seven frameworks, so it is optional).
- How many identifiers the explicit-marker lists end up with, as long as every addition has a
  positive and a negative test and none matches `get_db`/`limiter`/`cors`.
- The Routes view layout details (spacing, icons, the empty state copy "No routes found — this
  upload has no web framework VibeScan recognises") within the design system (`core/theme/`).
- Whether the parent reads contexts in one `read_contexts` call per file (preferred) or reuses
  M2's batching.

## 16. Backlog (not in M3)

**M3b (rest of the product spec's M3 list)**

- JWT secret scorer (`jwt_secrets`: length, entropy, placeholders, `weak_secrets.txt`, guess
  estimate), including Flask `secret_key`, Django `SECRET_KEY` and express-session `secret`.
- Consolidated CSRF posture finding from `csrf.state` (cookie-authenticated mutating routes
  without protection; suppressed for bearer-only apps).
- BOLA/IDOR heuristic, `state-change-via-get`, `duplicate-route-auth-mismatch`,
  `api-misplacement` (sensitive routes outside the API prefix, static mounts shadowing `/api`),
  `mfa.optional_for_admin`, OTP generated with `random`, `document.cookie` token cookies.
- SVG sanitizer, client secrets (`NEXT_PUBLIC_*`, Supabase `service_role`, Firebase rules),
  compose/Dockerfile config exposure (published DB ports, default credentials, `FLASK_DEBUG` in
  compose), protocols and DoS analyzers, custom Semgrep rules `rules/custom/<c01..c12>` with
  `semgrep --test` golden fixtures and `EXPECTED.yaml`→JSON per fixture project.
- Route adapters for Sinatra, Rails, Spring, Go (`net/http`, gin, echo, chi), Laravel and plain
  PHP, NestJS, Fastify, Koa, Hono; each turns its `framework_unsupported` share into `ran`.
- `smoke_test.py` expectations for `rate_limit` and `api_auth` on `flask-vibe`.

**Cross-lane ideas**

- M4: use `routes_json` in the review pass's marker-window planner instead of
  `ROUTE_MARKER` (`ai/chunking.py:30-34`), and give the AI the route's auth evidence in the
  triage ref (an M4 prompt change and prompt-version bump).
- Findings filter `GET /api/scans/{id}/findings?route=<id>` (today the routes endpoint links
  findings itself).
- SARIF/Markdown exports (M7) include the route inventory as an appendix.
- A routes diff between the previous and the current scan of a project ("2 new routes without
  sign-in since the last scan").
