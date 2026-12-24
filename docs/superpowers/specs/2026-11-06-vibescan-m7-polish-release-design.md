# VibeScan M7 — polish and release (v1.0.0)

Date: 2026-11-06. Status: draft for approval. Written from the approved product spec
`docs/superpowers/specs/2026-10-16-vibescan-design.md` (§7 API table rows for
`POST /api/scans/{id}/findings/bulk`, `GET /api/scans/{id}/diagnostics` and
`GET /api/scans/{id}/report.{json,md,sarif}`, the §7 file-viewer rule, §14 "Exports", §15 routes
`/scans/:id/diagnostics` and `/about`, the §15 upload-progress note, §16, §17, §18 M7, §19
verification, §20 risks 7–8, §21 item 9), the design-pass spec (HIG principles, themes, glass,
the waiting screen, the accessibility baseline), the M2, M4, M3, M5 and M6 specs, the four binding
contracts (`plans/2026-10-16-00-interface-contract.md`, `plans/2026-10-29-00-design-pass-contract.md`,
`plans/2026-10-30-00-m2-m4-contract.md`, `plans/2026-11-04-00-m3-m5-m6-contract.md`, rulings R1–R108),
`plans/REVIEW-NOTES.md`, `docs/superpowers/BACKLOG.md` and the code on `main` v0.4.0 (`94e21c2`).

M7 is the last milestone. It ships the features the product spec parked for the end (exports,
bulk triage, the diagnostics screen, real upload progress), folds in the small items the M5/M6
reviews deferred, removes the one dependency the design pass made pointless (Lottie), halves the
committed web bundle, writes the three documents a stranger needs (README, SECURITY.md,
THIRD_PARTY_NOTICES.md), and ends with a clean Windows run and the `v1.0.0` tag.

The controller fixed the shape of this milestone before this document was written; those
decisions are written in below as decided and marked **(controller)**. Where this document makes
a call of its own it says **(author)**; the calls most worth overruling are collected in §19.
Open questions that only the owner can answer are in §20; there are three.

Where this document and the product spec differ, this document says so in place and gives the
reason. The differences, in one list:

| Product spec | This spec | Why |
|---|---|---|
| §15 three Lottie files, `assets/lottie/LICENSES.md`, credits dialog; §21 item 9 | No Lottie. The `lottie` package leaves `pubspec.yaml`; the design pass's own Sonar mark, loader and arcs stay (§9) | The design pass replaced every animation with drawn ones (`sonar_loader.dart`, `sonar_mark.dart`); `dead_code_test.dart` already forbids `package:lottie` and `assets/lottie/`; a dependency nothing imports is only licence text and bundle weight (controller) |
| §7 `POST /api/scans/{id}/findings/bulk {rule_id, status}` | `{status, note?, finding_ids?: [...], rule_id?: str}` — one of `finding_ids` or `rule_id`, ≤ 500 ids (§6) | Multi-select in the list needs ids; "this rule everywhere" needs the rule form; both in one endpoint (controller) |
| §7 "If a file viewer is added (M7) …" | No file viewer. No endpoint returns raw uploaded bytes (§3) | Out of scope; the rule stays binding for the exports, which are *generated* text, never archive bytes |
| §8 step 8 "Windows Job Objects deferred to M7 as optional hardening" | Already shipped in M2 (`backend/app/jobs/winjob.py`); M7 documents it in README and SECURITY.md | Nothing to build |
| §14 "Exports: JSON, Markdown, SARIF 2.1.0" | The same three, as attachment downloads with fixed names, size caps and cleaned text; non-code scans export too (§5) | The brother downloads a file; a penetration-tester reader loads SARIF into a viewer |
| §15 `/about (licences, credits)` | `/about` with the version, "what it never does", Flutter's licence page for the Dart side, the Python package table from `GET /api/about`, credits (§14) | Same page, concrete contents |
| §18 "clean Windows VM run of `setup.cmd`" | The user runs it on the brother's PC or a clean VM; the tag waits for that run (§17) | The dev Mac has no Windows VM; CI's `setup-windows` job is the automated stand-in |

## 1. Intent and why

Six milestones built a scanner that works. What it still lacks is everything that makes a tool
*finished* in the eyes of the two people it is for.

For the brother: a progress bar that moves while a 150 MB archive uploads instead of an
indeterminate stripe; a way to mark forty identical "assert used" findings as not an issue in one
go rather than forty taps; a page that says, plainly, which files were skipped and why when a
scan comes back thinner than expected; a README that walks him from "Download ZIP" to "Setup
complete" with the exact words his screen will show; and a bundle that does not drag 36 MB of
unused WebAssembly through every `git clone`.

For a portfolio reader: SARIF export (the format every code-scanning platform ingests), a
Markdown report they can paste into an issue, a `SECURITY.md` with an honest threat model, a
`THIRD_PARTY_NOTICES.md` that proves the licences were looked at, an `/about` page, a tagged
`v1.0.0`, and a release checklist that shows the thing was verified on the platform it targets.

Nothing in M7 adds a detector. Every change is either visible polish, an export of what already
exists, a document, or a size/CI housekeeping item. That is deliberate: the last milestone must
converge, and a milestone that converges is one where every task can be reviewed against a spec
line in under an hour.

## 2. Goals, non-goals, anti-goals

**Goals**

1. **Exports.** `GET /api/scans/{id}/report.sarif` (SARIF 2.1.0), `report.md` (human
   Markdown) and `report.json` (the scan plus every finding), all three as attachment downloads
   with a fixed file name, a size cap and every scanner/AI/DNS string cleaned. Code, network and
   email scans all export. An **Export** menu on both results pages (code and non-code).
2. **Bulk triage.** `POST /api/scans/{id}/findings/bulk` by ids (≤ 500) or by rule id;
   multi-select in the findings list behind a *Select* toolbar button, select-all-in-view, a
   sticky action bar with the status choices, an undo toast; and "Not an issue — this rule
   everywhere" on the expanded finding. Statuses set in bulk carry over on rescan exactly like
   single edits (R24/R45/R46, `CARRY_STATUSES`).
3. **Diagnostics screen.** `/scans/:id/diagnostics` renders the existing
   `GET /api/scans/{id}/diagnostics`: files skipped and why, rules loaded per tool, scanner
   errors, timings per phase, AI call counts, the analyzer block, the kind blocks of non-code
   scans, the full event log. One button copies it as plain text. Linked from the results header
   overflow menu, from the failed-scan verdict and from the step log.
4. **Real upload progress.** XHR `upload.onprogress` through `package:web` on Flutter web; the
   `ApiClient.upload` call keeps its shape and gains progress and cancel; a determinate bar with
   "12 MB of 48 MB · 2.1 MB/s"; Cancel aborts the request; the transport is a seam so widget
   tests script the progress events.
5. **The deferred M5/M6 frontend items**: `ScanKindUi.waitingExtra` (the network "Connections ·
   limit" line), a filter hook in `NonCodeResultsShell` so a port's Issues count filters the
   list, a kind-level status-label override, and email record cards that render full
   `FindingRow`s. Plus the backend item: old network and email scans are purged by age (R101
   amended by R118).
6. **Bundle size.** `backend/static/web` from 43 MB to about 14 MB by pruning the CanvasKit
   variants the bootstrap never loads and every `*.symbols` file, in `ci.yml` and both
   `scripts/build_frontend.*`, with the "Committed bundle equals the build" gate comparing the
   pruned tree. `build_frontend.ps1`'s copy/prune/stamp half runs once on `windows-latest`.
7. **Responsive and accessibility pass**: dashboard, results (both shells) and settings at
   360–430 px and at 1440 px and wider — no horizontal page scroll, tables scroll inside their
   card — checked by widget tests at those widths; keyboard focus order and semantics labels on
   every new control.
8. **Documents**: README rewritten for the brother and for a portfolio reader (with the exact
   setup prompts, placeholder screenshots and the list of screens to capture), `SECURITY.md`,
   `THIRD_PARTY_NOTICES.md` generated by `scripts/third_party_notices.py` and checked by CI.
9. **Release**: version `1.0.0` in one place, `/about`, release notes, the §19 verification
   items mapped to who runs them, the tag after the user's clean Windows run.

**Non-goals (M7)**

- A file viewer endpoint or any endpoint that returns uploaded bytes.
- Chunked uploads above the 200 MB ceiling; a passphrase lock; notebook scanning; AI explainers
  beyond what M4 shipped; new detectors or rules (all stay in BACKLOG, owner decision).
- Trickle finding events and the `nosemgrep`/`nosec` counter meta finding (the two "Deferred from
  M2" items that are not cheap; §10.8 says why). The third, rule-family tables for Semgrep
  prefixes, **is** in (M7-F08).
- Server-side filter semantics for bulk triage (`{filter: {...}}` bodies). The UI selects ids.
- A Windows Flutter build in CI (only the copy/prune/stamp half of `build_frontend.ps1` runs
  there; §12.4).
- Editing the product spec beyond striking §21 item 9 (M7-D03).

**Anti-goals (never, in any milestone)**

- Exports that render as HTML or SVG, or that carry raw archive bytes, or that embed a string a
  scanner, the model or a DNS answer produced without passing it through the clean/escape
  helpers. A SARIF or Markdown file is opened by other tools; it must not be a vector.
- A bulk endpoint without a hard per-request limit, or one that reaches rows outside the scan in
  the path.
- Any network call added by M7: the About page, the notices script and the diagnostics page are
  all local; the notices script reads the synced environment and the pub cache, never the
  internet.
- Executing uploaded code, in any export path (no rendering of notebooks, no template engines
  over user text).

## 3. Constraints

- **One lane, one branch** (controller): `plan/m7` from `main` `94e21c2`; task branches
  `feat/m7-<TASK-ID>` (for example `feat/m7-F03`); mixed backend and frontend tasks run by
  subagents on Fable; the controller merges each task into `plan/m7`; one PR to `main` at the
  end; one bundle rebuild after the last task lands on `plan/m7` (R37).
- **CI budget ≈ 150 billable minutes for M7** (controller): a frontend-only run ≈ 5 minutes, a
  `scope: backend` dispatch ≈ 20, a full six-job run ≈ 28 (Windows minutes bill at 2×). Rules:
  frontend tasks ≤ 3 CI runs each and ≤ 10 for the lane in total; backend tasks gate locally
  (`uv run pytest -q`, `ruff check`, `ruff format --check`) and never trigger the backend matrix
  by themselves; one mid-lane `scope: backend` dispatch after the last backend task; one full run
  on the PR; the `main` push after the merge. The plan is in §18.3.
- **No Flutter locally** (owner's dev Mac: endpoint security removes the binary). CI is the only
  Dart check, so every frontend task batches its fixes before pushing, and widget tests are
  written to be right the first time: no golden images, deterministic clocks (`clockProvider`),
  fake `ApiClient`s, fixed window sizes.
- **Contracts R1–R108 stay binding and cumulative.** M7 adds R109–R127 (§15, and the contract
  file `plans/2026-11-06-00-m7-contract.md`). Additive API only: no field renamed, retyped or
  removed; ISO-8601 UTC `Z`; the error envelope `{error: {code, message, hint}}` with a
  plain-language hint on every new code.
- **Ownership after M3/M5/M6 ends with M7**: a single lane may edit any file, but the
  block-scoped habit stays (one feature's change inside its own block; shared files get appends,
  not rewrites). Files frozen by the M3/M5/M6 contract (`db/migrations.py`, `db/models.py`,
  `jobs/kinds.py`, `netpolicy.py`, `attest.py`) are **not** touched by M7: no schema change is
  needed (§4), so `SCHEMA_VERSION` stays 4.
- **Never commit `backend/static/web/**` or `.build-stamp` from a task branch** (R37). The
  rebuild is one controller-run commit on `plan/m7` (M7-R01) before the PR.
- **Security rules every M7 feature keeps**: downloads are `text/*` or `application/*+json`,
  never `text/html` or `image/svg+xml`; `X-Content-Type-Options: nosniff` (already global);
  `Content-Disposition: attachment` with an ASCII file name the server chooses; no endpoint
  returns uploaded bytes; every string from a scanner, the model, a banner or a DNS record passes
  `clean_text()` (backend, §5.1) before it enters an export and `escapeControlChars` (frontend)
  before it is drawn; the bulk endpoint is capped at 500 ids / 5,000 rows per request and scoped
  to the scan in the path; `X-VibeScan: 1` on every mutating route (existing middleware).
- **The brother never reads documentation** (design pass §3): every new state explains itself
  in the UI; the README is for the moment *before* he has a UI.

## 4. What exists already (main v0.4.0 @ `94e21c2`)

| Area | State on main | M7 consequence |
|---|---|---|
| Exports | Nothing. The design pass's verdict row has an **Export** action "disabled with a tooltip until M7 ships exports" (design pass §6.1). `FindingOut` carries everything an export needs: `fingerprint` is on the ORM row (v2 `2:` prefix, `s:` for subject rows, R67), `evidence` (dict, with `tools`, `subject`, `location`, `port`, `name`, `record` depending on the tool), `remediation` (template text, why/fix split by the first paragraph), `ai` (`FindingAiOut`: verdict, confidence, reason, explanation, fix, severity_change, grounding). `ScanOut.summary` holds `risk`, `grade`, `incomplete`, `by_severity`, `by_category`, `by_tool`, `coverage`, `coverage_reasons`, `scanner_errors`, `files_scanned`, `languages`, `routes`, `network`, `email`. | §5 builds on the serializers, never on raw rows; the Export action is wired, not redesigned. |
| Triage | `PATCH /api/findings/{id} {status, note?}` sets `status_changed_at` only on a real change; `FindingStatus` has six values; `CARRY_STATUSES = (false_positive, accepted_risk, dismissed)`; `match_previous` ties rescans. `FindingRow` has *Mark as fixed* / *Not an issue* / *Reopen* (keys `triage-fixed`, `triage-false-positive`, `triage-reopen`). No bulk endpoint, no multi-select. | §6 adds the endpoint beside `PATCH` in `api/findings.py` (same transaction shape) and the UI on top of `FindingRow`. |
| Diagnostics | `GET /api/scans/{id}/diagnostics` → `DiagnosticsOut {files[FileOut], events[all], scanner{bandit, semgrep, analyzer?: ScannerStatsOut}, hooks, extra}`; `ScannerStatsOut` has `extra="allow"` so M2's `jobs`, `rules`, `rules_missing` keys pass through; `extra` carries `inventory_steps`, `network`, `dns`. No Dart model, no page. | §7 is frontend-only plus one additive field (R114). |
| Upload | `ApiClient.upload(filename, bytes)` → `http.MultipartRequest`; `new_scan_page.dart` shows `stage: 'Uploading 48 MB...'` with an indeterminate `LinearProgressIndicator`; `kMaxUploadBytes = 200 MiB`; `package:web` is already a dependency (`platform_prefs_web.dart` uses it with a stub twin). | §8 keeps the call site and swaps the transport. |
| Lottie | `lottie: ^3.6.1` in `pubspec.yaml`; `scaffold_test.dart` requires the line; `dead_code_test.dart` forbids `package:lottie` and `assets/lottie/`; no import anywhere. | One pubspec line, one test line, a lock refresh in CI (§9). |
| Job Objects | `jobs/winjob.py` (ctypes, kill-on-close job per scanner tree, total functions, one warning on failure); exercised by CI's `-Mode kill -Grandchild` check. | Documented, not changed. |
| Scan kinds UI | `ScanKindUi {kind, label, icon, enabled, form, steps, resultsSections, codeResultsCards, coverageCopy, stateLine}`; `NonCodeScanView` (steps, last message, `EgressTail`, Stop now); `NonCodeResultsShell` (header, grade, `CountTiles`, coverage lines, kind sections, flat `FindingRow` list of 200). Network: `networkStateLine` composes the *label* and the reason in one string because there is no label override; `TargetsPortsSection` shows an Issues count with nowhere to send a tap; email `record_card.dart` shows issue titles only. | §10.1–10.4 add the four slots the lanes asked for. |
| Retention | `cleanup.sweep` clears code-scan workspaces after `retention_hours` (R49) and skips non-code rows (R65/R101); `purge_scans` deletes a scan with `AiCall, FindingAi, AiRun, Attestation, Finding, ScanEvent, ScanFile` (R55). | §10.5 adds an age pass for non-code rows through `purge_scans`. |
| Bundle | `backend/static/web` = 44 MB: `canvaskit/` 36 MB (`canvaskit.*`, `chromium/`, `webparagraph/`, `skwasm*`, `wimp*`, six `*.symbols` files totalling 8.2 MB), `main.dart.js` 3.5 MB, `assets/` 3.6 MB (fonts 2.3 MB, `NOTICES` 1.3 MB). `flutter_bootstrap.js`'s `buildConfig.builds` lists one build: `dart2js` + `canvaskit`. The loader picks `chromium/canvaskit.wasm` on Chromium browsers unless `canvasKitVariant: "full"`. | §12: prune to one variant. |
| CI | Push globs `feat/m3-**`, `feat/m5-**`, `feat/m6-**`, `plan/m3-m5-m6**`; `tests/unit/test_ci_workflow.py` pins job names, runner images and action majors; bundle gates PR/main only; the merge-base fallback (R93) names `origin/plan/m3-m5-m6`. | §18.2: globs for M7, merge-base `origin/plan/m7`, the prune step, the notices check, the Windows script step. |
| README | Quick start, download table, uninstall, troubleshooting table, Safety ("See `SECURITY.md` (coming)"), License. `tests/unit/test_readme.py` pins 27 load-bearing strings and the section order Quick start → Troubleshooting → Safety. | §13.1 rewrites around the pinned strings; the test is extended, never loosened. |
| Version | `backend/pyproject.toml` `version = "0.1.0"`, `frontend/pubspec.yaml` `version: 0.1.0`; the git tag `v0.4.0` is the only release number; `HealthOut` has no app version. | §14.1. |
| Licences | Python: `uv.lock` names 86 packages (dev included); the synced env's `*.dist-info/METADATA` carry `License`/`License-Expression`/classifiers and licence files. Dart: `frontend/pubspec.lock`; Flutter's build writes `assets/NOTICES` (every package licence text, 1.3 MB) into the bundle; `~/.pub-cache/hosted/pub.dev` on the dev Mac holds the packages' LICENSE files when they were fetched once (the controller's brief says they are not reliably there; §13.3 therefore never depends on them). | §13.3. |

## 5. Exports (`backend/app/findings/export.py`, `backend/app/api/reports.py`)

### 5.1 The download rules (shared by all three formats)

`GET /api/scans/{id}/report.{fmt}` with `fmt ∈ {json, md, sarif}`; one route
`/{scan_id}/report.{fmt}` in a new optional router module `app/api/reports.py` (added to
`OPTIONAL_ROUTER_MODULES`, R78 pattern). Any other `fmt` → `422 unsupported_format`
("That report format is not available", hint "Use json, md or sarif"). Unknown scan → the
existing `404 not_found`. A scan whose status is `queued` or `running` → `409 scan_not_finished`
("The scan is still running", hint "Export it once it has finished"). `done`, `failed` and
`cancelled` scans export (a failed scan has no findings after R42; its report says so).

Response, every format:

- `Content-Type`: `application/json; charset=utf-8` (json), `text/markdown; charset=utf-8` (md),
  `application/sarif+json; charset=utf-8` (sarif). Never `text/html`, never `image/svg+xml`.
- `Content-Disposition: attachment; filename="vibescan-<project>-<scan8>.<ext>"` where
  `<project>` = `export_slug(display_name)`: NFKD, ASCII letters and digits kept, every other run
  of characters becomes one `-`, lower-cased, trimmed of `-`, at most 40 characters, `scan` when
  empty; `<scan8>` = the first 8 characters of the scan id. ASCII only, so no `filename*` form.
- `Cache-Control: no-store`; `X-Content-Type-Options: nosniff` (global middleware);
  `Content-Length` set (the body is built in memory, §5.6 caps it).
- The body is produced by a pure function per format in `findings/export.py`
  (`render_json(bundle) -> bytes`, `render_markdown(bundle) -> str`, `render_sarif(bundle) ->
  dict`) over one `ExportBundle` the router assembles: the `ScanOut` dict (`scan_to_out`, events
  omitted), the project name, every `FindingOut` dict of the scan in export order (severity
  desc, then file, then line, then id; AI blocks loaded through the registered loaders, R18),
  `DiagnosticsOut`'s `scanner` map, the app version and `generated_at`. Rendering is
  `asyncio.to_thread`.
- **Cleaning.** `export.clean_text(s, *, multiline=False) -> str`: NFC, `\r\n`/`\r` → `\n`,
  every character matched by `textcheck.FORBIDDEN_CONTROLS` removed except `\n` and `\t` when
  `multiline` is true (snippet, context lines, remediation, AI explanation and fix, notes); a
  value over its cap is cut and suffixed `…` (title 300, message 300, file 500, rule id 200,
  note 4,000, snippet 2,000, each context line 500, remediation 8,000, AI text 4,000 each, evidence
  JSON 8,000 after `json.dumps(sort_keys=True)`). Every string that reaches a renderer has been
  through it; the renderers assert it in debug (`__debug__`) by re-checking the regex.
- Nothing in an export comes from the workspace or the archive: snippets and context come from
  the stored rows (`snippet`, `context_json`), exactly as the UI shows them.

### 5.2 `report.json`

```
{
  "vibescan": {"version": "1.0.0", "format": "vibescan-report/1", "generated_at": "<iso>"},
  "scan": <ScanOut without "events">,
  "project": {"id": ..., "name": ...} | null,
  "scanner": <DiagnosticsOut.scanner>,
  "findings": [<FindingOut>, ...],            # export order, cleaned, with "fingerprint" added
  "truncated": false | {"shown": 5000, "total": 7312}
}
```

`FindingOut` gains no field on the API; the export adds `fingerprint` to each finding object
(the row's stored fingerprint) because SARIF and JSON consumers correlate on it. `report.json`
is the machine-readable twin of what the UI shows, so a bug report can carry the whole scan.

### 5.3 `report.sarif` (SARIF 2.1.0)

Top level: `{"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0",
"runs": [...]}`. **One run per tool** that has at least one finding, in the fixed order
`bandit`, `semgrep`, `analyzer`, `ai`, `network`, `email`; a scan with no findings emits one run
for the kind's primary tool (`semgrep` or `bandit` for code, else the kind) with empty
`results` so viewers show "0 results" rather than an invalid file.

Per run:

- `tool.driver`: `name` ("Bandit", "Semgrep", "VibeScan analyzers", "VibeScan AI review",
  "VibeScan network check", "VibeScan email check"), `version` (the scanner version from
  `capabilities.json` for Bandit/Semgrep; the app version otherwise), `informationUri`
  (`https://github.com/muhammadumer-waheed/vibescan`), `semanticVersion` = `version`,
  `rules[]` built from the distinct `rule_id`s of the run: `{id, name (rule id), shortDescription
  {text: the first finding's title}, fullDescription {text: the remediation's first paragraph},
  help {text: whole remediation, markdown: whole remediation}, defaultConfiguration {level: from
  the severity most of the rule's rows carry}, properties {category, cwe?, owasp?, tags:
  ["security", "vibescan/<category>"]}}`; `properties.vibescan = {scan_id, kind, mode, grade,
  risk, incomplete, by_severity, coverage, coverage_reasons, display_name, project}` on
  `run.properties`.
- `automationDetails = {id: "vibescan/<scan_id>/<tool>", description: {text: "<display_name>
  · <kind> scan · <finished_at>"}}`; `invocations = [{executionSuccessful: scan.status ==
  'done', startTimeUtc, endTimeUtc, properties: <ScannerStatsOut of the tool, when present>}]`;
  `originalUriBaseIds = {"%SRCROOT%": {"description": {"text": "root of the uploaded archive"}}}`
  for code runs only; `columnKind: "utf16CodeUnits"`.
- `results[]`, one per finding: `ruleId`, `ruleIndex`, `level` (critical, high → `error`;
  medium → `warning`; low → `note`; info → `none`), `kind: "fail"`, `message {text: title}`,
  `locations` (§5.3.1), `partialFingerprints {"vibescan/v2": fingerprint}` (the stored
  fingerprint, whichever prefix it has), `properties {severity, severity_static?,
  severity_ai?, confidence, category, source_tool, status, status_changed_at?, resolved_at?,
  note?, cwe?, owasp?, evidence (the cleaned dict), ai: {verdict, confidence, grounding,
  reason, severity_change}?}`, `fixes` absent (text fixes live in `help`), and for a triage
  status in `CARRY_STATUSES` a `suppressions: [{kind: "external", status: "accepted",
  justification: "Marked <label> in VibeScan on <date>"}]` (labels: "not an issue",
  "accepted risk", "dismissed"); `fixed` rows keep `kind: "fail"` with `properties.status =
  "fixed"` and `baselineState: "absent"` is **not** claimed (the row was found in this scan).
- `taxonomies`: one CWE taxonomy per file (`{name: "CWE", taxa: [{id: "CWE-89", name:
  "CWE-89"}]}` for the ids that occur) so viewers group by CWE; `relationships` on each rule
  to its taxon.

**5.3.1 Locations.** Code rows: `[{physicalLocation: {artifactLocation: {uri: <rel path
percent-encoded per segment, forward slashes, no leading slash>, uriBaseId: "%SRCROOT%"},
region: {startLine, endLine (= startLine when null), snippet: {text: snippet}}},
logicalLocations?: [{name: evidence.function}] when present}]`; a row with `line_start` null
has no `region`. The inventory already refuses `..`, absolute and drive-letter paths, and
`clean_text` removed controls, so the uri is safe; a path that still fails
`urllib.parse.quote(..., safe="/")` round-trip is replaced by `unknown-path` with
`properties.path_dropped = true`. Non-code rows (network, email): `artifactLocation.uri =
quote(evidence.subject or evidence.location, safe=":/@._-")` with no `uriBaseId` and no
`region`, plus `logicalLocations: [{name: subject, kind: "resource"}]`; the raw subject stays in
`properties.evidence.subject`. SARIF requires a string there and a viewer shows it verbatim; no
viewer dereferences it.

### 5.4 `report.md` (human Markdown)

Order, exact headings:

```
# VibeScan report — <display name>

<kind label> scan · <mode> · finished <finished_at local-free ISO> · VibeScan 1.0.0
Project: <project name>   (code scans)

## Grade: <grade or "not graded">  ·  Risk <risk>/100

| Severity | Count |      (critical…info; zeros included)
| Category | Count |      (categories with ≥ 1 finding, spec order)

### Coverage
- <category label>: ran | skipped — <reason copy> | not applicable | partial — <reason copy>
- Files scanned: N · Languages: …        (code scans)
- Scanner notes: <scanner_errors, each cleaned, as a bullet>  (only when present)
- Only <shown> of <total> findings are listed (export limit).   (only when truncated)

## Findings

### Critical (n) / High (n) / Medium (n) / Low (n) / Info (n)     (each present level)

#### <title>  `<severity>` · <category label> · <status label>
- Where: `<file>:<line_start>[-<line_end>]`      (code)  |  Subject: `<subject>`  (non-code)
- Rule: `<rule_id>` (<tool>) · Confidence: <confidence> · CWE-<n> · <owasp>
- Note: <note>                                   (when set)
- AI: <verdict> (<confidence>, <grounding>) — <reason>     (when present)

```<language or text>
<snippet>
```

> **Why.** <remediation first paragraph>
> **Fix.** <rest of the remediation>

## Network / Email tables   (non-code scans only; §5.5)

## About this report
Generated by VibeScan <version> on this computer. Nothing was sent anywhere. Findings from
static analysis can be wrong; a status of "not an issue" in VibeScan is recorded above.
```

Markdown escaping is a separate pure helper `md_inline(s)` (backslash-escapes `\ ` * _ ~ [ ] ( )
< > # | ` `` and turns `\n` into a space) for titles, labels, notes, rule ids and table cells;
`md_fence(text)` picks a backtick fence one longer than the longest backtick run inside the text
and strips a leading `~`/`` ` `` line; the snippet's language tag comes from the file extension
through a fixed allow-list (`py js ts tsx jsx php go java rb dart yaml json toml ini env
dockerfile sh ps1 html css sql` else `text`). Remediation text is a blockquote of **cleaned,
HTML-neutralised** text (`<` → `&lt;`, `>` at line start → `&gt;`): it is template or vendor-rule
prose and may contain its own Markdown (lists, inline code), which is kept. AI explanation and fix
text, when the user later asks for them (not in M7's MD body — only the verdict line is), would
go in a fence; the verdict line passes `md_inline`. URLs are never auto-linked: a bare URL in a
title or note is wrapped in a code span by `md_inline` (`https?://\S+` → `` `…` ``), the same rule
M5 applied to banners.

### 5.5 Non-code scans

The same three endpoints. `report.json` is unchanged in shape (the `scan` carries `kind`,
`target` and the kind block). SARIF: §5.3.1 locations, `tool.driver.name` per kind, no
`%SRCROOT%`. Markdown adds, after the findings:

- Network: `## Targets & ports` — one table per target from `summary.network.targets[]`
  (M5 §9.7 `network_json` summary shape as served by `ScanOut.network`): Port · State · Service
  · Product/version · TLS grade · Issues; then `### Connections` "N connections, M HTTP requests,
  K TLS handshakes · scope <scope> · attested <created_at>".
- Email: `## Records` — per domain a table Record · State · Source · Value (the raw record in a
  code span, cut at 500) from `summary.email` (M6 §9.3 shape), then `### Lookups` "N queries,
  M answered, K timed out" when live.

The kind blocks are read defensively (`dict.get`, type checks); a block that is missing or
malformed yields the line "Details for this check were not stored" instead of an error.

### 5.6 Caps

`EXPORT_MAX_FINDINGS = 5000`: the bundle holds the first 5,000 in export order and
`truncated = {shown, total}`; SARIF puts `truncated` in `run.properties.vibescan`, Markdown prints
the Coverage bullet. `EXPORT_MAX_BYTES = 64 MiB` is a last-resort guard: the renderer measures
the encoded body and, when it is larger, re-renders with the finding list halved until it fits,
recording `truncated` likewise (with the per-field caps of §5.1 the first pass is ≈ 12 KB per
finding worst case, so 5,000 rows ≈ 60 MB; in practice reports are under 2 MB). A body that is
still too large at 0 findings is a bug and answers `500` with the normal envelope.

### 5.7 Frontend: the Export menu

`features/results/export_menu.dart`: `ExportMenu(scanId, enabled)` is a `MenuAnchor` (key
`results-export`) with a `FilledButton.tonalIcon` "Export" (`Icons.download_outlined`) and
three `MenuItemButton`s "SARIF (for code-scanning tools)", "Markdown (readable report)",
"JSON (everything)" (keys `export-sarif`, `export-md`, `export-json`). Choosing one calls
`ref.read(downloadOpenerProvider)(uri)` with `Uri.base.origin + /api/scans/<id>/report.<fmt>`
(the id percent-encoded as `_seg` does). `core/platform_download.dart` exports
`typedef OpenDownload = void Function(Uri)` with the conditional import pair
`platform_download_web.dart` (creates an `HTMLAnchorElement` with `href` and the `download`
attribute set, appends it, clicks it, removes it — the attachment header does the rest, no new
tab, no navigation) and `platform_download_stub.dart` (a no-op that records nothing). Tests
override `downloadOpenerProvider` to capture the URI.

Placement: the verdict row's existing Export action (code results) becomes this menu; the
non-code shell's header gets the same menu beside the title. `enabled` is false while the scan
is active (tooltip "Available when the scan has finished"), true for `done`, `failed` and
`cancelled`. After a tap a snackbar says "Your browser is downloading vibescan-<project>-<scan8>.<ext>"
(the slug is computed client-side by the same rules; the test asserts both sides agree on three
fixtures: "Shop (2).zip" → `shop`, "Ünïcode – Test" → `unicode-test`, "" → `scan`).

### 5.8 Errors and copy

| Situation | API | UI |
|---|---|---|
| Scan running | `409 scan_not_finished` | Menu disabled with the tooltip |
| Unknown format | `422 unsupported_format` | Not reachable from the UI |
| Scan gone | `404 not_found` | Snackbar: the escaped API message + hint |
| Browser blocks the download | — | Nothing to detect; the snackbar wording says "is downloading", not "downloaded" |

### 5.9 Security notes

- Never HTML or SVG; attachment disposition; nosniff; server-chosen ASCII file name; no
  `Content-Type` guessed from a user string.
- No workspace read, no archive read: a swept scan (`code_available: false`) exports exactly as
  an unswept one.
- Every scanner/AI/DNS string: `clean_text` (controls, bidi, length) then the format's escaper
  (`json.dumps` with `ensure_ascii=False` and `allow_nan=False`; `md_inline`/`md_fence`; SARIF
  is JSON). Fingerprints and ids are regex-checked (`^[0-9a-f:.x]{1,80}$`).
- The endpoint is a GET with no side effects, no query parameters, no user-supplied names.
- Export never includes `ai_calls.response_text`, prompts, or the raw model reply (provenance
  stays in the UI's prompt viewer).

### 5.10 Tests

Backend (`tests/unit/test_export.py`, `tests/integration/test_reports_api.py`):

- `export_slug` table (12 cases incl. bidi, emoji, 200-char names, Windows reserved names).
- `clean_text`: every `FORBIDDEN_CONTROLS` class removed, `\n`/`\t` kept only with
  `multiline`, caps applied with `…`.
- SARIF: validates against the vendored `sarif-2.1.0` schema subset test (a 200-line
  hand-written structural check: required keys per object, enums for `level`/`kind`), one run
  per tool in order, rule dedupe, level mapping table, locations for a code row, a file-less
  analyzer row, a network row and an email row; `partialFingerprints`; suppressions for the three
  carried statuses; truncation at a patched `EXPORT_MAX_FINDINGS = 3`.
- Markdown: golden file per fixture (`tests/fixtures/exports/{code,network,email,failed}.md`),
  `md_inline` and `md_fence` edge cases (``` inside snippet, `|` in titles, `<script>` in a
  remediation, a title that is only `#`).
- JSON: round-trips through `json.loads`, `findings[i].fingerprint` present, `truncated` shape.
- API: headers (content type, disposition, cache-control, nosniff), 409 on a running scan,
  422 on `report.xml`, 404, non-code scans, a 5,001-finding seeded scan truncates, body size of
  the seeded scan < 2 MB, `X-VibeScan` not required (GET).

Frontend (`test/features/results/export_menu_test.dart`): menu items, disabled while active,
the captured URI per format, the snackbar text, keyboard activation (focus the button, press
Enter, arrow to the second item, Enter → the md URI), semantics label "Export report".

## 6. Bulk triage

### 6.1 Endpoint

`POST /api/scans/{id}/findings/bulk` (router `app/api/findings.py`, beside `PATCH`; the
`/api/scans/{id}/...` prefix is the product spec's and keeps the scan scope in the path).

```python
class BulkTriageIn(BaseModel):                     # api/schemas.py; extra="forbid"
    status: FindingStatus
    note: str | None = Field(default=None, max_length=4000)
    finding_ids: list[int] | None = Field(default=None, min_length=1, max_length=BULK_IDS_MAX)
    rule_id: str | None = Field(default=None, min_length=1, max_length=200)
    # exactly one of finding_ids / rule_id: a model_validator raises
    # "Give finding_ids or rule_id (one of them)" otherwise; ids must be unique and 1..MAX_SQLITE_INT

BULK_IDS_MAX = 500          # same ceiling as POST /api/scans/delete (R48)
BULK_RULE_MAX = 5000        # rows one rule_id request may touch

class BulkTriageOut(BaseModel):
    updated: int                                   # rows whose status changed
    unchanged: int                                 # matched rows already in that status
    not_found: list[int]                           # ids not in this scan (ids form only)
    changed: list[BulkChangedOut]                  # {id, from: previous status}; every updated row
```

Semantics, one transaction (`asyncio.to_thread`, as `_patch`):

- The scan must exist (`404 not_found`); its status does not matter (a running scan's rows can
  be triaged, as with `PATCH`).
- **Ids form**: rows are selected with `Finding.id IN (...) AND Finding.scan_id == scan_id`;
  ids that match nothing in *this* scan go to `not_found` (never a 404 for the whole request,
  mirroring R48). **Rule form**: `Finding.rule_id == rule_id AND scan_id == scan_id`, every
  `source_tool` (rule ids are tool-scoped by construction: `B###`, dotted Semgrep ids,
  `vibescan.*`); more than `BULK_RULE_MAX` rows → `409 too_many_findings` ("That rule has more
  than 5,000 findings in this scan", hint "Narrow it down with the filters and select them in
  pages").
- For each matched row: when `status != row.status`, set `status` and `status_changed_at =
  now` (one `utcnow()` per request so every row carries the same stamp) and count `updated`;
  otherwise `unchanged`. When `note` is in `model_fields_set`, `row.note = note` on **every**
  matched row (changed or not; `null` clears). `resolved_at` is never touched.
- The update is one `UPDATE … WHERE id IN (chunk)` per status group of 500 ids, after reading
  `(id, status)` for `changed`; the read and the write are in the same transaction.
- `changed` is complete (≤ 5,000 entries × ~20 bytes); the frontend uses it for undo.
- Mutating route: `X-VibeScan: 1` required (middleware), JSON body only.

### 6.2 Carry-forward and the AI rows

Nothing changes in `carry_forward.py`: a bulk-set `false_positive`/`accepted_risk`/`dismissed`
is a status on the row like any other, so `CARRY_STATUSES` carries it onto the matching row of
the next scan (R44/R50 tiers through `match_previous`), and AI-inserted rows re-matched in a
later run take it under R45/R46. `fixed` and `confirmed` are not carried, bulk or not.
`source_tool = 'ai'` rows are included in both forms: R24 restricts what the *AI job* writes,
not what the user sets; `PATCH` already allows it.

### 6.3 Frontend: multi-select in the findings list

Files: `features/results/selection.dart` (state), `features/results/bulk_bar.dart` (the bar),
edits in `results_page.dart`, `finding_row.dart`, `noncode_results_shell.dart`.

- **Entering selection.** A toolbar `TextButton.icon` "Select" (key `results-select`, icon
  `Icons.checklist`) in the results header row, shown when the scan has findings. Tapping it
  sets `SelectionState.active = true`: every `FindingRow` gains a leading `Checkbox` (key
  `select-<id>`, semantics label "Select: <plain title>"), rows no longer expand on tap — a tap
  toggles the checkbox; the search field and segment switcher keep working (selection survives
  a filter change but select-all is per view). "Select" becomes "Done" (key `results-select`).
- **Select all in this view** (key `results-select-all`, a `Checkbox` with tristate in the bar):
  selects the ids of every row matching the current segment/search/category up to `kBulkMax =
  500`: the page fetches `GET /findings?…&limit=500&offset=0` with the view's filters through
  the existing `findingsProvider` key (one request, already-loaded pages are reused when they
  cover it). When `total > 500` the bar says "500 of 1,240 selected — the first 500 in this view;
  narrow the filter for the rest" (key `bulk-cap-note`).
- **Sticky action bar** (`BulkBar`, key `bulk-bar`): pinned to the bottom of the results body
  (above the bottom `NavigationBar` on narrow widths; inside the content column at ≥ 800 px),
  glass per the appearance setting, 56 px tall, `FocusTraversalGroup` first in order: "N
  selected" · *Mark as fixed* (`bulk-fixed`) · *Not an issue* (`bulk-false-positive`) ·
  *Accepted risk* (`bulk-accepted-risk`) · *Reopen* (`bulk-reopen`) · overflow (`bulk-more`)
  with *Confirmed* and *Dismissed* · *Clear* (`bulk-clear`). Buttons disable while a request is
  in flight; the bar shows a 2 px linear progress on top meanwhile.
- **Apply**: `api.bulkTriage(scanId, status: s, findingIds: ids)` → on success invalidate
  `findingsProvider`, `segmentCountsProvider`, `scanProvider`, `projectsProvider`,
  `statsOverviewProvider` (as `_triage` does), clear the selection, leave selection mode, and
  show the undo toast (§6.5). `not_found` non-empty → the toast adds "· N were already gone".
  Error → snackbar with the escaped message; selection kept.
- The non-code shell gets the same Select button, checkboxes and bar; its rows are the loaded
  page of 200, so select-all is the loaded rows (no second fetch).

### 6.4 "Not an issue — this rule everywhere"

In `_ExpandedBody`'s Scanner details fold (code results and non-code shell), under the rule id
line: `TextButton` "Not an issue — this rule everywhere in this scan" (key
`triage-rule-false-positive`), hidden when the row's status is already `false_positive`.
Tapping it fetches the count (`GET /findings?rule=<rule_id>&limit=1` → `total`) and opens a
confirmation dialog: title "Mark <total> findings as not an issue?", body "Every finding of rule
`<rule_id>` in this scan, including ones in other filters. This also applies to the same
findings in future scans of this project.", actions *Cancel* / *Mark all* (default focus on
Cancel). Confirm → `bulkTriage(scanId, status: 'false_positive', ruleId: rule)` → the same
invalidations and the undo toast. For `total == 1` the button is not shown (the row's own
button covers it).

### 6.5 Undo

The toast (`GlassToast`, existing) reads "Marked N as <label>" with an **Undo** action, 6 s,
key `bulk-undo`. Undo replays `changed` grouped by previous status: one `bulkTriage(scanId,
status: from, findingIds: ids)` per distinct `from` (≤ 6 requests, sequential), then the same
invalidations and a plain snackbar "Undone". Notes are not changed by the bar (it never sends
`note`), so undo never touches notes. If the toast expires, the change stands (statuses are
reversible by hand). An undo that hits an error shows the escaped message; partial undo is
possible and said so: "Undo did not finish — N findings were restored".

### 6.6 Copy

| Where | Text |
|---|---|
| Select button | "Select" / "Done" |
| Bar count | "1 selected" / "N selected" |
| Cap note | "500 of N selected — the first 500 in this view; narrow the filter for the rest" |
| Toast | "Marked N as fixed" / "… as not an issue" / "… as accepted risk" / "… as confirmed" / "… as dismissed" / "Reopened N" |
| Rule dialog | "Mark N findings as not an issue?" (see §6.4) |
| Errors | the escaped API `message` + `hint`; fallback "Could not save. Please try again." |

Status labels reuse `statusLabel()` from `core/format.dart`.

### 6.7 Security and limits

- 500 ids or 5,000 rule rows per request; `extra="forbid"`; ids are ints bounded by
  `MAX_SQLITE_INT`; `rule_id` is matched with `==`, never `LIKE`; the scan in the path bounds
  every row touched; `X-VibeScan` enforced; JSON only.
- No new information leaks: `not_found` echoes ids the caller sent, nothing else.
- The frontend never builds the body from text the user typed except `note` (which the bar
  does not send) — `rule_id` comes from the row's `ruleId`, escaped only for display.

### 6.8 Tests

Backend (`tests/integration/test_bulk_triage_api.py`, `tests/unit/test_schemas.py` additions):
both forms; neither/both → 422 with the message; 501 ids → 422; ids from another scan →
`not_found`; `unchanged` counting; `status_changed_at` set only on changed rows and equal across
them; `note` set on unchanged rows, `null` clears, omitted keeps; rule form over 5,000 seeded
rows → 409; AI rows included; missing header → 403 (existing middleware test pattern);
carry-forward integration: bulk `false_positive` on scan 1, rescan → rows carried (reuses
`test_carry_forward.py` fixtures); `changed` lists exactly the updated ids with previous statuses.

Frontend (`test/features/results/bulk_triage_test.dart`, `noncode_bulk_test.dart`): entering and
leaving selection; checkbox toggling; select-all with a fake client answering `total: 3` and
`total: 1240` (cap note); bar buttons call the fake `bulkTriage` with the right body; undo replays
grouped by previous status; the rule-wide dialog shows the count and sends `rule_id`; keyboard:
Tab reaches the bar first, Space toggles a focused checkbox, Escape leaves selection mode;
semantics: the bar announces "N selected" as a live region.

## 7. Diagnostics screen (`/scans/:id/diagnostics`)

### 7.1 Data

Frontend-only, over the existing endpoint. `core/diagnostics_models.dart`: `Diagnostics
{files: List<DiagFile>, events: List<ScanEvent>, scanner: Map<String, ScannerRun>, hooks:
Map<String, HookDiag>, extra: Map<String, Object?>}` with hand-written `fromJson` (unknown
keys kept in `ScannerRun.extra` so M2's `jobs`, `rules`, `rules_missing`, `files_scanned` and
M3's analyzer keys are shown without a model change); `core/diagnostics_api.dart`
`ApiClient.diagnostics(scanId)`; provider `diagnosticsProvider(scanId)` (autoDispose, no
polling: the page shows a *Refresh* action and re-fetches when the watched `scanProvider` goes
from active to finished).

One additive backend field (R114): `DiagnosticsOut.scan_version: str` = the app version, so a
copied report says which build produced it. Everything else the page needs is already served.

### 7.2 Layout (`features/diagnostics/diagnostics_page.dart`)

`Scaffold` with `AppBackButton(fallback: '/scans/<id>/findings')`, title "Diagnostics", actions
*Copy as text* (key `diag-copy`, `Icons.copy_all_outlined`) and *Refresh* (key `diag-refresh`).
Body: `ListView` of cards in this order, every card collapsible (`ExpansionTile`, first three
open by default):

1. **Scan** (key `diag-scan`): id, kind, mode, status, display name, created/started/finished,
   duration, VibeScan version (`scan_version`), `code_available`, project; for non-code scans
   the public target block as key: value lines.
2. **Timings** (key `diag-timings`): one row per phase in `kPhaseOrder` (code) or the kind's
   steps (non-code), computed client-side from the full event list: a phase starts at the first
   event whose `phase` equals it and ends at the next phase's first event (or `finished_at`);
   shown as `phase · 12.4 s · 34 events`; a phase with no events shows "—". Pure function
   `phaseTimings(events, order, finishedAt) -> List<PhaseTiming>`, tested.
3. **Scanners** (key `diag-scanners`): one sub-card per key of `scanner` (bandit, semgrep,
   analyzer): status (`ScannerRunStatus` copy from `core/status.dart`), skip code copy, duration,
   return code, timed out / killed for memory flags (amber when true), files scanned, rules
   loaded (`extra['rules']` when an int or a list length), jobs, `rules_missing`, then `errors`
   as a monospace list (each through `escapeControlChars`, 300 chars, "and N more" after 20).
4. **Files** (key `diag-files`): header line "N files · M scanned · K skipped"; chips with the
   skipped-reason counts (`skipped_dir:<name>` grouped as "skipped directory <name>"); then a
   table (Path · Language · Size · Lines · Skipped reason) sorted skipped-first then by path,
   virtualised (`ListView.builder` inside a fixed-height box), capped at 2,000 rows with the
   footer "Showing 2,000 of N — Copy as text includes all of them". The table scrolls
   horizontally inside its card at narrow widths (`table-scroll` key, §11).
5. **AI** (key `diag-ai`): from `scanProvider`'s `ScanAi`: state, model, triage/review counts
   (planned, done, carried, ungrounded, failed, not reached, suggestions), budget/used seconds,
   tok/s; plus the `hooks` map (name · status · duration · error). Hidden for non-code scans.
6. **Analyzers** (key `diag-analyzers`): `scanner['analyzer']` stats and, when
   `extra['analyzer']` is a map (M3 §7.4: `detectors_ran`, `rechecked`, `adapter_failed`,
   `detector_failed`, framework), key: value lines with lists cut at 50 entries.
7. **Kind details** (key `diag-extra`): every remaining `extra` key (`inventory_steps`,
   `network`, `dns`, future ones) as a monospace pretty JSON block (`const
   JsonEncoder.withIndent('  ')`, every string escaped, 20,000 chars cap with "… (cut)").
8. **Event log** (key `diag-events`): all events, monospace, `ts · level · phase · message`,
   egress rows prefixed with the address, finding rows with the severity; three filter chips
   *All* · *Warnings and errors* · *Connections* (`diag-events-filter`), a count line. Rows cap
   at 5,000 on screen (the copy includes all).

Every string drawn passes `escapeControlChars`; numbers are formatted by `core/format.dart`
helpers; no Markdown rendering anywhere on this page.

### 7.3 Copy as text

`diagnosticsText(Diagnostics d, ScanSummary s, {DateTime now}) -> String` is a pure renderer
in `features/diagnostics/diagnostics_text.dart`: the same eight sections as plain text with
`== Section ==` headers, 80-column friendly, no table borders (two-space columns), files and
events uncapped, every string through `escapeControlChars`. `Clipboard.setData` then the
snackbar "Copied — paste it into a bug report". The renderer is what the user attaches to an
issue; the README's troubleshooting table points at it.

### 7.4 Links

- Results header overflow menu (new, key `results-more`, `Icons.more_vert`, a `MenuAnchor`):
  *Step log* (moves here from the bare icon; the icon stays as a shortcut at ≥ 800 px),
  *Diagnostics* (key `menu-diagnostics`), *Export…* is **not** duplicated (its own menu).
  The non-code shell's app bar gets the same menu.
- Failed-scan state: `VerdictRow` shows "Scan failed: <error>" today; it gains a `TextButton`
  "See diagnostics" (key `verdict-diagnostics`) when `status == failed`, and also when
  `summary.incomplete` is true ("Nothing was scanned" — the diagnostics say why). The
  non-code shell's state line gets the same button on `failed`.
- `StepLogPage` (finished scan opened by URL): a "Diagnostics" text button beside "View
  results".
- Route in `app.dart`: `GoRoute(path: '/scans/:id/diagnostics', builder: DiagnosticsPage)`,
  inside the shell like its siblings; `AppBackButton` fallback is the results page.

### 7.5 Non-code scans

Same page. Timings use `kScanKinds[kind]!.steps(scan)`; the Files card is hidden when `files`
is empty; `extra['network']`/`extra['dns']` render in Kind details; the event log's
*Connections* chip is the useful one here (every egress row, not the 20 of the detail window).

### 7.6 Tests (`test/features/diagnostics/`)

`phaseTimings` (gaps, missing phases, unfinished scan uses `now`); `fromJson` with M2/M3 extra
keys and with a `scanner` map missing `analyzer`; `diagnosticsText` golden strings for a code
scan fixture and a network fixture (control characters in a file name and an error are
escaped); the page renders each card and the caps ("Showing 2,000 of 2,500"); the copy button
writes to a fake clipboard (`TestDefaultBinaryMessengerBinding` handler for
`flutter/platform` `Clipboard.setData`); the three links navigate to the route; back from the
page returns to results; at 360 px the files table scrolls inside its card and the page has no
horizontal `Scrollable`.

## 8. Upload progress (XHR `upload.onprogress`)

### 8.1 Why a transport seam

`package:http`'s browser client cannot report upload progress; `XMLHttpRequest.upload` can.
The call site (`new_scan_page.dart` → `api.upload(file.name, bytes)`) keeps working; the
transport moves behind an interface so widget tests script progress without a browser.

### 8.2 Interfaces (`core/upload_transport.dart`)

```dart
typedef UploadProgress = void Function(int sentBytes, int totalBytes);

class UploadCancelToken {            // one upload; cancel() is idempotent
  bool get isCancelled; void cancel(); void onCancel(void Function() f);
}

class UploadCancelled implements Exception {}      // thrown by upload() after cancel()

abstract class UploadTransport {
  Future<RawResponse> send({required Uri url, required Map<String, String> headers,
      required String field, required String filename, required Uint8List bytes,
      UploadProgress? onProgress, UploadCancelToken? cancel});
}
class RawResponse { final int status; final String body; final Map<String, String> headers; }
```

`ApiClient.upload(String filename, Uint8List bytes, {UploadProgress? onProgress,
UploadCancelToken? cancel})` (R115) builds the URL and headers exactly as today (`X-VibeScan:
1`, `Accept: application/json`), calls `transport.send(...)`, and decodes with the existing
`_decode` path so 413/415/422 envelopes behave as before. `ApiClient` takes the transport in its
constructor (`UploadTransport? uploadTransport`), defaulting to `defaultUploadTransport()` from
the conditional import pair `upload_transport_web.dart` (XHR) / `upload_transport_io.dart`
(the current `MultipartRequest`, used by non-web tests and as the fallback).

### 8.3 The XHR implementation (web)

`XhrUploadTransport` with `package:web`: `XMLHttpRequest()`, `open('POST', url)`,
`setRequestHeader` for each header (never `Content-Type`: the browser sets the multipart
boundary), `responseType = 'text'`, `withCredentials = false`, `timeout = 0`; body `FormData()`
with `append(field, Blob([bytes.toJS].toJS), filename)`; `upload.onprogress` →
`onProgress(e.loaded, e.lengthComputable ? e.total : bytes.length)` (throttled to one call per
100 ms and always on the final event); `onload` → `RawResponse(status, responseText, {})`;
`onerror` → `ApiException(0, 'network', 'Could not reach VibeScan.', 'Is run.cmd still
open?')` (the existing offline wording); `onabort` → `UploadCancelled`. `cancel.onCancel(xhr.abort)`.
The completer resolves once; late events are ignored. No `fetch` streams (Chromium-only, needs
HTTP/2) and no service worker.

### 8.4 UI (`new_scan_page.dart`, `features/scan_new/upload_progress.dart`)

The page's `_Stage` state gains `UploadStage {sent, total, startedAt, cancel}`:

- While `sent < total`: a determinate `LinearProgressIndicator(value: sent/total)` (key
  `upload-bar`), text "12 MB of 48 MB · 2.1 MB/s · about 20 s left" (key `upload-text`; speed is
  an EMA over the last 2 s, ETA hidden for the first second and when speed is 0; `formatBytes`
  and a new `formatDuration` in `core/format.dart`), and a `TextButton` "Cancel" (key
  `upload-cancel`) that calls `cancel.cancel()`.
- When `sent == total`: the bar turns indeterminate and the text says "Checking the archive…"
  (the server's pre-walk; the only wait left) and Cancel disappears (the request completes in
  well under the 60 s the middleware allows, and a cancelled pre-walk would leave nothing to
  clean: the upload row is only written on success).
- Cancelled: state back to idle, snackbar "Upload cancelled", the picked file stays selected so
  "Start scan" can retry.
- Errors keep today's copy (413 "zip ≤ 200 MB", 415, 422 hints through `e.display`).
- Semantics: the bar is `Semantics(label: 'Uploading, 25 percent', liveRegion: true)` updated
  at most every 10 %; Cancel has label "Cancel upload"; reduce-motion: no animation changes
  (the bar value jumps are fine; `LinearProgressIndicator` animates its own fill and honours
  `disableAnimations`).
- Drag-and-drop and the picker both go through the same stage, as today.

### 8.5 Test seams and tests

`FakeUploadTransport` (`test/support/fakes.dart`): a scripted list of `(sent, total)` events,
an optional delay between them (driven by `tester.pump(Duration)`), a final `RawResponse` or
exception, and a flag that makes it throw `UploadCancelled` when the token is cancelled
mid-script. Tests (`test/features/scan_new/upload_progress_test.dart`): the bar value follows
the events; the text at 25 % and at 100 % ("Checking the archive…"); cancel mid-way → idle +
snackbar, no scan created; a 413 envelope after 100 % shows the existing hint; speed/ETA math
(`UploadSpeed` pure class, fake clock); semantics label updates; the `ApiClient` unit test
asserts headers and the field name reach the transport and that `_decode` runs on the raw body.
The io transport has one test with the existing `MockClient`. No test touches a real browser.

## 9. Lottie removal and Windows Job Objects

### 9.1 Lottie (M7-F01)

- `frontend/pubspec.yaml`: remove `lottie: ^3.6.1`. `pubspec.lock` is regenerated by CI
  (`flutter pub get`; the `Upload pubspec.lock` artifact gives the lane the file to commit — the
  same path M3/M5/M6 used, since the lock is a stamp input).
- `test/scaffold_test.dart`: drop the `'lottie: ^3.6.1'` line from `required`, add `expect(
  pubspec, isNot(contains('lottie')))` to the forbidden-packages test. `dead_code_test.dart`
  already forbids `package:lottie` and `assets/lottie/`; it stays.
- Nothing else references Lottie in `frontend/` (verified on `main`): no asset folder, no
  licence file, no import. The design pass's `SonarLoader`, `SonarMark` and the arcs are drawn
  with `CustomPainter` and stay the only animations.
- Documents: the product spec's §21 item 9 ("Lottie Simple License exact wording …") is struck
  with the note "Resolved 2026-11-06: no Lottie; the UI's animations are drawn in code" (M7-D03,
  the one edit to the product spec this milestone makes); `THIRD_PARTY_NOTICES.md` carries no
  Lottie entry.

### 9.2 Windows Job Objects (documentation only)

Shipped in M2 as `backend/app/jobs/winjob.py`: on Windows each scanner tree (Bandit, Semgrep,
analyzers) is assigned to a Job Object created with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` and
`DIE_ON_UNHANDLED_EXCEPTION`, so a backend that dies (closed console, Task Manager) takes every
scanner child with it even before the psutil watchdog or `kill_tree` would. `run.ps1` wraps
uvicorn and the bundled Ollama in a job of its own (CI's `run-check.ps1 -Mode kill -Grandchild`
proves a scanner grandchild dies with a hard-killed `run.ps1`). Every `winjob` function is
total: off Windows or on any Win32 failure it logs one warning and returns, and `procs.kill_tree`
remains the sweep of record. M7 writes this into README ("What happens when you close the
window") and SECURITY.md ("Process isolation"); the M2 backlog line "A Job Object memory limit
as a hard backstop under the watchdog" stays in BACKLOG.

## 10. Deferred items folded into M7

Each item is removed from `docs/superpowers/BACKLOG.md` by the task that ships it (M7-D03
makes the final sweep). The `ScanKindUi` additions below are R117; they are all optional
members with defaults, so `networkKind`, `emailKind` and every test stub compile unchanged.

### 10.1 `ScanKindUi.waitingExtra` — the network "Connections · limit" line

```dart
typedef WaitingExtra = Widget? Function(BuildContext, ScanSummary scan);
// ScanKindUi: final WaitingExtra waitingExtra;   default (_, _) => null
```

`NonCodeScanView` renders the widget (when non-null) between the step list and `EgressTail`,
keyed `kind-waiting-extra`. The network kind returns `Text('Connections · $n of $limit')`
where `n = scan.egressCount` and `limit = kConnectionLimits[scope]` (`network_copy.dart`:
`{'loopback': 400, 'private': 400, 'public': 250}`, the R70 `max_connections` values; an
unknown scope shows `Connections · $n`).

Backend (additive, R117): `ScanOut.egress_count: int | None` — for non-code scans the count of
`scan_events` rows with `type = 'egress'` for the scan (one indexed `COUNT`, computed in
`_detail` only, never in the list); `null` for code scans. The R72 detail window still shows
only the last 20 egress rows; the count is what the live line needs.

### 10.2 A filter hook in `NonCodeResultsShell` — tapping a port's Issues count

`features/scan_kinds/noncode_filter.dart`:

```dart
class NonCodeFilter { final String label; final Set<int> ids; }
class NonCodeFilterScope extends InheritedNotifier<ValueNotifier<NonCodeFilter?>> {
  static ValueNotifier<NonCodeFilter?> of(BuildContext c);   // asserts the shell is an ancestor
}
```

The shell wraps its body in the scope, filters the loaded rows to `filter.ids` when a filter is
set, and shows a chip above the list: "Showing 3 findings for Port 5432 · Show all" (key
`noncode-filter-chip`, the action clears it). `TargetsPortsSection` makes the Issues count a
`TextButton` (key `port-issues-<port>`, semantics "Show N issues for port 5432") that calls
`NonCodeFilterScope.of(context).value = NonCodeFilter('Port 5432', p.findingIds.toSet())` and
scrolls the list into view (`Scrollable.ensureVisible` on the shell's list key). A filter whose
ids are all absent from the page (a stale page) shows "No findings on this page for Port 5432 ·
Show all". `SectionsFor` keeps its signature; sections reach the scope through `context`.

### 10.3 `ScanKindUi.stateLabel` — kind-specific status labels

```dart
// ScanKindUi: final String? Function(ScanSummary scan) stateLabel;   default (_) => null
```

`features/scan_kinds/registry.dart` gains `String kindStateLabel(ScanSummary scan)` =
`kScanKinds[scan.kind]?.stateLabel(scan) ?? scanStateLabel(scan)`. Callers that draw a scan's
state word switch to it: the dashboard recent-scans row, `NonCodeResultsShell`'s header line
(now "<label> · <state label> · finished <time>"), `NonCodeScanView`'s title line, and the
delete/cleanup lists. `core/status.dart` is not edited (it must not import features). The
network kind supplies M5 §11.4's labels ("Exposed services found", "Nothing exposed found",
"Nothing answered", "Check stopped", "Stopped by you", "Checking <target>") and
`networkStateLine` drops the label it had been prepending (the reason line alone); the email
kind supplies "Issues found" / "No issues in what was checked" (partial) / "No issues found" /
"Nothing checked" / "Check stopped" / "Stopped by you" / "Checking <domain>" per M6 §11.4.

### 10.4 Email record cards with full `FindingRow`s

```dart
class NonCodeRows {                       // provided by the shell through NonCodeRowsScope
  List<Finding> get items;                // the loaded page
  Widget row(Finding f);                  // a FindingRow wired to the shell's expand/triage/select state
  void claim(int id);                     // the shell leaves claimed rows out of its own list
}
// ScanKindUi: final bool ownsFindingRows;   default false
```

When `ownsFindingRows` is true the shell renders the kind's sections first and then only the
**unclaimed** rows under a heading "Other findings" (hidden when none). `RecordCard` replaces
its `_IssueLine` list with `rows.row(f)` for each of its `record.findingIds` (claiming them) and
stops fetching findings itself (`email_results.dart` drops its own `findings` map in favour of
`NonCodeRowsScope.of(context)`). The network kind keeps `ownsFindingRows = false` (its Issues
tap filters instead). Expansion state, triage and bulk selection therefore work identically
inside a card and in the flat list, because every row is built by the shell.

### 10.5 Age-based purge of network and email scans (amends R101 → R118)

A new stored setting `noncode_retention_days` (default `90`, bounds `7..365`, `SettingsOut` /
`SettingsPatch`, `StrictInt`), beside `retention_hours`. `cleanup.sweep` gains a fourth pass
`_sweep_noncode(sf, settings, days, stop) -> int`, run after the upload pass: select scans with
`kind != 'code'`, `status IN FINISHED`, `finished_at < now - days`, in chunks of 100, and delete
them through `purge_scans` + `finish_purge` (R55 order: attestation, findings, events, files,
scan; nothing on disk), logging one line per sweep. Running or queued non-code rows are never
touched; scans with `finished_at` null (interrupted at startup and failed by `mark_interrupted`,
which sets it) are covered the moment it is set. The setting is shown in Settings' storage card
as "Keep network and email checks for: [90] days" (key `settings-noncode-retention`, same
save-on-blur pattern as the hours field), subtitle "Code scans keep their results; only their
extracted code is removed after the hours above." `SweepResult` gains `noncode: int = 0`.

### 10.6 Bundle pruning — §12.

### 10.7 `build_frontend.ps1` on Windows in CI — §12.4.

### 10.8 The three "Deferred from M2" items (decision)

| Item | Decision | Why |
|---|---|---|
| Trickle finding events during the next phase | **Stays in BACKLOG** | Pipeline change in M3-owned `pipeline.py` and `events.py` for a cosmetic effect; the results-first flow (R32) already shows findings the moment the summary commits |
| `nosemgrep`/`nosec` counter meta finding | **Stays in BACKLOG** | Needs a post-inventory step that scans every text file for comments and a `meta` finding written outside the scanners' persist path; not cheap and not asked for by the brother |
| Rule-family and explainer tables for Semgrep prefixes | **In (M7-F08)** | Frontend-only data: `core/families.dart` maps Bandit ids today; adding ~25 Semgrep prefix → family entries (`kRulePrefixFamilyOf`, longest-prefix match on the rule id: `python.django.security.injection.sql` → `sql_injection`, `javascript.express.security.audit.xss` → `xss`, `generic.secrets` → `hardcoded_secret`, `python.flask.security.audit.debug-enabled` → `debug_mode`, …) makes `/patterns/:family` useful for the majority of findings, which are Semgrep's; one table, one test |

`familyOf(ruleId)` becomes: exact Bandit id → else longest matching Semgrep prefix → else the
category's default family. Unknown ids keep today's behaviour.

## 11. Responsive and accessibility pass

### 11.1 Widths and rules

Checked widths (logical px, `devicePixelRatio 1`): **360×740**, **390×844**, **430×932**
(phones), **800×1280** (the rail threshold, both sides), **1440×900**, **1920×1080**. Pages:
dashboard, new scan (code form with the upload stage), results (code and non-code shells, with
the bulk bar and the Export/More menus open), finding row expanded, routes view, diagnostics,
settings, about.

Rules (author, consistent with the design pass §5):

- **No horizontal page scroll** at any width: the only horizontal `Scrollable`s are inside
  cards marked `Key('table-scroll')` (Targets & ports, the routes matrix, diagnostics files and
  events, the count tiles row at < 390 px), each with a visible `Scrollbar` and a 16 px end fade.
- **Navigation**: ≥ 800 px the 232 px rail; below it the bottom `NavigationBar` (design pass
  §5). Between 800 and 1000 px the rail hides its Projects shortcuts (labels only) so content
  keeps ≥ 560 px. No drawer (the controller's "rails collapse to a drawer" is read as "the rail
  must not persist on phones"; the bottom bar already is that collapse, and a drawer would hide
  the four destinations behind a tap — author's call, §19).
- **Content**: `MaxWidthBox(1400)` stays; at ≥ 1440 the results page uses a two-column layout
  (verdict + tiles + coverage on the left at 360 px fixed, the lists on the right) — the one
  wide-screen change; at ≥ 1920 margins grow, nothing else.
- **Results header** at ≤ 430 px: the title row keeps Back · title · More; the Export button
  collapses to an icon (`Icons.download_outlined`, tooltip "Export"); the search field takes the
  full width with the category menu as a leading icon button; the segment switcher scrolls
  horizontally inside its own `table-scroll` box with the counts kept.
- **Bulk bar** at ≤ 430 px: the count plus two primary actions (*Fixed*, *Not an issue*) and
  the overflow; at ≥ 800 all five inline.
- **Settings** at ≤ 430 px: every card single-column; the model dropdown full width; the
  retention fields stacked.
- **Dashboard** at ≤ 430 px: the grade ring 96 px, severity bars under it, recent scans as
  full-width rows; at ≥ 1440 the at-a-glance tiles in one row of four.
- Text never truncates a finding title to less than two lines (`maxLines: 2`, ellipsis);
  file paths ellipsise in the middle (`TextOverflow.ellipsis` on a reversed-direction trick is
  not used; a `middleEllipsis(path, max)` helper in `core/format.dart` keeps the file name).
- Touch targets ≥ 44 px (checkboxes get a 44 px hit box via `visualDensity` and padding).

### 11.2 Keyboard and semantics

- Focus order on the results page: Back → title actions (Select, Export, More) → view switch →
  search → category → segments → [bulk bar when shown] → rows. `FocusTraversalGroup(policy:
  OrderedTraversalPolicy())` with `FocusTraversalOrder` on the header widgets; the bulk bar is
  a group that comes first while visible (`focus` moves to its first button when it appears,
  and back to the last focused row when it hides).
- `MenuAnchor` menus (Export, More, bulk overflow) open with Enter/Space, navigate with arrows,
  close with Escape; the first item is focused on open.
- Checkboxes toggle with Space; Escape leaves selection mode (`Shortcuts` + `Actions` on the
  results scaffold).
- Semantics labels: "Select: <title>" (checkbox), "N selected" (bulk bar, `liveRegion`),
  "Export report" (menu button), "More actions" (overflow), "Uploading, N percent" (bar),
  "Cancel upload", "Show N issues for port P", "Copy diagnostics as text", "Showing N findings
  for <label>, show all" (filter chip). Every icon-only button has a `tooltip` (which Material
  also uses as the semantics label).
- Contrast: new chips and the bulk bar use existing role colours (`VsColors`), checked by the
  existing contrast test (`test/core/contrast_test.dart`) which gets the new pairs appended.
- Reduce motion: the bulk bar slides in only when `!MediaQuery.disableAnimations`; the upload
  bar's value changes are not animated by us.

### 11.3 Tests (`test/responsive/`)

A shared `pumpAt(tester, size, widget)` helper sets `tester.view.physicalSize` and
`devicePixelRatio = 1`, resets them in `addTearDown`. For each page × width: pump with the fake
client fixtures (flask-vibe-like scan with 60 findings, a network scan with three targets, an
email scan with two domains), then assert `tester.takeException()` is null (no overflow),
no `Scrollable` with `axisDirection` horizontal exists outside a `table-scroll` ancestor
(`find.byWidgetPredicate` walking `ancestorOf`), the rail/bottom bar choice at 799/800, the
two-column results layout at 1440, the Export icon-only form at 430. Keyboard tests use
`tester.sendKeyEvent` and `FocusManager.instance.primaryFocus` to check the order; semantics
tests use `tester.getSemantics(find.byKey(...))` with `matchesSemantics(label: …)`.
~40 test cases, all deterministic, no goldens.

## 12. Bundle size (43 MB → ≈ 14 MB)

### 12.1 What is pruned and why it is safe

`flutter_bootstrap.js`'s build config lists **one** build (`dart2js` + `canvaskit`), so the
loader never loads `skwasm*`, `skwasm_heavy*` or `wimp*` (those are for the `skwasm` renderer
and dart2wasm builds). The `*.symbols` files are debug symbol maps the engine never fetches.
That leaves `canvaskit/canvaskit.{js,wasm}` plus the two variant folders `chromium/` and
`webparagraph/`; the loader picks `chromium/` on Chromium browsers unless `canvasKitVariant:
"full"` is set, and `webparagraph/` only with `preferWebParagraph`. Setting the variant to
`full` makes every browser load the one 6.9 MB `canvaskit.wasm` from `127.0.0.1` (a local read;
the 1.7 MB chromium saving is irrelevant at loopback) and lets both folders go.

Removed after `flutter build web` (the list is a constant shared by both scripts and `ci.yml`,
`PRUNE_GLOBS`): `canvaskit/skwasm*`, `canvaskit/wimp*`, `canvaskit/**/*.symbols`,
`canvaskit/chromium/`, `canvaskit/webparagraph/`, `*.map`. Kept: everything else, including
`assets/NOTICES` (licence texts, §13.3) and `flutter_service_worker.js` (not registered by our
bootstrap, 4 KB, harmless; removing it would need a build flag change).

Expected result: `main.dart.js` 3.5 MB + `canvaskit.{js,wasm}` 7.0 MB + `assets/` 3.6 MB +
small files ≈ **14.2 MB** (the controller's target), from 44 MB.

### 12.2 Changes

- `frontend/web/flutter_bootstrap.js`: `initializeEngine({canvasKitBaseUrl: "/canvaskit/",
  canvasKitVariant: "full", fontFallbackBaseUrl: "/fonts/fallback/"})`; a comment explains the
  pruning dependency. `test/brand/web_shell_test.dart` asserts the `canvasKitVariant: "full"`
  line is present (the prune is unsafe without it).
- `scripts/prune_web_bundle.py` (new, stdlib, `-I`-safe): `python3 -I
  scripts/prune_web_bundle.py <build/web dir>` removes `PRUNE_GLOBS`, refuses to run on a
  directory without `flutter_bootstrap.js` containing `canvasKitVariant: "full"`, prints what it
  removed and the resulting size, exit 1 on a path outside the given directory (symlink guard
  as `cleanup._directly_under`). One script keeps `ci.yml`, `build_frontend.sh` and
  `build_frontend.ps1` identical in behaviour; `tests/unit/test_prune_web_bundle.py` builds a
  fake tree and checks the globs, the guard and the refusal.
- `scripts/build_frontend.sh` / `.ps1`: call the prune script on `frontend/build/web` right
  after the build and before the copy; the final message prints the bundle size.
- `ci.yml` frontend job: a step **Prune the web bundle** (`python3 -I scripts/prune_web_bundle.py
  frontend/build/web`, after *Build web*, same `if`); the **Committed bundle equals the build**
  diff then compares the pruned tree as before (`diff -r build/web ../backend/static/web -x
  .build-stamp -x .last_build_id`), and a new assertion in the same step fails when
  `backend/static/web` exceeds **20 MB** (`du -sm`), so the pruning cannot silently regress. The
  `web-build` artifact is uploaded pruned (smaller downloads for the controller's rebuild step).
- `scripts/check_build_stamp.py`: unchanged (controller). The stamp covers `frontend/lib` and
  `pubspec.lock`; pruning is a property of the build step, enforced by the diff gate.
- The one-time rebuild (M7-R01) is the first commit of the pruned tree; `git rm` of the old
  files is part of it (≈ 30 MB leaves the tree; history keeps it — a `git clone` still pulls
  the old blobs once. A history rewrite is out of scope and listed in §21).

### 12.3 Backend check

`tests/unit/test_static_bundle.py` (new): when `backend/static/web` exists, assert
`flutter_bootstrap.js` contains `canvasKitVariant: "full"`, no file matches `PRUNE_GLOBS`, and
`canvaskit/canvaskit.wasm` exists — so a bundle rebuilt by hand without the prune step fails the
backend matrix too.

### 12.4 `build_frontend.ps1` on `windows-latest` (BACKLOG "never executed on Windows")

Running the real Flutter build on Windows costs ≈ 10 minutes × 2 (billing) per run, which the
M7 budget cannot carry. Instead `build_frontend.ps1` gains `-From <dir>` (and the `.sh` gains
`--from <dir>` for symmetry): skip `flutter pub get`/`flutter build web` and take an existing
`build/web` tree, then prune, mirror with `robocopy /MIR`, and write the stamp. The scripts
job on `windows-latest` gets one step **build_frontend.ps1 -From a fixture tree**: it creates a
fake `build\web` (an `index.html`, a `flutter_bootstrap.js` with the variant line, a
`canvaskit\canvaskit.wasm` stub, a `canvaskit\skwasm.wasm` stub, a `canvaskit\canvaskit.js.symbols`
stub) in `$env:RUNNER_TEMP`, runs the script against a scratch copy of the repo (`-Root`), and
asserts the pruned files are gone, the kept ones are present and `.build-stamp` was written
(≈ 1 minute, PowerShell 5.1, tokenised by the existing step too). This exercises every line of
the script except the two Flutter invocations, which are identical to the `.sh`'s and run on
every ubuntu build. The BACKLOG line is replaced by "Windows: the Flutter build itself is not
run in CI (cost); `build_frontend.ps1 -From` is" so the limitation stays visible.

## 13. Documents

### 13.1 README.md (M7-D01)

Two readers, one file: the brother reads the top until "Setup complete"; a portfolio reader
reads the whole thing. `tests/unit/test_readme.py` keeps every pinned string (`setup.cmd`,
`run.cmd`, `./setup.sh`, `./run.sh`, `Unblock`, `C:\Users\<you>\vibescan`, `Homebrew`,
`setup.log`, `Run setup.cmd again`, `8000`, `11434`, `VibeScan.lnk`, `scripts/doctor.py`,
`--skip-model`, `-SkipModel`, `data/`, `vibescan-main\vibescan-main`, `%LOCALAPPDATA%\uv`,
`%APPDATA%\uv`, `user PATH`, `install.sh`, `sudo`, `systemd`, `also the downloaded model`,
`Close VibeScan first`, `15 GB`) and the order Quick start → Troubleshooting → Safety; the test
gains the new section names and the screenshot paths. Structure, in order:

1. **Title + one paragraph**: what it is (a local scanner for vibe-coded projects: Semgrep,
   Bandit, built-in checks, a local model through Ollama, a web UI on `127.0.0.1`), who it is
   for, "nothing leaves your machine after setup". Badges: version `1.0.0`, CI status, MIT.
2. **Screenshots** (placeholders `docs/screenshots/<name>.png`, each with a one-line caption;
   the files are added by the user from the preview server — §13.1.1): `dashboard.png`,
   `results.png`, `finding-expanded.png`, `network-results.png`.
3. **Quick start — Windows 10/11** (the brother's path, kept from today and tightened):
   Download ZIP → right-click → Properties → **Unblock** → Extract to `C:\Users\<you>\vibescan`
   (the `vibescan-main\vibescan-main` nesting note stays) → double-click `setup.cmd`. Then **what
   you will see**, verbatim from `setup.ps1`'s `Invoke-Step` names, as a numbered list of the
   eleven `[setup] step N: …` lines ("preflight (Windows version, CPU architecture, disk, RAM,
   data dir)", "ensure winget (App Installer) is available (non-fatal)", "install uv", "install
   Python 3.13 and backend dependencies", "capability smoke scans (Semgrep, Bandit) ->
   data\capabilities.json", "fetch Semgrep rule packs (non-fatal)", "install Ollama (standalone
   zip under .tools\ollama)", "start or reuse Ollama", the model step, "end-to-end smoke test
   (scripts\smoke_test.py)", "Desktop shortcut, optional long paths, write .setup-done"), the
   one question it asks ("Optional: enable Windows long paths now (needs admin approval; helps
   with deeply nested projects)? Type y to enable, or press Enter to skip" — "press Enter"),
   the SmartScreen "More info → Run anyway" note, the green "Setup complete. Double-click
   run.cmd (or the VibeScan shortcut on your Desktop) to start VibeScan." line, and the
   "already set up (.setup-done matches backend\uv.lock) …" line a second run prints. Then
   `run.cmd`: "[run] VibeScan is running at http://127.0.0.1:8000", keep the window open,
   Ctrl-C or close to stop, the single-instance message ("VibeScan is already running (pid …)").
4. **Quick start — macOS / Linux** (kept).
5. **Your first scan**: zip the project (or drop the folder), choose Full, leave AI on, wait,
   read the verdict row; "What a scan does and does not do": parses and pattern-matches the
   files, never runs, builds or installs them; the model runs on this computer through Ollama
   and sees only snippets; network checks only against machines you confirm you own; DNS
   lookups only when switched on in Settings; no telemetry, no update checks.
6. **The three kinds of check**: Code (archive → findings, grade, routes, AI explanations),
   Network ("Check this computer" or a device you own — ports, services, pages, TLS; read-only,
   capped, every connection logged), Email (SPF/DKIM/DMARC from pasted records or live DNS).
7. **Exports and triage**: SARIF/Markdown/JSON from the Export menu; marking findings; bulk.
8. **What setup downloads (and where it goes)** (kept table) + **Data on your disk** (`data/`
   layout: `vibescan.db`, `uploads/`, `ws/`, `logs/`, `models/`, `capabilities.json`; retention).
9. **What happens when you close the window** (Job Objects, §9.2, in two sentences).
10. **Troubleshooting** (kept table, plus rows: "A scan found less than expected" → Diagnostics
    page / Copy as text; "The upload bar stops at 100 %" → the archive is being checked, up to a
    minute for 200 MB; "Semgrep rules missing" → fetched at setup, rerun `setup.cmd`; "Ollama
    uses too much memory" → the RAM tiers: 7b needs ≥ 15 GiB, otherwise 1.5b; Settings → model).
11. **Uninstall** (kept).
12. **For developers**: layout, `uv run pytest`, `flutter test`, the build-stamp rule, the
    bundle rebuild, CI jobs and the minutes budget, how to run the preview server; links to
    `docs/superpowers/specs/` and the contracts.
13. **Security** — one paragraph and a link to `SECURITY.md`. **Licence** — MIT; third-party
    notices link; "Semgrep rule packs are downloaded at setup under their own licence and are
    not part of this repository".

**13.1.1 Screenshots to capture** (the user, from the preview server at 1440×900, dark theme
unless noted; PNG, ≤ 400 KB each after `pngquant`-free export — plain browser screenshot is
fine): `dashboard.png` (with 3+ projects), `new-scan.png` (code form, archive dropped),
`upload-progress.png` (mid-upload), `waiting.png` (Semgrep phase), `results.png` (flask-vibe,
Fix soon open), `finding-expanded.png` (one row with the AI verdict), `bulk-select.png`
(selection mode with the bar), `routes.png`, `network-results.png` (this computer), `email-
results.png` (pasted records), `diagnostics.png`, `settings.png` (light theme), `about.png`.
README embeds four; the rest are linked from a "More screenshots" line. Until captured, the
paths are placeholders and the README says so in an HTML comment; the README test checks the
paths are referenced, not that the files exist.

### 13.2 SECURITY.md (M7-D02)

Sections, each short and factual:

1. **Scope**: a local tool for one person's own code and machines; not a service; no accounts.
2. **Threat model** (what it defends against): malicious archives (zip-slip, bombs, symlinks,
   names, nested archives, encrypted entries, scanner config quarantine — pointers to the intake
   rules), hostile code content (never executed; scanners run as children with `-I`, explicit
   env, no network, memory and time caps, Job Objects on Windows), hostile scanner output and
   model output (prompt-injection pre-pass, grounding, every string escaped in the UI and
   cleaned in exports), the local API from other origins (loopback-only host check, `X-VibeScan`
   header, `Sec-Fetch-Site`, JSON/multipart only, CSP `connect-src 'self'`, no CORS), exports
   as attack vectors (text only, attachment, nosniff). What it does **not** defend against: a
   compromised local user account, a malicious Ollama binary or model file, Semgrep/Bandit
   supply-chain compromise beyond `uv.lock` pinning, and a browser that ignores the headers.
3. **Network behaviour**: offline after setup; the two exceptions (network checks behind
   attestation, live DNS behind a setting), the hard off `VIBESCAN_NETWORK_OFF`, every
   connection logged as an event; how to verify (`scripts/doctor.py --check-egress`).
4. **Data locations and retention**: `data/` tree, what each holds, the retention sweep (code
   workspaces after `retention_hours`, non-code scans after `noncode_retention_days`), "Clear
   scan history", uninstall = delete the folder; what is never stored (response bodies of
   network probes beyond fingerprints, served `.env` values, raw prompts beyond the provenance
   viewer).
5. **Process isolation** (Job Objects on Windows, the psutil memory watchdog of `jobs/procs.py`, the timeout, kill tree). *Amended 2026-11-06 (plan review B4): the code has no `RLIMIT`/`setrlimit`; the earlier "RLIMIT on POSIX" wording was wrong and must not appear in SECURITY.md.*
6. **Reporting a vulnerability**: GitHub private vulnerability reporting on the repository
   (or e-mail to the owner's address — **open question Q2**), expected acknowledgement time,
   no bounty, credit in release notes if wanted.
7. **Supported versions**: `1.x` latest only.

### 13.3 THIRD_PARTY_NOTICES.md and `scripts/third_party_notices.py` (M7-B04, M7-D03)

The file is **generated**, with a header "Generated by scripts/third_party_notices.py; do not
edit", and committed; CI regenerates it and fails when it differs (the build-stamp pattern,
R120). Sections:

1. **Python packages** (runtime closure of `backend/pyproject.toml`'s dependencies plus the
   `semgrep` extra, dev group excluded): a table Name · Version · Licence · Homepage, from the
   synced environment's `importlib.metadata` (`License-Expression`, else `License`, else the
   `License ::` classifiers, else "see package"), versions cross-checked against `uv.lock`
   (a package in the env but not in the lock, or the reverse, fails the script). The runtime set
   is computed from `uv.lock`'s dependency graph (the `[[package]]` tables and their
   `dependencies`), so the dev-only packages (pytest, ruff, respx) never appear. Known values
   on `main` for the direct dependencies: fastapi MIT, starlette BSD-3-Clause, uvicorn
   BSD-3-Clause, pydantic MIT, pydantic-settings MIT, sqlalchemy MIT, python-multipart
   Apache-2.0, httpx BSD-3-Clause, psutil BSD-3-Clause, defusedxml PSFL, puremagic MIT, pathspec
   MPL-2.0, regex Apache-2.0 AND CNRI-Python, dnspython ISC, cryptography Apache-2.0 OR
   BSD-3-Clause, h11 MIT, bandit Apache-2.0, pywin32 PSF, semgrep LGPL-2.1-or-later (the CLI;
   invoked as a child process, never imported — stated in the file). The licence *texts* are
   not copied: the file points at each package's `*.dist-info` licence file inside
   `backend/.venv` and the project homepage.
2. **Dart and Flutter packages**: from `frontend/pubspec.lock` (name, version, source); the
   declared licence comes from the pub cache in CI (`$PUB_CACHE/hosted/pub.dev/<name>-<ver>/
   LICENSE`, first line classified by a small matcher: MIT / BSD-3-Clause / BSD-2-Clause /
   Apache-2.0 / MPL-2.0 / unknown) — the dev Mac's cache does not hold them, so the script
   accepts `--dart-licenses <file>` produced by the CI step and, without it, prints "see CI
   artifact" per package. CI (frontend job) runs `dart run tool/dart_licenses.dart` (a 60-line
   script reading `.dart_tool/package_config.json`) to write `frontend/build/THIRD_PARTY_DART.txt`
   (uploaded as an artifact **and** compared with the committed `docs/THIRD_PARTY_DART.txt`).
   The full licence texts for the Dart side ship inside the bundle as `assets/NOTICES` (Flutter
   writes it at build time); the notices file says so, and the About page opens it (§14.2).
3. **Flutter engine and CanvasKit** (BSD-3-Clause; Skia BSD-3-Clause), **Inter** and
   **JetBrains Mono** (SIL OFL 1.1, vendored under `frontend/assets/fonts/`).
4. **Tools installed by setup, not part of this repository**: uv (MIT or Apache-2.0), CPython
   (PSF), Ollama (MIT), the model `qwen2.5-coder` (Apache-2.0, Alibaba Cloud), Semgrep rule
   packs `p/default` and `p/nodejsscan` (the Semgrep Registry rules are under the **Semgrep
   Rules License v1.0** — usable with Semgrep, not redistributable in competing products; they
   are fetched at setup by `scripts/fetch_rules.py` into `backend/rules/vendor/`, which is
   git-ignored and never committed; the licence file is saved beside them), our own rules under
   `backend/rules/custom/` (MIT with the repository).

`scripts/third_party_notices.py` (stdlib only; `--check` mode exits 1 with a diff; `--write`
writes; reads `backend/uv.lock` with `tomllib`, the environment through `importlib.metadata` run
*from the backend venv's interpreter* (`uv run python -I scripts/third_party_notices.py`),
`frontend/pubspec.lock` with a minimal YAML reader for its fixed shape — no PyYAML outside the
venv). `tests/unit/test_third_party_notices.py`: the lock graph walk excludes dev packages,
licence field precedence, the Dart lock reader, `--check` on a stale fixture. CI: backend job
(ubuntu) runs `uv run python -I ../scripts/third_party_notices.py --check --dart-licenses
../docs/THIRD_PARTY_DART.txt`; the frontend job's new step compares its generated Dart list with
the committed one.

## 14. Release: version 1.0.0, `/about`, release notes, tag

### 14.1 One version, four places that must agree (R121)

- `backend/app/version.py`: `VERSION = "1.0.0"` — the source of truth (a constant, not
  `importlib.metadata`, so a stale `.venv` can never report the wrong number).
- `backend/pyproject.toml` `version = "1.0.0"` (and therefore the `vibescan-backend` entry in
  `uv.lock`: one `uv lock` with no other change; users run setup once more, as R82/R103 already
  made normal — the brother's update path is "download the new ZIP, run setup.cmd", so it costs
  him nothing).
- `frontend/pubspec.yaml` `version: 1.0.0+1` (the `+1` build number is ignored on web).
- `README.md` badge and the first line of `docs/releases/v1.0.0.md`.

`tests/unit/test_version.py` reads all four and asserts equality (`VERSION`, pyproject,
pubspec's `version:` before `+`, the README badge regex); `HealthOut.version: str` (additive)
and `DiagnosticsOut.scan_version` (§7.1) and `GET /api/about` (§14.2) all return `VERSION`.
The frontend's `Health` model gains `version` and shows it on the About page; `main.dart.js`
knows its own build through `const String.fromEnvironment('VIBESCAN_VERSION')` passed by the
build scripts and CI as `--dart-define=VIBESCAN_VERSION=$(python3 -I scripts/version.py)`
(a 10-line script printing `VERSION`); the About page shows "UI 1.0.0 · backend 1.0.0" and an
amber note when they differ ("The page and the backend are different versions; restart with
run" — the existing wording of the API fallback hint).

### 14.2 `/about` (M7-F08)

Route `/about` in `app.dart` inside the shell; reached from Settings (a "About VibeScan" row at
the bottom, key `settings-about`) and from the rail's logo long-press tooltip text "VibeScan
1.0.0 · About" (the logo stays a Home link). Page (`features/about/about_page.dart`):

1. The Sonar mark at 96 px, "VibeScan", "Version 1.0.0" (UI/backend as above), "MIT licence ·
   © 2026 Muhammad Umer Waheed", the repository URL as copyable monospace text with a copy
   button (never an auto-opened link; `safeExternalUri` is not needed because nothing is opened).
2. **What it never does** — four lines: runs your code; sends your code anywhere; connects to
   the internet after setup unless you start a network or email check; stores anything outside
   the `data` folder.
3. **Open-source licences**: a button "Flutter and Dart packages" → `showLicensePage(context,
   applicationName: 'VibeScan', applicationVersion: …)` (Flutter's own page over
   `assets/NOTICES`: full texts, offline, free); an expandable "Python packages" list rendered
   from `GET /api/about` (`{version, python_packages: [{name, version, license, homepage}],
   tools: {semgrep: {version|null}, bandit: {version|null}, ollama: {version|null, model|null}},
   notices_file: "THIRD_PARTY_NOTICES.md"}` — the backend reuses `app/notices.py`, the same
   module the script imports, so the page and the file cannot disagree; a 2-second cache); a
   line "The full list is in THIRD_PARTY_NOTICES.md in the VibeScan folder".
4. **Credits**: Semgrep (and its Registry rules, Semgrep Rules License), Bandit (PyCQA), Ollama,
   Qwen2.5-Coder (Alibaba Cloud, Apache-2.0), Inter (Rasmus Andersson), JetBrains Mono, Flutter;
   one line each with the licence name. Every string is a compile-time constant except the API
   data, which passes `escapeControlChars`.
5. **Diagnostics for this install**: `data` folder path (from `/api/health.data_dir`),
   capabilities (Semgrep/Bandit available), "Copy support info" (version, OS from
   `defaultTargetPlatform`/user agent, capabilities, model) — what the troubleshooting table
   asks for.

Tests: the route renders; `GET /api/about` shape and that `python_packages` is sorted and
excludes dev packages; the version mismatch note appears when the fake health says `0.9.9`;
the licence button opens `LicensePage` (`find.byType(LicensePage)`); semantics labels.

### 14.3 Release notes (`docs/releases/v1.0.0.md`, M7-D03)

Written for the brother first, then the changelog. Draft:

> **VibeScan 1.0.0** — the first complete release.
>
> **If you already have VibeScan:** download the new ZIP, extract it over the old folder (or
> clone/pull), and double-click `setup.cmd` once more — it finishes in a minute because
> everything big is already there. Your scans and settings stay (they live in `data/`).
>
> **New**
> - Export any scan as SARIF, Markdown or JSON from the Export menu.
> - Select several findings and mark them at once; "Not an issue — this rule everywhere".
> - A Diagnostics page for every scan: what was skipped and why, scanner timings, the full log,
>   with Copy as text for bug reports.
> - The upload bar shows real progress, speed and time left; Cancel stops it.
> - Network checks show their connection count live; a port's issue count filters the list;
>   email record cards show the full findings with Why/Fix and triage.
> - Old network and email checks are cleaned up after 90 days (Settings → History).
> - About page with versions and licences; `SECURITY.md`; `THIRD_PARTY_NOTICES.md`.
> - Works on phone-width windows and on wide screens without sideways scrolling.
>
> **Changed**
> - The web app is 30 MB smaller (unused graphics engines removed).
> - Rule families now cover Semgrep rules, so the Patterns pages explain most findings.
> - The Lottie library is gone (it was never used).
>
> **Known limits** — uploads up to 200 MB; Semgrep is not available on Windows on ARM; AI
> explanations need Ollama 0.40.4 or newer and a model that fits in RAM; the dev Mac cannot run
> the Flutter toolchain, so UI changes are verified in CI.
>
> Full details: the M7 spec and the contracts under `docs/superpowers/`.

The GitHub release body is the same text; the tag message is the first line.

### 14.4 Tag and the gate before it

`v1.0.0` is tagged on `main` after (in this order): the PR merged with a green full run; the
post-merge `main` run green; the user's clean Windows run (§17, item 8) reported "Setup
complete", a Full scan of `flask-vibe.zip`, an Export, a bulk triage, and the single-instance
message; the owner's two open questions (§20) answered or explicitly deferred. The controller
tags (`git tag -a v1.0.0 -m "VibeScan 1.0.0"`, `git push origin v1.0.0`) and creates the GitHub
release from `docs/releases/v1.0.0.md` with the Windows ZIP being GitHub's own source archive
(no built binaries: the bundle is committed, setup downloads the rest).

## 15. API and contract additions (summary; the rulings are in §15.2 and in the contract file)

### 15.1 Additive API

| Endpoint / model | Change | Section |
|---|---|---|
| `GET /api/scans/{id}/report.{json,md,sarif}` | new; attachment downloads; 409 `scan_not_finished`, 422 `unsupported_format` | §5 |
| `POST /api/scans/{id}/findings/bulk` | new; `BulkTriageIn` / `BulkTriageOut`; 409 `too_many_findings` | §6 |
| `DiagnosticsOut.scan_version: str` | new field | §7 |
| `ScanOut.egress_count: int \| null` | new field, non-code detail only | §10.1 |
| `SettingsOut.noncode_retention_days: int`, `SettingsPatch.noncode_retention_days: StrictInt \| None` (7..365) | new setting, default 90 | §10.5 |
| `HealthOut.version: str` | new field | §14.1 |
| `GET /api/about` | new; version, Python packages, tools | §14.2 |
| Error codes | `scan_not_finished` (409), `unsupported_format` (422), `too_many_findings` (409) — each with a hint | §5, §6 |

No schema change: `SCHEMA_VERSION` stays 4; every new value lives in the settings store (a
JSON blob with defaults) or is computed.

### 15.2 Rulings R109–R127 (exact text; also in `plans/2026-11-06-00-m7-contract.md`)

- **R109 Exports are attachment downloads, text or JSON only.** `GET /api/scans/{id}/report.{fmt}`,
  `fmt ∈ {json, md, sarif}`, served by `app/api/reports.py` (an `OPTIONAL_ROUTER_MODULES` entry).
  Content types `application/json`, `text/markdown`, `application/sarif+json`, each
  `; charset=utf-8`; never `text/html` or `image/svg+xml`. Headers `Content-Disposition:
  attachment; filename="vibescan-<export_slug(display_name)>-<scan id[:8]>.<ext>"` (ASCII, no
  `filename*`), `Cache-Control: no-store`, `Content-Length`. Errors: `409 scan_not_finished`
  while queued/running, `422 unsupported_format`, `404 not_found`. No export reads the
  workspace or the archive; a swept scan exports identically.
- **R110 SARIF mapping.** One run per tool with ≥ 1 finding in the order bandit, semgrep,
  analyzer, ai, network, email (one empty run when none); levels critical/high → `error`,
  medium → `warning`, low → `note`, info → `none`; `partialFingerprints["vibescan/v2"]` = the
  stored fingerprint; `properties` carry severity, confidence, category, source_tool, status,
  note, cwe, owasp, evidence, ai; statuses in `CARRY_STATUSES` become `suppressions[{kind:
  "external", status: "accepted"}]`; code rows use `artifactLocation.uri` relative to
  `%SRCROOT%` with a `region` when `line_start` is set; file-less rows use the percent-encoded
  subject with no `uriBaseId` and no `region`.
- **R111 Export cleaning and caps.** Every string from a scanner, the model, a banner or a
  DNS record passes `export.clean_text` (NFC, newline normalisation, `FORBIDDEN_CONTROLS`
  removed, per-field caps with `…`) before any renderer; Markdown inline text passes
  `md_inline`, code passes `md_fence`, remediation prose is HTML-neutralised; bare URLs become
  code spans. `EXPORT_MAX_FINDINGS = 5000`, `EXPORT_MAX_BYTES = 64 MiB`; truncation is recorded
  in the document (`truncated: {shown, total}`), never a 413.
- **R112 Bulk triage endpoint.** `POST /api/scans/{id}/findings/bulk` with `BulkTriageIn
  {status, note?, finding_ids?: 1..500 unique ints, rule_id?: 1..200 chars}` (`extra="forbid"`,
  exactly one of the two selectors); rows are always scoped to the scan in the path; ids form
  answers `not_found` for ids outside the scan (200); rule form touches at most `BULK_RULE_MAX
  = 5000` rows else `409 too_many_findings`; response `BulkTriageOut {updated, unchanged,
  not_found, changed: [{id, from}]}`; `status_changed_at` is set only on rows whose status
  changed, with one timestamp per request; `note`, when present, is written to every matched
  row; `resolved_at` is never written; one transaction; `X-VibeScan: 1` required.
- **R113 Bulk statuses are ordinary statuses.** Carry-forward (R44/R45/R46/R50) and the
  `CARRY_STATUSES` rule apply to bulk-set rows unchanged; AI-inserted rows (`source_tool =
  'ai'`) are included in both selector forms; no code in `findings/carry_forward.py` changes.
- **R114 Diagnostics screen is frontend-only plus one field.** `DiagnosticsOut.scan_version:
  str` (the app version). Route `/scans/:id/diagnostics` renders every key of
  `GET /api/scans/{id}/diagnostics`; strings pass `escapeControlChars`; the on-screen files
  table caps at 2,000 rows and the event list at 5,000, the text copy is uncapped; links from
  the results overflow menu (`results-more`), the failed/incomplete verdict (`verdict-
  diagnostics`), the non-code shell and `StepLogPage`.
- **R115 Upload transport seam.** `ApiClient.upload(filename, bytes, {UploadProgress?
  onProgress, UploadCancelToken? cancel})` keeps returning `UploadResult` and decoding through
  `_decode`; the request goes through `UploadTransport.send(...)`; the web implementation is
  `XMLHttpRequest` via `package:web` with `upload.onprogress`, headers `X-VibeScan: 1` and
  `Accept`, no explicit `Content-Type`, `withCredentials = false`, `abort()` on cancel raising
  `UploadCancelled`; the io implementation is today's `MultipartRequest`. Tests use
  `FakeUploadTransport`. No other upload path exists.
- **R116 No Lottie.** `lottie` leaves `pubspec.yaml`; `scaffold_test.dart` forbids it;
  `dead_code_test.dart` keeps forbidding `package:lottie` and `assets/lottie/`; no third-party
  animation asset or licence file is added in any milestone; product spec §21 item 9 is struck.
- **R117 `ScanKindUi` additions and `egress_count`.** `ScanKindUi` gains `waitingExtra:
  Widget? Function(BuildContext, ScanSummary)` (default null), `stateLabel: String?
  Function(ScanSummary)` (default null) and `ownsFindingRows: bool` (default false);
  `registry.dart` exports `kindStateLabel(scan)`; `NonCodeFilterScope` and `NonCodeRowsScope`
  are inherited widgets provided by `NonCodeResultsShell`; `SectionsFor`, `StepsFor` and the
  constructor's existing parameters are unchanged. `ScanOut.egress_count: int | None` is the
  count of `type = 'egress'` events, computed in the scan detail for non-code scans only, `null`
  for code scans and in the list.
- **R118 Non-code retention (amends R101).** Stored setting `noncode_retention_days` (default
  90, `StrictInt` 7..365, in `SettingsOut`/`SettingsPatch`). The retention sweep's fourth pass
  deletes finished (`done`/`failed`/`cancelled`) network and email scans whose `finished_at` is
  older than that many days through `purge_scans` + `finish_purge` (R55 order), in chunks of
  100, never a queued or running row; `SweepResult.noncode` counts them. Code scans are still
  never deleted by the sweep (only their workspaces, R49). R101's first clause ("the retention
  sweep never touches them") is replaced by this; its second clause stands.
- **R119 Bundle pruning.** `frontend/web/flutter_bootstrap.js` passes `canvasKitVariant:
  "full"`; `scripts/prune_web_bundle.py` removes `PRUNE_GLOBS = canvaskit/skwasm*,
  canvaskit/wimp*, canvaskit/**/*.symbols, canvaskit/chromium/, canvaskit/webparagraph/, *.map`
  from a built `build/web` and refuses a tree whose bootstrap lacks the variant line; `ci.yml`,
  `build_frontend.sh` and `build_frontend.ps1` all call it after `flutter build web`; the
  "Committed bundle equals the build" gate diffs the pruned tree and fails above 20 MB;
  `tests/unit/test_static_bundle.py` checks the committed tree; `check_build_stamp.py` is
  unchanged. `build_frontend.ps1 -From <dir>` / `build_frontend.sh --from <dir>` skip the two
  Flutter commands; the scripts job runs the `.ps1` form once on `windows-latest` against a
  fixture tree. The Flutter build itself is not run on Windows in CI (cost), and BACKLOG says so.
- **R120 Third-party notices are generated and checked.** `scripts/third_party_notices.py`
  (`--write` / `--check`, stdlib, run with the backend venv's interpreter) writes
  `THIRD_PARTY_NOTICES.md` from `uv.lock`'s runtime graph + `importlib.metadata`,
  `frontend/pubspec.lock`, `docs/THIRD_PARTY_DART.txt` (written by the frontend CI step from
  the pub cache and committed), and a fixed list of tools installed by setup; `app/notices.py`
  is the shared pure module and also serves `GET /api/about`. The backend (ubuntu) CI job runs
  `--check`; the frontend job regenerates the Dart list and diffs it with the committed copy. A
  stale file fails CI like a stale build stamp.
- **R121 One version.** `backend/app/version.py::VERSION` is the source; `pyproject.toml`,
  `pubspec.yaml` (`version:` before `+`) and the README badge must equal it
  (`tests/unit/test_version.py`); `HealthOut.version`, `DiagnosticsOut.scan_version` and
  `GET /api/about` return it; the web build receives it as
  `--dart-define=VIBESCAN_VERSION=…` from `scripts/version.py`. M7 sets it to `1.0.0`.
- **R122 CI for M7.** Push globs gain `feat/m7-**` and `plan/m7**` (the M3/M5/M6 globs stay
  until the release, then are removed in M7-R02); the new-branch merge-base fallback (R93)
  names `origin/plan/m7`; task branches `feat/m7-<ID>` run format + analyze + test only (the
  existing `-lane-` infix rule is extended to a `feat/m7-` prefix without `-lane-`: the
  condition becomes `!(push && (contains(ref_name, '-lane-') || startsWith(ref_name,
  'feat/m7-')))`); `plan/m7` keeps the web build and artifacts. Budget ≈ 150 billable minutes
  (§18.3); ≤ 3 frontend runs per task, ≤ 10 for the lane; one `scope: backend` dispatch; full
  runs only on the PR and on `main`.
- **R123 The M2 deferred trio.** Semgrep rule-prefix families ship (`kRulePrefixFamilyOf`,
  longest-prefix match, `familyOf(ruleId)` order: Bandit id → Semgrep prefix → category
  default). Trickle finding events and the `nosemgrep`/`nosec` counter stay in BACKLOG.
- **R124 Responsive and accessibility bar.** At 360, 390, 430, 800, 1440 and 1920 px no page
  overflows and no horizontal `Scrollable` exists outside a `Key('table-scroll')` ancestor;
  the rail/bottom-bar threshold stays 800 px, no drawer; every new control has a semantics
  label or tooltip and ≥ 44 px targets; focus order on results is header → bulk bar → rows;
  menus and checkboxes are keyboard-operable; `test/responsive/` enforces it.
- **R125 `/about`.** Route `/about` in the shell; Flutter's `showLicensePage` for Dart
  licences; the Python list from `GET /api/about`; credits are compile-time constants; the
  repository URL is copyable text, not a link.
- **R126 Diagnostics timings are client-derived.** No new timing fields: `phaseTimings`
  derives phase durations from the event list; the backend's per-tool `duration_s` stays the
  scanner figure. (Keeps `ScanEvents` and `pipeline.py` untouched.)
- **R127 Release gate.** `v1.0.0` is tagged only after the PR's full run, the post-merge
  `main` run and the user's clean-Windows run (§17 item 8) have passed; the bundle rebuild
  (R37) is the last commit on `plan/m7` before the PR; release notes live in
  `docs/releases/v1.0.0.md` and are the GitHub release body.

## 16. Testing (what each lane gate runs)

**Backend, local gates per task** (`cd backend && uv run pytest -q && uv run ruff check . &&
uv run ruff format --check . && uv run ruff check ../scripts`): the new files
`tests/unit/test_export.py`, `test_bulk_schemas` additions in `test_schemas.py`,
`tests/integration/test_reports_api.py`, `test_bulk_triage_api.py`, `test_cleanup.py`
additions (non-code pass), `test_notices.py` (`app/notices.py`), `test_third_party_notices.py`,
`test_prune_web_bundle.py`, `test_static_bundle.py`, `test_version.py`, `test_about_api.py`,
`test_readme.py` additions, `test_ci_workflow.py` additions (new steps present, job list still
four, action majors unchanged, the 20 MB assertion text, the Windows `-From` step in the scripts
job, the `feat/m7-**` glob). Fixture data: `tests/fixtures/exports/*.md` goldens, a seeded
5,001-finding scan built in-test (not a fixture file), the fake `build/web` tree built in
`tmp_path`.

**Frontend, CI only** (`dart format --set-exit-if-changed`, `flutter analyze`, `flutter test`):
`test/features/results/export_menu_test.dart`, `bulk_triage_test.dart`, `noncode_bulk_test.dart`,
`test/features/diagnostics/*`, `test/features/scan_new/upload_progress_test.dart`,
`test/core/upload_transport_test.dart`, `test/features/scan_kinds/kind_slots_test.dart`
(waitingExtra, stateLabel, filter scope, rows scope), `test/features/network/issues_filter_test.dart`,
`test/features/email/record_card_rows_test.dart`, `test/features/about/about_page_test.dart`,
`test/core/families_prefix_test.dart`, `test/responsive/*`, the `scaffold_test.dart` and
`web_shell_test.dart` edits, `settings_page_test.dart` (retention days field),
`dashboard_page_test.dart` (kindStateLabel). Every test uses the fake `ApiClient` in
`test/support/fakes.dart` (extended with `bulkTriage`, `diagnostics`, `about`, and a
`FakeUploadTransport`), `clockProvider`, fixed window sizes; no goldens, no network, no timers
left running (`tester.pumpAndSettle` after every toast).

**Smoke** (`scripts/smoke_test.py`, run by setup and by the user): after `SMOKE OK`, a new
`--exports` step (implied by default, like the email/network extras it does not need a sink):
`GET /report.sarif` returns 200 with the attachment header and parses as JSON with `version ==
"2.1.0"`; `GET /report.md` starts with `# VibeScan report`; `POST /findings/bulk` on two ids
answers `updated: 2`. Prints `[smoke] exports OK`. Adds < 1 s.

**Manual** (the controller on the dev Mac preview server, the user on Windows): §17.

## 17. Verification and the release checklist

### 17.1 Product spec §19 items mapped to who runs them

| # | §19 item | Who | How / when in M7 |
|---|---|---|---|
| 1 | `uv sync --frozen --extra semgrep && uv run pytest` green on macOS; CI green on ubuntu + windows-latest | Controller (local) + CI | Every backend task locally; the `scope: backend` dispatch; the PR full run |
| 2 | `semgrep --validate` / `semgrep --test rules/custom` green | CI (`rules-mapping.yml` weekly, backend job) | Unchanged by M7; the PR run |
| 3 | `./setup.sh` from a fresh clone on the dev Mac; `./run.sh`; upload `flask-vibe.zip` → Full scan → findings in ≥ 9 categories, grade, AI "grounded" badges | Controller | Once after M7-R01 on the merged `plan/m7` head, from a fresh clone into a temp dir; also exercises Export, bulk triage, Diagnostics, the upload bar with a 150 MB test archive |
| 4 | `clean-control.zip` → zero CRITICAL/HIGH | CI (`test_fixture_projects.py`) + controller in 3 | Unchanged |
| 5 | `doctor.py --check-egress` no outbound; devtools shows only `127.0.0.1`, no CSP violations | Controller | In 3; the M7 pages (diagnostics, about, export downloads) checked in the network tab; a download must not create a navigation to another origin |
| 6 | Network: this-machine scan lists the backend port and Ollama as loopback INFO; host scan of `127.0.0.1` without attestation → 403 | Controller | In 3 (plus the Issues-count filter and the Connections line) |
| 7 | Email: pasted `v=spf1 +all` → CRITICAL; live mode refused until the Settings toggle is on | Controller | In 3 (plus record cards with full rows) |
| 8 | Windows: clean Windows 11 VM or the brother's PC: Download ZIP → Unblock → `setup.cmd` → `run.cmd` → the same scan works; `setup.log` written; second `run.cmd` refuses | **User** | After the merge and before the tag (§14.4); CI's `setup-windows` job is the automated stand-in on every PR/main run |
| 9 | Cross-site: a page on another origin POSTing to `/api/scans` is rejected | CI (`test_security.py`) + controller in 5 | Unchanged; M7 adds the same check for `POST /findings/bulk` and confirms `GET /report.*` from another origin is refused by the host/`Sec-Fetch-Site` rules (a cross-site *navigation* to the download URL is `Sec-Fetch-Site: cross-site` and is rejected — one new test) |

### 17.2 Release checklist (in order; each line names its owner)

1. [ ] All M7 tasks merged into `plan/m7`; BACKLOG lines removed (M7-D03) — controller.
2. [ ] `scope: backend` dispatch on `plan/m7` green (one run) — controller.
3. [ ] Bundle rebuild on `plan/m7` from the latest `web-build` artifact (pruned), stamp written,
   size printed ≤ 15 MB, committed as `build: rebuild the committed Flutter bundle for M7 (R37)`
   — controller (M7-R01).
4. [ ] `THIRD_PARTY_NOTICES.md` regenerated on the rebuilt head (`--write`), `docs/
   THIRD_PARTY_DART.txt` taken from the same CI run's artifact, committed — controller.
5. [ ] PR `plan/m7 → main` opened with the release notes as the body; full run green
   (backend ×2, frontend with bundle gates, scripts ×2, setup-windows) — CI.
6. [ ] Dev-Mac verification (§17.1 items 3–7) on a fresh clone of the PR head; screenshots
   captured into `docs/screenshots/` (§13.1.1) and pushed to `plan/m7` (a docs-only push: the
   frontend job skips; no extra minutes beyond checkout) — controller + user.
7. [ ] Merge (merge commit, as the previous milestones); `main` run green — controller / CI.
8. [ ] **User**: clean-Windows run per §17.1 item 8 using the GitHub ZIP of `main`; report
   back the `setup.log` tail, the version shown on `/about`, one SARIF export opened in a viewer
   (VS Code's SARIF Viewer extension works offline), a bulk triage, the single-instance message.
9. [ ] Open questions Q1–Q3 (§20) answered or deferred in writing — user.
10. [ ] Tag `v1.0.0` on the merge commit; GitHub release created from `docs/releases/v1.0.0.md`
    — controller.
11. [ ] Post-release: remove the `feat/m3-**`, `feat/m5-**`, `feat/m6-**`, `plan/m3-m5-m6**`
    and (after `plan/m7` is deleted) the `plan/m7**` push globs in one housekeeping commit
    with a `scope: frontend` dispatch only if `ci.yml` tests require a run (they do not: the
    workflow test is backend-side and runs locally) — controller (M7-R02).
12. [ ] Memory and ledger notes updated (project state: released 1.0.0; what is in BACKLOG) —
    controller.

## 18. Tasks, order and the CI budget (for the plan writer)

### 18.1 Task list (one lane, `plan/m7`; branch `feat/m7-<ID>`)

| ID | Kind | Scope | Depends on | CI runs |
|---|---|---|---|---|
| M7-B00 | backend/CI | `ci.yml` globs (`feat/m7-**`, `plan/m7**`, merge-base, task-branch rule), `test_ci_workflow.py`; lands on `plan/m7` directly (controller-run, like DB-00) | — | 0 (push to `plan/m7` runs the frontend job once ≈ 5, because `.github/workflows` changed) |
| M7-B01 | backend | `app/version.py`, pyproject + `uv lock`, `HealthOut.version`, `DiagnosticsOut.scan_version`, `test_version.py`, `scripts/version.py` | B00 | 0 |
| M7-B02 | backend | Exports: `findings/export.py`, `api/reports.py`, tests, goldens, smoke `--exports` | B01 | 0 |
| M7-B03 | backend | Bulk triage endpoint + tests | B01 | 0 |
| M7-B04 | backend | `ScanOut.egress_count`; non-code retention setting + sweep pass + tests | B01 | 0 |
| M7-B05 | backend/scripts | `app/notices.py`, `GET /api/about`, `scripts/third_party_notices.py`, `scripts/prune_web_bundle.py`, `test_static_bundle.py`, `build_frontend.sh --from`, `build_frontend.ps1 -From`, the CI steps (prune, size gate, notices check, Windows `-From` step, Dart licence step + `tool/dart_licenses.dart`) | B01 | 1 `scope: backend` dispatch at the end of the backend tasks (≈ 20) |
| M7-F01 | frontend | Lottie removal, `scaffold_test`, bootstrap `canvasKitVariant`, `web_shell_test`, pubspec.lock from the artifact, `Health.version`, `--dart-define` plumbing | B00 | ≤ 2 (≈ 10) |
| M7-F02 | frontend | Export menu + download opener + verdict row wiring (both shells) | F01, B02 | ≤ 2 |
| M7-F03 | frontend | Bulk triage UI (selection, bar, undo, rule-wide dialog) in both shells | F01, B03 | ≤ 3 |
| M7-F04 | frontend | Diagnostics models, page, text renderer, links, route | F01 | ≤ 2 |
| M7-F05 | frontend | Upload transport seam, XHR, progress UI, fakes | F01 | ≤ 2 |
| M7-F06 | frontend | Kind slots (waitingExtra, stateLabel, filter scope, rows scope), network and email adoption, Connections line, settings retention-days field | F01, B04 | ≤ 2 |
| M7-F07 | frontend | Responsive + accessibility pass and `test/responsive/` | F02–F06 | ≤ 3 |
| M7-F08 | frontend | `/about`, Semgrep prefix families | F01, B05 | ≤ 2 |
| M7-D01 | docs | README rewrite + `test_readme.py` additions | B05 (names), F-tasks for copy | 0 |
| M7-D02 | docs | SECURITY.md | — | 0 |
| M7-D03 | docs | Generated `THIRD_PARTY_NOTICES.md` + `docs/THIRD_PARTY_DART.txt`, `docs/releases/v1.0.0.md`, BACKLOG sweep, product spec §21 item 9 struck | B05, all | 0 |
| M7-R01 | release | Bundle rebuild on `plan/m7` (controller) | everything | the `plan/m7` push (frontend job ≈ 5) |
| M7-R02 | release | PR, merge, user's Windows run, tag, glob clean-up | R01 | PR full run (28) + `main` run (28) |

Backend tasks B01–B05 can run in parallel after B00 (distinct files; `schemas.py` and `ci.yml`
get block-scoped appends, the later merger rebases). Frontend tasks F02–F06 run in parallel
after F01 (distinct files; `results_page.dart` and `noncode_results_shell.dart` are touched by
F02, F03, F04 and F06 — each adds one block: a header menu, the selection state, a menu item, a
scope wrapper — so the plan orders their merges F04 → F02 → F03 → F06 and each rebases). F07 is
last among the frontend tasks. The D tasks need no CI.

### 18.2 `ci.yml` changes (M7-B00 and M7-B05, exactly)

- `on.push.branches` += `feat/m7-**`, `plan/m7**`.
- Detect step: `origin/plan/m3-m5-m6` → `origin/plan/m7` in the merge-base fallback.
- *Build web* `if`: `!(github.event_name == 'push' && (contains(github.ref_name, '-lane-') ||
  startsWith(github.ref_name, 'feat/m7-')))`.
- New frontend steps after *Build web*: **Prune the web bundle**; **Dart licences** (`dart run
  tool/dart_licenses.dart > build/THIRD_PARTY_DART.txt`, upload as artifact `dart-licenses`,
  then `diff build/THIRD_PARTY_DART.txt ../docs/THIRD_PARTY_DART.txt` on PR/main only).
- *Committed bundle equals the build*: unchanged diff + `test "$(du -sm ../backend/static/web |
  cut -f1)" -le 20`.
- Backend job (Linux only): `uv run python -I ../scripts/third_party_notices.py --check
  --dart-licenses ../docs/THIRD_PARTY_DART.txt`.
- Scripts job (Windows): **build_frontend.ps1 -From a fixture tree** (§12.4).
- `test_ci_workflow.py`: asserts for each of the above; job count stays four; action majors
  unchanged; `shell: pwsh` still absent.

### 18.3 Budget (≈ 150 billable minutes)

| Item | Runs | Minutes |
|---|---|---|
| M7-B00 push to `plan/m7` (workflow change → frontend job) | 1 | 5 |
| Frontend task pushes F01–F08 (≤ 10 runs in total, frontend job only) | 10 | 50 |
| `scope: backend` dispatch after B05 | 1 | 20 |
| M7-R01 rebuild push to `plan/m7` (frontend job; bundle gates are PR/main only, so this run checks nothing new; it can be skipped with `[skip ci]` in the commit message — **author's call: skip it**) | 0 | 0 |
| PR full run | 1 | 28 |
| `main` run after merge | 1 | 28 |
| Reserve (one frontend rerun, one PR rerun) | — | 19 |
| **Total** | | **150** |

A frontend task that needs a third run reports to the controller first; the reserve covers one.

## 19. Left to the builder, and the author's calls

**Left to the builder** (decide while implementing; record it in the plan or the task PR):

- The exact SARIF `rules[].help.markdown` content when a remediation has no second paragraph.
- Whether `export_slug` uses `unicodedata.normalize('NFKD')` + ASCII filter or a small
  transliteration table (either; the three fixtures in §5.7 must hold).
- The bulk bar's exact glass placement over the bottom `NavigationBar` on phones (it must not
  cover the bar's labels; stacking it above is fine).
- The throttle period of `upload.onprogress` (100 ms suggested) and the EMA window.
- The pretty-JSON width in the diagnostics Kind details card.
- The Semgrep prefix table's first 25 entries (take the most frequent prefixes from
  `rules/vendor/*.yaml` ids via a one-off script; commit the table, not the script).
- The `tool/dart_licenses.dart` matcher's exact first-line patterns.

**Author's calls the owner or controller may overrule:**

1. **Export file name slug** is server-chosen ASCII (§5.1) rather than the display name with
   `filename*`; simpler headers, no encoding bugs.
2. **Failed and cancelled scans export** (with their empty finding lists) instead of 409; a
   report that says "failed: <error>" is useful in a bug report.
3. **Select-all is capped at 500 and fetches ids with one `limit=500` request** rather than a
   server-side filter body on the bulk endpoint (the controller fixed the body shape).
4. **Undo replays per previous status** using `changed` (≤ 6 requests) instead of a server
   undo token.
5. **No drawer**: the bottom bar is the phone navigation (design pass §5); the controller's
   "rails collapse to a drawer" is satisfied by the rail never persisting under 800 px.
6. **`canvasKitVariant: "full"`** so one wasm serves every browser and two folders go; the
   alternative (keep `chromium/`) lands at ≈ 19.5 MB instead of ≈ 14 MB.
7. **The non-code retention default is 90 days** with bounds 7..365; code scans are still
   never deleted by the sweep.
8. **Version bump touches `uv.lock`** (pyproject version); accepted because the update path
   already re-runs setup (R82/R103).
9. **Diagnostics timings are derived from events on the client** (R126) rather than a new
   backend timing block.
10. **The Windows Flutter build is not run in CI**; `-From` exercises the script instead.
11. **The M7-R01 rebuild push carries `[skip ci]`** (the PR run verifies the bundle minutes
    later); if the controller prefers the extra signal it costs 5 minutes of the reserve.
12. **Trickle events and the suppression counter stay in BACKLOG**; the Semgrep family table is
    in.
13. **`docs/releases/v1.0.0.md`** as the release-notes home (new folder) rather than a
    CHANGELOG at the root.

## 20. Open questions (only the owner can answer; everything else is decided above)

- **Q1 — Security contact.** `SECURITY.md` needs a reporting channel: GitHub private
  vulnerability reporting on `muhammadumer-waheed/vibescan` (recommended; zero setup beyond
  enabling it in the repository's Security settings) or an e-mail address. Default if
  unanswered: GitHub private reporting, no e-mail.
- **Q2 — Repository visibility at release.** The product spec says private. A portfolio reader
  needs it public (or a public mirror). The README and SECURITY.md are written for public; the
  tag can be made on a private repository and flipped later. Default if unanswered: stays
  private; nothing in M7 depends on it.
- **Q3 — Screenshots.** Captured by you from the preview server (§13.1.1) before the merge
  (preferred: they ship in `1.0.0`) or after (the README keeps placeholders and a `1.0.1` docs
  commit adds them). Default if unanswered: after; placeholders ship.

## 21. Backlog after M7 (stays in BACKLOG.md)

- Passphrase lock; chunked uploads above 200 MB; notebook scanning; AI explainers beyond M4
  (owner's list).
- Trickle finding events; the `nosemgrep`/`nosec` counter meta finding (§10.8).
- A history rewrite to drop the old 36 MB CanvasKit blobs from `git clone` (§12.2).
- The Flutter build on Windows in CI (§12.4).
- A server-side filter body for bulk triage ("everything matching this view", unbounded).
- Export of AI explanations and fixes into the Markdown body (today: the verdict line only).
- SARIF `fixes[]` with concrete replacements (needs structured fix data the detectors do not
  produce).
- A Job Object memory limit under the watchdog (M2 backlog).
- Everything under "Deferred from M3 / M5 / M6" that is not a frontend slot (adapter failures
  in diagnostics, Express case-insensitive prefixes, the nslookup "No answer" rule, the M5
  review notes), the M2/M4/backend/frontend/setup minors — unchanged lists.

