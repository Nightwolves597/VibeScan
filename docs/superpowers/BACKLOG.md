# VibeScan backlog

Deferred items collected from the M0–M1, design-pass, M2 and M4 reviews, so they do not depend
on the controller's working notes. Remove a line when it ships.

## Deferred from M2

- Trickle finding events during the next phase, at most one per poll.
- The inline `nosemgrep` / `nosec` counter meta finding.
- Frontend rule-family and explainer tables for Semgrep rule prefixes.

## Deferred from M5 and M6 (cross-plan check, 2026-11-04)

- Network waiting screen: the live "Connections · limit" line needs a `ScanKindUi.waitingExtra` slot in `NonCodeScanView` (frontend, scan kinds).
- Network results: tapping a port's Issues count should filter the finding list; `NonCodeResultsShell` has no filter hook (frontend, scan kinds).
- Network status labels ("Exposed services found", "Nothing answered", …) need a label override in `ScanKindUi` beyond `stateLine` (frontend, scan kinds).
- Email record cards show issue titles only; full `FindingRow`s inside the cards need the shell to hand rows to the kind (frontend, email).
- Old network and email scans are never purged automatically (R101: the retention sweep skips them; "Clear scan history" and bulk delete include them); add an age-based delete (backend, cleanup).

## Deferred from M3 (fix-wave re-review, 2026-11-06)

- **A.** `adapter_failed`/`detector_failed` do not reach `ChildStats` or diagnostics. A sole-app failure is labelled `no_framework_detected` (item 3).
- **C.** Next.js and FastAPI in-body literal allowlists now give `unknown`, not `global`. Precision loss only; Express scopes them precisely (item 6).
- **D.** Express inline redirect-only guards (no 401/403) are still not guards. `includes(path)` + `res.redirect('/login')` gives `none` everywhere and `no_auth_layer` fires. Pre-existing, not part of I6.
- **E.** Express prefix scopes use case-sensitive `startsWith`, while Express routing is case-insensitive by default (`/ADMIN/x` reaches `/admin/x`). The route is shown `global` under the prefix, the same as in the sibling adapters. Theoretical bypass, noted in the X06 report.
- **F.** The opening comment of `fastapi/guarded/main.py` still says "every guard and limiter form", although `/login` is now `unknown` (cosmetic).
- Found during M3-X10: Flask `register_blueprint` calls inside a plain (non-factory) function body are never read (`def setup(a): a.register_blueprint(auth)`), so with `auth` also registered explicitly on app1, app2's routes are a false `none` with an api_auth finding (backend, Flask adapter).

## Deferred from M6 (fix-wave re-review, 2026-11-06)

- **m1.** An nslookup "No answer" pasted with no command line still makes a typed name (`_dmarc.`, `_domainkey.`) `missing`; spec §5.1 counts those only with a visible command line or `-type` saying TXT. Apply the apex rule (untyped means no evidence) to them (backend, email paste reader).

## Deferred from M5 (fix-wave re-review, 2026-11-06)

- **R3. The full-width IPv4 input is now refused with the IPv4 hint.** `１６９．２５４．１６９．２５４` gives `invalid_target` with `HINT_IPV4` where it used to give `link_local`. It is still refused, and the hint fits; this is noted only because the review table lists it under `link_local`.
- **R4. `_identified` dropped some facts.** `open: True` from InfluxDB `/ping` and ClickHouse `/ping`, and Neo4j `/`, no longer count as identification. This matches the X02 brief's positive list. On those ports with no product header, an open DB port is now confidence medium, "port open".
- **R5. One read still races.** `test_services.py:67` reads `printer.received_all` right after `wait_conns`. That read has the same race the old `conns` read had, but only in the direction that would hide stray bytes.

## Product features (owner requests)

- Optional passphrase lock for the app.
- Chunked uploads above the 200 MB ceiling.
- Exports: SARIF and Markdown (M7).
- Jupyter notebook (`.ipynb`) code-cell scanning.

## M2 minors (final review and re-review)

- Carry-forward: a custom-rules-only Semgrep run can resolve vendor-rule rows; require that rule's pack to be present (backend, carry-forward).
- Carry-forward: rows of a tool skipped on a rescan are never resolved by a later rescan either; decide whether that is wanted (backend, carry-forward).
- Settings ARM64 copy is keyed on "did not resolve"; setup should write a distinct ARM64 reason code (scripts + frontend settings).
- Re-measure `BANDIT_BASE_S` / `SEMGREP_BASE_S` on the Windows PC (backend, progress plan).
- Semgrep on Windows fails when `TMP` is longer than ~43–83 chars; a long short-form system temp could still break it (backend, Semgrep runner).

## M4 minors (final review and re-review)

- Stop AI on a queued re-run keeps `ai:<id>` active, so Re-run AI answers 409 until the stale entry is dequeued (backend, job runner).
- `summary.ai` stays `{}` for runs that end before the gates pass; rescore every terminal requested run (backend, AI job).
- The hook's `except BaseException` path calls `_skip` synchronously on the event loop (backend, AI hook).
- `TRIAGE_CAP_HIGH = 40` is unused in `chunking.py` (backend, AI chunking).
- Marker-window planning caches every scanned file's text for the job's lifetime (backend, AI job memory).
- `/api/findings/{id}/ai/calls` is empty for carried results; follow `carried_from_scan_id` (backend, AI API).
- Settings calibration copy: "up to 2 min" vs a 300 s warm-up; calibration error codes fall to the "Press Re-run AI" default (frontend settings).
- Nits: model tags not passed through `escapeControlChars`; `total_s or t.total` treats 0.0 as no limit; `passes.py` uses `time.monotonic()` instead of the injected clock; `health_fields` calls `/api/show` on every health poll (backend + frontend, AI).
- Test gaps: running-job cancel test sets the token instead of calling `POST /ai-cancel`; no end-to-end `ai-cancel` then `ai-rerun` fresh-token test (backend tests, AI).
- `ai_calls.response_text` keeps the raw model reply, URLs included (provenance, rendered escaped); decide whether to clean it too (backend, AI persistence).
- Real-model check on the dev Mac needs Ollama ≥ 0.40.4 (manual QA, AI).
- R47 follow-ups: re-run the preview with real Ollama to confirm `maxLength`/`maxItems` are honoured and replies come back minified, then measure compact per-item tokens (manual QA, AI).
- `est_s` plans for the full R47 output cap, so the first ETA and `Budget.fits` are pessimistic until the slowdown EMA learns (and `fits` ignores it); consider an expected-output figure learned from `eval_count` per item (backend, AI budget).
- At 7b speed (4 tok/s) a call that fills its R47 cap outlasts `CALL_LIMIT_S` (review of 2 refs + 1 extra = 1120 tokens ≈ 280 s); revisit the 7b review refs per call if real runs time out (backend, AI chunking).
- Review extras' `snippet` has no grammar `maxLength` (it must stay verbatim for grounding); a runaway snippet is cut only by `num_predict` (backend, AI schemas).

## Backend minors (design-pass backend review)

- Project creation from an upload bypasses the shared name rule — needs a contract ruling.
- Rename overwrites an existing alias with the same key; old name aliased through `project_key` re-strips it.
- SQLite savepoint commits early: an empty project row can remain if the scan insert fails.
- Migration resume map can attach a group to the wrong project when `Shop - Copy` and `Shop` both exist.
- Rename-then-upload not tested end to end via `PATCH /api/projects/{id}`.

## Frontend minors (design-pass frontend review)

- No tests for failed/cancelled scan-page refresh or the toast fix-hint fallback.
- Some navigations build `/scans/$id` by hand instead of the encoding helper.
- Outer two Sonar arcs read as one band on the gradient app-icon tile.
- Remaining minors M-3, M-5, M-9, M-11, M-13–M-16 from the frontend final review.

## Build and size

- Prune unused CanvasKit/skwasm variants and `*.symbols` (43 MB → ~14 MB).
- `build_frontend.ps1` never executed on Windows.

## Setup scripts minors

- BITS job name not folder-specific; CI scripts lack `Set-StrictMode`; failure dump omits fake Ollama `seen.txt`.
- Linux manifest name matching case-sensitive; POSIX cwd-owner rule only when launched from the repo folder.
