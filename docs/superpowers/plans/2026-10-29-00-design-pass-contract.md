# Design pass — interface contract addendum

Extends `2026-10-16-00-interface-contract.md`. Everything here is additive;
existing fields keep their meaning. Implements §9.4 and §12 of
`docs/superpowers/specs/2026-10-29-vibescan-design-pass-design.md`. Binding
for both lanes (backend plan `2026-10-29-01-design-pass-backend.md`, frontend
plan `2026-10-29-02-design-pass-frontend.md`).

## Schema (SQLite) — `SCHEMA_VERSION = 2`

Forward migration 1→2 in `backend/app/db/migrations.py` (`migrate(conn, from_version) -> None`),
run by `app/db/session.py` at startup when the stored version is 1; unknown or
higher versions still hard-fail as today.

- `findings.status` allowed set (enforced by the API; v1 DDL has no CHECK) becomes
  `('open','confirmed','fixed','false_positive','accepted_risk','dismissed')`.
- `findings.status_changed_at TEXT NULL` (ISO-8601 UTC), set on every status change.
- `findings.resolved_at TEXT NULL` — set by the carry-forward step on a row whose
  fingerprint is absent from the project's next scan.
- `projects(id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at TEXT NOT NULL)` with
  `UNIQUE(name COLLATE NOCASE)`.
- `project_aliases(alias_name TEXT PRIMARY KEY COLLATE NOCASE, project_id TEXT NOT NULL REFERENCES projects(id))`.
- `scans.project_id TEXT NULL REFERENCES projects(id)`; backfill at migration:
  group existing scans by `project_key(display_name)` (below), create one project
  per key named with the stripped display name of the newest scan, attach.

`project_display_name(display_name: str) -> str`: strip one archive extension from
the set `.zip .tar .tar.gz .tgz .tar.bz2 .tbz2 .tar.xz .txz` (case-insensitive),
strip one trailing browser-duplicate suffix matching ` (\d+)` or ` - Copy`, trim
whitespace; case is preserved. Empty result → `untitled`.
`project_key(display_name: str) -> str` = `project_display_name(...)` casefolded; used
for matching only (aliases and name comparison are done in Python with casefold, since
SQLite NOCASE folds ASCII only). New projects are **named** with
`project_display_name`, never with the key. Ids are the existing `ids.new_id()` style.

## Finding status

`FindingStatus = Literal['open','confirmed','fixed','false_positive','accepted_risk','dismissed']`.
`PATCH /api/findings/{id}` accepts any value; the server sets `status_changed_at`.
`FindingOut` gains `status_changed_at: str | null`, `resolved_at: str | null`.

Carry-forward (pipeline, after summary is written, before status `done`):
for the scan's project, take the previous scan with status `done` (by `finished_at`);
for each new finding whose `fingerprint` matches a previous finding with status in
`{'false_positive','accepted_risk','dismissed'}`, copy that status and
`status_changed_at`; previous findings whose fingerprint is absent from the new scan
and whose status is in `{'open','confirmed'}` get `resolved_at = now`. `fixed` is
never copied forward.

## Scan summary additions

- `summary.by_status: {open, confirmed, fixed, false_positive, accepted_risk, dismissed}` (ints).
- `summary.coverage_reasons: {category: code}` for every category whose coverage
  is `skipped` or `n/a`; codes:
  `no_detector | scanner_unavailable | no_python_files | all_files_skipped | no_output | not_applicable | targeted_excluded`.

## Findings list filters

`GET /api/scans/{id}/findings` — `severity` and `status` accept comma-separated
lists (`severity=critical,high,medium&status=open,confirmed`); unknown values → 422
with the existing envelope. Sorting, `offset`, `limit` (existing max 500) unchanged.

## Scans

`POST /api/scans` body gains `project_id: str | null`. Resolution order: given
`project_id` (404 if unknown) → `project_aliases[project_key(display_name)]` →
`project_key(projects.name) == project_key(display_name)` → create project named
`project_display_name(display_name)`. `ScanOut` gains `project_id: str | null`,
`project_name: str | null` (null only for rows that predate v2 and failed backfill).

## Projects

```
ProjectOut {
  id: str, name: str, created_at: str,
  scan_count: int, latest_scan_id: str | null, latest_status: str | null,
  latest_grade: str | null, grades: list[str | null],   # ≤ 8, oldest → newest, done scans only
  first_grade: str | null, last_scanned_at: str | null,
  open_count: int                                       # latest done scan, status in (open, confirmed)
}
GET  /api/projects                → {items: [ProjectOut]}  sorted by last_scanned_at desc
GET  /api/projects/{id}           → ProjectOut & {scans: [ScanOut]} newest first
PATCH /api/projects/{id}          body {name: str}  (1..80 chars, no C0/C1/bidi controls; 409 on NOCASE clash)
POST /api/projects/{id}/merge     body {from: str}  → ProjectOut; moves scans, adds `from` name + aliases as aliases, deletes `from`; 404/409 as appropriate
```
All mutating routes require `X-VibeScan: 1` (existing middleware).

## Stats

```
GET /api/stats/overview → {
  has_scans: bool,
  open_by_severity: {critical, high, medium, low, info},      # latest done scan per project, status open|confirmed
  fixed_last_7_days: int,                                      # status=fixed with status_changed_at ≥ now-7d  +  resolved_at ≥ now-7d
  top_rules: [{rule_id: str, scanner: str, count: int, title: str}],  # ≤ 10, across latest done scan per project, status open|confirmed
  projects: {count: int, best_grade: str | null, worst_grade: str | null}   # by latest_grade, null grades excluded
}
```

## Settings

`SettingsOut`/`SettingsPatch` gain `theme: 'system'|'light'|'dark'` (default `system`),
`glass: 'off'|'floating'|'everywhere'` (default `floating`),
`display_name: str` (default `''`, ≤ 40 chars, no C0/C1/bidi controls; stored trimmed).

## Scan events (defined now, emitted in M2)

`{type: 'finding', finding_id, title, severity, file, line}` alongside existing events.

## Frontend copy per coverage reason code

| code | copy |
|---|---|
| no_detector | no detector yet |
| scanner_unavailable | Bandit unavailable — run setup again |
| no_python_files | no Python files found |
| all_files_skipped | every Python file was skipped |
| no_output | the scanner produced no output |
| not_applicable | not applicable to uploads |
| targeted_excluded | not selected |

`incompleteReason` (frontend): first `scanner_errors` entry if any; else the copy
of the most common code among skipped categories.

## Rulings from the backend plan review (2026-10-29)

- Carry-forward sets `resolved_at` only for findings whose category coverage in the
  new scan is `ran` (an incomplete or targeted rescan must not mark old findings fixed).
- Rename records the old name as an alias.
- `summary.by_status` is overlaid live on scan reads so triage edits update counts.
- `latest_grade` = grade of the newest **done** scan; `latest_status` = newest scan of
  any status; `first_grade` = oldest non-null grade; `has_scans` = at least one done scan.
- `status_changed_at` changes only when the status value actually changes.
- Timestamp columns use the ORM's DATETIME type (migrated DB schema must equal a fresh one).
- CI housekeeping targets: `actions/checkout@v7`, `actions/upload-artifact@v7`,
  `astral-sh/setup-uv@v10.3.0` (newest releases older than two weeks), `ubuntu-24.04`.

## Rulings from the cross-plan check (2026-10-29)

- `incompleteReason` (frontend): the copy for the category's `coverage_reasons` code comes
  FIRST; `scanner_errors[0]` (escaped) is shown only when no code is present.
- `PATCH /api/findings/{id}` from the UI sends only the keys being changed (`{"status": …}`);
  `note` is never sent unless the note itself is edited.
- Name validation is ONE rule in both lanes: forbidden characters are U+0000–001F, U+007F–009F,
  U+061C, U+200B–200F, U+2028–202E, U+2060–206F, U+FEFF, U+E0000–E007F; lengths count Unicode
  code points (Dart: `runes.length`, Python: `len(str)`). Backend `FORBIDDEN_CONTROLS` adopts this set.
- `ScanEventOut` gains optional fields `type: str | null` (`'finding'`), `finding_id`, `title`,
  `severity`, `file`, `line` (all nullable); for finding events `phase`, `level`, `message` are
  filled (`phase='scan'`, `level='info'`, `message=title`). Emission lands in M2.
- `fixed_last_7_days` counts each finding once: `status='fixed'` with recent `status_changed_at`,
  plus rows with recent `resolved_at` whose status is not `fixed`.
- `top_rules` cap is 50 (frontend groups into families).
- `summary.by_status` stays; the frontend uses it for the Done segment count and `limit=1`
  queries for the severity×status segments.
- `summary.files_scanned: int` — number of files the scanner stage was given (Python files for
  Bandit in M1); 0 when nothing was scannable. Shown in the results meta line.
- Projects: "Merge into…" dialog only (no drag-to-merge). Merge/detail errors: the UI shows the
  escaped API message; a project that no longer exists (404) shows an error card linking to /projects.
- Scan/project state agree: a scan is "issues" when `by_status.open + by_status.confirmed > 0`;
  when `total > 0` but none are open it is "clean" with the label "Clean · N handled".
- Results *All* view groups by severity AND status: Fix soon (open/confirmed, critical–medium),
  Worth a look (open/confirmed, low/info), Done (the rest).
- Backend lane push CI: the backend job runs on PRs and main only; the backend lane relies on
  local gates per task and the PR run for Windows coverage. DB-00 lands on `design/hig-pass`
  directly (controller-run) before either lane branches.
