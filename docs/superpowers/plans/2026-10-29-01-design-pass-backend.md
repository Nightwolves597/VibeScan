# Design Pass — Backend Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add the backend half of the design pass: schema v2 with a forward migration, the `fixed` triage status, projects (store, router, scan attachment, rename/merge), triage carry-forward across rescans, `summary.by_status` / `summary.coverage_reasons`, multi-value findings filters, `GET /api/stats/overview`, the three appearance settings, and CI housekeeping.

**Architecture:** `init_db` gains a `migrate(conn, from_version)` hook (`app/db/migrations.py`) that upgrades a v1 file in place (ADD COLUMN, CREATE TABLE, name-based project backfill), idempotently, writing `user_version = 2` last. A new `app/projects/` package owns name keys, the project store (resolution, rename, merge, `ProjectOut` rows) and the stats queries; thin routers (`app/api/projects.py`, `app/api/stats.py`) wrap them. The pipeline writes the summary, runs the carry-forward step in the same session, then records `by_status` and `coverage_reasons` before the scan turns `done`.

**Tech Stack:** Python 3.13 via uv, FastAPI 0.141 / Starlette 1.9, SQLAlchemy 2.1 (`Mapped`/`mapped_column`), pydantic 2.14, pytest 9.1, ruff 0.17. GitHub Actions for CI.

**Spec:** `docs/superpowers/specs/2026-10-29-vibescan-design-pass-design.md` (§9.4 and §12 drive this plan). Binding names, codes and defaults: `docs/superpowers/plans/2026-10-29-00-design-pass-contract.md` (the addendum; it wins on names) on top of `docs/superpowers/plans/2026-10-16-00-interface-contract.md`. Execution rulings: `docs/superpowers/plans/REVIEW-NOTES.md`. Read all three before any task.

## Global Constraints

- Python 3.12–3.13 (`requires-python = ">=3.12,<3.14"`); every `uv` command runs from `/Users/muhammad.waheed/Desktop/ali/backend`, every `git` command from `/Users/muhammad.waheed/Desktop/ali`.
- Ruff: `line-length = 100`, rules `E F I B UP`, `tests/**` exempt from E501 only; `app/` and `scripts/` lines wrap at 100. Imports sorted stdlib → third-party → `app`/`tests` (ruff isort, no blank line inside a section).
- Code blocks in this plan fix names and assertions, not layout: run `uv run ruff format .` on touched files before the gate.
- Green gate after every task: `uv run pytest -q` passes, `uv run ruff check .` prints `All checks passed!`, `uv run ruff format --check .` prints `N files already formatted`.
- Every route sits behind `LocalOnlyMiddleware` (Host allow-list; `X-VibeScan: 1` on POST/PUT/PATCH/DELETE → else 403 `missing_client_header`; `Sec-Fetch-Site` same-origin/none; JSON content type → else 415). New routers are included in `register_routers()` in `app/main.py`, which runs before `register_api_fallback()`.
- Every error leaves as `{"error": {"code", "message", "hint"}}`; codes used here: `not_found`, `conflict`, `validation_error`, `schema_mismatch`.
- Every timestamp in a response is ISO-8601 UTC ending in `Z` (Pydantic `datetime` fields fed tz-aware UTC values from `UTCDateTime` columns serialise as `2026-10-29T01:02:03.456000Z`); never format timestamps by hand in responses.
- Contract changes are additive only: no existing field is renamed, retyped or removed; new response fields are added, new request fields are optional.
- Uploaded code is never executed, imported, built or dependency-installed; nothing in this plan makes an outbound network call.
- DB access from async routes goes through `await asyncio.to_thread(fn, ...)`; sessions are short-lived (`with sf() as s:`); models have no `relationship()`, so a parent row is `flush()`ed before children (REVIEW-NOTES B-06).
- Commits: conventional prefixes (`feat: fix: test: docs: ci: chore:`); never `git add -A`. The commit steps give the subject only; implementers add their own attribution lines per their instructions.

## Review Focus

1. **A rescan that scanned less than the previous one** (nothing scanned, Bandit unavailable, or a targeted scan of other categories): previous findings in categories the new scan did not run must not get `resolved_at`, or "fixed since last week" counts every old finding as fixed. Test: `test_rescan_does_not_resolve_findings_in_categories_that_did_not_run` (DB-05).
2. **Upload after a rename**: the owner renames "flask-vibe" to "Shop backend", then uploads `flask-vibe.zip` again; the scan must land in "Shop backend", not a new "flask-vibe" project. Rename records the old name as an alias. Tests: `test_rename_records_the_old_name_as_alias` (DB-03), `test_upload_with_a_renamed_projects_old_name_joins_it` (DB-04).
3. **Non-ASCII names differing only in case** (`Ümer-App.zip`, then `ümer-app.ZIP`): SQLite `NOCASE` folds ASCII only, so a SQL-only comparison would split one project in two. Names are matched through `project_key()` (casefold) in Python. Test: `test_non_ascii_names_differing_in_case_join_one_project` (DB-04).
4. **Triage without a rescan**: after "Mark as fixed", the results page's segment counts (from `summary.by_status`) must move at once. `GET /api/scans` and `GET /api/scans/{id}` overlay a live count. Test: `test_by_status_reflects_a_patch_without_a_rescan` (DB-06).
5. **A v1 database with scans whose upload row is gone** (`upload_id` NULL, so no display name) or a migration interrupted halfway: the upgrade must still attach every scan to a project and must be re-runnable. Tests: `test_migration_puts_scans_without_an_upload_in_untitled`, `test_migration_is_resumable_after_a_partial_run` (DB-01).

---

## Plan decisions where the contract leaves a choice

These hold for every task; the coordinator accepted them and recorded them in the addendum's "Rulings from the backend plan review" section.

- **No table rebuild.** The v1 `findings` table has **no** CHECK constraint on `status` (verified against the live DDL: `status VARCHAR NOT NULL`), so there is nothing to widen. Allowed values stay enforced by the API (`FindingStatus` Literal). The migration is ADD COLUMN + CREATE TABLE + backfill only.
- **Column types follow the ORM.** New timestamp columns are `UTCDateTime` (`DATETIME` in DDL, stored as text like every v1 timestamp); string columns are `VARCHAR` (TEXT affinity). The migration's DDL equals what `create_all` emits for v2, and a test compares both schemas.
- **Idempotent migration, version last.** Each step checks before acting (`PRAGMA table_info`, `CREATE … IF NOT EXISTS`, backfill only `project_id IS NULL`); `PRAGMA user_version = 2` is the last statement. pysqlite does not wrap DDL in the surrounding transaction, so resumability replaces atomicity.
- **Names vs keys.** Projects are always **named** with `project_display_name()` (archive extension and one browser-duplicate suffix stripped, case kept). `project_key()` (its casefold) is used **only for matching**: alias rows store it, and upload resolution compares `project_key(projects.name)` with `project_key(display_name)` in Python. The rename clash check compares `name_key()` (trimmed casefold of the whole name). None of this relies on SQL `NOCASE` (ASCII-only); the `NOCASE` columns stay as the contract specifies.
- **Scans with no display name** (upload deleted) use the display name `untitled`.
- **Rename keeps an alias** for the old name (Review Focus 2).
- **`latest_*` fields:** `latest_scan_id`/`latest_status` = newest scan by `created_at`, any status; `latest_grade` = grade of the newest `done` scan (null when none or ungraded); `first_grade` = oldest non-null grade among `done` scans; `last_scanned_at` = newest scan's `created_at`; `grades` = last ≤ 8 `done` scans by `created_at`, oldest → newest, nulls kept as gap markers.
- **Carry-forward resolves only ran categories:** `resolved_at` is set only on previous findings whose category has coverage `ran` in the new scan (Review Focus 1).
- **`status_changed_at`** is set when PATCH changes the status (a note-only PATCH with the same status leaves it alone).
- **`by_status` live overlay** on scan responses (Review Focus 4); the pipeline also stores it in `summary_json`.
- **`has_scans`** = at least one scan with status `done` (spec §9.1: the panel hides until the first scan has finished).
- **`ScanOut.project_id` / `project_name` are `str | None`**: rows inserted without a project (existing tests, pre-attach races) must still serialise.
- **Findings `limit` stays `le=500`** (the existing maximum, as the addendum now states).

## File map

| Path | Task | Responsibility |
|---|---|---|
| `.github/workflows/ci.yml`, `backend/tests/unit/test_ci_workflow.py` | DB-00 | action majors, `ubuntu-24.04` pins |
| `backend/app/db/models.py` | DB-01 | `Project`, `ProjectAlias`, `Scan.project_id`, `Finding.status_changed_at`, `Finding.resolved_at` |
| `backend/app/db/migrations.py` (new) | DB-01 | `migrate(conn, from_version)`, the 1→2 step |
| `backend/app/db/session.py` | DB-01 | `SCHEMA_VERSION = 2`, `init_db` calls `migrate` for v1 |
| `backend/app/projects/__init__.py`, `keys.py` (new) | DB-01 | `ARCHIVE_EXTENSIONS`, `UNTITLED`, `DUPLICATE_SUFFIX`, `project_display_name`, `project_key`, `name_key` |
| `backend/tests/fixtures/db/schema_v1.sql` (new) | DB-01 | frozen v1 DDL for migration tests |
| `backend/app/findings/statuses.py` (new) | DB-02, DB-06 | status tuples; `count_by_status()` |
| `backend/app/api/schemas.py`, `serializers.py`, `findings.py` | DB-02…DB-09 | new fields and models |
| `backend/app/textcheck.py` (new) | DB-03 | `has_forbidden_controls()` (C0/C1/bidi) |
| `backend/app/projects/store.py` (new) | DB-03, DB-04 | project rows, resolution, rename, merge |
| `backend/app/api/projects.py` (new) | DB-03 | `/api/projects` router |
| `backend/tests/seed.py` (new) | DB-03 | `seed_project`, `seed_scan`, `seed_finding` test helpers |
| `backend/app/api/scans.py` | DB-04, DB-06, DB-07 | `project_id` on create, project fields, live `by_status`, multi-value filters |
| `backend/app/findings/carry_forward.py` (new) | DB-05 | `carry_forward()` |
| `backend/app/jobs/pipeline.py` | DB-05, DB-06 | carry-forward call, `coverage_reasons_for()`, skip codes |
| `backend/app/projects/stats.py` (new), `backend/app/api/stats.py` (new) | DB-08 | `overview()` and `GET /api/stats/overview` |
| `backend/app/db/settings_store.py` | DB-09 | three new defaults |
| `docs/superpowers/plans/2026-10-16-00-interface-contract.md`, `backend/README.md` | DB-01, DB-10 | contract pointer + event type, developer notes |

---

### Task DB-00: CI housekeeping (action majors, pinned runner image, design-pass branch pushes)

Only this task touches `.github/workflows/ci.yml`.

Versions checked on 2026-10-29 with `gh api repos/<owner>/<repo>/releases/latest`: `actions/checkout` v7.0.1 (major tag `v7` exists), `actions/upload-artifact` v7.0.2 (`v7` exists), `astral-sh/setup-uv` v10.3.3 (since v8 it publishes **no** major/minor tags, so `@v10` does not resolve; pin the exact tag `v10.3.0`, released 2026-10-09 — the newest v10 release older than two weeks). `subosito/flutter-action@v2` is already its latest major. The v8–v10 setup-uv breaking changes (removed legacy manifest format, `prune-cache` default false, cache disabled by default only on `pull_request_target`/`workflow_run`/`release`) do not touch this workflow, which sets `enable-cache: true` and `cache-dependency-glob` explicitly.

**Files:**
- Modify: `.github/workflows/ci.yml` (4× `actions/checkout@v4` at the first step of each job; `astral-sh/setup-uv@v6` in `backend`; 2× `actions/upload-artifact@v4` in `frontend`; `os: [ubuntu-latest, windows-latest]` in the `backend` and `scripts` matrices; `runs-on: ubuntu-latest` in `frontend`; `on.push.branches` ~L8; the `if:` of the frontend steps "Check the build stamp" and "Committed bundle equals the build")
- Modify: `backend/tests/unit/test_ci_workflow.py` (`REQUIRED_SNIPPETS`, three new tests)

**Interfaces:**
- Consumes: nothing.
- Produces: workflow pins `actions/checkout@v7`, `actions/upload-artifact@v7`, `astral-sh/setup-uv@v10.3.0`, matrices `os: [ubuntu-24.04, windows-latest]`, `runs-on: ubuntu-24.04`; `on.push.branches: [main, feat/frontend, feat/m0-m1-foundation, feat/design-pass-**]` (GitHub's `**` also matches `/`, so both design-pass lanes and their parallel task branches such as `feat/design-pass-frontend/DF-03` get push runs and the `web-build` artifact without `workflow_dispatch`; the glob starts with `f`, so it is a plain YAML scalar and needs no quotes); the two bundle gates run only when `github.event_name == 'pull_request' || github.ref == 'refs/heads/main'` (pushes to feature branches still build and upload `web-build` while the bundle is being rebuilt; pull requests and `main` keep the hard gate). DB-10 copies these into the contract's CI line.

- [ ] **Step 1: Update the pins in the workflow test**

In `REQUIRED_SNIPPETS` replace `"os: [ubuntu-latest, windows-latest]"` with `"os: [ubuntu-24.04, windows-latest]"`, `"uses: actions/checkout@v4"` with `"uses: actions/checkout@v7"`, `"uses: astral-sh/setup-uv@v6"` with `"uses: astral-sh/setup-uv@v10.3.0"`, and add `"uses: actions/upload-artifact@v7"`. Append:

```python
def test_ci_workflow_pins_runner_images_and_action_majors():
    body = text()
    assert "ubuntu-latest" not in body
    assert body.count("os: [ubuntu-24.04, windows-latest]") == 2  # backend, scripts
    assert body.count("runs-on: ubuntu-24.04") == 1  # frontend
    assert body.count("uses: actions/checkout@v7") == 4  # one per job
    assert body.count("uses: actions/upload-artifact@v7") == 2
    assert body.count("uses: astral-sh/setup-uv@v10.3.0") == 1
    for old in ("actions/checkout@v4", "actions/upload-artifact@v4", "astral-sh/setup-uv@v6"):
        assert old not in body, old


GATE_IF = (
    "if: steps.flutter.outputs.present == 'true'"
    " && (github.event_name == 'pull_request' || github.ref == 'refs/heads/main')"
)


def _step(job: str, name: str) -> str:
    start = job.index(f"- name: {name}\n")
    end = job.find("\n      - ", start + 1)
    return job[start:] if end == -1 else job[start:end]


def _frontend_job(body: str) -> str:
    return body[body.index("  frontend:\n") : body.index("  scripts:\n")]


def test_ci_workflow_pushes_of_the_design_pass_branches_run_ci():
    body = text()
    # one glob covers both lanes and their task branches (feat/design-pass-frontend/DF-03)
    assert "branches: [main, feat/frontend, feat/m0-m1-foundation, feat/design-pass-**]" in body
    assert body.count("feat/design-pass-") == body.count("feat/design-pass-**")  # no literal lane names


def test_bundle_gates_run_only_on_pull_requests_and_main():
    job = _frontend_job(text())
    for name in ("Check the build stamp", "Committed bundle equals the build"):
        assert GATE_IF in _step(job, name), name
    for name in ("Resolve dependencies", "Test", "Build web", "Upload web build"):
        assert "github.event_name == 'pull_request'" not in _step(job, name), name


def test_feature_branch_pushes_still_upload_the_web_build():
    job = _frontend_job(text())
    upload = _step(job, "Upload web build")
    assert "if: ${{ !cancelled() && hashFiles('frontend/build/web/index.html') != '' }}" in upload
    assert "name: web-build" in upload
    assert job.index("- name: Build web") < job.index("- name: Upload web build")
```

- [ ] **Step 2: Run it to verify it fails**

Run: `uv run pytest tests/unit/test_ci_workflow.py -q`
Expected: FAIL — `test_ci_workflow_contains_contract_commands` lists the new snippets as missing; `test_ci_workflow_pins_runner_images_and_action_majors` fails on `"ubuntu-latest" not in body`, `test_ci_workflow_pushes_of_the_design_pass_branches_run_ci` on the branch list, `test_bundle_gates_run_only_on_pull_requests_and_main` on `GATE_IF` (`test_feature_branch_pushes_still_upload_the_web_build` already passes and guards the upload step).

- [ ] **Step 3: Edit `.github/workflows/ci.yml`**

Replace every `actions/checkout@v4` with `actions/checkout@v7`, every `actions/upload-artifact@v4` with `actions/upload-artifact@v7`, `astral-sh/setup-uv@v6` with `astral-sh/setup-uv@v10.3.0`, both `os: [ubuntu-latest, windows-latest]` with `os: [ubuntu-24.04, windows-latest]`, and the frontend job's `runs-on: ubuntu-latest` with `runs-on: ubuntu-24.04`. Change the push trigger to `branches: [main, feat/frontend, feat/m0-m1-foundation, feat/design-pass-**]` and extend the comment above it to say the design-pass lanes and their task branches push for the same artifacts (write the glob, not literal branch names, in the comment too). In the frontend job, replace the `if:` of "Check the build stamp" and "Committed bundle equals the build" with

```yaml
        if: steps.flutter.outputs.present == 'true' && (github.event_name == 'pull_request' || github.ref == 'refs/heads/main')
```

and leave every other step's `if:` as it is (the "Upload web build" step keeps `${{ !cancelled() && hashFiles(...) != '' }}`, so a feature-branch push still builds and uploads `web-build`). Keep LF line endings and no tabs (the test checks both). No other line changes.

- [ ] **Step 4: Run the tests and the gate**

Run: `uv run pytest tests/unit/test_ci_workflow.py -q && uv run ruff check . && uv run ruff format --check .`
Expected: `12 passed`, `All checks passed!`, `… files already formatted`.

- [ ] **Step 5: Commit**

```bash
git add .github/workflows/ci.yml backend/tests/unit/test_ci_workflow.py
git commit -m "ci: action majors, ubuntu-24.04, design-pass branch pushes, gates on PR/main"
```

The workflow itself is proven by the CI run on the pull request (the controller pushes); a red `backend`/`frontend` job there blocks the lane.

---

### Task DB-01: Schema v2, forward migration and project backfill

**Files:**
- Create: `backend/tests/fixtures/db/schema_v1.sql` (generated in Step 1, before any model change)
- Create: `backend/app/projects/__init__.py` (empty), `backend/app/projects/keys.py`
- Create: `backend/app/db/migrations.py`
- Modify: `backend/app/db/models.py` (new classes after `Scan` ~L84; `Scan.project_id` as the last `Scan` column; two `Finding` columns after `created_at` ~L132)
- Modify: `backend/app/db/session.py` (`SCHEMA_VERSION`, `init_db`)
- Modify: `backend/tests/unit/test_session.py:33` (`SCHEMA_VERSION == 2`)
- Modify: `backend/tests/unit/test_models.py:22-85` (table, `findings` and `scans` column sets)
- Modify: `backend/README.md` (`## Database` paragraph)
- Test: `backend/tests/unit/test_project_keys.py`, `backend/tests/unit/test_migrations.py`

**Interfaces:**
- Consumes: `app.ids.new_id() -> str`; `Base`, `UTCDateTime`, `utcnow()` from `app/db/models.py`.
- Produces:
  - `app/projects/keys.py`: `ARCHIVE_EXTENSIONS: tuple[str, ...] = (".tar.gz", ".tar.bz2", ".tar.xz", ".tbz2", ".tgz", ".txz", ".zip", ".tar")` (longest first); `DUPLICATE_SUFFIX = re.compile(r"(?: \(\d+\)| - Copy)$")`; `UNTITLED = "untitled"`; `project_display_name(display_name: str | None) -> str` (trim; strip one archive extension, case-insensitively; trim; strip one trailing `DUPLICATE_SUFFIX` match; trim; case kept; empty → `UNTITLED`) — the name every new or backfilled project gets; `project_key(display_name: str | None) -> str` (`project_display_name(display_name).casefold()`) — for matching only, never stored as a project name; `name_key(name: str) -> str` (`name.strip().casefold()`) — the rename clash check only.
  - `app/db/models.py`: `Project(id: str PK, name: str String(collation="NOCASE") unique, created_at: datetime default utcnow)` table `projects`; `ProjectAlias(alias_name: str String(collation="NOCASE") PK, project_id: str FK projects.id)` table `project_aliases`; `Scan.project_id: Mapped[str | None] = mapped_column(ForeignKey("projects.id"), index=True)`; `Finding.status_changed_at: Mapped[datetime | None]`; `Finding.resolved_at: Mapped[datetime | None]`.
  - `app/db/migrations.py`: `MIGRATABLE_FROM: tuple[int, ...] = (1,)`; `migrate(conn: sqlalchemy.engine.Connection, from_version: int) -> None` (raises `ValueError` for a version not in `MIGRATABLE_FROM`; ends with `PRAGMA user_version = 2`).
  - `app/db/session.py`: `SCHEMA_VERSION = 2`; `init_db(engine)` migrates v1, creates v2 fresh, raises `SchemaMismatch(found)` for anything else.
  - Alias rows always store `alias_name = project_key(<name>)` (casefolded), so a lookup by `project_key(display_name)` is an exact match.

- [ ] **Step 1: Freeze the v1 DDL as a fixture (before touching models.py)**

Run from `backend/`:

```bash
mkdir -p tests/fixtures/db && uv run python -c "
import tempfile
from pathlib import Path
from app.db.session import init_db, make_engine
with tempfile.TemporaryDirectory() as d:
    e = make_engine(Path(d) / 'v1.db'); init_db(e)
    with e.connect() as c:
        rows = c.exec_driver_sql(
            'select sql from sqlite_master where sql is not null order by rowid').all()
    e.dispose()
print('\n'.join(r[0] + ';' for r in rows))
" > tests/fixtures/db/schema_v1.sql
```

Expected: the file holds 11 statements (6 `CREATE TABLE`: settings, uploads, scans, scan_files, findings, scan_events; 5 `CREATE INDEX`), and `grep -c CHECK tests/fixtures/db/schema_v1.sql` prints `0`.

- [ ] **Step 2: Write the failing key tests** (`tests/unit/test_project_keys.py`)

```python
import pytest

from app.projects.keys import (
    ARCHIVE_EXTENSIONS,
    UNTITLED,
    name_key,
    project_display_name,
    project_key,
)


@pytest.mark.parametrize(
    ("raw", "key"),
    [
        ("flask-vibe.zip", "flask-vibe"),
        ("Flask-Vibe.ZIP", "flask-vibe"),
        ("flask-vibe (1).zip", "flask-vibe"),
        ("My Shop (1).ZIP", "my shop"),
        ("report - Copy.zip", "report"),
        ("a (1) (2).zip", "a (1)"),  # one duplicate suffix only
        ("v2 (final).zip", "v2 (final)"),
        ("app(1).zip", "app(1)"),  # no space: not a browser duplicate
        ("app.tar.gz", "app"),
        ("app.TGZ", "app"),
        ("app.tar.bz2", "app"),
        ("app.tbz2", "app"),
        ("app.tar.xz", "app"),
        ("app.txz", "app"),
        ("app.tar", "app"),
        ("  My App.zip  ", "my app"),
        ("backup.zip.zip", "backup.zip"),  # one extension only
        ("notes.txt", "notes.txt"),
        ("app.gz", "app.gz"),
        (".zip", UNTITLED),
        ("", UNTITLED),
        (None, UNTITLED),
        ("Ümer-App.zip", "ümer-app"),
        ("Straße.zip", "strasse"),  # casefold, not lower
    ],
)
def test_project_key(raw, key):
    assert project_key(raw) == key


def test_display_name_keeps_case_and_name_key_only_casefolds():
    assert project_display_name("Flask-Vibe.tar.gz") == "Flask-Vibe"
    assert project_display_name("My Shop (1).ZIP") == "My Shop"
    assert project_display_name("report - Copy.zip") == "report"
    assert project_display_name(None) == "untitled"
    assert name_key("  Shop Backend ") == "shop backend"
    assert name_key("Shop (1)") == "shop (1)"  # the clash check strips nothing


def test_archive_extensions_cover_the_contract_set():
    assert set(ARCHIVE_EXTENSIONS) == {
        ".zip", ".tar", ".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz"
    }
    assert ARCHIVE_EXTENSIONS[:3] == (".tar.gz", ".tar.bz2", ".tar.xz")  # longest first
```

- [ ] **Step 3: Run them to verify they fail**

Run: `uv run pytest tests/unit/test_project_keys.py -q`
Expected: FAIL with `ModuleNotFoundError: No module named 'app.projects'`.

- [ ] **Step 4: Implement `app/projects/__init__.py` (empty) and `app/projects/keys.py`** with the Produces signatures. Match extensions with `name.lower().endswith(ext)` over `ARCHIVE_EXTENSIONS` in order, slicing off `len(ext)` characters; then remove one `DUPLICATE_SUFFIX` match with `DUPLICATE_SUFFIX.sub("", name, count=1)` after trimming.

- [ ] **Step 5: Run the key tests**

Run: `uv run pytest tests/unit/test_project_keys.py -q`
Expected: `26 passed`.

- [ ] **Step 6: Write the failing migration tests** (`tests/unit/test_migrations.py`)

```python
import sqlite3
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from app.db.migrations import MIGRATABLE_FROM, migrate
from app.db.models import Finding, Project, Scan
from app.db.session import SCHEMA_VERSION, SchemaMismatch, SessionFactory, init_db, make_engine
from app.main import create_app
from tests.helpers import stamp_schema_version

V1_SQL = Path(__file__).parents[1] / "fixtures" / "db" / "schema_v1.sql"
T = "2026-10-2{} 10:00:00.000000"  # SQLAlchemy's SQLite DATETIME text format


def make_v1_db(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.executescript(V1_SQL.read_text(encoding="utf-8"))
    up = (
        "INSERT INTO uploads VALUES (?, ?, 10, ?, 'zip', 'accepted', NULL, 1, 1, '[]', NULL, ?)"
    )
    conn.execute(up, ("u1", "flask-vibe (1).zip", "0" * 64, T.format(0)))
    conn.execute(up, ("u2", "Flask-Vibe.ZIP", "0" * 64, T.format(1)))
    conn.execute(up, ("u3", "shop.tar.gz", "0" * 64, T.format(2)))
    sc = (
        "INSERT INTO scans VALUES (?, ?, 'full', '[]', 'done', 'done', 100, NULL, NULL, '{}',"
        " '[]', '{}', '{}', '{}', NULL, ?, NULL, ?)"
    )
    conn.execute(sc, ("s1", "u1", T.format(0), T.format(0)))
    conn.execute(sc, ("s2", "u2", T.format(1), T.format(1)))
    conn.execute(sc, ("s3", "u3", T.format(2), T.format(2)))
    conn.execute(sc, ("s4", None, T.format(3), T.format(3)))  # its upload row is gone
    conn.execute(
        "INSERT INTO findings (scan_id, fingerprint, category, title, severity, confidence,"
        " snippet, context_json, evidence_json, remediation, source_tool, rule_id, status,"
        " created_at) VALUES ('s1', 'fp1', 'injection', 'SQL', 'high', 'high', '', '[]', '{}',"
        " '', 'bandit', 'B608', 'dismissed', ?)",
        (T.format(0),),
    )
    conn.execute("PRAGMA user_version = 1")
    conn.commit()
    conn.close()


def _shape(engine) -> dict:
    with engine.connect() as c:
        tables = [
            r[0]
            for r in c.exec_driver_sql(
                "select name from sqlite_master where type='table' order by name"
            )
        ]
        return {
            t: (
                sorted(tuple(r[1:4]) + (r[5],) for r in c.exec_driver_sql(f"PRAGMA table_info({t})")),
                sorted(r[1] for r in c.exec_driver_sql(f"PRAGMA index_list({t})")),
                sorted(tuple(r[2:5]) for r in c.exec_driver_sql(f"PRAGMA foreign_key_list({t})")),
            )
            for t in tables
        }


@pytest.fixture
def v1(tmp_path):
    path = tmp_path / "v1.db"
    make_v1_db(path)
    engine = make_engine(path)
    yield engine
    engine.dispose()


def test_fresh_db_is_created_at_v2(tmp_path):
    engine = make_engine(tmp_path / "new.db")
    init_db(engine)
    with engine.connect() as c:
        assert c.exec_driver_sql("PRAGMA user_version").scalar_one() == SCHEMA_VERSION == 2
    assert {"projects", "project_aliases"} <= set(_shape(engine))
    engine.dispose()


def test_v1_db_migrates_with_rows_preserved_and_projects_backfilled(v1):
    init_db(v1)
    with v1.connect() as c:
        assert c.exec_driver_sql("PRAGMA user_version").scalar_one() == 2
    sf = SessionFactory(v1)
    with sf() as s:
        scans = {x.id: x for x in s.scalars(select(Scan))}
        projects = {p.id: p for p in s.scalars(select(Project))}
        finding = s.scalars(select(Finding)).one()
    assert set(scans) == {"s1", "s2", "s3", "s4"} and all(x.project_id for x in scans.values())
    assert scans["s1"].project_id == scans["s2"].project_id != scans["s3"].project_id
    by_id = {pid: p.name for pid, p in projects.items()}
    assert by_id[scans["s1"].project_id] == "Flask-Vibe"  # stripped name of the newest scan
    assert by_id[scans["s3"].project_id] == "shop"
    assert projects[scans["s1"].project_id].created_at == datetime(2026, 10, 20, 10, tzinfo=UTC)
    assert finding.status == "dismissed"
    assert finding.status_changed_at is None and finding.resolved_at is None


def test_migration_puts_scans_without_an_upload_in_untitled(v1):
    init_db(v1)
    with SessionFactory(v1)() as s:
        s4 = s.get(Scan, "s4")
        assert s.get(Project, s4.project_id).name == "untitled"


def test_migrated_schema_equals_fresh_schema(v1, tmp_path):
    init_db(v1)
    fresh = make_engine(tmp_path / "fresh.db")
    init_db(fresh)
    assert _shape(v1) == _shape(fresh)
    fresh.dispose()


def test_migration_is_resumable_after_a_partial_run(v1):
    with v1.begin() as c:  # a crash after the first two statements, before the version bump
        c.exec_driver_sql("ALTER TABLE findings ADD COLUMN status_changed_at DATETIME")
        c.exec_driver_sql("ALTER TABLE findings ADD COLUMN resolved_at DATETIME")
    init_db(v1)
    with v1.connect() as c:
        assert c.exec_driver_sql("PRAGMA user_version").scalar_one() == 2
    with SessionFactory(v1)() as s:
        assert len(s.scalars(select(Project)).all()) == 3


def test_migrate_twice_is_a_noop(v1):
    init_db(v1)
    with v1.begin() as c:
        migrate(c, 1)
    with SessionFactory(v1)() as s:
        assert len(s.scalars(select(Project)).all()) == 3


def test_migrate_rejects_unknown_versions(v1):
    assert MIGRATABLE_FROM == (1,)
    with v1.begin() as c, pytest.raises(ValueError):
        migrate(c, 7)


def test_v3_db_hard_fails_with_the_existing_message(tmp_path):
    stamp_schema_version(tmp_path / "v3.db", 3)
    engine = make_engine(tmp_path / "v3.db")
    with pytest.raises(SchemaMismatch) as excinfo:
        init_db(engine)
    assert str(excinfo.value) == "Database schema version 3 does not match this VibeScan build (2)"
    engine.dispose()


def test_project_names_are_unique_case_insensitively(v1):
    init_db(v1)
    with SessionFactory(v1)() as s:
        s.add(Project(id="p-dup", name="SHOP"))
        with pytest.raises(IntegrityError):
            s.commit()


def test_app_starts_on_a_v1_file_and_serves_its_scans(settings):
    make_v1_db(settings.db_path)
    app = create_app(settings)
    with TestClient(app, base_url="http://127.0.0.1", headers={"X-VibeScan": "1"}) as c:
        assert c.get("/api/health").json()["schema_ok"] is True
        assert {i["id"] for i in c.get("/api/scans").json()["items"]} == {"s1", "s2", "s3", "s4"}
```

- [ ] **Step 7: Run them to verify they fail**

Run: `uv run pytest tests/unit/test_migrations.py -q`
Expected: FAIL with `ModuleNotFoundError: No module named 'app.db.migrations'`.

- [ ] **Step 8: Add the v2 columns and tables to `app/db/models.py`**

As in Produces. `Project.name` uses `mapped_column(String(collation="NOCASE"), unique=True)` and `ProjectAlias.alias_name` `mapped_column(String(collation="NOCASE"), primary_key=True)` (import `String` from `sqlalchemy`). Put `Project`/`ProjectAlias` above `Scan` so the FK target is declared first, and `project_id` last among `Scan`'s columns (matches `ALTER TABLE … ADD COLUMN`, which appends).

- [ ] **Step 9: Implement `app/db/migrations.py`**

`migrate(conn, from_version)` runs `_v1_to_v2(conn)` then `conn.exec_driver_sql("PRAGMA user_version = 2")`. `_v1_to_v2` executes, each guarded so a re-run is harmless (`_has_column(conn, table, column)` reads `PRAGMA table_info`):

```sql
ALTER TABLE findings ADD COLUMN status_changed_at DATETIME;          -- if missing
ALTER TABLE findings ADD COLUMN resolved_at DATETIME;                -- if missing
CREATE TABLE IF NOT EXISTS projects (id VARCHAR NOT NULL, name VARCHAR COLLATE "NOCASE" NOT NULL,
  created_at DATETIME NOT NULL, PRIMARY KEY (id), UNIQUE (name));
CREATE TABLE IF NOT EXISTS project_aliases (alias_name VARCHAR COLLATE "NOCASE" NOT NULL,
  project_id VARCHAR NOT NULL, PRIMARY KEY (alias_name), FOREIGN KEY(project_id) REFERENCES projects (id));
ALTER TABLE scans ADD COLUMN project_id VARCHAR REFERENCES projects (id);  -- if missing
CREATE INDEX IF NOT EXISTS ix_scans_project_id ON scans (project_id);
```

Backfill: `SELECT s.id, s.created_at, u.display_name FROM scans s LEFT JOIN uploads u ON u.id = s.upload_id WHERE s.project_id IS NULL ORDER BY s.created_at, s.id`; group rows by `project_key(display_name)`; per group reuse an existing project whose `project_key(name)` equals the key (a resumed run), else insert one with `id = new_id()`, `name = project_display_name(<newest row's display_name>)`, `created_at = <oldest row's created_at text, copied verbatim>`; then `UPDATE scans SET project_id = ? WHERE id = ?` for the group (qmark parameters via `exec_driver_sql`). Copying the stored text avoids formatting datetimes in SQL.

- [ ] **Step 10: Wire it into `init_db` (`app/db/session.py`)**

`SCHEMA_VERSION = 2`. After reading `found`: if `found in MIGRATABLE_FROM`, run `migrate(conn, found)` inside `with engine.begin() as conn:`; elif `found not in (0, SCHEMA_VERSION)`, `raise SchemaMismatch(found)`; then `Base.metadata.create_all(engine)` and stamp the version when `found == 0` (unchanged). The lifespan already calls `init_db`, so start-up needs no other change. Change `tests/unit/test_session.py:33` to `assert SCHEMA_VERSION == 2`, and in `tests/unit/test_models.py::test_tables_and_indexes_match_contract` add `"projects", "project_aliases"` to the table set, `"status_changed_at", "resolved_at"` to the `findings` columns and `"project_id"` to the `scans` columns.

- [ ] **Step 11: Run the tests**

Run: `uv run pytest tests/unit/test_migrations.py tests/unit/test_session.py tests/unit/test_models.py tests/unit/test_project_keys.py -q`
Expected: all pass (`10 passed` in `test_migrations.py`).

- [ ] **Step 12: Update `backend/README.md`**

Replace the sentence starting "There are no migrations" with: "A version-1 file (VibeScan 0.1.0-m1) is upgraded in place at start-up by `app/db/migrations.py` (scans are kept and grouped into projects by upload name); any other version still needs `data/vibescan.db` deleted (it is a cache) and a rescan."

- [ ] **Step 13: Run the gate**

Run: `uv run pytest -q && uv run ruff check . && uv run ruff format --check .`
Expected: all tests pass, `All checks passed!`, `… files already formatted`.

- [ ] **Step 14: Commit**

```bash
git add backend/app/db/models.py backend/app/db/session.py backend/app/db/migrations.py \
  backend/app/projects/__init__.py backend/app/projects/keys.py \
  backend/tests/fixtures/db/schema_v1.sql backend/tests/unit/test_migrations.py \
  backend/tests/unit/test_project_keys.py backend/tests/unit/test_session.py \
  backend/tests/unit/test_models.py backend/README.md
git commit -m "feat: schema v2 with an in-place v1 migration and project backfill"
```

---

### Task DB-02: Finding status `fixed`, `status_changed_at`, new `FindingOut` fields

**Files:**
- Create: `backend/app/findings/statuses.py`
- Modify: `backend/app/api/schemas.py:20-23` (`FINDING_STATUSES`, `FindingStatus`), `:188-211` (`FindingOut`)
- Modify: `backend/app/api/serializers.py:48-73` (`finding_to_out`)
- Modify: `backend/app/api/findings.py:41-51` (`_patch`)
- Test: `backend/tests/unit/test_schemas.py` (`test_constants_match_contract`, the `"fixed"` rejection at ~L198), `backend/tests/integration/test_findings_api.py`

**Interfaces:**
- Consumes: `Finding.status_changed_at`, `Finding.resolved_at` (DB-01); `utcnow()`.
- Produces:
  - `app/findings/statuses.py`: `FINDING_STATUSES = ("open", "confirmed", "fixed", "false_positive", "accepted_risk", "dismissed")`; `OPEN_STATUSES = ("open", "confirmed")`; `DONE_STATUSES = ("fixed", "false_positive", "accepted_risk", "dismissed")`; `CARRY_STATUSES = ("false_positive", "accepted_risk", "dismissed")`.
  - `app/api/schemas.py`: re-exports `FINDING_STATUSES` from `app.findings.statuses`; `FindingStatus = Literal["open", "confirmed", "fixed", "false_positive", "accepted_risk", "dismissed"]`; `FindingOut` gains `status_changed_at: datetime | None`, `resolved_at: datetime | None`.
  - `finding_to_out(f)` emits both keys.

- [ ] **Step 1: Write the failing tests**

In `tests/unit/test_schemas.py`: the `FINDING_STATUSES` assertion becomes the six-value tuple above; replace the `pytest.raises` around `{"status": "fixed"}` with `assert s.FindingPatchIn.model_validate({"status": "fixed"}).status == "fixed"`, keep a rejection for `{"status": "closed"}`, add `assert typing.get_args(s.FindingStatus) == s.FINDING_STATUSES`, and add `"status_changed_at": None, "resolved_at": None` to the `FINDING` example dict (`test_examples_round_trip_exactly` compares full dumps, so every new response field must be in its example).

In `tests/integration/test_findings_api.py`: add `"fixed"` to the `test_patch_status_and_note` parametrize list, add `from datetime import UTC, datetime, timedelta` to the imports, and append:

```python
def test_detail_has_triage_timestamps_null_until_triaged(client, session_factory):
    body = client.get(f"/api/findings/{_seed(session_factory)}").json()
    assert body["status_changed_at"] is None and body["resolved_at"] is None


def test_status_change_sets_status_changed_at_in_utc_z(client, session_factory):
    fid = _seed(session_factory)
    before = datetime.now(UTC) - timedelta(seconds=1)
    body = client.patch(f"/api/findings/{fid}", json={"status": "fixed"}).json()
    stamp = body["status_changed_at"]
    assert body["status"] == "fixed" and stamp.endswith("Z")
    assert before <= datetime.fromisoformat(stamp) <= datetime.now(UTC) + timedelta(seconds=1)


def test_note_only_patch_keeps_status_changed_at(client, session_factory):
    fid = _seed(session_factory)
    first = client.patch(f"/api/findings/{fid}", json={"status": "fixed"}).json()
    again = client.patch(f"/api/findings/{fid}", json={"status": "fixed", "note": "done"}).json()
    assert again["note"] == "done"
    assert again["status_changed_at"] == first["status_changed_at"]
    back = client.patch(f"/api/findings/{fid}", json={"status": "open"}).json()
    assert back["status_changed_at"] >= first["status_changed_at"]


def test_unknown_status_is_422_and_changes_nothing(client, session_factory):
    fid = _seed(session_factory)
    r = client.patch(f"/api/findings/{fid}", json={"status": "closed"})
    assert r.status_code == 422 and r.json()["error"]["code"] == "validation_error"
    assert client.get(f"/api/findings/{fid}").json()["status"] == "open"
```

- [ ] **Step 2: Run them to verify they fail**

Run: `uv run pytest tests/unit/test_schemas.py tests/integration/test_findings_api.py -q`
Expected: FAIL — `KeyError: 'status_changed_at'` and the `"fixed"` validation error.

- [ ] **Step 3: Implement** `app/findings/statuses.py`, the schema changes, `finding_to_out` (`"status_changed_at": f.status_changed_at, "resolved_at": f.resolved_at`), and in `_patch`: when `patch.status != f.status`, set `f.status = patch.status` and `f.status_changed_at = utcnow()`; the note logic is unchanged.

- [ ] **Step 4: Run the tests and the gate**

Run: `uv run pytest -q && uv run ruff check . && uv run ruff format --check .`
Expected: all pass, `All checks passed!`, `… files already formatted`.

- [ ] **Step 5: Commit**

```bash
git add backend/app/findings/statuses.py backend/app/api/schemas.py backend/app/api/serializers.py \
  backend/app/api/findings.py backend/tests/unit/test_schemas.py \
  backend/tests/integration/test_findings_api.py
git commit -m "feat: fixed triage status and status_changed_at on findings"
```

---

### Task DB-03: Projects store and `/api/projects` (list, detail, rename, merge)

**Files:**
- Create: `backend/app/textcheck.py`
- Create: `backend/app/projects/store.py`
- Create: `backend/app/api/projects.py`
- Modify: `backend/app/api/schemas.py` (new "projects" section after "findings")
- Modify: `backend/app/main.py:15` (import) and `register_routers` (~L99-102: add `app.include_router(projects.router)`)
- Create: `backend/tests/seed.py`
- Test: `backend/tests/unit/test_textcheck.py`, `backend/tests/integration/test_projects_api.py`

**Interfaces:**
- Consumes: `Project`, `ProjectAlias`, `Scan.project_id` (DB-01); `project_key()`, `name_key()` (DB-01); `OPEN_STATUSES` (DB-02); `scan_to_out(scan, display_name, events)` (existing); `new_id()`.
- Produces:
  - `app/textcheck.py`: `FORBIDDEN_CONTROLS = re.compile(r"[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\U000e0000-\U000e007f]")` — the one name rule shared with the frontend lane (addendum, cross-plan rulings); `has_forbidden_controls(text: str) -> bool`. Lengths everywhere are `len(str)` (code points). DB-09 reuses it.
  - `app/projects/store.py`: exceptions `ProjectNotFound(project_id: str)`, `ProjectNameTaken(name: str)`, `MergeIntoSelf()`; `GRADE_ORDER = "ABCDF"`; `scan_grade(scan: Scan) -> str | None` (summary `grade`, None on missing/bad JSON); `project_out(s: Session, project: Project) -> dict` (every `ProjectOut` key, values per the "latest_* fields" decision); `list_projects(s: Session) -> list[dict]` (sorted `last_scanned_at` desc, projects without scans last, ties by `name_key(name)`); `latest_done_scan_ids(s: Session) -> dict[str, str]` (project id → newest `done` scan id by `created_at`); `add_alias(s: Session, name: str, project_id: str) -> None` (stores `project_key(name)`, upsert with `s.merge`); `get_project(s: Session, project_id: str) -> Project` (raises `ProjectNotFound`); `rename_project(s: Session, project_id: str, name: str) -> Project` (clash = another project with equal `name_key` → `ProjectNameTaken`; records the old name as alias); `merge_projects(s: Session, into_id: str, from_id: str) -> Project` (moves scans and aliases, aliases `from`'s name, deletes `from`). Store functions do not commit; routes commit.
  - `app/api/schemas.py`: `ProjectOut` (contract fields; `created_at: datetime`, `last_scanned_at: datetime | None`, `grades: list[str | None]`), `ProjectsListOut {items}`, `ProjectDetailOut(ProjectOut)` with `scans: list[ScanOut]`, `ProjectPatchIn {name: str}` (`extra="forbid"`; validator strips, then 1..80 chars, then `has_forbidden_controls` → `ValueError`), `ProjectMergeIn` with `from_: str = Field(alias="from", min_length=1, max_length=64)` and `extra="forbid"`.
  - `app/api/projects.py`: `router = APIRouter(prefix="/api/projects", tags=["projects"])` with `GET ""`, `GET "/{project_id}"`, `PATCH "/{project_id}"`, `POST "/{project_id}/merge"`. Errors: `ProjectNotFound` → 404 `not_found` (message `No project <id>`, hint `It may have been merged into another project; refresh`); `ProjectNameTaken` → 409 `conflict` (message `A project named "<name>" already exists`, hint `Pick another name, or merge the two projects`); `MergeIntoSelf` → 409 `conflict` (message `A project cannot be merged into itself`, hint `Choose a different project`).
  - `tests/seed.py` (test helpers, later tasks use them): `NOW = datetime(2026, 10, 29, 12, 0, tzinfo=UTC)`; `seed_project(sf, name: str, *, created_at: datetime = NOW) -> str`; `seed_scan(sf, project_id: str | None, *, status: str = "done", grade: str | None = "B", created_at: datetime = NOW, finished_at: datetime | None = None, display_name: str | None = None, coverage: dict[str, str] | None = None) -> str` (adds an `Upload` row first when `display_name` is given; done scans get `summary_json = {"grade", "incomplete": grade is None, "total": 0, "coverage": coverage or {"injection": "ran"}}`, others `"{}"`; `finished_at` defaults to `created_at` for finished statuses); `seed_finding(sf, scan_id: str, *, fingerprint: str, severity: str = "high", status: str = "open", category: str = "injection", rule_id: str = "B608", source_tool: str = "bandit", title: str = "SQL", status_changed_at: datetime | None = None, resolved_at: datetime | None = None) -> int`.

- [ ] **Step 1: Write the failing control-character tests** (`tests/unit/test_textcheck.py`)

```python
import pytest

from app.textcheck import has_forbidden_controls


@pytest.mark.parametrize(
    "text",
    [
        "a\x00b", "tab\there", "new\nline", "\x7f", "\x85", "\u202e", "\u2066", "\u200f", "\u061c",
        "a\u200db",  # zero-width joiner
        "\u200b", "\u2028", "\u2060", "\ufeff", "\U000e0041",
    ],
)
def test_rejects_c0_c1_and_bidi_controls(text):
    assert has_forbidden_controls(text)


@pytest.mark.parametrize("text", ["Shop backend", "Ümer's app 🚀", "a b", ""])
def test_accepts_ordinary_text(text):
    assert not has_forbidden_controls(text)
```

- [ ] **Step 2: Run, then implement `app/textcheck.py`, then run again**

Run: `uv run pytest tests/unit/test_textcheck.py -q`
Expected first: FAIL (`ModuleNotFoundError`); after implementing: `19 passed`.

- [ ] **Step 3: Write `tests/seed.py`** with the three helpers and `NOW` exactly as in Produces (they insert ORM rows through `sf()`, `flush()` the `Upload` before the `Scan`, and return the new id).

- [ ] **Step 4: Write the failing API tests** (`tests/integration/test_projects_api.py`)

```python
from datetime import timedelta

import pytest
from sqlalchemy import select

from app.db.models import ProjectAlias
from tests.seed import NOW, seed_finding, seed_project, seed_scan

PROJECT_KEYS = {
    "id", "name", "created_at", "scan_count", "latest_scan_id", "latest_status",
    "latest_grade", "grades", "first_grade", "last_scanned_at", "open_count",
}


def day(n: int):
    return NOW - timedelta(days=10 - n)


def test_list_shape_order_and_latest_fields(client, session_factory):
    sf = session_factory
    old = seed_project(sf, "old")
    for n, grade in ((1, "A"), (2, None), (3, "C")):
        seed_scan(sf, old, grade=grade, created_at=day(n))
    failed = seed_scan(sf, old, status="failed", grade=None, created_at=day(4))
    new = seed_project(sf, "new")
    latest = seed_scan(sf, new, grade="B", created_at=day(5))
    for i, status in enumerate(("open", "open", "confirmed", "fixed", "dismissed")):
        seed_finding(sf, latest, fingerprint=f"n{i}", status=status)
    empty = seed_project(sf, "empty")
    items = client.get("/api/projects").json()["items"]
    assert [i["id"] for i in items] == [new, old, empty]
    assert all(set(i) == PROJECT_KEYS for i in items)
    o = items[1]
    assert o["scan_count"] == 4 and o["latest_scan_id"] == failed
    assert o["latest_status"] == "failed" and o["latest_grade"] == "C"
    assert o["grades"] == ["A", None, "C"] and o["first_grade"] == "A"
    assert o["last_scanned_at"].endswith("Z") and o["created_at"].endswith("Z")
    assert items[0]["open_count"] == 3 and items[0]["latest_grade"] == "B"
    e = items[2]
    assert e["scan_count"] == 0 and e["latest_scan_id"] is None and e["grades"] == []
    assert e["last_scanned_at"] is None and e["open_count"] == 0 and e["first_grade"] is None


def test_grades_keep_the_last_eight_done_scans(client, session_factory):
    pid = seed_project(session_factory, "many")
    grades = ["F", "D", "C", "C", "B", "B", "A", "B", "A", "A"]
    for n, g in enumerate(grades):
        seed_scan(session_factory, pid, grade=g, created_at=day(0) + timedelta(hours=n))
    item = client.get(f"/api/projects/{pid}").json()
    assert item["grades"] == grades[-8:] and item["first_grade"] == "F"


def test_detail_lists_scans_newest_first(client, session_factory):
    pid = seed_project(session_factory, "p")
    a = seed_scan(session_factory, pid, created_at=day(1))
    b = seed_scan(session_factory, pid, status="running", grade=None, created_at=day(2))
    body = client.get(f"/api/projects/{pid}").json()
    assert set(body) == PROJECT_KEYS | {"scans"}
    assert [x["id"] for x in body["scans"]] == [b, a] and body["scans"][0]["events"] == []
    r = client.get("/api/projects/nope")
    assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"


def test_rename_trims_and_returns_the_project(client, session_factory):
    pid = seed_project(session_factory, "flask-vibe")
    r = client.patch(f"/api/projects/{pid}", json={"name": "  Shop backend  "})
    assert r.status_code == 200 and r.json()["name"] == "Shop backend"


@pytest.mark.parametrize(
    "name",
    ["", "   ", "x" * 81, "🚀" * 81, "a\u202eb", "a\u200db", "tab\there", "c1\x85", None, 5],
)
def test_rename_rejects_bad_names_with_422(client, session_factory, name):
    pid = seed_project(session_factory, "keep")
    r = client.patch(f"/api/projects/{pid}", json={"name": name})
    assert r.status_code == 422 and r.json()["error"]["code"] == "validation_error"
    assert client.get(f"/api/projects/{pid}").json()["name"] == "keep"


def test_rename_accepts_80_chars_and_own_case_change(client, session_factory):
    pid = seed_project(session_factory, "shop")
    assert client.patch(f"/api/projects/{pid}", json={"name": "SHOP"}).status_code == 200
    assert client.patch(f"/api/projects/{pid}", json={"name": "y" * 80}).status_code == 200
    astral = "🚀" * 80  # 80 code points
    assert client.patch(f"/api/projects/{pid}", json={"name": astral}).json()["name"] == astral


def test_rename_clash_is_409_case_insensitively(client, session_factory):
    seed_project(session_factory, "Shop")
    seed_project(session_factory, "Ümer")
    other = seed_project(session_factory, "x")
    for name in ("shop", "ümer"):
        r = client.patch(f"/api/projects/{other}", json={"name": name})
        assert r.status_code == 409 and r.json()["error"]["code"] == "conflict"
    assert client.patch("/api/projects/nope", json={"name": "z"}).status_code == 404


def test_rename_records_the_old_name_as_alias(client, session_factory):
    pid = seed_project(session_factory, "Flask-Vibe")
    client.patch(f"/api/projects/{pid}", json={"name": "Shop backend"})
    with session_factory() as s:
        aliases = {a.alias_name: a.project_id for a in s.scalars(select(ProjectAlias))}
    assert aliases == {"flask-vibe": pid}


def test_merge_moves_scans_and_aliases_and_deletes_the_source(client, session_factory):
    sf = session_factory
    into = seed_project(sf, "alpha")
    seed_scan(sf, into, created_at=day(1))
    seed_scan(sf, into, created_at=day(2))
    src = seed_project(sf, "B-Name")
    seed_scan(sf, src, created_at=day(3))
    client.patch(f"/api/projects/{src}", json={"name": "beta"})  # alias "b-name" → src
    r = client.post(f"/api/projects/{into}/merge", json={"from": src})
    assert r.status_code == 200 and r.json()["id"] == into and r.json()["scan_count"] == 3
    assert client.get(f"/api/projects/{src}").status_code == 404
    with sf() as s:
        aliases = {a.alias_name: a.project_id for a in s.scalars(select(ProjectAlias))}
    assert aliases == {"b-name": into, "beta": into}


def test_merge_errors(client, session_factory):
    a = seed_project(session_factory, "a")
    b = seed_project(session_factory, "b")
    assert client.post("/api/projects/nope/merge", json={"from": b}).status_code == 404
    assert client.post(f"/api/projects/{a}/merge", json={"from": "nope"}).status_code == 404
    r = client.post(f"/api/projects/{a}/merge", json={"from": a})
    assert r.status_code == 409 and r.json()["error"]["code"] == "conflict"
    assert client.post(f"/api/projects/{a}/merge", json={}).status_code == 422


def test_mutations_need_the_client_header(client, session_factory):
    a = seed_project(session_factory, "a")
    b = seed_project(session_factory, "b")
    no = {"X-VibeScan": "0"}
    r = client.patch(f"/api/projects/{a}", json={"name": "z"}, headers=no)
    assert r.status_code == 403 and r.json()["error"]["code"] == "missing_client_header"
    r = client.post(f"/api/projects/{a}/merge", json={"from": b}, headers=no)
    assert r.status_code == 403
    assert len(client.get("/api/projects").json()["items"]) == 2


def test_project_routes_come_before_the_api_fallback(client):
    r = client.get("/api/projects/unknown")
    assert r.status_code == 404 and "No API route" not in r.json()["error"]["message"]
```

- [ ] **Step 5: Run them to verify they fail**

Run: `uv run pytest tests/integration/test_projects_api.py -q`
Expected: FAIL — 404 `No API route /api/projects` from the fallback.

- [ ] **Step 6: Implement the schemas, `app/projects/store.py` and `app/api/projects.py`**

`project_out` loads the project's scans once (`select(Scan).where(Scan.project_id == pid).order_by(Scan.created_at, Scan.id)`) and derives every field in Python; `open_count` is one `count()` over `Finding` for the newest done scan with `status.in_(OPEN_STATUSES)`. The clash check in `rename_project` loads all projects and compares `name_key()` values (casefold in Python; SQL `NOCASE` folds ASCII only). `merge_projects`: `get_project` both (404s first), `MergeIntoSelf` when equal, then `update(Scan)` and `update(ProjectAlias)` from → into, `add_alias(s, from.name, into)`, `s.delete(from)`. Each route runs one store call plus `s.commit()` inside `asyncio.to_thread`, and maps the three exceptions to the envelopes in Produces. Detail builds `scans` with `scan_to_out(scan, display_name, [])`, newest first (`created_at desc, id desc`), display names via an outer join on `Upload`.

- [ ] **Step 7: Register the router** — in `app/main.py` import `projects` with the other API modules and add `app.include_router(projects.router)` in `register_routers` after `findings`.

- [ ] **Step 8: Run the tests and the gate**

Run: `uv run pytest -q && uv run ruff check . && uv run ruff format --check .`
Expected: all pass, `All checks passed!`, `… files already formatted`.

- [ ] **Step 9: Commit**

```bash
git add backend/app/textcheck.py backend/app/projects/store.py backend/app/api/projects.py \
  backend/app/api/schemas.py backend/app/main.py backend/tests/seed.py \
  backend/tests/unit/test_textcheck.py backend/tests/integration/test_projects_api.py
git commit -m "feat: projects API (list, detail, rename with alias, merge)"
```

---

### Task DB-04: Attach scans to projects (`POST /api/scans` `project_id`, `ScanOut` project fields)

**Files:**
- Modify: `backend/app/projects/store.py` (add `find_project_for_name`, `resolve_project`)
- Modify: `backend/app/api/schemas.py:132-136` (`ScanCreateIn.project_id`), `:163-178` (`ScanOut`)
- Modify: `backend/app/api/serializers.py:27-45` (`scan_to_out`)
- Modify: `backend/app/api/scans.py:53-99` (`_create`), `:116-143` (`_list`, `_detail`)
- Modify: `backend/app/api/projects.py` (detail passes `project_name`)
- Test: `backend/tests/integration/test_scan_projects.py` (new), `backend/tests/integration/test_scans_api.py:178-194` (key set), `backend/tests/unit/test_schemas.py` (`SCAN` example)

**Interfaces:**
- Consumes: `project_key()`, `project_display_name()` (DB-01); `get_project`, `ProjectNotFound` (DB-03); `new_id()`.
- Produces:
  - `find_project_for_name(s: Session, display_name: str | None) -> Project | None`: `key = project_key(display_name)`; alias row `s.get(ProjectAlias, key)` → its project; else the project whose `project_key(name) == key` (Python comparison); else None.
  - `resolve_project(s: Session, display_name: str | None, project_id: str | None) -> Project`: given id → `get_project` (raises `ProjectNotFound`); else `find_project_for_name`; else adds and flushes `Project(id=new_id(), name=project_display_name(display_name))`.
  - `ScanCreateIn.project_id: str | None = Field(default=None, min_length=1, max_length=64)`.
  - `ScanOut.project_id: str | None`, `ScanOut.project_name: str | None`.
  - `scan_to_out(scan: Scan, display_name: str | None, events: list[ScanEvent], project_name: str | None = None) -> dict` (adds `"project_id": scan.project_id`, `"project_name": project_name`).
  - Unknown `project_id` on create → 404 `not_found`, message `No project <id>`, hint `It may have been merged or renamed; pick the project again`; no scan row is written.

- [ ] **Step 1: Write the failing tests** (`tests/integration/test_scan_projects.py`)

```python
from sqlalchemy import func, select

from app.db.models import Project, Scan, Upload
from app.ids import new_id
from tests.seed import seed_project


def _upload(sf, display_name: str) -> str:
    uid = new_id()
    with sf() as s:
        s.add(
            Upload(
                id=uid, display_name=display_name, size_bytes=10, sha256="0" * 64, kind="zip",
                status="accepted", reject_reason=None, entry_count=1, declared_bytes=1,
                skipped_json="[]", stored_path="/nonexistent/x.zip",
            )
        )
        s.commit()
    return uid


def _scan_project(client, sf, display_name: str, **extra) -> tuple[str, str]:
    r = client.post(
        "/api/scans", json={"upload_id": _upload(sf, display_name), "mode": "full", **extra}
    )
    assert r.status_code == 202, r.text
    body = client.get(f"/api/scans/{r.json()['scan_id']}").json()
    return body["project_id"], body["project_name"]


def test_given_project_id_attaches_the_scan(client, session_factory):
    pid = seed_project(session_factory, "Shop")
    assert _scan_project(client, session_factory, "whatever.zip", project_id=pid) == (pid, "Shop")


def test_unknown_project_id_is_404_and_writes_no_scan(client, session_factory):
    uid = _upload(session_factory, "a.zip")
    r = client.post("/api/scans", json={"upload_id": uid, "mode": "full", "project_id": "nope"})
    assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"
    with session_factory() as s:
        assert s.scalar(select(func.count()).select_from(Scan)) == 0


def test_alias_match_wins_over_name_match(client, session_factory):
    sf = session_factory
    aliased = seed_project(sf, "flask-vibe")
    client.patch(f"/api/projects/{aliased}", json={"name": "alpha"})  # alias "flask-vibe"
    named = seed_project(sf, "Flask-Vibe")  # a second project now owns the plain name
    assert _scan_project(client, sf, "FLASK-VIBE.zip")[0] == aliased != named


def test_name_match_ignores_case_and_the_archive_extension(client, session_factory):
    pid = seed_project(session_factory, "Flask-Vibe")
    assert _scan_project(client, session_factory, "flask-vibe.tar.gz")[0] == pid


def test_no_match_creates_a_project_named_by_the_display_name(client, session_factory):
    first = _scan_project(client, session_factory, "My Shop (1).ZIP")
    assert first[1] == "My Shop"
    assert _scan_project(client, session_factory, "my shop.zip")[0] == first[0]
    with session_factory() as s:
        assert s.scalar(select(func.count()).select_from(Project)) == 1


def test_browser_duplicate_names_join_the_same_project(client, session_factory):
    pid, name = _scan_project(client, session_factory, "flask-vibe.zip")
    assert name == "flask-vibe"
    assert _scan_project(client, session_factory, "flask-vibe (1).zip")[0] == pid
    assert _scan_project(client, session_factory, "Flask-Vibe - Copy.zip")[0] == pid


def test_upload_with_a_renamed_projects_old_name_joins_it(client, session_factory):
    pid, _ = _scan_project(client, session_factory, "flask-vibe.zip")
    client.patch(f"/api/projects/{pid}", json={"name": "Shop backend"})
    assert _scan_project(client, session_factory, "flask-vibe.zip") == (pid, "Shop backend")


def test_non_ascii_names_differing_in_case_join_one_project(client, session_factory):
    pid = seed_project(session_factory, "Ümer-App")
    assert _scan_project(client, session_factory, "ümer-app.ZIP")[0] == pid


def test_list_carries_project_fields(client, session_factory):
    pid, name = _scan_project(client, session_factory, "list.zip")
    item = client.get("/api/scans").json()["items"][0]
    assert (item["project_id"], item["project_name"]) == (pid, name)
```

In `tests/integration/test_scans_api.py::test_list_and_detail_shapes` add `"project_id"` and `"project_name"` to the expected key set, and in `tests/unit/test_schemas.py` add `"project_id": None, "project_name": None` to the `SCAN` example dict.

- [ ] **Step 2: Run them to verify they fail**

Run: `uv run pytest tests/integration/test_scan_projects.py tests/integration/test_scans_api.py -q`
Expected: FAIL with `KeyError: 'project_id'`.

- [ ] **Step 3: Implement** the two store functions; in `_create` call `resolve_project(s, upload.display_name, body.project_id)` after the existing upload checks (map `ProjectNotFound` to the 404 above) and set `Scan(project_id=project.id, …)`; `_list` and `_detail` outer-join `Project` on `Project.id == Scan.project_id` and pass `Project.name` as `project_name`; the projects detail route passes `project.name`.

- [ ] **Step 4: Run the tests and the gate**

Run: `uv run pytest -q && uv run ruff check . && uv run ruff format --check .`
Expected: all pass, `All checks passed!`, `… files already formatted`.

- [ ] **Step 5: Commit**

```bash
git add backend/app/projects/store.py backend/app/api/schemas.py backend/app/api/serializers.py \
  backend/app/api/scans.py backend/app/api/projects.py \
  backend/tests/integration/test_scan_projects.py backend/tests/integration/test_scans_api.py
git commit -m "feat: attach scans to projects by id, alias or upload name"
```

---

### Task DB-05: Carry triage forward across rescans

**Files:**
- Create: `backend/app/findings/carry_forward.py`
- Modify: `backend/app/jobs/pipeline.py:489-504` (summary block in `run_scan`)
- Modify: `backend/tests/unit/test_run_scan.py:52` (`_seed` gains `project_id: str | None = None`, passed to `Scan(...)`)
- Test: `backend/tests/unit/test_carry_forward.py` (new), `backend/tests/unit/test_run_scan.py` (two new tests)

**Interfaces:**
- Consumes: `CARRY_STATUSES`, `OPEN_STATUSES` (DB-02); `Scan.project_id`, `Finding.status_changed_at`, `Finding.resolved_at` (DB-01); `tests/seed.py` helpers (DB-03).
- Produces:
  - `@dataclass(frozen=True) class CarryResult: previous_scan_id: str | None; carried: int; resolved: int`.
  - `carry_forward(s: Session, scan_id: str, now: datetime, coverage: dict[str, str]) -> CarryResult`. No project or no previous scan → `CarryResult(None, 0, 0)`. Previous = same project, `status == "done"`, `id != scan_id`, ordered `finished_at desc` (nulls last), then `created_at desc`, `id desc`. Copies `status` and `status_changed_at` onto new findings whose `fingerprint` matches a previous finding in `CARRY_STATUSES`; sets `resolved_at = now` on previous findings with status in `OPEN_STATUSES`, `resolved_at IS NULL`, fingerprint absent from the new scan, and `coverage.get(category) == "ran"`. Never copies `fixed`. Does not commit.
  - `run_scan` order: persist findings → compute summary → in one session: assign `row.summary_json`, call `carry_forward(s, scan_id, utcnow(), coverage)`, commit → `_finish(..., "done")`. DB-06 extends this block.

- [ ] **Step 1: Write the failing unit tests** (`tests/unit/test_carry_forward.py`)

```python
from datetime import timedelta

import pytest
from sqlalchemy import select

from app.db.models import Finding
from app.db.session import SessionFactory, init_db, make_engine
from app.findings.carry_forward import CarryResult, carry_forward
from tests.seed import NOW, seed_finding, seed_project, seed_scan

T1 = NOW - timedelta(days=2)
RAN = {"injection": "ran", "exposure": "ran"}


@pytest.fixture
def sf(settings):
    settings.ensure_dirs()
    engine = make_engine(settings.db_path)
    init_db(engine)
    yield SessionFactory(engine)
    engine.dispose()


def _run(sf, scan_id, coverage=RAN) -> CarryResult:
    with sf() as s:
        result = carry_forward(s, scan_id, NOW, coverage)
        s.commit()
    return result


def _rows(sf, scan_id) -> dict[str, Finding]:
    with sf() as s:
        return {
            f.fingerprint: f for f in s.scalars(select(Finding).where(Finding.scan_id == scan_id))
        }


def _pair(sf, prev_statuses: dict[str, str], new_fps: list[str], **prev_kw):
    pid = seed_project(sf, "p")
    prev = seed_scan(sf, pid, created_at=NOW - timedelta(days=3), **prev_kw)
    for fp, status in prev_statuses.items():
        seed_finding(sf, prev, fingerprint=fp, status=status, status_changed_at=T1)
    new = seed_scan(sf, pid, status="running", grade=None, created_at=NOW)
    for fp in new_fps:
        seed_finding(sf, new, fingerprint=fp)
    return pid, prev, new


def test_matching_fingerprints_copy_triage_statuses_but_never_fixed(sf):
    prev = {"a": "false_positive", "b": "accepted_risk", "c": "dismissed",
            "d": "fixed", "e": "confirmed", "f": "open"}
    _, prev_id, new = _pair(sf, prev, list(prev))
    result = _run(sf, new)
    rows = _rows(sf, new)
    assert result == CarryResult(prev_id, 3, 0)
    for fp in "abc":
        assert rows[fp].status == prev[fp] and rows[fp].status_changed_at == T1
    for fp in "def":
        assert rows[fp].status == "open" and rows[fp].status_changed_at is None


def test_absent_open_and_confirmed_findings_get_resolved_at(sf):
    prev = {"x": "open", "y": "confirmed", "z": "false_positive", "w": "fixed"}
    _, prev_id, new = _pair(sf, prev, ["other"])
    assert _run(sf, new).resolved == 2
    rows = _rows(sf, prev_id)
    assert rows["x"].resolved_at == NOW and rows["y"].resolved_at == NOW
    assert rows["z"].resolved_at is None and rows["w"].resolved_at is None


def test_rescan_does_not_resolve_findings_in_categories_that_did_not_run(sf):
    pid = seed_project(sf, "p")
    prev = seed_scan(sf, pid, created_at=NOW - timedelta(days=1))
    seed_finding(sf, prev, fingerprint="inj", category="injection")
    seed_finding(sf, prev, fingerprint="exp", category="exposure")
    new = seed_scan(sf, pid, status="running", grade=None)
    assert _run(sf, new, {"injection": "skipped", "exposure": "n/a"}).resolved == 0
    assert _run(sf, new, {"injection": "ran", "exposure": "partial"}).resolved == 1
    rows = _rows(sf, prev)
    assert rows["inj"].resolved_at == NOW and rows["exp"].resolved_at is None


def test_no_previous_scan_or_no_project_is_a_noop(sf):
    pid = seed_project(sf, "p")
    only = seed_scan(sf, pid, status="running", grade=None)
    assert _run(sf, only) == CarryResult(None, 0, 0)
    loose = seed_scan(sf, None, status="running", grade=None)
    assert _run(sf, loose) == CarryResult(None, 0, 0)


def test_previous_scans_that_are_not_done_are_skipped(sf):
    pid = seed_project(sf, "p")
    done = seed_scan(sf, pid, created_at=NOW - timedelta(days=5))
    seed_finding(sf, done, fingerprint="a", status="accepted_risk")
    for n, status in enumerate(("failed", "cancelled", "running")):
        other = seed_scan(sf, pid, status=status, grade=None, created_at=NOW - timedelta(days=4 - n))
        seed_finding(sf, other, fingerprint="a", status="dismissed")
    new = seed_scan(sf, pid, status="running", grade=None)
    seed_finding(sf, new, fingerprint="a")
    assert _run(sf, new).previous_scan_id == done
    assert _rows(sf, new)["a"].status == "accepted_risk"


def test_previous_is_the_latest_finished_done_scan(sf):
    pid = seed_project(sf, "p")
    early = seed_scan(sf, pid, created_at=NOW - timedelta(days=5), finished_at=NOW - timedelta(days=1))
    late = seed_scan(sf, pid, created_at=NOW - timedelta(days=3), finished_at=NOW - timedelta(days=2))
    seed_finding(sf, early, fingerprint="a", status="dismissed")
    seed_finding(sf, late, fingerprint="a", status="false_positive")
    new = seed_scan(sf, pid, status="running", grade=None)
    seed_finding(sf, new, fingerprint="a")
    assert _run(sf, new).previous_scan_id == early
    assert _rows(sf, new)["a"].status == "dismissed"


def test_other_projects_are_ignored(sf):
    other = seed_project(sf, "other")
    theirs = seed_scan(sf, other, created_at=NOW - timedelta(days=1))
    seed_finding(sf, theirs, fingerprint="a", status="dismissed")
    mine = seed_scan(sf, seed_project(sf, "mine"), status="running", grade=None)
    seed_finding(sf, mine, fingerprint="a")
    assert _run(sf, mine) == CarryResult(None, 0, 0)
    assert _rows(sf, theirs)["a"].resolved_at is None
```

- [ ] **Step 2: Run them to verify they fail**

Run: `uv run pytest tests/unit/test_carry_forward.py -q`
Expected: FAIL with `ModuleNotFoundError: No module named 'app.findings.carry_forward'`.

- [ ] **Step 3: Implement `app/findings/carry_forward.py`** per Produces (two selects: the previous scan id, then both scans' findings; all writes are attribute changes on loaded rows).

- [ ] **Step 4: Run the unit tests**

Run: `uv run pytest tests/unit/test_carry_forward.py -q`
Expected: `7 passed`.

- [ ] **Step 5: Write the failing pipeline tests** (append to `tests/unit/test_run_scan.py`; add `from tests.seed import seed_project` to its imports, and the `project_id` keyword to `_seed`)

```python
def test_run_scan_carries_triage_after_the_summary_and_before_done(sf, settings, tmp_path, monkeypatch):
    seen = []
    real = pipeline.carry_forward

    def spy(s, scan_id, now, coverage):
        row = s.get(Scan, scan_id)
        seen.append((row.status, json.loads(row.summary_json).get("total"), coverage["injection"]))
        return real(s, scan_id, now, coverage)

    monkeypatch.setattr(pipeline, "carry_forward", spy)
    archive = make_zip(tmp_path, {"index.js": b"console.log(1)\n"})
    scan_id = _seed(sf, archive, project_id=seed_project(sf, "p"))
    run_scan(scan_id, sf, settings, CancelToken())
    assert seen == [("running", 0, "skipped")]
    assert _load(sf, scan_id)[0].status == "done"


def test_run_scan_keeps_a_dismissed_finding_dismissed_on_rescan(sf, settings, tmp_path):
    pid = seed_project(sf, "p")
    files = {"app.js": b"x\n", "vendor/inner.zip": b"PK\x05\x06" + b"\x00" * 18}
    first = _seed(sf, make_zip(tmp_path, files, name="one.zip"), project_id=pid)
    run_scan(first, sf, settings, CancelToken())
    with sf() as s:
        nested = s.scalars(select(Finding).where(Finding.scan_id == first)).one()
        nested.status = "dismissed"
        s.commit()
    second = _seed(sf, make_zip(tmp_path, files, name="two.zip"), project_id=pid)
    run_scan(second, sf, settings, CancelToken())
    (row,) = _load(sf, second)[3]
    assert row.rule_id == "vibescan.meta.nested_archive" and row.status == "dismissed"
```

- [ ] **Step 6: Run them to verify they fail**

Run: `uv run pytest tests/unit/test_run_scan.py -q -k "carries_triage or dismissed_finding"`
Expected: FAIL — `AttributeError: <module 'app.jobs.pipeline'> has no attribute 'carry_forward'`.

- [ ] **Step 7: Wire it into `run_scan`** — import `carry_forward` into `app/jobs/pipeline.py` (module attribute, so the spy can patch it); keep the coverage dict in a local (`coverage = coverage_for(bandit_status, selected)`) and pass it to both `compute_summary` and `carry_forward`, in the order given in Produces.

- [ ] **Step 8: Run the tests and the gate**

Run: `uv run pytest -q && uv run ruff check . && uv run ruff format --check .`
Expected: all pass, `All checks passed!`, `… files already formatted`.

- [ ] **Step 9: Commit**

```bash
git add backend/app/findings/carry_forward.py backend/app/jobs/pipeline.py \
  backend/tests/unit/test_carry_forward.py backend/tests/unit/test_run_scan.py
git commit -m "feat: carry triage forward by fingerprint and record resolved findings"
```

---

### Task DB-06: `summary.by_status` and `summary.coverage_reasons`

**Files:**
- Modify: `backend/app/findings/statuses.py` (add `count_by_status`)
- Modify: `backend/app/jobs/pipeline.py` (`COVERAGE_REASON_CODES` and `coverage_reasons_for` next to `coverage_for` ~L88; `_phase_bandit` ~L333-435 returns a skip code; the summary block in `run_scan`)
- Modify: `backend/app/api/serializers.py` (`scan_to_out` overlay), `backend/app/api/scans.py` (`_list`, `_detail`), `backend/app/api/projects.py` (detail)
- Modify: `backend/app/api/schemas.py:155-160` (`ScanEventOut` optional typed fields)
- Test: `backend/tests/unit/test_pipeline_helpers.py`, `backend/tests/unit/test_run_scan.py`, `backend/tests/integration/test_scan_by_status.py` (new), `backend/tests/unit/test_schemas.py` (`EVENT` example, two new tests), `backend/tests/integration/test_scans_api.py:193` (event key set)

**Interfaces:**
- Consumes: `FINDING_STATUSES` (DB-02); `carry_forward` call site (DB-05); `scan_to_out(..., project_name=None)` (DB-04).
- Produces:
  - `count_by_status(s: Session, scan_ids: list[str]) -> dict[str, dict[str, int]]` — one `GROUP BY scan_id, status` query; every requested id maps to all six `FINDING_STATUSES` keys (zeros included, order as the tuple).
  - `COVERAGE_REASON_CODES = ("no_detector", "scanner_unavailable", "no_python_files", "all_files_skipped", "no_output", "not_applicable", "targeted_excluded")`.
  - `coverage_reasons_for(coverage: dict[str, str], selected: list[str] | None, bandit_skip: str | None) -> dict[str, str]`: only categories whose coverage is `skipped` or `n/a`; first match wins: not in `selected` (targeted) → `targeted_excluded`; `email_auth` → `not_applicable`; in `BANDIT_CATEGORIES` and `skipped` → `bandit_skip or "no_output"`; otherwise → `no_detector`.
  - `_phase_bandit(...) -> tuple[list[FindingDraft], dict, str, str | None]`; the fourth item, per existing branch: selected categories have no Bandit tests → `no_detector`; Bandit unavailable → `scanner_unavailable`; Python files exist but all skipped → `all_files_skipped`; no Python files → `no_python_files`; Bandit wrote no JSON (crash, timeout, memory kill) → `no_output`; `ran`/`partial` → `None`.
  - `run_scan` summary block: `summary["coverage_reasons"] = coverage_reasons_for(coverage, selected, bandit_skip)` before the first assignment; also before it, `summary["files_scanned"] = python_count if bandit_skip in (None, "no_output") else 0` (the files handed to the scanner stage; Bandit was not started for the other skip codes); after `carry_forward`, `summary["by_status"] = count_by_status(s, [scan_id])[scan_id]` and `row.summary_json` is reassigned, then commit.
  - `ScanEventOut` gains `type: str | None = None`, `finding_id: int | None = None`, `title: str | None = None`, `severity: str | None = None`, `file: str | None = None`, `line: int | None = None`. `event_to_out` is unchanged (rows have no such columns yet, so the fields serialise as null); M2 fills them for `type == "finding"` events with `phase="scan"`, `level="info"`, `message=title`.
  - `scan_to_out(scan, display_name, events, project_name=None, by_status: dict[str, int] | None = None)`: when the stored summary is non-empty and `by_status` is given, the output summary is `{**summary, "by_status": by_status}` (live counts after triage). `_list`, `_detail` and the projects detail route pass `count_by_status` for the scans they return.

- [ ] **Step 1: Write the failing pure tests** (append to `tests/unit/test_pipeline_helpers.py`, importing `COVERAGE_REASON_CODES` and `coverage_reasons_for`)

```python
def test_coverage_reason_codes_match_the_contract():
    assert COVERAGE_REASON_CODES == (
        "no_detector", "scanner_unavailable", "no_python_files", "all_files_skipped",
        "no_output", "not_applicable", "targeted_excluded",
    )


def test_coverage_reasons_for_a_full_scan():
    ran = coverage_reasons_for(coverage_for("ran", None), None, None)
    assert ran == {
        "rate_limit": "no_detector", "mfa": "no_detector", "api_auth": "no_detector",
        "email_auth": "not_applicable",
    }
    skipped = coverage_reasons_for(coverage_for("skipped", None), None, "scanner_unavailable")
    assert skipped["injection"] == skipped["protocols"] == "scanner_unavailable"
    assert skipped["mfa"] == "no_detector" and len(skipped) == 12
    assert "injection" not in coverage_reasons_for(coverage_for("partial", None), None, None)


def test_coverage_reasons_for_a_targeted_scan():
    selected = ["injection", "mfa"]
    reasons = coverage_reasons_for(coverage_for("ran", selected), selected, None)
    assert "injection" not in reasons and reasons["mfa"] == "no_detector"
    assert reasons["exposure"] == reasons["email_auth"] == "targeted_excluded"
```

- [ ] **Step 2: Write the failing pipeline tests** (append to `tests/unit/test_run_scan.py`)

```python
def _reasons(sf, scan_id) -> dict:
    return _summary(sf, scan_id)["coverage_reasons"]


def test_coverage_reason_bandit_unavailable(sf, settings, tmp_path):
    caps = dict(CAPS_OK, bandit={"available": False, "version": None})
    settings.capabilities_path.write_text(json.dumps(caps), encoding="utf-8")
    scan_id = _seed(sf, zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe"))
    run_scan(scan_id, sf, settings, CancelToken())
    assert _reasons(sf, scan_id)["injection"] == "scanner_unavailable"
    assert _summary(sf, scan_id)["files_scanned"] == 0


def test_coverage_reason_no_python_files(sf, settings, tmp_path):
    scan_id = _seed(sf, make_zip(tmp_path, {"index.js": b"1\n"}))
    run_scan(scan_id, sf, settings, CancelToken())
    reasons = _reasons(sf, scan_id)
    assert reasons["injection"] == "no_python_files" and reasons["email_auth"] == "not_applicable"
    assert _summary(sf, scan_id)["files_scanned"] == 0


def test_coverage_reason_all_python_files_skipped(sf, settings, tmp_path, monkeypatch):
    monkeypatch.setattr(pipeline, "run_bandit", lambda *a, **k: pytest.fail("must not run"))
    scan_id = _seed(sf, make_zip(tmp_path, {"a.py": b"\x00\x01binary"}))
    run_scan(scan_id, sf, settings, CancelToken())
    assert _reasons(sf, scan_id)["injection"] == "all_files_skipped"


def test_coverage_reason_no_output_after_a_timeout(sf, settings, tmp_path, monkeypatch):
    def fake(ws, settings_, cancel, test_ids=None):
        return ProcResult(
            returncode=None, stdout=b"", stderr=b"", duration_s=600.0, timed_out=True
        ), ws.scratch / "bandit.json"

    monkeypatch.setattr(pipeline, "run_bandit", fake)
    scan_id = _seed(sf, zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe"))
    run_scan(scan_id, sf, settings, CancelToken())
    assert _reasons(sf, scan_id)["injection"] == "no_output"


def test_coverage_reason_targeted_without_bandit_tests(sf, settings, tmp_path):
    archive = zip_project(tmp_path, FIXTURE_PROJECTS / "flask-vibe")
    scan_id = _seed(sf, archive, mode="targeted", categories=["mfa", "rate_limit"])
    run_scan(scan_id, sf, settings, CancelToken())
    reasons = _reasons(sf, scan_id)
    assert reasons["mfa"] == reasons["rate_limit"] == "no_detector"
    assert reasons["injection"] == "targeted_excluded"


@needs_bandit
def test_coverage_reasons_leave_out_categories_that_ran(sf, settings, tmp_path):
    scan_id = _seed(sf, make_zip(tmp_path, {"a.py": b"x = 1\n"}))
    run_scan(scan_id, sf, settings, CancelToken())
    reasons = _reasons(sf, scan_id)
    assert "injection" not in reasons and reasons["mfa"] == "no_detector"
    assert _summary(sf, scan_id)["files_scanned"] == 1


def test_summary_files_scanned_counts_the_python_files_handed_to_bandit(
    sf, settings, tmp_path, monkeypatch
):
    def fake(ws, settings_, cancel, test_ids=None):  # Bandit started, then died without JSON
        return ProcResult(returncode=1, stdout=b"", stderr=b"boom", duration_s=0.1), (
            ws.scratch / "bandit.json"
        )

    monkeypatch.setattr(pipeline, "run_bandit", fake)
    files = {"a.py": b"x = 1\n", "pkg/b.py": b"y = 2\n", "index.js": b"1\n"}
    scan_id = _seed(sf, make_zip(tmp_path, files))
    run_scan(scan_id, sf, settings, CancelToken())
    summary = _summary(sf, scan_id)
    assert summary["files_scanned"] == 2 and summary["coverage_reasons"]["injection"] == "no_output"


def test_summary_by_status_counts_after_carry_forward(sf, settings, tmp_path):
    pid = seed_project(sf, "p")
    files = {"app.js": b"x\n", "vendor/inner.zip": b"PK\x05\x06" + b"\x00" * 18}
    first = _seed(sf, make_zip(tmp_path, files, name="one.zip"), project_id=pid)
    run_scan(first, sf, settings, CancelToken())
    assert _summary(sf, first)["by_status"] == {
        "open": 1, "confirmed": 0, "fixed": 0, "false_positive": 0, "accepted_risk": 0,
        "dismissed": 0,
    }
    with sf() as s:
        s.scalars(select(Finding).where(Finding.scan_id == first)).one().status = "dismissed"
        s.commit()
    second = _seed(sf, make_zip(tmp_path, files, name="two.zip"), project_id=pid)
    run_scan(second, sf, settings, CancelToken())
    by_status = _summary(sf, second)["by_status"]
    assert by_status["dismissed"] == 1 and by_status["open"] == 0
```

- [ ] **Step 3: Write the failing overlay test** (`tests/integration/test_scan_by_status.py`)

```python
from tests.seed import seed_finding, seed_project, seed_scan


def test_by_status_reflects_a_patch_without_a_rescan(client, session_factory):
    sid = seed_scan(session_factory, seed_project(session_factory, "p"))
    a = seed_finding(session_factory, sid, fingerprint="a")
    seed_finding(session_factory, sid, fingerprint="b")
    client.patch(f"/api/findings/{a}", json={"status": "fixed"})
    expected = {"open": 1, "confirmed": 0, "fixed": 1, "false_positive": 0,
                "accepted_risk": 0, "dismissed": 0}
    assert client.get(f"/api/scans/{sid}").json()["summary"]["by_status"] == expected
    assert client.get("/api/scans").json()["items"][0]["summary"]["by_status"] == expected


def test_scans_without_a_summary_stay_null(client, session_factory):
    sid = seed_scan(session_factory, None, status="running", grade=None)
    assert client.get(f"/api/scans/{sid}").json()["summary"] is None
```

Event shape: in `tests/unit/test_schemas.py` add `"type": None, "finding_id": None, "title": None, "severity": None, "file": None, "line": None` to the `EVENT` example; in `tests/integration/test_scans_api.py:193` add the same six keys to the event key set. Append to `tests/unit/test_schemas.py` (imports: `from datetime import UTC, datetime`, `from app.api.serializers import event_to_out`, `from app.db.models import ScanEvent`):

```python
FINDING_EVENT = {
    "ts": "2026-10-29T12:00:00Z", "phase": "scan", "level": "info", "message": "SQL injection",
    "progress_pct": None, "type": "finding", "finding_id": 7, "title": "SQL injection",
    "severity": "high", "file": "db.py", "line": 3,
}


def test_finding_event_keeps_its_keys():
    assert s.ScanEventOut.model_validate(FINDING_EVENT).model_dump(mode="json") == FINDING_EVENT


def test_an_existing_event_row_still_round_trips_with_null_typed_fields():
    row = ScanEvent(
        scan_id="x", ts=datetime(2026, 10, 29, 12, tzinfo=UTC), phase="bandit", level="info",
        message="Bandit finished", progress_pct=80,
    )
    out = s.ScanEventOut.model_validate(event_to_out(row)).model_dump(mode="json")
    assert out == {
        "ts": "2026-10-29T12:00:00Z", "phase": "bandit", "level": "info",
        "message": "Bandit finished", "progress_pct": 80, "type": None, "finding_id": None,
        "title": None, "severity": None, "file": None, "line": None,
    }
```

- [ ] **Step 4: Run them to verify they fail**

Run: `uv run pytest tests/unit/test_pipeline_helpers.py tests/unit/test_run_scan.py tests/unit/test_schemas.py tests/integration/test_scan_by_status.py -q`
Expected: FAIL — `ImportError: cannot import name 'COVERAGE_REASON_CODES'`, then `KeyError: 'coverage_reasons'` / `'by_status'` / `'files_scanned'`, and the event dumps lack `type`.

- [ ] **Step 5: Implement** `count_by_status`, the constants, `coverage_reasons_for`, the fourth return value at each `return` in `_phase_bandit` (the no-JSON branch returns `no_output`; the final return is `None` when the status is `ran` or `partial`) and its four-name unpacking in `run_scan`, `files_scanned`, the summary block order, the six optional `ScanEventOut` fields, and the serializer overlay with its three callers.

- [ ] **Step 6: Run the tests and the gate**

Run: `uv run pytest -q && uv run ruff check . && uv run ruff format --check .`
Expected: all pass, `All checks passed!`, `… files already formatted`.

- [ ] **Step 7: Commit**

```bash
git add backend/app/findings/statuses.py backend/app/jobs/pipeline.py \
  backend/app/api/serializers.py backend/app/api/scans.py backend/app/api/projects.py \
  backend/tests/unit/test_pipeline_helpers.py backend/tests/unit/test_run_scan.py \
  backend/tests/integration/test_scan_by_status.py backend/tests/unit/test_schemas.py \
  backend/tests/integration/test_scans_api.py backend/app/api/schemas.py
git commit -m "feat: summary by_status (live on read), coverage reasons, files_scanned, typed event fields"
```

---

### Task DB-07: Multi-value `severity` and `status` filters on findings

**Files:**
- Modify: `backend/app/api/scans.py:238-283` (`_findings`), `:286-313` (`list_findings`)
- Test: `backend/tests/integration/test_findings_filters.py` (new)

**Interfaces:**
- Consumes: `SEVERITIES` and `FINDING_STATUSES` from `app/api/schemas.py` (DB-02).
- Produces: `parse_csv_filter(value: str | None, allowed: tuple[str, ...], name: str) -> list[str]` in `app/api/scans.py` — splits on `,`, strips each item, drops empty items, keeps first-seen order without duplicates; any item not in `allowed` (exact, lower-case) raises `ApiError(422, "validation_error", f"Unknown {name}: {item}", f"Use any of: {', '.join(allowed)}")`. An empty list means "no filter". `_findings` applies `Finding.severity.in_(...)` / `Finding.status.in_(...)`; `category`, `source`, `rule`, `q`, `sort`, `offset` and `limit` (`le=500`) are unchanged. Parsing happens in the route before `asyncio.to_thread`, so a bad value is a 422 even for an unknown scan id.

- [ ] **Step 1: Write the failing tests** (`tests/integration/test_findings_filters.py`)

```python
import pytest

from tests.seed import seed_finding, seed_project, seed_scan

SEVERITY_STATUS = [
    ("critical", "open"), ("high", "confirmed"), ("medium", "open"), ("low", "fixed"),
    ("info", "dismissed"), ("high", "false_positive"),
]


@pytest.fixture
def scan_id(session_factory):
    sid = seed_scan(session_factory, seed_project(session_factory, "p"))
    for n, (sev, status) in enumerate(SEVERITY_STATUS):
        seed_finding(session_factory, sid, fingerprint=f"f{n}", severity=sev, status=status)
    return sid


def _pairs(client, scan_id, query: str) -> list[tuple[str, str]]:
    r = client.get(f"/api/scans/{scan_id}/findings?{query}")
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["total"] == len(body["items"])
    return [(f["severity"], f["status"]) for f in body["items"]]


def test_fix_soon_view(client, scan_id):
    got = _pairs(client, scan_id, "severity=critical,high,medium&status=open,confirmed")
    assert got == [("critical", "open"), ("high", "confirmed"), ("medium", "open")]


def test_done_view(client, scan_id):
    got = _pairs(client, scan_id, "status=fixed,false_positive,accepted_risk,dismissed")
    assert sorted(got) == [("high", "false_positive"), ("info", "dismissed"), ("low", "fixed")]


def test_single_values_still_work(client, scan_id):
    assert _pairs(client, scan_id, "severity=low") == [("low", "fixed")]
    assert len(_pairs(client, scan_id, "status=open")) == 2


def test_spaces_empty_items_and_duplicates_are_tolerated(client, scan_id):
    got = _pairs(client, scan_id, "severity=%20high%20,,high,&status=")
    assert sorted(got) == [("high", "confirmed"), ("high", "false_positive")]
    assert len(_pairs(client, scan_id, "severity=")) == 6


@pytest.mark.parametrize(
    "query", ["severity=critical,urgent", "status=open,closed", "severity=High", "status=Fixed"]
)
def test_unknown_values_are_422_with_the_envelope(client, scan_id, query):
    r = client.get(f"/api/scans/{scan_id}/findings?{query}")
    assert r.status_code == 422
    err = r.json()["error"]
    assert err["code"] == "validation_error" and err["message"].startswith("Unknown ")
    assert "Use any of:" in err["hint"]
```

- [ ] **Step 2: Run them to verify they fail**

Run: `uv run pytest tests/integration/test_findings_filters.py -q`
Expected: FAIL — the comma lists match nothing (`assert [] == [...]`) and the unknown values return 200.

- [ ] **Step 3: Implement `parse_csv_filter` and use it** in `list_findings` for `severity` and `status`, passing lists into `_findings`.

- [ ] **Step 4: Run the tests and the gate**

Run: `uv run pytest -q && uv run ruff check . && uv run ruff format --check .`
Expected: all pass (the existing `test_findings_filters_sort_and_pagination` in `test_scans_api.py` still passes unchanged), `All checks passed!`, `… files already formatted`.

- [ ] **Step 5: Commit**

```bash
git add backend/app/api/scans.py backend/tests/integration/test_findings_filters.py
git commit -m "feat: comma-separated severity and status filters on scan findings"
```

---

### Task DB-08: `GET /api/stats/overview`

**Files:**
- Create: `backend/app/projects/stats.py`
- Create: `backend/app/api/stats.py`
- Modify: `backend/app/api/schemas.py` (new "stats" section)
- Modify: `backend/app/main.py` (import `stats`; `app.include_router(stats.router)` after `projects`)
- Test: `backend/tests/unit/test_stats.py` (new), `backend/tests/integration/test_stats_api.py` (new)

**Interfaces:**
- Consumes: `latest_done_scan_ids`, `list_projects`, `GRADE_ORDER` (DB-03); `OPEN_STATUSES` (DB-02); `SEVERITIES`; `tests/seed.py` (DB-03).
- Produces:
  - `overview(s: Session, now: datetime) -> dict` with exactly the contract keys: `has_scans` (any scan with status `done`); `open_by_severity` (all five severities, zeros kept; findings of each project's latest done scan with status in `OPEN_STATUSES`); `fixed_last_7_days` (each finding counted once, over all scans: `status == "fixed"` with `status_changed_at >= now - 7 days`, plus `status != "fixed"` with `resolved_at >= now - 7 days`); `top_rules` (same finding set as `open_by_severity`, grouped by `(rule_id, source_tool)`; each `{rule_id, scanner: source_tool, count, title}` with `title` from the lowest finding id in the group; sorted `count desc, rule_id asc`; at most 50 — the frontend groups them into families); `projects` (`count` = all projects, `best_grade`/`worst_grade` over non-null `latest_grade` by `GRADE_ORDER`, else null).
  - Schemas: `SeverityCountsOut {critical, high, medium, low, info: int}`, `TopRuleOut {rule_id: str, scanner: str, count: int, title: str}`, `ProjectsSummaryOut {count: int, best_grade: str | None, worst_grade: str | None}`, `StatsOverviewOut {has_scans: bool, open_by_severity: SeverityCountsOut, fixed_last_7_days: int, top_rules: list[TopRuleOut], projects: ProjectsSummaryOut}`.
  - `app/api/stats.py`: `router = APIRouter(prefix="/api/stats", tags=["stats"])`, `GET "/overview"` → `StatsOverviewOut`, calling `overview(s, utcnow())` in a thread.

- [ ] **Step 1: Write the failing unit tests** (`tests/unit/test_stats.py`)

```python
from datetime import timedelta

import pytest

from app.db.session import SessionFactory, init_db, make_engine
from app.projects.stats import overview
from tests.seed import NOW, seed_finding, seed_project, seed_scan

ZERO = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}


@pytest.fixture
def sf(settings):
    settings.ensure_dirs()
    engine = make_engine(settings.db_path)
    init_db(engine)
    yield SessionFactory(engine)
    engine.dispose()


def _overview(sf) -> dict:
    with sf() as s:
        return overview(s, NOW)


def ago(**kw):
    return NOW - timedelta(**kw)


def test_empty_database(sf):
    assert _overview(sf) == {
        "has_scans": False, "open_by_severity": ZERO, "fixed_last_7_days": 0, "top_rules": [],
        "projects": {"count": 0, "best_grade": None, "worst_grade": None},
    }


def test_unfinished_scans_do_not_count_as_having_scans(sf):
    pid = seed_project(sf, "p")
    seed_scan(sf, pid, status="running", grade=None)
    seed_scan(sf, pid, status="failed", grade=None)
    assert _overview(sf)["has_scans"] is False


def test_overview_uses_each_projects_latest_done_scan(sf):
    p1 = seed_project(sf, "p1")
    old = seed_scan(sf, p1, grade="D", created_at=ago(days=10))
    seed_finding(sf, old, fingerprint="o1", severity="critical", rule_id="B999")
    seed_finding(sf, old, fingerprint="o2", status="fixed", status_changed_at=ago(days=8))
    seed_finding(sf, old, fingerprint="o3", resolved_at=ago(days=1))
    seed_finding(sf, old, fingerprint="o4", resolved_at=ago(days=7))
    seed_finding(sf, old, fingerprint="o5", resolved_at=ago(days=7, seconds=1))
    latest = seed_scan(sf, p1, grade="B", created_at=ago(days=2))
    seed_finding(sf, latest, fingerprint="a", severity="critical", rule_id="B608", title="SQL")
    seed_finding(sf, latest, fingerprint="b", severity="high", status="confirmed",
                 rule_id="B608", title="SQL variant")
    seed_finding(sf, latest, fingerprint="c", severity="medium", status="fixed",
                 rule_id="B105", status_changed_at=ago(days=3))
    seed_finding(sf, latest, fingerprint="d", severity="low", status="false_positive",
                 rule_id="B105")
    seed_finding(sf, latest, fingerprint="e", severity="info", rule_id="B105",
                 title="Hardcoded password")
    seed_scan(sf, p1, status="running", grade=None, created_at=ago(hours=1))
    p2 = seed_project(sf, "p2")
    ungraded = seed_scan(sf, p2, grade=None, created_at=ago(days=1))
    seed_finding(sf, ungraded, fingerprint="f", severity="high", rule_id="B201", title="Debug")
    seed_scan(sf, seed_project(sf, "p3"), grade="A", created_at=ago(days=1))
    seed_project(sf, "p4")
    got = _overview(sf)
    assert got["has_scans"] is True
    assert got["open_by_severity"] == {**ZERO, "critical": 1, "high": 2, "info": 1}
    assert got["fixed_last_7_days"] == 3  # c (manual fix) + o3 + o4 (window edge included)
    assert got["top_rules"] == [
        {"rule_id": "B608", "scanner": "bandit", "count": 2, "title": "SQL"},
        {"rule_id": "B105", "scanner": "bandit", "count": 1, "title": "Hardcoded password"},
        {"rule_id": "B201", "scanner": "bandit", "count": 1, "title": "Debug"},
    ]
    assert got["projects"] == {"count": 4, "best_grade": "A", "worst_grade": "B"}


def test_fixed_last_7_days_counts_each_finding_once(sf):
    sid = seed_scan(sf, seed_project(sf, "p"))
    seed_finding(sf, sid, fingerprint="both", status="fixed",
                 status_changed_at=ago(days=2), resolved_at=ago(days=1))
    seed_finding(sf, sid, fingerprint="old-mark", status="fixed",
                 status_changed_at=ago(days=9), resolved_at=ago(days=1))
    seed_finding(sf, sid, fingerprint="gone", status="confirmed", resolved_at=ago(days=1))
    assert _overview(sf)["fixed_last_7_days"] == 2  # "both" once, "gone"; "old-mark" is too old


def test_top_rules_stop_at_fifty(sf):
    sid = seed_scan(sf, seed_project(sf, "p"))
    for n in range(52):
        seed_finding(sf, sid, fingerprint=f"r{n}", rule_id=f"B{n:03d}")
    rules = _overview(sf)["top_rules"]
    assert [r["rule_id"] for r in rules] == [f"B{n:03d}" for n in range(50)]
```

- [ ] **Step 2: Write the failing API tests** (`tests/integration/test_stats_api.py`)

```python
from tests.seed import seed_project, seed_scan


def test_overview_shape_on_an_empty_database(client):
    r = client.get("/api/stats/overview")
    assert r.status_code == 200
    body = r.json()
    assert set(body) == {"has_scans", "open_by_severity", "fixed_last_7_days", "top_rules", "projects"}
    assert set(body["open_by_severity"]) == {"critical", "high", "medium", "low", "info"}
    assert body["projects"] == {"count": 0, "best_grade": None, "worst_grade": None}


def test_overview_after_a_finished_scan(client, session_factory):
    seed_scan(session_factory, seed_project(session_factory, "p"), grade="C")
    body = client.get("/api/stats/overview").json()
    assert body["has_scans"] is True and body["projects"]["best_grade"] == "C"


def test_overview_is_read_only(client):
    r = client.post("/api/stats/overview", json={})
    assert r.status_code == 405 and r.json()["error"]["code"] == "method_not_allowed"
```

- [ ] **Step 3: Run them to verify they fail**

Run: `uv run pytest tests/unit/test_stats.py tests/integration/test_stats_api.py -q`
Expected: FAIL — `ModuleNotFoundError: No module named 'app.projects.stats'`.

- [ ] **Step 4: Implement** the schemas, `overview()` (the latest-done-scan finding set is one `select(Finding).where(Finding.scan_id.in_(latest_done_scan_ids(s).values()), Finding.status.in_(OPEN_STATUSES))`; the 7-day counts are two `count()` queries with `cutoff = now - timedelta(days=7)`, the `resolved_at` one filtered by `Finding.status != "fixed"` so no finding counts twice; grades come from `list_projects(s)`), the router, and its registration in `register_routers`.

- [ ] **Step 5: Run the tests and the gate**

Run: `uv run pytest -q && uv run ruff check . && uv run ruff format --check .`
Expected: all pass, `All checks passed!`, `… files already formatted`.

- [ ] **Step 6: Commit**

```bash
git add backend/app/projects/stats.py backend/app/api/stats.py backend/app/api/schemas.py \
  backend/app/main.py backend/tests/unit/test_stats.py backend/tests/integration/test_stats_api.py
git commit -m "feat: GET /api/stats/overview for the home screen metrics"
```

---

### Task DB-09: Appearance settings `theme`, `glass`, `display_name`

**Files:**
- Modify: `backend/app/db/settings_store.py:15-21` (`SETTINGS_DEFAULTS`)
- Modify: `backend/app/api/schemas.py:25-31` (`_NON_NULLABLE_PATCH_FIELDS`), `:73-104` (`SettingsOut`, `SettingsPatch`)
- Test: `backend/tests/unit/test_settings_store.py:33-39`, `backend/tests/integration/test_system_settings.py:11-17` (`DEFAULTS`) and new tests there, `backend/tests/unit/test_schemas.py` (`SETTINGS` example)

**Interfaces:**
- Consumes: `has_forbidden_controls()` (DB-03).
- Produces:
  - `SETTINGS_DEFAULTS` gains `"theme": "system"`, `"glass": "floating"`, `"display_name": ""`.
  - `Theme = Literal["system", "light", "dark"]`, `Glass = Literal["off", "floating", "everywhere"]` in `app/api/schemas.py`.
  - `SettingsOut` gains `theme: Theme`, `glass: Glass`, `display_name: str`.
  - `SettingsPatch` gains `theme: Theme | None = None`, `glass: Glass | None = None`, `display_name: str | None = None` (strict str); all three join `_NON_NULLABLE_PATCH_FIELDS`. `display_name` validator: `value.strip()`, then `len(value) <= 40` (code points, so astral characters count once), then `has_forbidden_controls` (the shared set, including U+200D) → `ValueError`; the stored value is the trimmed string; `""` is allowed (clears the name).

- [ ] **Step 1: Write the failing tests**

In both test files and in the `SETTINGS` example of `tests/unit/test_schemas.py` extend the defaults dict with `"theme": "system", "glass": "floating", "display_name": ""`. Append to `tests/integration/test_system_settings.py` (and add the ten new bodies to the `test_patch_rejects_invalid_values_with_422` parametrize list: `{"theme": "sepia"}`, `{"theme": None}`, `{"glass": "on"}`, `{"glass": None}`, `{"display_name": None}`, `{"display_name": "x" * 41}`, `{"display_name": "Ali\u202e"}`, `{"display_name": "Ali\u200dX"}` (zero-width joiner), `{"display_name": "🚀" * 41}`, `{"display_name": 7}`):

```python
def test_patch_appearance_settings(client):
    r = client.patch("/api/settings", json={"theme": "dark", "glass": "everywhere"})
    assert r.status_code == 200
    assert r.json() == {**DEFAULTS, "theme": "dark", "glass": "everywhere"}
    for theme in ("system", "light", "dark"):
        assert client.patch("/api/settings", json={"theme": theme}).json()["theme"] == theme
    for glass in ("off", "floating", "everywhere"):
        assert client.patch("/api/settings", json={"glass": glass}).json()["glass"] == glass


def test_display_name_is_trimmed_limited_and_clearable(client, session_factory):
    r = client.patch("/api/settings", json={"display_name": "   Ali   "})
    assert r.status_code == 200 and r.json()["display_name"] == "Ali"
    assert read_settings(session_factory)["display_name"] == "Ali"
    padded = "  " + "y" * 40 + "  "  # 44 chars, 40 after trimming
    assert client.patch("/api/settings", json={"display_name": padded}).status_code == 200
    assert client.patch("/api/settings", json={"display_name": "Ümer 🚀"}).status_code == 200
    assert client.patch("/api/settings", json={"display_name": ""}).json()["display_name"] == ""
    astral = "🚀" * 40  # 40 code points, 80 UTF-16 units
    assert client.patch("/api/settings", json={"display_name": astral}).json()["display_name"] == astral
```

- [ ] **Step 2: Run them to verify they fail**

Run: `uv run pytest tests/unit/test_settings_store.py tests/integration/test_system_settings.py -q`
Expected: FAIL — defaults mismatch and `{"theme": "dark"}` rejected as an extra field (422).

- [ ] **Step 3: Implement** the defaults, the two Literals and the model fields/validator.

- [ ] **Step 4: Run the tests and the gate**

Run: `uv run pytest -q && uv run ruff check . && uv run ruff format --check .`
Expected: all pass (`test_patch_empty_body_is_422_with_key_list` now also lists the three keys, built from `SETTINGS_DEFAULTS`), `All checks passed!`, `… files already formatted`.

- [ ] **Step 5: Commit**

```bash
git add backend/app/db/settings_store.py backend/app/api/schemas.py \
  backend/tests/unit/test_settings_store.py backend/tests/integration/test_system_settings.py \
  backend/tests/unit/test_schemas.py
git commit -m "feat: theme, glass and display_name settings"
```

---

### Task DB-10: Contract and developer docs

**Files:**
- Modify: `docs/superpowers/plans/2026-10-16-00-interface-contract.md` (a pointer under the title; `SCHEMA_VERSION = 1` → `2` in the repo-paths list and the `db/session.py` block; `Finding.status` value list; the CI line in "Scripts contract"; a new "Scan events" subsection in "API JSON shapes")
- Modify: `backend/README.md` (`## Layout` lines)

**Interfaces:**
- Consumes: every Produces block above (names copied, not re-invented).
- Produces: documentation only.

- [ ] **Step 1: Add the pointer** directly under the base contract's title paragraph:

> **Design pass (2026-10-29):** `2026-10-29-00-design-pass-contract.md` extends this contract (schema v2, projects, stats, filters, settings, coverage reasons). Where the two differ, the addendum wins; the backend plan `2026-10-29-01-design-pass-backend.md` records the decisions it took where the addendum left a choice.

- [ ] **Step 2: Update the stale lines** — `SCHEMA_VERSION = 2` (two places) and "v1 forward-migrates via `app/db/migrations.py`; other versions → `schema_mismatch`" next to the schema line in `db/session.py`; `Finding.status: open | confirmed | fixed | false_positive | accepted_risk | dismissed`; the CI bullet becomes `job backend matrix [ubuntu-24.04, windows-latest]: astral-sh/setup-uv@v10.3.0, …` and add `actions/checkout@v7`, `actions/upload-artifact@v7`, frontend on `ubuntu-24.04`. Under the `ScanOut` bullet add `project_id`, `project_name` (`str | null`); under `FindingOut` add `status_changed_at`, `resolved_at`; under `SettingsOut` add `theme`, `glass`, `display_name`; next to the `compute_summary` shape add the pipeline-written summary keys `by_status`, `coverage_reasons` (codes) and `files_scanned` (files handed to the scanner stage, 0 when none); add a one-line note that `GET /api/stats/overview` caps `top_rules` at 50 and counts each finding once in `fixed_last_7_days`, and that project and display names reject the shared character set (U+0000–001F, U+007F–009F, U+061C, U+200B–200F, U+2028–202E, U+2060–206F, U+FEFF, U+E0000–E007F) with lengths in code points.

- [ ] **Step 3: Define the `finding` scan event** — add after the `ScanEventOut` bullet:

```markdown
- **Scan events (typed).** `ScanEventOut` keeps `{ts, phase, level, message, progress_pct}` and
  gains optional nullable `type`, `finding_id`, `title`, `severity`, `file`, `line` (null on
  every existing event). From M2 the pipeline emits one event per persisted finding with
  `type: "finding"`, those fields filled, and `phase: "scan"`, `level: "info"`,
  `message: <title>`, for the waiting screen's live notifications. Clients ignore event types
  they do not know; until M2 no `finding` events are emitted.
```

- [ ] **Step 4: Update `backend/README.md` `## Layout`** — the `app/api/` line also names `scans.py`, `findings.py`, `projects.py` (`/api/projects`), `stats.py` (`/api/stats/overview`); the `app/db/` line adds `migrations.py (v1 → v2)`; add `app/projects/ keys.py (project names from upload names), store.py, stats.py` and `app/textcheck.py control/bidi character check`.

- [ ] **Step 5: Verify**

Run: `grep -n "SCHEMA_VERSION = 1\|ubuntu-latest\|setup-uv@v6" docs/superpowers/plans/2026-10-16-00-interface-contract.md` (from the repo root)
Expected: no output.
Run (from `backend/`): `uv run pytest tests/unit/test_readme.py -q && uv run pytest -q`
Expected: all pass.

- [ ] **Step 6: Commit**

```bash
git add docs/superpowers/plans/2026-10-16-00-interface-contract.md backend/README.md
git commit -m "docs: point the contract at the design-pass addendum and define the finding event"
```
