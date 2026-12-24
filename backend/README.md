# VibeScan backend

Local-only FastAPI service. Binds to 127.0.0.1 only, serves the committed Flutter bundle from
`static/web/` and the JSON API under `/api/*`. Everything it writes lives in `<repo>/data/`
(override with `VIBESCAN_DATA_DIR`); delete that folder to reset.

## Develop

    cd backend
    uv sync --frozen --extra semgrep      # Python 3.13 venv in backend/.venv (dev group included)
    uv run ruff check .                   # lint (E F I B UP, line length 100)
    uv run pytest -q                      # unit + integration tests
    uv run pytest tests/unit/test_security.py -v   # one module

Run the dev server (1 worker, no reload, loopback only):

    uv run python -m uvicorn app.main:app --host 127.0.0.1 --port 8000

Then: `curl -s http://127.0.0.1:8000/api/health`. Mutating requests need the header
`X-VibeScan: 1` and `Content-Type: application/json` (or multipart for uploads); requests with
any other `Host` are refused. The run scripts at the repo root use `backend/.venv/bin/python`
(or `backend\.venv\Scripts\python.exe`) directly; only developers use `uv run`.

## Layout

    app/config.py        Settings (VIBESCAN_* env, backend/.env), derived data paths
    app/main.py          create_app(): lifespan, middleware, routers, SPA mount
    app/api/             schemas.py (Pydantic), deps.py (request.app.state), system.py (/api/health, /api/categories, /api/settings),
                         scans.py, findings.py, projects.py (/api/projects), stats.py (/api/stats/overview)
    app/db/              models.py, session.py (WAL + PRAGMA user_version guard), migrations.py (v1 → v2), settings_store.py
    app/security.py      LocalOnlyMiddleware, SecurityHeadersMiddleware
    app/capabilities.py  capabilities.json loader, Bandit/Semgrep/Ollama probes
    app/findings/        categories.py (the 12 categories)
    app/projects/        keys.py (project names from upload names), store.py, stats.py
    app/textcheck.py     control/bidi character check
    tests/               conftest.py fixtures: tmp_data_dir, settings, app, client, session_factory

## Database

SQLite at `data/vibescan.db`, `PRAGMA user_version` = `app.db.session.SCHEMA_VERSION`. A file from
another version makes the server start in degraded mode: `/api/health` reports `schema_ok: false`
and database-backed routes answer `503 schema_mismatch`. A version-1 file (VibeScan 0.1.0-m1) is upgraded in place at start-up by
`app/db/migrations.py` (scans are kept and grouped into projects by upload name); any other
version still needs `data/vibescan.db` deleted (it is a cache) and a rescan.
