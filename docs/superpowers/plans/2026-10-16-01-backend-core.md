# Backend Core (Part B) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Stand up the VibeScan backend core: the uv/hatchling project, configuration, ids, error envelope, SQLite models and schema guard, loopback-only security middleware, capability probes, every Pydantic API model from the contract, the persisted settings store, and a `create_app()` that serves `/api/health`, `/api/categories` and `GET/PATCH /api/settings` plus the committed Flutter bundle.

**Architecture:** One FastAPI app built by `create_app(settings)`; a lifespan opens the SQLite engine (WAL, `PRAGMA user_version` guard), builds the session factory, seeds settings from `data/settings.seed.json`, loads `data/capabilities.json` and exposes everything on `app.state`. Two pure-ASGI middlewares (`LocalOnlyMiddleware`, `SecurityHeadersMiddleware`) plus Starlette's `RequestBodyLimitMiddleware` wrap the app; every error leaves as `{"error": {"code", "message", "hint"}}`. Routers are listed in `register_routers(app)` so later parts (uploads, scans, findings, JobRunner) extend `main.py` with one-line changes.

**Tech Stack:** Python 3.13 via uv, FastAPI 0.143.2 / Starlette 1.8.0, SQLAlchemy 2.1.4 (`Mapped`/`mapped_column`), pydantic 2.14.1 + pydantic-settings 2.16.0, httpx 0.28.1, pytest 9.1 + pytest-asyncio 1.4 + respx 0.22, ruff 0.17.

**Spec:** `docs/superpowers/specs/2026-10-16-vibescan-design.md` (design) and `docs/superpowers/plans/2026-10-16-00-interface-contract.md` (binding names, signatures, JSON shapes, fixtures). Read both before any task; the contract wins on names.

## Global Constraints

- Python: "3.13 via uv (`requires-python >=3.12,<3.15`). Not 3.14 (pydantic "initial" support, wheel gaps)." `backend/.python-version` contains `3.13`.
- Backend bind: "`python -m uvicorn app.main:app --host 127.0.0.1 --port 8000..8010` (1 worker, no reload)" — `Settings.host` defaults to `127.0.0.1`; nothing in this plan ever binds elsewhere.
- Run scripts: "run scripts never call `uv sync`"; "Run scripts in production use `backend/.venv/bin/python` (POSIX) or `backend\.venv\Scripts\python.exe` (Windows) directly, never `uv run`." Dev commands in this plan use `uv run` only from `backend/`.
- Sandbox: "Static-analysis-only pipeline: uploaded code is parsed, never executed, imported, built, or dependency-installed."
- Hardening: "**all** scanners and analyzers run in hardened child processes (timeout, memory watchdog, scrubbed env, tree-kill)" — `run_hardened` belongs to the jobs part; this part only runs `sys.executable -I -m bandit|semgrep --version` probes with a 30 s timeout and no shell.
- Offline: "After setup: no cloud, no external API, no telemetry. ... FastAPI `/docs` disabled, ... httpx `trust_env=False` ... Only user-initiated network scan / live DNS send traffic." `FastAPI(docs_url=None, redoc_url=None, openapi_url=None)`; every httpx client here is `trust_env=False`; the only outbound call is `probe_ollama` to `127.0.0.1:11434`.
- Semgrep: "Semgrep `--metrics=off --disable-version-check`" (used by the scanner part; the capability probe here passes only `--version`).
- Data root: "`<repo>/data/` (git-ignored; one folder to wipe), override `VIBESCAN_DATA_DIR`. Workspaces use 8-char ids and a 240-char path guard." (`Settings.max_path_chars = 240`, `short_id()` = 8 hex.)
- API hardening: "`TrustedHostMiddleware(allowed_hosts=["127.0.0.1","localhost"])`; every mutating route requires header `X-VibeScan: 1` ... and `Sec-Fetch-Site` in {same-origin, none} when present; JSON bodies require `Content-Type: application/json`" — implemented by `LocalOnlyMiddleware` exactly as the contract's four rules. "No CORS middleware in any mode."
- Headers: enforcing CSP `default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; worker-src 'self' blob:`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: max-age=0, must-revalidate` on `index.html`, `flutter_bootstrap.js`, `version.json`.
- Schema: "Schema version via `PRAGMA user_version`; mismatch → error `{code:"schema_mismatch", hint:"Delete data/vibescan.db (it is a cache) and rescan"}`. No migrations in v1."
- Cross-platform: all paths via `pathlib`; `subprocess.run` with argv lists only (never `shell=True`); nothing follows symlinks; code must pass on macOS and Windows 10/11 x64.
- Commits: "Conventional prefixes `feat: fix: test: chore: docs: build: ci:`; every commit message ends with the line `Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>`." Run `git` from the repo root `/Users/muhammad.waheed/Desktop/ali`; never `git add -A` (`backend/.venv/` and `data/` are ignored by the root `.gitignore`, but stay explicit).
- Lint: `uv run ruff check .` must be clean (`line-length = 100`, rules `E F I B UP`), so every code block below is written to those rules (imports sorted stdlib → third-party → `app`/`tests`).

## Review Focus

1. `VIBESCAN_DATA_DIR` or the repo path containing spaces, `#` or non-ASCII (`C:\Users\Ümer Waheed\vibescan`): the SQLite URL must be built with `URL.create`, not an f-string, or the database silently points at the wrong file / fails to open. Test: `test_db_path_with_spaces_and_unicode` (Task B-06).
2. An existing `data/vibescan.db` from another schema version: the server must still start, `/api/health` must answer `schema_ok: false`, and DB-backed endpoints must return 503 `schema_mismatch` with the "Delete data/vibescan.db" hint instead of the process dying at startup. Tests: `test_schema_mismatch_keeps_server_alive` (B-12), `test_health_when_schema_mismatch` (B-13), `test_settings_endpoints_return_503_on_schema_mismatch` (B-14).
3. A truncated or corrupt `data/capabilities.json` (setup interrupted mid-write): must fall back to probing Bandit, never crash health. Test: `test_corrupt_json_falls_back_to_probe_instead_of_crashing` (B-08).
4. A corrupt or non-object `data/settings.seed.json` (calibration killed mid-write): startup must ignore it and use defaults. Tests: `test_seed_corrupt_file_is_ignored` (B-11), `test_corrupt_seed_file_does_not_break_startup` (B-14).
5. Something other than Ollama listening on 127.0.0.1:11434 (HTML answer, 502, or a hang): `probe_ollama` must report `reachable: false` within its 3 s timeout rather than raise or block `/api/health`. Tests: `test_probe_ollama_non_ollama_service_is_unreachable`, `test_probe_ollama_timeout_is_unreachable` (B-08).

---

## File map (what this part creates)

| Path | Responsibility |
|---|---|
| `backend/pyproject.toml`, `backend/.python-version`, `backend/uv.lock` | project metadata, deps, pytest/ruff config, locked environment |
| `backend/app/__init__.py` + `api/ db/ jobs/ intake/ scanners/ findings/` `__init__.py` | package skeleton (other parts fill the modules) |
| `backend/app/config.py` | `Settings`, `get_settings()`, `REPO_ROOT` |
| `backend/app/ids.py` | `new_id()`, `short_id()` |
| `backend/app/errors.py` | `ApiError`, `error_response()`, `install_error_handlers()` |
| `backend/app/db/models.py` | `Base`, `UTCDateTime`, `utcnow()`, `Setting`, `Upload`, `Scan`, `ScanFile`, `Finding`, `ScanEvent` |
| `backend/app/db/session.py` | `SCHEMA_VERSION`, `SCHEMA_HINT`, `SchemaMismatch`, `make_engine()`, `init_db()`, `SessionFactory()` |
| `backend/app/db/settings_store.py` | `SETTINGS_DEFAULTS`, `read_settings()`, `write_settings()`, `seed_settings_if_empty()` |
| `backend/app/security.py` | `LocalOnlyMiddleware`, `SecurityHeadersMiddleware`, `CSP`, `host_without_port()` |
| `backend/app/capabilities.py` | `Capabilities`, `load_capabilities()`, `probe_bandit()`, `probe_semgrep()`, `probe_ollama()`, `ALLOWED_MODELS` |
| `backend/app/findings/categories.py` | `Category`, `CATEGORY_META`, `REAL_CATEGORIES`, `BANDIT_CATEGORIES`, `NO_SEMGREP_RULES` (the findings part adds `CWE_TO_CATEGORY`, `BANDIT_TEST_TO_CATEGORY`, `category_for_bandit` to this same file) |
| `backend/app/api/schemas.py` | every Pydantic model in the contract |
| `backend/app/api/deps.py` | `get_app_settings`, `get_session_factory`, `get_capabilities`, `get_runner`, `SettingsDep`, `SessionFactoryDep`, `CapabilitiesDep` |
| `backend/app/api/system.py` | router: `/api/health`, `/api/categories`, `/api/settings` GET/PATCH |
| `backend/app/main.py` | `lifespan`, `register_routers()`, `create_app()`, `app` |
| `backend/tests/conftest.py`, `backend/tests/helpers.py` | contract fixtures and `make_zip`/`make_tar` |

Commands: every `uv ...` command runs from `/Users/muhammad.waheed/Desktop/ali/backend`; every `git ...` command runs from `/Users/muhammad.waheed/Desktop/ali`.

---

### Task B-01: Project toolchain, package skeleton and test helpers

**Files:**
- Create: `backend/pyproject.toml`
- Create: `backend/.python-version`
- Create: `backend/uv.lock` (generated by `uv lock`)
- Create: `backend/app/__init__.py`, `backend/app/api/__init__.py`, `backend/app/db/__init__.py`, `backend/app/jobs/__init__.py`, `backend/app/intake/__init__.py`, `backend/app/scanners/__init__.py`, `backend/app/findings/__init__.py`
- Create: `backend/tests/__init__.py`, `backend/tests/unit/__init__.py`, `backend/tests/integration/__init__.py`, `backend/tests/smoke/__init__.py`
- Create: `backend/tests/helpers.py`
- Test: `backend/tests/unit/test_helpers.py`

**Interfaces:**
- Consumes: nothing (first task).
- Produces: `make_zip(tmp_path: Path, files: dict[str, bytes], *, name: str = "upload.zip") -> Path`; `make_tar(tmp_path: Path, files: dict[str, bytes], *, name: str = "upload.tar.gz", compress: bool = True) -> Path` (regular-file members only; keys ending in `/` become zip directory entries). Package `app` importable after `uv sync`; `tests` importable as a package (`pythonpath = ["."]` + `tests/__init__.py`).

- [ ] **Step 1: Write pyproject.toml and .python-version**

`backend/pyproject.toml`:

```toml
[build-system]
requires = ["hatchling>=1.27"]
build-backend = "hatchling.build"

[project]
name = "vibescan-backend"
version = "0.1.0"
description = "VibeScan backend: local-only vulnerability scanner for vibe-coded projects"
requires-python = ">=3.12,<3.15"
license = "MIT"
dependencies = [
    "fastapi>=0.143.2",
    "starlette>=1.8.0",
    "uvicorn>=0.54.0",
    "pydantic>=2.14.1",
    "pydantic-settings>=2.16.0",
    "sqlalchemy>=2.1.4",
    "python-multipart>=0.0.32",
    "httpx>=0.28.1",
    "psutil>=7.2.2",
    "defusedxml>=0.7.1",
    "puremagic>=2.2.0",
    "pathspec>=1.1.1",
    "regex>=2024.11.6",
    "bandit>=1.9.4",
    "pywin32>=311; sys_platform == 'win32'",
]

[project.optional-dependencies]
semgrep = ["semgrep>=1.181.0,!=1.179.0,<2; platform_machine != 'ARM64'"]

[dependency-groups]
dev = [
    "pytest>=9.1",
    "pytest-asyncio>=1.4",
    "ruff>=0.17",
    "respx>=0.22",
]

[tool.hatch.build.targets.wheel]
packages = ["app"]

[tool.pytest.ini_options]
testpaths = ["tests"]
norecursedirs = ["fixtures"]
asyncio_mode = "auto"
asyncio_default_fixture_loop_scope = "function"
pythonpath = ["."]

[tool.ruff]
line-length = 100
target-version = "py313"
extend-exclude = ["tests/fixtures", "static", "rules"]

[tool.ruff.lint]
select = ["E", "F", "I", "B", "UP"]

[tool.ruff.lint.isort]
known-first-party = ["app", "tests"]

[tool.ruff.lint.flake8-bugbear]
extend-immutable-calls = [
    "fastapi.Depends",
    "fastapi.Query",
    "fastapi.Header",
    "fastapi.Body",
    "fastapi.File",
    "fastapi.Form",
    "fastapi.Path",
]
```

`backend/.python-version` (one line, newline-terminated):

```
3.13
```

- [ ] **Step 2: Create the package skeleton**

Create these files, each containing exactly one line:

`backend/app/__init__.py`:

```python
"""VibeScan backend package."""
```

`backend/app/api/__init__.py`, `backend/app/db/__init__.py`, `backend/app/jobs/__init__.py`, `backend/app/intake/__init__.py`, `backend/app/scanners/__init__.py`, `backend/app/findings/__init__.py`, `backend/tests/__init__.py`, `backend/tests/unit/__init__.py`, `backend/tests/integration/__init__.py`, `backend/tests/smoke/__init__.py` — every one of these is an empty file (zero bytes). On macOS: `touch <path>`; on PowerShell: `New-Item -ItemType File <path>`.

- [ ] **Step 3: Lock and sync the environment**

Run: `cd /Users/muhammad.waheed/Desktop/ali/backend && uv lock`
Expected: last line `Resolved <N> packages in <time>` and a new `backend/uv.lock`. (If resolution fails on the `semgrep` marker, re-read the extra line in Step 1 character by character; do not loosen the pins.)

Run: `uv sync --frozen --extra semgrep`
Expected: `Installed <N> packages` with a `.venv` whose interpreter is CPython 3.13 (uv downloads it if absent).

Run: `uv run python --version`
Expected: `Python 3.13.x`

Run: `uv run python -c "import fastapi, sqlalchemy, pydantic, bandit, respx; from starlette.middleware.body_limit import RequestBodyLimitMiddleware; print('deps ok')"`
Expected: `deps ok`

- [ ] **Step 4: Write the failing helper test**

`backend/tests/unit/test_helpers.py`:

```python
import tarfile
import zipfile

from tests.helpers import make_tar, make_zip


def test_make_zip_writes_named_entries(tmp_path):
    path = make_zip(tmp_path, {"app.py": b"print(1)\n", "static/": b"", "static/a.js": b"x"})
    assert path == tmp_path / "upload.zip"
    with zipfile.ZipFile(path) as zf:
        assert zf.namelist() == ["app.py", "static/", "static/a.js"]
        assert zf.read("app.py") == b"print(1)\n"
        assert zf.getinfo("app.py").compress_type == zipfile.ZIP_DEFLATED


def test_make_tar_gz_and_plain(tmp_path):
    gz = make_tar(tmp_path, {"a/b.py": b"pass\n"})
    plain = make_tar(tmp_path, {"c.txt": b"hi"}, name="plain.tar", compress=False)
    assert gz == tmp_path / "upload.tar.gz"
    with tarfile.open(gz, "r:gz") as tf:
        member = tf.getmembers()[0]
        assert member.name == "a/b.py"
        assert member.isfile() and member.size == 5
        assert tf.extractfile(member).read() == b"pass\n"
    with tarfile.open(plain, "r:") as tf:
        assert [m.name for m in tf.getmembers()] == ["c.txt"]
```

- [ ] **Step 5: Run it to verify it fails**

Run: `uv run pytest tests/unit/test_helpers.py -v`
Expected: FAIL during collection with `ModuleNotFoundError: No module named 'tests.helpers'`

- [ ] **Step 6: Write the helpers**

`backend/tests/helpers.py`:

```python
"""Archive builders shared by backend tests. Nothing here extracts; intake tests do that."""

import io
import tarfile
import time
import zipfile
from pathlib import Path


def make_zip(tmp_path: Path, files: dict[str, bytes], *, name: str = "upload.zip") -> Path:
    """Write a deflated zip at tmp_path/name. Keys ending in "/" become directory entries."""
    path = tmp_path / name
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for arcname, data in files.items():
            zf.writestr(arcname, data)
    return path


def make_tar(
    tmp_path: Path,
    files: dict[str, bytes],
    *,
    name: str = "upload.tar.gz",
    compress: bool = True,
) -> Path:
    """Write a (gzipped) tar at tmp_path/name containing regular-file members only."""
    path = tmp_path / name
    mode = "w:gz" if compress else "w"
    with tarfile.open(path, mode) as tf:
        for arcname, data in files.items():
            info = tarfile.TarInfo(name=arcname)
            info.size = len(data)
            info.mtime = int(time.time())
            info.mode = 0o644
            tf.addfile(info, io.BytesIO(data))
    return path
```

- [ ] **Step 7: Run the test to verify it passes**

Run: `uv run pytest tests/unit/test_helpers.py -v`
Expected: `2 passed`

Run: `uv run ruff check .`
Expected: `All checks passed!`

- [ ] **Step 8: Commit**

```bash
git add backend/pyproject.toml backend/.python-version backend/uv.lock \
  backend/app/__init__.py backend/app/api/__init__.py backend/app/db/__init__.py \
  backend/app/jobs/__init__.py backend/app/intake/__init__.py backend/app/scanners/__init__.py \
  backend/app/findings/__init__.py backend/tests/__init__.py backend/tests/unit/__init__.py \
  backend/tests/integration/__init__.py backend/tests/smoke/__init__.py \
  backend/tests/helpers.py backend/tests/unit/test_helpers.py
git commit -m "build: backend project skeleton with uv lock, pytest/ruff config and archive test helpers

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

### Task B-02: Settings (`app/config.py`) and the contract conftest

**Files:**
- Create: `backend/app/config.py`
- Create: `backend/tests/conftest.py`
- Test: `backend/tests/unit/test_config.py`

**Interfaces:**
- Consumes: nothing from earlier tasks.
- Produces: `REPO_ROOT: Path` (repo root, two levels above `backend/app/config.py`); `class Settings(BaseSettings)` with the contract fields and properties `db_path`, `uploads_dir`, `ws_dir`, `logs_dir`, `capabilities_path`, `static_dir`, `rules_dir`, method `ensure_dirs() -> None`; `get_settings() -> Settings` (lru_cache). Fixtures `tmp_data_dir`, `settings`, `app`, `client`, `session_factory` and constant `FIXTURE_PROJECTS` exactly per contract (`app` imports `create_app` lazily so the conftest loads before Task B-12 exists).

- [ ] **Step 1: Write the failing tests**

`backend/tests/unit/test_config.py`:

```python
from app.config import REPO_ROOT, Settings, get_settings


def test_defaults_point_at_repo_data_dir(monkeypatch):
    monkeypatch.delenv("VIBESCAN_DATA_DIR", raising=False)
    s = Settings(_env_file=None)
    assert (REPO_ROOT / "backend" / "pyproject.toml").is_file()
    assert s.data_dir == REPO_ROOT / "data"
    assert s.host == "127.0.0.1"
    assert s.port == 8000
    assert s.ollama_url == "http://127.0.0.1:11434"
    assert s.max_upload_bytes == 200 * 1024 * 1024
    assert s.max_declared_bytes == 500 * 1024 * 1024
    assert s.max_entries == 20_000
    assert s.max_file_bytes == 25 * 1024 * 1024
    assert s.max_ratio == 100
    assert s.max_depth == 32
    assert s.max_path_chars == 240
    assert s.scanner_timeout_s == 600
    assert s.retention_hours == 24


def test_derived_paths_follow_data_dir(monkeypatch, tmp_path):
    monkeypatch.setenv("VIBESCAN_DATA_DIR", str(tmp_path / "d"))
    s = Settings(_env_file=None)
    assert s.data_dir == tmp_path / "d"
    assert s.db_path == tmp_path / "d" / "vibescan.db"
    assert s.uploads_dir == tmp_path / "d" / "uploads"
    assert s.ws_dir == tmp_path / "d" / "ws"
    assert s.logs_dir == tmp_path / "d" / "logs"
    assert s.capabilities_path == tmp_path / "d" / "capabilities.json"
    assert s.static_dir == REPO_ROOT / "backend" / "static" / "web"
    assert s.rules_dir == REPO_ROOT / "backend" / "rules"


def test_env_overrides_scalars(monkeypatch):
    monkeypatch.setenv("VIBESCAN_PORT", "8123")
    monkeypatch.setenv("VIBESCAN_OLLAMA_URL", "http://127.0.0.1:11500")
    monkeypatch.setenv("VIBESCAN_RETENTION_HOURS", "3")
    s = Settings(_env_file=None)
    assert (s.port, s.ollama_url, s.retention_hours) == (8123, "http://127.0.0.1:11500", 3)


def test_unknown_env_keys_are_ignored(monkeypatch):
    monkeypatch.setenv("VIBESCAN_NOT_A_SETTING", "boom")
    assert Settings(_env_file=None).port == 8000


def test_ensure_dirs_creates_tree_in_unicode_path(tmp_path):
    data = tmp_path / "Ümer Waheed" / "data"
    s = Settings(_env_file=None, data_dir=data)
    s.ensure_dirs()
    s.ensure_dirs()  # idempotent
    assert data.is_dir() and (data / "uploads").is_dir()
    assert (data / "ws").is_dir() and (data / "logs").is_dir()


def test_get_settings_is_cached_until_cleared(tmp_data_dir):
    first = get_settings()
    assert first is get_settings()
    assert first.data_dir == tmp_data_dir
    get_settings.cache_clear()
    assert get_settings() is not first
```

- [ ] **Step 2: Run them to verify they fail**

Run: `uv run pytest tests/unit/test_config.py -v`
Expected: FAIL during collection with `ModuleNotFoundError: No module named 'app.config'`

- [ ] **Step 3: Write config.py**

`backend/app/config.py`:

```python
"""Process-wide settings from VIBESCAN_* environment variables (and backend/.env) plus paths."""

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_prefix="VIBESCAN_",
        env_file=REPO_ROOT / "backend" / ".env",
        extra="ignore",
    )

    data_dir: Path = REPO_ROOT / "data"
    host: str = "127.0.0.1"
    port: int = 8000
    ollama_url: str = "http://127.0.0.1:11434"
    max_upload_bytes: int = 200 * 1024 * 1024
    max_declared_bytes: int = 500 * 1024 * 1024
    max_entries: int = 20_000
    max_file_bytes: int = 25 * 1024 * 1024
    max_ratio: int = 100
    max_depth: int = 32
    max_path_chars: int = 240
    scanner_timeout_s: int = 600
    retention_hours: int = 24

    @property
    def db_path(self) -> Path:
        return self.data_dir / "vibescan.db"

    @property
    def uploads_dir(self) -> Path:
        return self.data_dir / "uploads"

    @property
    def ws_dir(self) -> Path:
        return self.data_dir / "ws"

    @property
    def logs_dir(self) -> Path:
        return self.data_dir / "logs"

    @property
    def capabilities_path(self) -> Path:
        return self.data_dir / "capabilities.json"

    @property
    def static_dir(self) -> Path:
        return REPO_ROOT / "backend" / "static" / "web"

    @property
    def rules_dir(self) -> Path:
        return REPO_ROOT / "backend" / "rules"

    def ensure_dirs(self) -> None:
        for directory in (self.data_dir, self.uploads_dir, self.ws_dir, self.logs_dir):
            directory.mkdir(parents=True, exist_ok=True)


@lru_cache
def get_settings() -> Settings:
    return Settings()
```

- [ ] **Step 4: Write the conftest (contract fixtures)**

`backend/tests/conftest.py`:

```python
"""Shared fixtures (contract): tmp_data_dir, settings, app, client, session_factory."""

from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.config import Settings, get_settings

FIXTURE_PROJECTS = Path(__file__).parent / "fixtures" / "projects"


@pytest.fixture
def tmp_data_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    data = tmp_path / "data"
    monkeypatch.setenv("VIBESCAN_DATA_DIR", str(data))
    get_settings.cache_clear()
    yield data
    get_settings.cache_clear()


@pytest.fixture
def settings(tmp_data_dir: Path) -> Settings:
    return get_settings()


@pytest.fixture
def app(settings: Settings) -> FastAPI:
    from app.main import create_app  # lazy: lets this file load before main.py exists (B-12)

    return create_app(settings)


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    with TestClient(app, base_url="http://127.0.0.1", headers={"X-VibeScan": "1"}) as c:
        yield c


@pytest.fixture
def session_factory(app: FastAPI, client: TestClient):
    return app.state.session_factory
```

- [ ] **Step 5: Run the tests to verify they pass**

Run: `uv run pytest tests/unit/test_config.py -v`
Expected: `6 passed`

Run: `uv run ruff check .`
Expected: `All checks passed!`

- [ ] **Step 6: Commit**

```bash
git add backend/app/config.py backend/tests/conftest.py backend/tests/unit/test_config.py
git commit -m "feat: typed Settings with VIBESCAN_ env overrides, derived data paths and contract test fixtures

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---

### Task B-03: Identifiers (`app/ids.py`)

**Files:**
- Create: `backend/app/ids.py`
- Test: `backend/tests/unit/test_ids.py`

**Interfaces:**
- Consumes: nothing.
- Produces: `new_id() -> str` (26 lowercase hex: 12 hex of unix milliseconds + 14 random hex, so ids sort by creation time); `short_id() -> str` (8 lowercase hex, workspace folder names).

- [ ] **Step 1: Write the failing tests**

`backend/tests/unit/test_ids.py`:

```python
import re
import time

from app.ids import new_id, short_id

HEX26 = re.compile(r"^[0-9a-f]{26}$")
HEX8 = re.compile(r"^[0-9a-f]{8}$")


def test_new_id_format_and_uniqueness():
    ids = {new_id() for _ in range(2000)}
    assert len(ids) == 2000
    assert all(HEX26.match(i) for i in ids)


def test_new_id_prefix_is_time_ordered_milliseconds():
    first = new_id()
    time.sleep(0.003)
    second = new_id()
    assert first[:12] < second[:12]
    assert abs(int(first[:12], 16) - int(time.time() * 1000)) < 5000


def test_short_id_format_and_uniqueness():
    ids = {short_id() for _ in range(500)}
    assert len(ids) == 500
    assert all(HEX8.match(i) for i in ids)
```

- [ ] **Step 2: Run them to verify they fail**

Run: `uv run pytest tests/unit/test_ids.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'app.ids'`

- [ ] **Step 3: Write ids.py**

`backend/app/ids.py`:

```python
"""Identifiers: time-ordered 26-hex ids for rows, 8-hex ids for workspace folders."""

import secrets
import time


def new_id() -> str:
    """26 lowercase hex chars: 12 hex of unix milliseconds (sorts by time) + 14 random hex."""
    return f"{int(time.time() * 1000):012x}{secrets.token_hex(7)}"


def short_id() -> str:
    """8 lowercase hex chars for workspace directory names (keeps Windows paths short)."""
    return secrets.token_hex(4)
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `uv run pytest tests/unit/test_ids.py -v`
Expected: `3 passed`

- [ ] **Step 5: Commit**

```bash
git add backend/app/ids.py backend/tests/unit/test_ids.py
git commit -m "feat: time-ordered new_id() and 8-hex short_id()

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---

### Task B-04: Error envelope (`app/errors.py`)

**Files:**
- Create: `backend/app/errors.py`
- Test: `backend/tests/unit/test_errors.py`

**Interfaces:**
- Consumes: nothing.
- Produces: `class ApiError(Exception)` with `__init__(self, status: int, code: str, message: str, hint: str = "")` and attributes `status, code, message, hint`; `error_response(status: int, code: str, message: str, hint: str = "", headers: dict[str, str] | None = None) -> JSONResponse` (the one place that renders `{"error": {"code","message","hint"}}`, reused by middleware); `install_error_handlers(app: FastAPI) -> None` registering: `ApiError` → its status; `RequestValidationError` → 422 `validation_error` (hint lists `loc: msg` pairs); Starlette `HTTPException` → same status with code from `HTTP_STATUS_CODES = {404: "not_found", 405: "method_not_allowed", 413: "upload_too_large"}` else `http_error`; any other `Exception` → 500 `internal_error` with a generic message (details only logged). New codes beyond the contract list: `method_not_allowed`, `http_error`.

- [ ] **Step 1: Write the failing tests**

`backend/tests/unit/test_errors.py`:

```python
from fastapi import FastAPI
from fastapi.testclient import TestClient
from pydantic import BaseModel

from app.errors import ApiError, error_response, install_error_handlers


class Body(BaseModel):
    count: int


def build_app() -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    install_error_handlers(app)

    @app.get("/api-error")
    async def api_error():
        raise ApiError(409, "conflict", "Scan already finished", "Start a new scan instead")

    @app.post("/validate")
    async def validate(body: Body):
        return {"count": body.count}

    @app.get("/boom")
    async def boom():
        raise RuntimeError("kaboom")

    return app


def test_api_error_envelope():
    r = TestClient(build_app()).get("/api-error")
    assert r.status_code == 409
    assert r.json() == {
        "error": {
            "code": "conflict",
            "message": "Scan already finished",
            "hint": "Start a new scan instead",
        }
    }


def test_api_error_attributes_and_default_hint():
    exc = ApiError(404, "not_found", "No such scan")
    assert (exc.status, exc.code, exc.message, exc.hint) == (404, "not_found", "No such scan", "")
    assert str(exc) == "No such scan"


def test_validation_error_envelope_names_the_field():
    r = TestClient(build_app()).post("/validate", json={"count": "many"})
    assert r.status_code == 422
    err = r.json()["error"]
    assert err["code"] == "validation_error"
    assert "body.count" in err["hint"]


def test_unknown_route_and_method_use_envelope():
    client = TestClient(build_app())
    r = client.get("/nope")
    assert r.status_code == 404
    assert r.json()["error"]["code"] == "not_found"
    r = client.post("/boom")
    assert r.status_code == 405
    assert r.json()["error"]["code"] == "method_not_allowed"


def test_unhandled_exception_is_generic_500():
    client = TestClient(build_app(), raise_server_exceptions=False)
    r = client.get("/boom")
    assert r.status_code == 500
    err = r.json()["error"]
    assert err["code"] == "internal_error"
    assert "kaboom" not in err["message"] and "kaboom" not in err["hint"]
    assert err["hint"]


def test_error_response_helper_shape():
    resp = error_response(415, "unsupported_media_type", "Send JSON", "Set Content-Type")
    assert resp.status_code == 415
    assert resp.body == (
        b'{"error":{"code":"unsupported_media_type","message":"Send JSON",'
        b'"hint":"Set Content-Type"}}'
    )
```

- [ ] **Step 2: Run them to verify they fail**

Run: `uv run pytest tests/unit/test_errors.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'app.errors'`

- [ ] **Step 3: Write errors.py**

`backend/app/errors.py`:

```python
"""Error envelope: every API error is {"error": {"code", "message", "hint"}}."""

import logging

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from starlette.exceptions import HTTPException as StarletteHTTPException

logger = logging.getLogger("vibescan.errors")

HTTP_STATUS_CODES: dict[int, str] = {
    404: "not_found",
    405: "method_not_allowed",
    413: "upload_too_large",
}


class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, hint: str = "") -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message
        self.hint = hint


def error_response(
    status: int,
    code: str,
    message: str,
    hint: str = "",
    headers: dict[str, str] | None = None,
) -> JSONResponse:
    body = {"error": {"code": code, "message": message, "hint": hint}}
    return JSONResponse(status_code=status, content=body, headers=headers)


def install_error_handlers(app: FastAPI) -> None:
    @app.exception_handler(ApiError)
    async def _api_error(_: Request, exc: ApiError) -> JSONResponse:
        return error_response(exc.status, exc.code, exc.message, exc.hint)

    @app.exception_handler(RequestValidationError)
    async def _validation(_: Request, exc: RequestValidationError) -> JSONResponse:
        details = "; ".join(
            f"{'.'.join(str(part) for part in err.get('loc', ()))}: {err.get('msg', '')}"
            for err in exc.errors()
        )
        return error_response(422, "validation_error", "Request validation failed", details)

    @app.exception_handler(StarletteHTTPException)
    async def _http(_: Request, exc: StarletteHTTPException) -> JSONResponse:
        code = HTTP_STATUS_CODES.get(exc.status_code, "http_error")
        message = exc.detail if isinstance(exc.detail, str) else "HTTP error"
        return error_response(exc.status_code, code, message, "", headers=exc.headers)

    @app.exception_handler(Exception)
    async def _unhandled(request: Request, exc: Exception) -> JSONResponse:
        logger.exception("Unhandled error on %s %s", request.method, request.url.path)
        return error_response(
            500,
            "internal_error",
            "Something went wrong inside VibeScan",
            "Look at the terminal window running the backend for details, then try again",
        )
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `uv run pytest tests/unit/test_errors.py -v`
Expected: `6 passed`

Run: `uv run ruff check .`
Expected: `All checks passed!`

- [ ] **Step 5: Commit**

```bash
git add backend/app/errors.py backend/tests/unit/test_errors.py
git commit -m "feat: ApiError and JSON error envelope handlers (validation, http, internal)

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---

### Task B-05: ORM models (`app/db/models.py`)

**Files:**
- Create: `backend/app/db/models.py`
- Test: `backend/tests/unit/test_models.py`

**Interfaces:**
- Consumes: nothing.
- Produces: `Base`, `Setting`, `Upload`, `Scan`, `ScanFile`, `Finding`, `ScanEvent` with exactly the contract columns (table names `settings uploads scans scan_files findings scan_events`); plus `utcnow() -> datetime` (tz-aware UTC) and `UTCDateTime` (a `TypeDecorator` wired through `Base.type_annotation_map` so every `Mapped[datetime]` stores naive UTC in SQLite and reads back tz-aware UTC). Python-side defaults: `created_at/updated_at/ts = utcnow`, `Scan.status/phase = "queued"`, `progress_pct = 0`, JSON columns `"[]"`/`"{}"`, `Finding.status = "open"`, `Finding.snippet/remediation = ""`, `ScanEvent.level = "info"`, `Upload.entry_count/declared_bytes = 0`, `Upload.skipped_json = "[]"`. Constraint names: `uq_findings_scan_fingerprint`, indexes `ix_findings_scan_sev`, `ix_findings_scan_cat`.

- [ ] **Step 1: Write the failing tests**

`backend/tests/unit/test_models.py`:

```python
import json
from datetime import UTC, datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.db.models import Base, Finding, Scan, ScanEvent, ScanFile, Setting, Upload, utcnow

WHEN = datetime(2026, 10, 16, 12, 0, 0, tzinfo=UTC)


@pytest.fixture
def engine():
    eng = create_engine("sqlite://")
    Base.metadata.create_all(eng)
    yield eng
    eng.dispose()


def test_tables_and_indexes_match_contract(engine):
    insp = inspect(engine)
    assert set(insp.get_table_names()) == {
        "settings", "uploads", "scans", "scan_files", "findings", "scan_events"
    }
    index_names = {ix["name"] for ix in insp.get_indexes("findings")}
    assert {"ix_findings_scan_sev", "ix_findings_scan_cat"} <= index_names
    uniques = insp.get_unique_constraints("findings")
    assert any(sorted(u["column_names"]) == ["fingerprint", "scan_id"] for u in uniques)
    finding_columns = {c["name"] for c in insp.get_columns("findings")}
    assert finding_columns == {
        "id", "scan_id", "fingerprint", "category", "title", "severity", "severity_static",
        "severity_ai", "confidence", "cwe", "owasp", "file", "line_start", "line_end",
        "snippet", "context_json", "evidence_json", "remediation", "source_tool", "rule_id",
        "ai_verdict", "ai_json", "grounded", "status", "note", "created_at",
    }
    scan_columns = {c["name"] for c in insp.get_columns("scans")}
    assert scan_columns == {
        "id", "upload_id", "mode", "categories_json", "status", "phase", "progress_pct",
        "workspace_path", "model_tag", "capabilities_json", "routes_json", "ai_stats_json",
        "network_json", "summary_json", "error_text", "created_at", "started_at", "finished_at",
    }


def test_round_trip_all_models_with_utc_datetimes(engine):
    with Session(engine) as s:
        s.add(Setting(key="model_tag", value_json=json.dumps("qwen2.5-coder:7b"), updated_at=WHEN))
        s.add(
            Upload(
                id="u" * 26, display_name="flask-vibe.zip", size_bytes=10, sha256="ab" * 32,
                kind="zip", status="accepted", reject_reason=None, entry_count=3,
                declared_bytes=99, skipped_json="[]", stored_path="/tmp/x.zip", created_at=WHEN,
            )
        )
        s.add(
            Scan(
                id="s" * 26, upload_id="u" * 26, mode="full", categories_json="[]",
                status="queued", phase="queued", progress_pct=0, workspace_path=None,
                model_tag=None, capabilities_json="{}", routes_json="[]", ai_stats_json="{}",
                network_json="{}", summary_json="{}", error_text=None, created_at=WHEN,
                started_at=None, finished_at=None,
            )
        )
        s.add(
            ScanFile(
                scan_id="s" * 26, rel_path="app.py", language="python",
                framework_hints='["flask"]', size_bytes=120, line_count=9, skipped_reason=None,
            )
        )
        s.add(
            Finding(
                scan_id="s" * 26, fingerprint="f1", category="injection", title="SQLi",
                severity="high", severity_static="high", severity_ai=None, confidence="medium",
                cwe="CWE-89", owasp="A03:2021", file="app.py", line_start=4, line_end=4,
                snippet="cur.execute(q)", context_json="[]", evidence_json="{}",
                remediation="Use parameters", source_tool="bandit", rule_id="B608",
                ai_verdict=None, ai_json=None, grounded=None, status="open", note=None,
                created_at=WHEN,
            )
        )
        s.add(
            ScanEvent(
                scan_id="s" * 26, ts=WHEN, phase="queued", level="info", message="Queued",
                progress_pct=0,
            )
        )
        s.commit()

    with Session(engine) as s:
        upload = s.get(Upload, "u" * 26)
        scan = s.get(Scan, "s" * 26)
        finding = s.scalars(select(Finding)).one()
        event = s.scalars(select(ScanEvent)).one()
        assert upload.created_at == WHEN and upload.created_at.tzinfo is UTC
        assert scan.started_at is None and scan.upload_id == upload.id
        assert finding.cwe == "CWE-89" and finding.grounded is None
        assert event.ts == WHEN
        assert s.get(Setting, "model_tag").value_json == '"qwen2.5-coder:7b"'
        assert s.scalars(select(ScanFile)).one().framework_hints == '["flask"]'


def test_non_utc_datetime_is_normalised_to_utc(engine):
    local = datetime(2026, 10, 16, 17, 0, tzinfo=timezone(timedelta(hours=5)))
    with Session(engine) as s:
        s.add(Setting(key="k", value_json="1", updated_at=local))
        s.commit()
    with Session(engine) as s:
        assert s.get(Setting, "k").updated_at == datetime(2026, 10, 16, 12, 0, tzinfo=UTC)


def test_defaults_fill_status_json_columns_and_timestamps(engine):
    with Session(engine) as s:
        s.add(Scan(id="d" * 26, mode="full"))
        s.add(ScanEvent(scan_id="d" * 26, phase="queued", message="Queued"))
        s.commit()
    with Session(engine) as s:
        scan = s.get(Scan, "d" * 26)
        assert (scan.status, scan.phase, scan.progress_pct) == ("queued", "queued", 0)
        assert (scan.categories_json, scan.routes_json) == ("[]", "[]")
        assert (scan.capabilities_json, scan.summary_json) == ("{}", "{}")
        assert scan.created_at.tzinfo is UTC
        assert abs((utcnow() - scan.created_at).total_seconds()) < 60
        event = s.scalars(select(ScanEvent)).one()
        assert event.level == "info" and event.progress_pct is None
        assert abs((utcnow() - event.ts).total_seconds()) < 60


def test_duplicate_fingerprint_per_scan_is_rejected(engine):
    with Session(engine) as s:
        s.add(Scan(id="e" * 26, mode="full"))
        s.commit()
    kwargs = {
        "scan_id": "e" * 26, "fingerprint": "same", "category": "jwt", "title": "t",
        "severity": "low", "confidence": "low", "source_tool": "bandit", "rule_id": "B105",
    }
    with Session(engine) as s:
        s.add(Finding(**kwargs))
        s.commit()
        assert s.scalars(select(Finding)).one().status == "open"
        s.add(Finding(**kwargs))
        with pytest.raises(IntegrityError):
            s.commit()
```

- [ ] **Step 2: Run them to verify they fail**

Run: `uv run pytest tests/unit/test_models.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'app.db.models'`

- [ ] **Step 3: Write models.py**

`backend/app/db/models.py`:

```python
"""SQLAlchemy 2.1 ORM models. Datetimes are stored as naive UTC and come back tz-aware UTC."""

from datetime import UTC, datetime

from sqlalchemy import DateTime, ForeignKey, Index, UniqueConstraint
from sqlalchemy.engine import Dialect
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column
from sqlalchemy.types import TypeDecorator


def utcnow() -> datetime:
    return datetime.now(UTC)


class UTCDateTime(TypeDecorator[datetime]):
    """SQLite has no tz support: write naive UTC, read tz-aware UTC."""

    impl = DateTime
    cache_ok = True

    def process_bind_param(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        if value.tzinfo is not None:
            value = value.astimezone(UTC).replace(tzinfo=None)
        return value

    def process_result_value(self, value: datetime | None, dialect: Dialect) -> datetime | None:
        if value is None:
            return None
        return value.replace(tzinfo=UTC)


class Base(DeclarativeBase):
    type_annotation_map = {datetime: UTCDateTime}


class Setting(Base):
    __tablename__ = "settings"

    key: Mapped[str] = mapped_column(primary_key=True)
    value_json: Mapped[str]
    updated_at: Mapped[datetime] = mapped_column(default=utcnow)


class Upload(Base):
    __tablename__ = "uploads"

    id: Mapped[str] = mapped_column(primary_key=True)
    display_name: Mapped[str]
    size_bytes: Mapped[int]
    sha256: Mapped[str]
    kind: Mapped[str]
    status: Mapped[str]
    reject_reason: Mapped[str | None]
    entry_count: Mapped[int] = mapped_column(default=0)
    declared_bytes: Mapped[int] = mapped_column(default=0)
    skipped_json: Mapped[str] = mapped_column(default="[]")
    stored_path: Mapped[str | None]
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[str] = mapped_column(primary_key=True)
    upload_id: Mapped[str | None] = mapped_column(ForeignKey("uploads.id", ondelete="SET NULL"))
    mode: Mapped[str]
    categories_json: Mapped[str] = mapped_column(default="[]")
    status: Mapped[str] = mapped_column(default="queued")
    phase: Mapped[str] = mapped_column(default="queued")
    progress_pct: Mapped[int] = mapped_column(default=0)
    workspace_path: Mapped[str | None]
    model_tag: Mapped[str | None]
    capabilities_json: Mapped[str] = mapped_column(default="{}")
    routes_json: Mapped[str] = mapped_column(default="[]")
    ai_stats_json: Mapped[str] = mapped_column(default="{}")
    network_json: Mapped[str] = mapped_column(default="{}")
    summary_json: Mapped[str] = mapped_column(default="{}")
    error_text: Mapped[str | None]
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]


class ScanFile(Base):
    __tablename__ = "scan_files"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    rel_path: Mapped[str]
    language: Mapped[str | None]
    framework_hints: Mapped[str] = mapped_column(default="[]")
    size_bytes: Mapped[int]
    line_count: Mapped[int]
    skipped_reason: Mapped[str | None]


class Finding(Base):
    __tablename__ = "findings"
    __table_args__ = (
        UniqueConstraint("scan_id", "fingerprint", name="uq_findings_scan_fingerprint"),
        Index("ix_findings_scan_sev", "scan_id", "severity"),
        Index("ix_findings_scan_cat", "scan_id", "category"),
    )

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    fingerprint: Mapped[str]
    category: Mapped[str]
    title: Mapped[str]
    severity: Mapped[str]
    severity_static: Mapped[str | None]
    severity_ai: Mapped[str | None]
    confidence: Mapped[str]
    cwe: Mapped[str | None]
    owasp: Mapped[str | None]
    file: Mapped[str | None]
    line_start: Mapped[int | None]
    line_end: Mapped[int | None]
    snippet: Mapped[str] = mapped_column(default="")
    context_json: Mapped[str] = mapped_column(default="[]")
    evidence_json: Mapped[str] = mapped_column(default="{}")
    remediation: Mapped[str] = mapped_column(default="")
    source_tool: Mapped[str]
    rule_id: Mapped[str]
    ai_verdict: Mapped[str | None]
    ai_json: Mapped[str | None]
    grounded: Mapped[bool | None]
    status: Mapped[str] = mapped_column(default="open")
    note: Mapped[str | None]
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class ScanEvent(Base):
    __tablename__ = "scan_events"

    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    ts: Mapped[datetime] = mapped_column(default=utcnow)
    phase: Mapped[str]
    level: Mapped[str] = mapped_column(default="info")
    message: Mapped[str]
    progress_pct: Mapped[int | None]
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `uv run pytest tests/unit/test_models.py -v`
Expected: `5 passed`

Run: `uv run ruff check .`
Expected: `All checks passed!`

- [ ] **Step 5: Commit**

```bash
git add backend/app/db/models.py backend/tests/unit/test_models.py
git commit -m "feat: SQLAlchemy models for settings, uploads, scans, scan_files, findings, scan_events

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---

### Task B-06: Engine, pragmas and schema guard (`app/db/session.py`)

**Files:**
- Create: `backend/app/db/session.py`
- Test: `backend/tests/unit/test_session.py`

**Interfaces:**
- Consumes: `Base`, `Scan`, `Upload`, `Finding`, `ScanEvent` from `app.db.models` (B-05).
- Produces: `SCHEMA_VERSION = 1`; `SCHEMA_HINT = "Delete data/vibescan.db (it is a cache) and rescan"`; `class SchemaMismatch(Exception)` with `.found: int`, `.expected: int`; `make_engine(db_path: Path) -> Engine` (`URL.create("sqlite", database=str(db_path))`, `connect_args={"timeout": 30, "check_same_thread": False}`, connect-event pragmas `journal_mode=WAL`, `synchronous=NORMAL`, `foreign_keys=ON`); `init_db(engine: Engine) -> None` (version check first, then `create_all`, then stamp `user_version`); `SessionFactory(engine: Engine) -> sessionmaker[Session]` (`expire_on_commit=False`).

- [ ] **Step 1: Write the failing tests**

`backend/tests/unit/test_session.py`:

```python
import pytest
from sqlalchemy import select

from app.db.models import Finding, Scan, ScanEvent, Upload
from app.db.session import (
    SCHEMA_HINT,
    SCHEMA_VERSION,
    SchemaMismatch,
    SessionFactory,
    init_db,
    make_engine,
)


def pragma(engine, name: str):
    with engine.connect() as conn:
        return conn.exec_driver_sql(f"PRAGMA {name}").scalar_one()


def test_make_engine_sets_pragmas(tmp_path):
    engine = make_engine(tmp_path / "t.db")
    try:
        assert pragma(engine, "journal_mode") == "wal"
        assert pragma(engine, "foreign_keys") == 1
        assert pragma(engine, "synchronous") == 1  # NORMAL
    finally:
        engine.dispose()


def test_init_db_stamps_user_version_and_is_idempotent(tmp_path):
    engine = make_engine(tmp_path / "t.db")
    try:
        assert SCHEMA_VERSION == 1
        init_db(engine)
        assert pragma(engine, "user_version") == SCHEMA_VERSION
        init_db(engine)  # second start-up on the same file: same version, no error
        assert pragma(engine, "user_version") == SCHEMA_VERSION
        factory = SessionFactory(engine)
        assert factory.kw["expire_on_commit"] is False
    finally:
        engine.dispose()


def test_init_db_raises_schema_mismatch_for_other_versions(tmp_path):
    engine = make_engine(tmp_path / "t.db")
    try:
        init_db(engine)
        with engine.begin() as conn:
            conn.exec_driver_sql("PRAGMA user_version = 99")
        with pytest.raises(SchemaMismatch) as excinfo:
            init_db(engine)
        assert excinfo.value.found == 99 and excinfo.value.expected == SCHEMA_VERSION
        assert "99" in str(excinfo.value)
        assert SCHEMA_HINT == "Delete data/vibescan.db (it is a cache) and rescan"
    finally:
        engine.dispose()


def test_db_path_with_spaces_and_unicode(tmp_path):
    db_dir = tmp_path / "Ümer Waheed#1" / "data"
    db_dir.mkdir(parents=True)
    engine = make_engine(db_dir / "vibescan.db")
    try:
        init_db(engine)
        with SessionFactory(engine)() as s:
            s.add(Scan(id="a" * 26, mode="full"))
            s.commit()
        assert (db_dir / "vibescan.db").is_file()
        with SessionFactory(engine)() as s:
            assert s.get(Scan, "a" * 26) is not None
    finally:
        engine.dispose()


def test_foreign_keys_cascade_and_set_null(tmp_path):
    engine = make_engine(tmp_path / "t.db")
    factory = SessionFactory(engine)
    try:
        init_db(engine)
        with factory() as s:
            s.add(
                Upload(
                    id="u" * 26, display_name="x.zip", size_bytes=1, sha256="0" * 64,
                    kind="zip", status="accepted",
                )
            )
            s.add(Scan(id="s" * 26, upload_id="u" * 26, mode="full"))
            s.add(
                Finding(
                    scan_id="s" * 26, fingerprint="f", category="dos", title="t",
                    severity="low", confidence="low", source_tool="bandit", rule_id="B113",
                )
            )
            s.add(ScanEvent(scan_id="s" * 26, phase="queued", message="queued"))
            s.commit()
        with factory() as s:
            s.delete(s.get(Upload, "u" * 26))
            s.commit()
            assert s.get(Scan, "s" * 26).upload_id is None
            s.delete(s.get(Scan, "s" * 26))
            s.commit()
            assert s.scalars(select(Finding)).all() == []
            assert s.scalars(select(ScanEvent)).all() == []
    finally:
        engine.dispose()
```

- [ ] **Step 2: Run them to verify they fail**

Run: `uv run pytest tests/unit/test_session.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'app.db.session'`

- [ ] **Step 3: Write session.py**

`backend/app/db/session.py`:

```python
"""SQLite engine + schema bootstrap: one file, WAL, foreign keys on, PRAGMA user_version guard."""

from pathlib import Path

from sqlalchemy import URL, Engine, create_engine, event
from sqlalchemy.orm import Session, sessionmaker

from app.db.models import Base

SCHEMA_VERSION = 1
SCHEMA_HINT = "Delete data/vibescan.db (it is a cache) and rescan"


class SchemaMismatch(Exception):
    def __init__(self, found: int, expected: int = SCHEMA_VERSION) -> None:
        super().__init__(
            f"Database schema version {found} does not match this VibeScan build ({expected})"
        )
        self.found = found
        self.expected = expected


def make_engine(db_path: Path) -> Engine:
    # URL.create escapes spaces, '#', '?' and non-ASCII in the path; an f-string would not.
    url = URL.create(drivername="sqlite", database=str(db_path))
    engine = create_engine(url, connect_args={"timeout": 30, "check_same_thread": False})

    @event.listens_for(engine, "connect")
    def _set_pragmas(dbapi_connection, _connection_record) -> None:
        cursor = dbapi_connection.cursor()
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA synchronous=NORMAL")
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    return engine


def init_db(engine: Engine) -> None:
    with engine.begin() as conn:
        found = int(conn.exec_driver_sql("PRAGMA user_version").scalar_one())
    if found not in (0, SCHEMA_VERSION):
        raise SchemaMismatch(found)
    Base.metadata.create_all(engine)
    if found == 0:
        with engine.begin() as conn:
            conn.exec_driver_sql(f"PRAGMA user_version = {SCHEMA_VERSION}")


def SessionFactory(engine: Engine) -> sessionmaker[Session]:  # name fixed by the contract
    return sessionmaker(bind=engine, expire_on_commit=False)
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `uv run pytest tests/unit/test_session.py -v`
Expected: `5 passed`

Run: `uv run ruff check .`
Expected: `All checks passed!`

- [ ] **Step 5: Commit**

```bash
git add backend/app/db/session.py backend/tests/unit/test_session.py
git commit -m "feat: SQLite engine with WAL/foreign-key pragmas and PRAGMA user_version schema guard

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---

### Task B-07: Loopback-only guards and security headers (`app/security.py`)

**Files:**
- Create: `backend/app/security.py`
- Test: `backend/tests/unit/test_security.py`

**Interfaces:**
- Consumes: `error_response` from `app.errors` (B-04).
- Produces: constants `ALLOWED_HOSTS = {"127.0.0.1", "localhost", "[::1]"}`, `CLIENT_HEADER = "x-vibescan"`, `MUTATING = {"POST", "PUT", "PATCH", "DELETE"}`, `CSP` (exact contract string), `NO_CACHE_PATHS = {"/", "/index.html", "/flutter_bootstrap.js", "/version.json"}`; `host_without_port(host_header: str) -> str`; `class LocalOnlyMiddleware` and `class SecurityHeadersMiddleware` — both **pure ASGI** classes (`__init__(self, app)`, `async __call__(scope, receive, send)`) with the contract's behaviour; `LocalOnlyMiddleware.check(method: str, headers: Headers) -> JSONResponse | None` (static, unit-testable). Rejections reuse the error envelope: 400 `bad_host`, 403 `missing_client_header`, 403 `cross_site_blocked`, 415 `unsupported_media_type`.

- [ ] **Step 1: Write the failing tests**

`backend/tests/unit/test_security.py`:

```python
import pytest
from fastapi import FastAPI
from fastapi.responses import PlainTextResponse
from fastapi.testclient import TestClient

from app.security import CSP, LocalOnlyMiddleware, SecurityHeadersMiddleware, host_without_port


def build_app() -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(LocalOnlyMiddleware)

    @app.get("/")
    async def index() -> PlainTextResponse:
        return PlainTextResponse("<html>")

    @app.get("/flutter_bootstrap.js")
    async def bootstrap() -> PlainTextResponse:
        return PlainTextResponse("//js")

    @app.get("/api/ping")
    async def ping() -> dict:
        return {"ok": True}

    @app.post("/api/echo")
    async def echo() -> dict:
        return {"ok": True}

    @app.delete("/api/echo")
    async def delete_echo() -> dict:
        return {"ok": True}

    return app


@pytest.fixture
def plain() -> TestClient:
    return TestClient(build_app(), base_url="http://127.0.0.1")


@pytest.fixture
def ui() -> TestClient:
    return TestClient(build_app(), base_url="http://127.0.0.1", headers={"X-VibeScan": "1"})


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("127.0.0.1", "127.0.0.1"),
        ("127.0.0.1:8000", "127.0.0.1"),
        ("LocalHost:8003", "localhost"),
        ("[::1]:8000", "[::1]"),
        ("[::1]", "[::1]"),
        ("", ""),
    ],
)
def test_host_without_port(raw, expected):
    assert host_without_port(raw) == expected


@pytest.mark.parametrize("host", ["127.0.0.1", "127.0.0.1:8000", "localhost:8000", "[::1]:8000"])
def test_allowed_hosts_pass(plain, host):
    assert plain.get("/api/ping", headers={"Host": host}).status_code == 200


@pytest.mark.parametrize("host", ["evil.example", "127.0.0.1.evil.example", "192.168.1.5:8000"])
def test_other_hosts_get_400_bad_host(plain, host):
    r = plain.get("/api/ping", headers={"Host": host})
    assert r.status_code == 400
    assert r.json()["error"]["code"] == "bad_host"
    assert r.json()["error"]["hint"]


def test_mutating_without_client_header_is_403(plain):
    r = plain.post("/api/echo", json={"a": 1})
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "missing_client_header"
    assert plain.post("/api/echo", json={"a": 1}, headers={"X-VibeScan": "0"}).status_code == 403
    assert plain.delete("/api/echo").status_code == 403


def test_get_does_not_need_client_header(plain):
    assert plain.get("/api/ping").status_code == 200


@pytest.mark.parametrize("site", ["cross-site", "same-site", "CROSS-SITE"])
def test_cross_site_fetch_is_403(ui, site):
    r = ui.get("/api/ping", headers={"Sec-Fetch-Site": site})
    assert r.status_code == 403
    assert r.json()["error"]["code"] == "cross_site_blocked"


@pytest.mark.parametrize("site", ["same-origin", "none"])
def test_same_origin_and_typed_url_pass(ui, site):
    assert ui.post("/api/echo", json={}, headers={"Sec-Fetch-Site": site}).status_code == 200
    assert ui.get("/api/ping", headers={"Sec-Fetch-Site": site}).status_code == 200


def test_text_plain_body_is_415(ui):
    r = ui.post("/api/echo", content=b"hello", headers={"Content-Type": "text/plain"})
    assert r.status_code == 415
    assert r.json()["error"]["code"] == "unsupported_media_type"
    form = {"Content-Type": "application/x-www-form-urlencoded"}
    assert ui.post("/api/echo", content=b"a=1", headers=form).status_code == 415


def test_json_with_charset_multipart_and_empty_body_pass(ui):
    r = ui.post(
        "/api/echo", content=b"{}", headers={"Content-Type": "application/json; charset=utf-8"}
    )
    assert r.status_code == 200
    r = ui.post("/api/echo", files={"file": ("a.zip", b"PK\x03\x04", "application/zip")})
    assert r.status_code == 200
    assert ui.post("/api/echo").status_code == 200  # cancel-style POST without a body
    assert ui.delete("/api/echo").status_code == 200


def test_security_headers_on_every_response(ui):
    r = ui.get("/api/ping")
    assert r.headers["content-security-policy"] == CSP
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["referrer-policy"] == "no-referrer"
    assert r.headers["x-frame-options"] == "DENY"
    assert "cache-control" not in r.headers
    assert CSP.startswith("default-src 'self'; script-src 'self' 'wasm-unsafe-eval';")
    assert "connect-src 'self'" in CSP and "worker-src 'self' blob:" in CSP


def test_no_cache_on_shell_paths(ui):
    assert ui.get("/").headers["cache-control"] == "max-age=0, must-revalidate"
    assert ui.get("/flutter_bootstrap.js").headers["cache-control"] == "max-age=0, must-revalidate"
```

- [ ] **Step 2: Run them to verify they fail**

Run: `uv run pytest tests/unit/test_security.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'app.security'`

- [ ] **Step 3: Write security.py**

`backend/app/security.py`:

```python
"""Loopback-only API guards (host, custom header, Sec-Fetch-Site, content type) and headers.

Both middlewares are pure ASGI so they never interfere with streaming uploads or contextvars.
"""

from fastapi.responses import JSONResponse
from starlette.datastructures import Headers, MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from app.errors import error_response

ALLOWED_HOSTS = {"127.0.0.1", "localhost", "[::1]"}
CLIENT_HEADER = "x-vibescan"  # value must be "1"
MUTATING = {"POST", "PUT", "PATCH", "DELETE"}
ALLOWED_FETCH_SITES = {"same-origin", "none"}
ALLOWED_BODY_TYPES = ("application/json", "multipart/form-data")

CSP = (
    "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; "
    "worker-src 'self' blob:"
)
NO_CACHE_PATHS = {"/", "/index.html", "/flutter_bootstrap.js", "/version.json"}


def host_without_port(host_header: str) -> str:
    host = host_header.strip().lower()
    if host.startswith("["):  # IPv6 literal, e.g. [::1]:8000
        end = host.find("]")
        return host[: end + 1] if end != -1 else host
    return host.rsplit(":", 1)[0] if ":" in host else host


def _has_body(headers: Headers) -> bool:
    if "transfer-encoding" in headers:
        return True
    return headers.get("content-length", "0").strip() != "0"


class LocalOnlyMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        rejection = self.check(scope.get("method", "GET").upper(), Headers(scope=scope))
        if rejection is not None:
            await rejection(scope, receive, send)
            return
        await self.app(scope, receive, send)

    @staticmethod
    def check(method: str, headers: Headers) -> JSONResponse | None:
        if host_without_port(headers.get("host", "")) not in ALLOWED_HOSTS:
            return error_response(
                400,
                "bad_host",
                "Unexpected Host header",
                "Open VibeScan at http://127.0.0.1:<port> only",
            )
        if method in MUTATING and headers.get(CLIENT_HEADER) != "1":
            return error_response(
                403,
                "missing_client_header",
                "Missing X-VibeScan header",
                "Only the VibeScan web app may change data",
            )
        fetch_site = headers.get("sec-fetch-site")
        if fetch_site is not None and fetch_site.strip().lower() not in ALLOWED_FETCH_SITES:
            return error_response(
                403,
                "cross_site_blocked",
                "Cross-site request blocked",
                "Requests must come from the VibeScan page itself",
            )
        if method in MUTATING and _has_body(headers):
            content_type = headers.get("content-type", "").strip().lower()
            if not content_type.startswith(ALLOWED_BODY_TYPES):
                return error_response(
                    415,
                    "unsupported_media_type",
                    "Unsupported Content-Type",
                    "Send application/json or multipart/form-data",
                )
        return None


class SecurityHeadersMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                raw = list(message.get("headers", []))
                headers = MutableHeaders(raw=raw)
                headers["Content-Security-Policy"] = CSP
                headers["X-Content-Type-Options"] = "nosniff"
                headers["Referrer-Policy"] = "no-referrer"
                headers["X-Frame-Options"] = "DENY"
                if path in NO_CACHE_PATHS:
                    headers["Cache-Control"] = "max-age=0, must-revalidate"
                message["headers"] = raw
            await send(message)

        await self.app(scope, receive, send_with_headers)
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `uv run pytest tests/unit/test_security.py -v`
Expected: `24 passed` (parametrised cases expand)

Run: `uv run ruff check .`
Expected: `All checks passed!`

- [ ] **Step 5: Commit**

```bash
git add backend/app/security.py backend/tests/unit/test_security.py
git commit -m "feat: loopback-only request guards and security headers middleware

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---

### Task B-08: Capabilities and probes (`app/capabilities.py`)

**Files:**
- Create: `backend/app/capabilities.py`
- Test: `backend/tests/unit/test_capabilities.py`

**Interfaces:**
- Consumes: nothing from earlier tasks.
- Produces: `ALLOWED_MODELS = ("qwen2.5-coder:7b", "qwen2.5-coder:1.5b")`; `MISSING_REASON` (string used when `capabilities.json` is absent/corrupt); `@dataclass Capabilities(semgrep_available=False, semgrep_version=None, semgrep_reason=None, bandit_available=False, bandit_version=None, written_at=None)` with `to_dict() -> dict`; `load_capabilities(path: Path) -> Capabilities` (reads setup's JSON; missing or corrupt file → `probe_bandit()` only, Semgrep unavailable with `MISSING_REASON`); `probe_bandit() -> tuple[bool, str | None]`; `probe_semgrep() -> tuple[bool, str | None, str | None]`; `async probe_ollama(url: str) -> dict` returning `{"reachable", "version", "models", "model"}` where `models` excludes cloud tags (`-cloud`/`:cloud` suffix or `remote_model` set) and `model` is the first `ALLOWED_MODELS` entry installed, else `None`.

- [ ] **Step 1: Write the failing tests**

`backend/tests/unit/test_capabilities.py`:

```python
import importlib.util
import json
import subprocess
import sys

import httpx
import pytest
import respx

from app import capabilities
from app.capabilities import (
    ALLOWED_MODELS,
    MISSING_REASON,
    Capabilities,
    load_capabilities,
    probe_bandit,
    probe_ollama,
    probe_semgrep,
)

OLLAMA = "http://127.0.0.1:11434"


def test_allow_list_is_the_two_qwen_tags():
    assert ALLOWED_MODELS == ("qwen2.5-coder:7b", "qwen2.5-coder:1.5b")


def test_load_from_setup_json(tmp_path):
    path = tmp_path / "capabilities.json"
    path.write_text(
        json.dumps(
            {
                "semgrep": {"available": True, "version": "1.181.0", "reason": None},
                "bandit": {"available": True, "version": "1.9.4"},
                "written_at": "2026-10-16T12:00:00Z",
            }
        ),
        encoding="utf-8",
    )
    caps = load_capabilities(path)
    assert caps == Capabilities(True, "1.181.0", None, True, "1.9.4", "2026-10-16T12:00:00Z")
    assert caps.to_dict()["bandit_version"] == "1.9.4"


def test_missing_json_falls_back_to_bandit_probe(tmp_path, monkeypatch):
    monkeypatch.setattr(capabilities, "probe_bandit", lambda: (True, "1.9.4"))
    caps = load_capabilities(tmp_path / "capabilities.json")
    assert caps.bandit_available is True and caps.bandit_version == "1.9.4"
    assert caps.semgrep_available is False and caps.semgrep_version is None
    assert caps.semgrep_reason == MISSING_REASON


@pytest.mark.parametrize("payload", [b"{truncated", b"[]", b"\xff\xfe", b"", b"null"])
def test_corrupt_json_falls_back_to_probe_instead_of_crashing(tmp_path, monkeypatch, payload):
    path = tmp_path / "capabilities.json"
    path.write_bytes(payload)
    monkeypatch.setattr(capabilities, "probe_bandit", lambda: (False, None))
    caps = load_capabilities(path)
    assert caps == Capabilities(semgrep_reason=MISSING_REASON)


def test_partial_json_tolerates_missing_sections(tmp_path):
    path = tmp_path / "capabilities.json"
    path.write_text(json.dumps({"bandit": {"available": True}, "semgrep": "weird"}), encoding="utf-8")
    caps = load_capabilities(path)
    assert caps.bandit_available is True and caps.bandit_version is None
    assert caps.semgrep_available is False and caps.written_at is None


def test_probe_bandit_parses_first_line(monkeypatch):
    def fake_run(argv, **kwargs):
        assert argv == [sys.executable, "-I", "-m", "bandit", "--version"]
        assert kwargs["timeout"] == 30 and "shell" not in kwargs
        output = "bandit 1.9.4\n  python version = 3.13.2 (main, Feb  4 2026)\n"
        return subprocess.CompletedProcess(argv, 0, stdout=output, stderr="")

    monkeypatch.setattr(capabilities.subprocess, "run", fake_run)
    assert probe_bandit() == (True, "1.9.4")


def test_probe_semgrep_parses_bare_version(monkeypatch):
    def fake_run(argv, **kwargs):
        assert argv == [sys.executable, "-I", "-m", "semgrep", "--version"]
        return subprocess.CompletedProcess(argv, 0, stdout="1.181.0\n", stderr="")

    monkeypatch.setattr(capabilities.subprocess, "run", fake_run)
    assert probe_semgrep() == (True, "1.181.0", None)


def test_probe_failures_report_unavailable(monkeypatch):
    def failing_run(argv, **kwargs):
        return subprocess.CompletedProcess(argv, 1, stdout="", stderr="No module named semgrep")

    monkeypatch.setattr(capabilities.subprocess, "run", failing_run)
    assert probe_bandit() == (False, None)
    assert probe_semgrep() == (False, None, "No module named semgrep")

    def timing_out(argv, **kwargs):
        raise subprocess.TimeoutExpired(argv, 30)

    monkeypatch.setattr(capabilities.subprocess, "run", timing_out)
    available, version, reason = probe_semgrep()
    assert (available, version) == (False, None) and "TimeoutExpired" in reason

    def missing_interpreter(argv, **kwargs):
        raise FileNotFoundError(argv[0])

    monkeypatch.setattr(capabilities.subprocess, "run", missing_interpreter)
    assert probe_bandit() == (False, None)


def test_probe_bandit_for_real():
    available, version = probe_bandit()
    assert available is True
    assert version and version[0].isdigit()


@pytest.mark.skipif(importlib.util.find_spec("semgrep") is None, reason="semgrep extra absent")
def test_probe_semgrep_for_real():
    available, version, reason = probe_semgrep()
    assert available is True and reason is None
    assert version and version[0].isdigit()


async def test_probe_ollama_reachable_picks_allowlisted_model():
    tags = {
        "models": [
            {"name": "llama3.2:3b", "model": "llama3.2:3b"},
            {"name": "qwen2.5-coder:1.5b", "model": "qwen2.5-coder:1.5b"},
            {"name": "qwen2.5-coder:7b", "model": "qwen2.5-coder:7b"},
        ]
    }
    with respx.mock(base_url=OLLAMA) as mock:
        mock.get("/api/version").mock(return_value=httpx.Response(200, json={"version": "0.40.5"}))
        mock.get("/api/tags").mock(return_value=httpx.Response(200, json=tags))
        result = await probe_ollama(OLLAMA)
    assert result == {
        "reachable": True,
        "version": "0.40.5",
        "models": ["llama3.2:3b", "qwen2.5-coder:1.5b", "qwen2.5-coder:7b"],
        "model": "qwen2.5-coder:7b",
    }


async def test_probe_ollama_unreachable():
    with respx.mock(base_url=OLLAMA) as mock:
        mock.get("/api/version").mock(side_effect=httpx.ConnectError("connection refused"))
        result = await probe_ollama(OLLAMA + "/")  # trailing slash tolerated
    assert result == {"reachable": False, "version": None, "models": [], "model": None}


async def test_probe_ollama_filters_cloud_and_remote_models():
    tags = {
        "models": [
            {"name": "qwen3-coder:480b-cloud", "model": "qwen3-coder:480b-cloud"},
            {"name": "qwen2.5-coder:7b", "model": "qwen2.5-coder:7b", "remote_model": "x"},
            {"name": "gpt-oss:120b:cloud"},
            {"model": "qwen2.5-coder:1.5b"},
        ]
    }
    with respx.mock(base_url=OLLAMA) as mock:
        mock.get("/api/version").mock(return_value=httpx.Response(200, json={"version": "0.40.5"}))
        mock.get("/api/tags").mock(return_value=httpx.Response(200, json=tags))
        result = await probe_ollama(OLLAMA)
    assert result["reachable"] is True
    assert result["models"] == ["qwen2.5-coder:1.5b"]
    assert result["model"] == "qwen2.5-coder:1.5b"


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(200, text="<html>not ollama</html>"),
        httpx.Response(200, json=[1, 2, 3]),
        httpx.Response(502, text="bad gateway"),
    ],
)
async def test_probe_ollama_non_ollama_service_is_unreachable(response):
    with respx.mock(base_url=OLLAMA) as mock:
        mock.get("/api/version").mock(return_value=response)
        result = await probe_ollama(OLLAMA)
    assert result["reachable"] is False and result["version"] is None


async def test_probe_ollama_timeout_is_unreachable():
    with respx.mock(base_url=OLLAMA) as mock:
        mock.get("/api/version").mock(side_effect=httpx.ReadTimeout("slow"))
        result = await probe_ollama(OLLAMA)
    assert result["reachable"] is False


async def test_probe_ollama_tags_failure_keeps_reachable_without_models():
    with respx.mock(base_url=OLLAMA) as mock:
        mock.get("/api/version").mock(return_value=httpx.Response(200, json={"version": "0.40.5"}))
        mock.get("/api/tags").mock(return_value=httpx.Response(500, text="boom"))
        result = await probe_ollama(OLLAMA)
    assert result == {"reachable": True, "version": "0.40.5", "models": [], "model": None}
```

- [ ] **Step 2: Run them to verify they fail**

Run: `uv run pytest tests/unit/test_capabilities.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'app.capabilities'`

- [ ] **Step 3: Write capabilities.py**

`backend/app/capabilities.py`:

```python
"""What this machine can run: Semgrep/Bandit (from setup's capabilities.json) and Ollama probes."""

import json
import logging
import subprocess
import sys
from dataclasses import asdict, dataclass
from pathlib import Path

import httpx

logger = logging.getLogger("vibescan.capabilities")

ALLOWED_MODELS = ("qwen2.5-coder:7b", "qwen2.5-coder:1.5b")
PROBE_TIMEOUT_S = 30
OLLAMA_TIMEOUT_S = 3.0
MISSING_REASON = "capabilities.json not found or unreadable; run setup to probe Semgrep"


@dataclass
class Capabilities:
    semgrep_available: bool = False
    semgrep_version: str | None = None
    semgrep_reason: str | None = None
    bandit_available: bool = False
    bandit_version: str | None = None
    written_at: str | None = None

    def to_dict(self) -> dict:
        return asdict(self)


def _opt_str(value: object) -> str | None:
    return None if value is None else str(value)


def _run_version(module: str) -> tuple[bool, str | None, str | None]:
    """Run `<venv python> -I -m <module> --version`; returns (available, version, reason)."""
    argv = [sys.executable, "-I", "-m", module, "--version"]
    try:
        proc = subprocess.run(
            argv, capture_output=True, text=True, timeout=PROBE_TIMEOUT_S, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, None, f"{module} probe failed: {type(exc).__name__}"
    if proc.returncode != 0:
        lines = (proc.stderr or proc.stdout).strip().splitlines()
        reason = lines[-1][:200] if lines else f"{module} exited with code {proc.returncode}"
        return False, None, reason
    lines = (proc.stdout or proc.stderr).strip().splitlines()
    if not lines:
        return False, None, f"{module} printed no version"
    return True, lines[0].strip().split()[-1], None


def probe_bandit() -> tuple[bool, str | None]:
    available, version, _reason = _run_version("bandit")
    return available, version


def probe_semgrep() -> tuple[bool, str | None, str | None]:
    return _run_version("semgrep")


def _read_json_object(path: Path) -> dict | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:
        logger.warning("Ignoring unreadable %s (%s)", path, exc)
        return None
    if not isinstance(data, dict):
        logger.warning("Ignoring %s: expected a JSON object", path)
        return None
    return data


def load_capabilities(path: Path) -> Capabilities:
    data = _read_json_object(path)
    if data is None:
        available, version = probe_bandit()
        return Capabilities(
            semgrep_available=False,
            semgrep_reason=MISSING_REASON,
            bandit_available=available,
            bandit_version=version,
        )
    semgrep = data.get("semgrep")
    bandit = data.get("bandit")
    semgrep = semgrep if isinstance(semgrep, dict) else {}
    bandit = bandit if isinstance(bandit, dict) else {}
    return Capabilities(
        semgrep_available=bool(semgrep.get("available", False)),
        semgrep_version=_opt_str(semgrep.get("version")),
        semgrep_reason=_opt_str(semgrep.get("reason")),
        bandit_available=bool(bandit.get("available", False)),
        bandit_version=_opt_str(bandit.get("version")),
        written_at=_opt_str(data.get("written_at")),
    )


def _local_model_name(entry: object) -> str | None:
    """Tag of an installed local model, or None for cloud/remote entries and junk."""
    if not isinstance(entry, dict):
        return None
    name = str(entry.get("name") or entry.get("model") or "")
    if not name or entry.get("remote_model"):
        return None
    if name.endswith("-cloud") or name.endswith(":cloud"):
        return None
    return name


async def probe_ollama(url: str) -> dict:
    base = url.rstrip("/")
    result: dict = {"reachable": False, "version": None, "models": [], "model": None}
    try:
        async with httpx.AsyncClient(trust_env=False, timeout=OLLAMA_TIMEOUT_S) as client:
            version = await client.get(f"{base}/api/version")
            version.raise_for_status()
            result["version"] = _opt_str(version.json().get("version"))
            result["reachable"] = True
            tags = await client.get(f"{base}/api/tags")
            tags.raise_for_status()
            entries = tags.json().get("models") or []
    except (httpx.HTTPError, httpx.InvalidURL, ValueError, AttributeError):
        return result
    names = [name for name in (_local_model_name(e) for e in entries) if name]
    result["models"] = names
    result["model"] = next((tag for tag in ALLOWED_MODELS if tag in names), None)
    return result
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `uv run pytest tests/unit/test_capabilities.py -v`
Expected: `21 passed` (or `20 passed, 1 skipped` when the semgrep extra is not installed)

Run: `uv run ruff check .`
Expected: `All checks passed!`

- [ ] **Step 5: Commit**

```bash
git add backend/app/capabilities.py backend/tests/unit/test_capabilities.py
git commit -m "feat: capabilities loader with Bandit/Semgrep probes and allow-listed Ollama probe

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---

### Task B-09: Category enum and metadata (`app/findings/categories.py`, minimal)

**Files:**
- Create: `backend/app/findings/categories.py`
- Test: `backend/tests/unit/test_categories.py`

**Interfaces:**
- Consumes: nothing from earlier tasks.
- Produces: `class Category(StrEnum)` with the 14 contract members; `CATEGORY_META: dict[Category, dict]` (`label`, `owasp`, `description`, `order`) for all 14; `REAL_CATEGORIES: tuple[Category, ...]` (the 12 scannable categories sorted by `order`, i.e. everything except `meta` and `uncategorised`); `BANDIT_CATEGORIES: frozenset[Category]` (`injection, payload_svg, jwt, session, dos, exposure, protocols` — the categories Bandit covers, same set as the contract's coverage dict); `NO_SEMGREP_RULES: frozenset[Category]` (`rate_limit, mfa` — spec §9 "No upstream rules"); `detectors_for(category: Category, *, bandit: bool, semgrep: bool) -> list[str]` (`["semgrep"]` when semgrep is available and the category is not in `NO_SEMGREP_RULES`, plus `["bandit"]` when bandit is available and the category is in `BANDIT_CATEGORIES`; order `semgrep, bandit`). The findings part appends `CWE_TO_CATEGORY`, `BANDIT_TEST_TO_CATEGORY` and `category_for_bandit()` to this same file; nothing here is renamed by it.

- [ ] **Step 1: Write the failing tests**

`backend/tests/unit/test_categories.py`:

```python
from enum import StrEnum

from app.findings.categories import (
    BANDIT_CATEGORIES,
    CATEGORY_META,
    NO_SEMGREP_RULES,
    REAL_CATEGORIES,
    Category,
    detectors_for,
)

EXPECTED_ORDER = [
    "injection", "xss_csrf_ssrf", "payload_svg", "jwt", "session", "rate_limit",
    "dos", "exposure", "protocols", "mfa", "api_auth", "email_auth",
]


def test_category_is_a_str_enum_with_contract_members():
    assert issubclass(Category, StrEnum)
    assert {c.value for c in Category} == set(EXPECTED_ORDER) | {"meta", "uncategorised"}
    assert Category.injection == "injection" and Category("jwt") is Category.jwt


def test_real_categories_are_the_twelve_in_spec_order():
    assert [c.value for c in REAL_CATEGORIES] == EXPECTED_ORDER
    assert Category.meta not in REAL_CATEGORIES and Category.uncategorised not in REAL_CATEGORIES
    orders = [CATEGORY_META[c]["order"] for c in REAL_CATEGORIES]
    assert orders == sorted(orders) == list(range(1, 13))


def test_meta_has_label_owasp_description_order_for_every_member():
    assert set(CATEGORY_META) == set(Category)
    for category, meta in CATEGORY_META.items():
        assert set(meta) == {"label", "owasp", "description", "order"}, category
        assert meta["label"] and meta["description"], category
        assert isinstance(meta["order"], int)
    assert CATEGORY_META[Category.injection]["label"] == "Injection / SQL injection"
    assert CATEGORY_META[Category.injection]["owasp"] == "A03:2021"
    assert CATEGORY_META[Category.meta]["order"] > 12
    assert CATEGORY_META[Category.uncategorised]["order"] > 12


def test_bandit_and_no_semgrep_sets_match_contract():
    assert BANDIT_CATEGORIES == frozenset(
        {
            Category.injection, Category.payload_svg, Category.jwt, Category.session,
            Category.dos, Category.exposure, Category.protocols,
        }
    )
    assert NO_SEMGREP_RULES == frozenset({Category.rate_limit, Category.mfa})


def test_detectors_for_reflects_capabilities():
    assert detectors_for(Category.injection, bandit=True, semgrep=False) == ["bandit"]
    assert detectors_for(Category.injection, bandit=True, semgrep=True) == ["semgrep", "bandit"]
    assert detectors_for(Category.rate_limit, bandit=True, semgrep=True) == []
    assert detectors_for(Category.api_auth, bandit=True, semgrep=False) == []
    assert detectors_for(Category.api_auth, bandit=False, semgrep=True) == ["semgrep"]
    assert detectors_for(Category.email_auth, bandit=True, semgrep=True) == ["semgrep"]
```

- [ ] **Step 2: Run them to verify they fail**

Run: `uv run pytest tests/unit/test_categories.py -v`
Expected: FAIL with `ModuleNotFoundError: No module named 'app.findings.categories'`

- [ ] **Step 3: Write categories.py**

`backend/app/findings/categories.py`:

```python
"""The 12 vulnerability categories (spec §9) plus two internal buckets, with display metadata.

The findings part appends CWE_TO_CATEGORY, BANDIT_TEST_TO_CATEGORY and category_for_bandit() here.
"""

from enum import StrEnum


class Category(StrEnum):
    injection = "injection"
    xss_csrf_ssrf = "xss_csrf_ssrf"
    payload_svg = "payload_svg"
    jwt = "jwt"
    session = "session"
    rate_limit = "rate_limit"
    dos = "dos"
    exposure = "exposure"
    protocols = "protocols"
    mfa = "mfa"
    api_auth = "api_auth"
    email_auth = "email_auth"
    meta = "meta"
    uncategorised = "uncategorised"


def _meta(label: str, owasp: str, description: str, order: int) -> dict:
    return {"label": label, "owasp": owasp, "description": description, "order": order}


CATEGORY_META: dict[Category, dict] = {
    Category.injection: _meta(
        "Injection / SQL injection",
        "A03:2021",
        "SQL, NoSQL, command and template injection from request data reaching a query or shell.",
        1,
    ),
    Category.xss_csrf_ssrf: _meta(
        "XSS / CSRF / SSRF",
        "A03:2021",
        "Unescaped HTML output, state-changing routes without CSRF protection, and server-side "
        "requests to user-controlled URLs.",
        2,
    ),
    Category.payload_svg: _meta(
        "Payload handling / SVG",
        "A08:2021",
        "Unsafe deserialisation, XML external entities, archive extraction, path traversal, mass "
        "assignment and unsanitised SVG uploads.",
        3,
    ),
    Category.jwt: _meta(
        "JWT secrets & verification",
        "A02:2021",
        "Hard-coded or weak JWT secrets, disabled signature verification, 'none' algorithm and "
        "tokens that never expire.",
        4,
    ),
    Category.session: _meta(
        "Session management",
        "A07:2021",
        "Cookies without Secure/HttpOnly/SameSite, predictable session ids, long lifetimes and "
        "missing session regeneration at login.",
        5,
    ),
    Category.rate_limit: _meta(
        "Rate limiting",
        "A07:2021",
        "Login, OTP, password-reset and token routes that accept unlimited attempts.",
        6,
    ),
    Category.dos: _meta(
        "DoS exposure",
        "A04:2021",
        "Requests without timeouts, unbounded uploads and queries, catastrophic regexes and "
        "missing body-size limits.",
        7,
    ),
    Category.exposure: _meta(
        "Exposure: ports, services, consoles",
        "A05:2021",
        "Debug mode, binding to all interfaces, published database ports, default credentials and "
        "secrets shipped to the browser.",
        8,
    ),
    Category.protocols: _meta(
        "Insecure protocols",
        "A02:2021",
        "Plain HTTP/FTP/Telnet, disabled certificate validation, weak TLS versions and weak or "
        "unsalted hashing.",
        9,
    ),
    Category.mfa: _meta(
        "MFA",
        "A07:2021",
        "Password logins without a second factor, weak OTP generation or comparison, and MFA "
        "bypass flags.",
        10,
    ),
    Category.api_auth: _meta(
        "API misplacement / missing auth",
        "A01:2021",
        "Mutating or sensitive routes without authentication, insecure direct object references "
        "and leftover debug or seed endpoints.",
        11,
    ),
    Category.email_auth: _meta(
        "Spear-phishing exposure (SPF/DKIM/DMARC)",
        "A05:2021",
        "Sending domains whose SPF, DKIM or DMARC records let anyone forge mail from them.",
        12,
    ),
    Category.meta: _meta(
        "Scan notes",
        "",
        "Informational notes about the scan itself (coverage gaps, scanner errors).",
        98,
    ),
    Category.uncategorised: _meta(
        "Uncategorised",
        "",
        "Findings whose rule or CWE did not map to one of the twelve categories.",
        99,
    ),
}

REAL_CATEGORIES: tuple[Category, ...] = tuple(
    sorted(
        (c for c in Category if c not in (Category.meta, Category.uncategorised)),
        key=lambda c: CATEGORY_META[c]["order"],
    )
)

# Categories that Bandit tests cover (the contract's coverage dict marks exactly these "ran").
BANDIT_CATEGORIES: frozenset[Category] = frozenset(
    {
        Category.injection, Category.payload_svg, Category.jwt, Category.session,
        Category.dos, Category.exposure, Category.protocols,
    }
)

# Spec §9: "No upstream rules" — no vendored Semgrep pack covers these two.
NO_SEMGREP_RULES: frozenset[Category] = frozenset({Category.rate_limit, Category.mfa})


def detectors_for(category: Category, *, bandit: bool, semgrep: bool) -> list[str]:
    """Static detectors that can run for `category` on this machine, given tool availability."""
    detectors: list[str] = []
    if semgrep and category not in NO_SEMGREP_RULES:
        detectors.append("semgrep")
    if bandit and category in BANDIT_CATEGORIES:
        detectors.append("bandit")
    return detectors
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `uv run pytest tests/unit/test_categories.py -v`
Expected: `5 passed`

Run: `uv run ruff check .`
Expected: `All checks passed!`

- [ ] **Step 5: Commit**

```bash
git add backend/app/findings/categories.py backend/tests/unit/test_categories.py
git commit -m "feat: Category enum, CATEGORY_META and detector availability helpers

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---

### Task B-10: API request/response models (`app/api/schemas.py`)

**Files:**
- Create: `backend/app/api/schemas.py`
- Test: `backend/tests/unit/test_schemas.py`

**Interfaces:**
- Consumes: `ALLOWED_MODELS` from `app.capabilities` (B-08); `REAL_CATEGORIES` from `app.findings.categories` (B-09).
- Produces (all Pydantic v2 `BaseModel`s, field names exactly as the contract's "API JSON shapes"): `OllamaStatusOut`, `ToolStatusOut` (`available`, `version`), `SemgrepStatusOut(ToolStatusOut)` (adds `reason`), `HealthOut` (`status: Literal["ok", "degraded"]`), `CategoryOut`, `SettingsOut`, `SettingsPatch` (every field optional, `extra="forbid"`, `model_tag` must be `None` or in `ALLOWED_MODELS`, `ai_time_budget_min` 1..120, `retention_hours` 1..720; handlers use `patch.model_dump(exclude_unset=True)` so an explicit `null` and an omitted field are told apart), `SkippedOut`, `UploadOut`, `AiOptionsIn`, `ScanCreateIn` (validator: `targeted` requires a non-empty `categories` list of known real-category ids), `ScanCreatedOut`, `ScanEventOut`, `ScanOut`, `ScansListOut`, `FindingOut`, `FindingsPage`, `FindingPatchIn` (`status` is one of the five allowed values, `note` ≤ 4000 chars), `FileOut`, `ScannerStatsOut`, `DiagnosticsOut` (`scanner: dict[str, ScannerStatsOut]`), `ErrorDetail`, `ErrorEnvelope`. Constants: `SEVERITIES`, `FINDING_STATUSES`, `REAL_CATEGORY_IDS`. Datetimes are tz-aware and serialise as `…Z`.

- [ ] **Step 1: Write the failing tests**

`backend/tests/unit/test_schemas.py`:

```python
import pytest
from pydantic import BaseModel, ValidationError

from app.api import schemas as s

HEALTH = {
    "status": "ok", "db": True, "schema_ok": True, "data_dir": "/Users/x/vibescan/data",
    "ollama": {"reachable": False, "version": None, "model": None, "tok_s": None, "cpu_only": True},
    "semgrep": {"available": False, "version": None, "reason": "not installed"},
    "bandit": {"available": True, "version": "1.9.4"},
}
CATEGORY = {
    "id": "injection", "label": "Injection / SQL injection", "owasp": "A03:2021",
    "description": "SQL, NoSQL, command and template injection.", "available": True,
    "detectors": ["bandit"],
}
SETTINGS = {
    "model_tag": "qwen2.5-coder:7b", "ai_force_cpu": True, "allow_dns_live": False,
    "ai_time_budget_min": 10, "retention_hours": 24,
}
UPLOAD = {
    "upload_id": "0199e4b2c3d4" + "a" * 14, "display_name": "flask-vibe.zip", "size_bytes": 4096,
    "sha256": "ab" * 32, "kind": "zip", "entry_count": 12, "declared_bytes": 30000,
    "skipped": [{"name": "node_modules/x.js", "reason": "skipped_dir:node_modules"}],
    "nested_archives": ["vendor/lib.jar"],
}
SCAN_CREATE = {
    "upload_id": "0199e4b2c3d4" + "a" * 14, "mode": "targeted", "categories": ["injection", "jwt"],
    "ai": {"triage": False, "review": False},
}
EVENT = {
    "ts": "2026-10-16T12:00:00Z", "phase": "bandit", "level": "info",
    "message": "Bandit finished", "progress_pct": 80,
}
SCAN = {
    "id": "0199e4b2c3d4" + "b" * 14, "upload_id": "0199e4b2c3d4" + "a" * 14,
    "display_name": "flask-vibe.zip", "mode": "full", "categories": [], "status": "done",
    "phase": "done", "progress_pct": 100, "created_at": "2026-10-16T12:00:00Z",
    "started_at": "2026-10-16T12:00:01Z", "finished_at": "2026-10-16T12:00:09Z", "error": None,
    "summary": {"risk": 12.5, "grade": "B", "total": 3}, "coverage": {"injection": "ran"},
    "events": [EVENT],
}
FINDING = {
    "id": 7, "scan_id": "0199e4b2c3d4" + "b" * 14, "category": "injection",
    "title": "Hardcoded SQL expressions", "severity": "high", "severity_static": "high",
    "severity_ai": None, "confidence": "medium", "cwe": "CWE-89", "owasp": "A03:2021",
    "file": "app.py", "line_start": 42, "line_end": 42, "snippet": "cur.execute(q)",
    "context": ["q = f'...'", "cur.execute(q)"], "evidence": {"tool": "bandit", "test_id": "B608"},
    "remediation": "Use parameters.", "source_tool": "bandit", "rule_id": "B608",
    "ai_verdict": None, "grounded": None, "status": "open", "note": None,
}
DIAGNOSTICS = {
    "files": [
        {"rel_path": "app.py", "language": "python", "size_bytes": 120, "line_count": 9,
         "skipped_reason": None}
    ],
    "events": [EVENT],
    "scanner": {
        "bandit": {"returncode": 0, "duration_s": 1.25, "timed_out": False,
                   "killed_for_memory": False, "errors": []}
    },
}
ERROR = {"error": {"code": "not_found", "message": "No such scan", "hint": "Refresh the list"}}

ROUND_TRIPS: list[tuple[type[BaseModel], dict]] = [
    (s.HealthOut, HEALTH),
    (s.CategoryOut, CATEGORY),
    (s.SettingsOut, SETTINGS),
    (s.UploadOut, UPLOAD),
    (s.ScanCreateIn, SCAN_CREATE),
    (s.ScanCreatedOut, {"scan_id": "0199e4b2c3d4" + "b" * 14}),
    (s.ScanEventOut, EVENT),
    (s.ScanOut, SCAN),
    (s.ScansListOut, {"items": [SCAN]}),
    (s.FindingOut, FINDING),
    (s.FindingsPage, {"total": 1, "items": [FINDING]}),
    (s.FindingPatchIn, {"status": "false_positive", "note": "test fixture"}),
    (s.DiagnosticsOut, DIAGNOSTICS),
    (s.ErrorEnvelope, ERROR),
]


@pytest.mark.parametrize("model,example", ROUND_TRIPS, ids=[m.__name__ for m, _ in ROUND_TRIPS])
def test_examples_round_trip_exactly(model, example):
    assert model.model_validate(example).model_dump(mode="json") == example


def test_scan_create_defaults_ai_off_and_categories_empty():
    scan = s.ScanCreateIn.model_validate({"upload_id": "u" * 26, "mode": "full"})
    assert scan.categories == [] and scan.ai.triage is False and scan.ai.review is False


def test_scan_create_targeted_requires_known_categories():
    with pytest.raises(ValidationError, match="categories"):
        s.ScanCreateIn.model_validate({"upload_id": "u" * 26, "mode": "targeted"})
    with pytest.raises(ValidationError, match="unknown categor"):
        s.ScanCreateIn.model_validate(
            {"upload_id": "u" * 26, "mode": "targeted", "categories": ["injection", "meta"]}
        )
    with pytest.raises(ValidationError):
        s.ScanCreateIn.model_validate({"upload_id": "u" * 26, "mode": "network"})


def test_settings_patch_distinguishes_omitted_from_null():
    assert s.SettingsPatch.model_validate({}).model_dump(exclude_unset=True) == {}
    patch = s.SettingsPatch.model_validate({"model_tag": None, "retention_hours": 48})
    assert patch.model_dump(exclude_unset=True) == {"model_tag": None, "retention_hours": 48}


@pytest.mark.parametrize(
    "body",
    [
        {"model_tag": "llama3.2:3b"},
        {"ai_time_budget_min": 0},
        {"ai_time_budget_min": 121},
        {"retention_hours": 0},
        {"retention_hours": 721},
        {"unknown_key": 1},
        {"ai_force_cpu": "yes please"},
    ],
)
def test_settings_patch_rejects_bad_values(body):
    with pytest.raises(ValidationError):
        s.SettingsPatch.model_validate(body)


def test_settings_patch_accepts_allow_listed_models():
    for tag in ("qwen2.5-coder:7b", "qwen2.5-coder:1.5b"):
        assert s.SettingsPatch.model_validate({"model_tag": tag}).model_tag == tag


def test_finding_patch_validates_status_and_note_length():
    assert s.FindingPatchIn.model_validate({"status": "dismissed"}).note is None
    with pytest.raises(ValidationError):
        s.FindingPatchIn.model_validate({"status": "fixed"})
    with pytest.raises(ValidationError):
        s.FindingPatchIn.model_validate({"status": "open", "note": "x" * 4001})


def test_constants_match_contract():
    assert s.SEVERITIES == ("critical", "high", "medium", "low", "info")
    assert s.FINDING_STATUSES == (
        "open", "confirmed", "false_positive", "accepted_risk", "dismissed"
    )
    assert len(s.REAL_CATEGORY_IDS) == 12 and "meta" not in s.REAL_CATEGORY_IDS


def test_health_status_is_ok_or_degraded():
    assert s.HealthOut.model_validate({**HEALTH, "status": "degraded"}).status == "degraded"
    with pytest.raises(ValidationError):
        s.HealthOut.model_validate({**HEALTH, "status": "fine"})
```

- [ ] **Step 2: Run them to verify they fail**

Run: `uv run pytest tests/unit/test_schemas.py -v`
Expected: FAIL during collection with `ModuleNotFoundError: No module named 'app.api.schemas'`

- [ ] **Step 3: Write schemas.py**

`backend/app/api/schemas.py`:

```python
"""Pydantic models for every request and response body (names and fields fixed by the contract)."""

from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.capabilities import ALLOWED_MODELS
from app.findings.categories import REAL_CATEGORIES

SEVERITIES = ("critical", "high", "medium", "low", "info")
FINDING_STATUSES = ("open", "confirmed", "false_positive", "accepted_risk", "dismissed")
REAL_CATEGORY_IDS: tuple[str, ...] = tuple(c.value for c in REAL_CATEGORIES)

FindingStatus = Literal["open", "confirmed", "false_positive", "accepted_risk", "dismissed"]
UploadKind = Literal["zip", "tgz", "tar", "single"]


# --- system -----------------------------------------------------------------------------------


class OllamaStatusOut(BaseModel):
    reachable: bool
    version: str | None = None
    model: str | None = None
    tok_s: float | None = None
    cpu_only: bool = True


class ToolStatusOut(BaseModel):
    available: bool
    version: str | None = None


class SemgrepStatusOut(ToolStatusOut):
    reason: str | None = None


class HealthOut(BaseModel):
    status: Literal["ok", "degraded"] = "ok"
    db: bool
    schema_ok: bool
    data_dir: str
    ollama: OllamaStatusOut
    semgrep: SemgrepStatusOut
    bandit: ToolStatusOut


class CategoryOut(BaseModel):
    id: str
    label: str
    owasp: str
    description: str
    available: bool
    detectors: list[str]


class SettingsOut(BaseModel):
    model_tag: str | None
    ai_force_cpu: bool
    allow_dns_live: bool
    ai_time_budget_min: int
    retention_hours: int


class SettingsPatch(BaseModel):
    """Any subset of SettingsOut; read it with model_dump(exclude_unset=True)."""

    model_config = ConfigDict(extra="forbid")

    model_tag: str | None = None
    ai_force_cpu: bool | None = None
    allow_dns_live: bool | None = None
    ai_time_budget_min: int | None = Field(default=None, ge=1, le=120)
    retention_hours: int | None = Field(default=None, ge=1, le=720)

    @field_validator("model_tag")
    @classmethod
    def _allow_listed(cls, value: str | None) -> str | None:
        if value is not None and value not in ALLOWED_MODELS:
            raise ValueError(f"model_tag must be null or one of: {', '.join(ALLOWED_MODELS)}")
        return value


# --- uploads and scans -------------------------------------------------------------------------


class SkippedOut(BaseModel):
    name: str
    reason: str


class UploadOut(BaseModel):
    upload_id: str
    display_name: str
    size_bytes: int
    sha256: str
    kind: UploadKind
    entry_count: int
    declared_bytes: int
    skipped: list[SkippedOut]
    nested_archives: list[str]


class AiOptionsIn(BaseModel):
    triage: bool = False
    review: bool = False


class ScanCreateIn(BaseModel):
    upload_id: str
    mode: Literal["full", "targeted"]
    categories: list[str] = Field(default_factory=list)
    ai: AiOptionsIn = Field(default_factory=AiOptionsIn)

    @model_validator(mode="after")
    def _targeted_needs_known_categories(self) -> "ScanCreateIn":
        if self.mode == "targeted" and not self.categories:
            raise ValueError("categories is required when mode is targeted")
        unknown = [c for c in self.categories if c not in REAL_CATEGORY_IDS]
        if unknown:
            raise ValueError(f"unknown categories: {', '.join(unknown)}")
        return self


class ScanCreatedOut(BaseModel):
    scan_id: str


class ScanEventOut(BaseModel):
    ts: datetime
    phase: str
    level: str
    message: str
    progress_pct: int | None


class ScanOut(BaseModel):
    id: str
    upload_id: str | None
    display_name: str | None
    mode: str
    categories: list[str]
    status: str
    phase: str
    progress_pct: int
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None
    error: str | None
    summary: dict[str, Any] | None
    coverage: dict[str, str] | None
    events: list[ScanEventOut]


class ScansListOut(BaseModel):
    items: list[ScanOut]


# --- findings ----------------------------------------------------------------------------------


class FindingOut(BaseModel):
    id: int
    scan_id: str
    category: str
    title: str
    severity: str
    severity_static: str | None
    severity_ai: str | None
    confidence: str
    cwe: str | None
    owasp: str | None
    file: str | None
    line_start: int | None
    line_end: int | None
    snippet: str
    context: list[str]
    evidence: dict[str, Any]
    remediation: str
    source_tool: str
    rule_id: str
    ai_verdict: str | None
    grounded: bool | None
    status: str
    note: str | None


class FindingsPage(BaseModel):
    total: int
    items: list[FindingOut]


class FindingPatchIn(BaseModel):
    status: FindingStatus
    note: str | None = Field(default=None, max_length=4000)


# --- diagnostics and errors --------------------------------------------------------------------


class FileOut(BaseModel):
    rel_path: str
    language: str | None
    size_bytes: int
    line_count: int
    skipped_reason: str | None


class ScannerStatsOut(BaseModel):
    returncode: int | None
    duration_s: float
    timed_out: bool
    killed_for_memory: bool
    errors: list[str]


class DiagnosticsOut(BaseModel):
    files: list[FileOut]
    events: list[ScanEventOut]
    scanner: dict[str, ScannerStatsOut]


class ErrorDetail(BaseModel):
    code: str
    message: str
    hint: str


class ErrorEnvelope(BaseModel):
    error: ErrorDetail
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `uv run pytest tests/unit/test_schemas.py -v`
Expected: `29 passed` (14 round trips + 7 bad-patch cases + 8 others)

Run: `uv run ruff check .`
Expected: `All checks passed!`

- [ ] **Step 5: Commit**

```bash
git add backend/app/api/schemas.py backend/tests/unit/test_schemas.py
git commit -m "feat: Pydantic request/response models for health, categories, settings, uploads, scans, findings

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---

### Task B-11: Persisted settings store and seed import (`app/db/settings_store.py`)

**Files:**
- Create: `backend/app/db/settings_store.py`
- Test: `backend/tests/unit/test_settings_store.py`

**Interfaces:**
- Consumes: `Setting`, `utcnow` from `app.db.models` (B-05); `SessionFactory`, `init_db`, `make_engine` from `app.db.session` (B-06, tests only); `ALLOWED_MODELS` from `app.capabilities` (B-08).
- Produces: `SETTINGS_DEFAULTS: dict[str, object]` = `{"model_tag": None, "ai_force_cpu": True, "allow_dns_live": False, "ai_time_budget_min": 10, "retention_hours": 24}`; `SEED_KEYS = ("model_tag", "gen_tok_s", "prefill_tok_s")`; `read_settings(session_factory) -> dict[str, object]` (defaults overlaid with every row in the `settings` table, so extra keys such as `gen_tok_s` come back too); `write_settings(session_factory, values: dict[str, object]) -> dict[str, object]` (upserts each key as a JSON value with `updated_at = utcnow()`, returns `read_settings()`); `seed_settings_if_empty(session_factory, seed_path: Path) -> bool` (when the table has no `model_tag` row, imports `SEED_KEYS` from `data/settings.seed.json`; `model_tag` must be `None` or an allow-listed string, `gen_tok_s`/`prefill_tok_s` must be numbers (not bools); missing, unreadable, non-object or value-less files are ignored with a warning; returns whether anything was written). All three are synchronous; endpoints call them through `starlette.concurrency.run_in_threadpool`.

- [ ] **Step 1: Write the failing tests**

`backend/tests/unit/test_settings_store.py`:

```python
import json
from datetime import UTC

import pytest
from sqlalchemy import select

from app.db.models import Setting
from app.db.session import SessionFactory, init_db, make_engine
from app.db.settings_store import (
    SEED_KEYS,
    SETTINGS_DEFAULTS,
    read_settings,
    seed_settings_if_empty,
    write_settings,
)


@pytest.fixture
def factory(tmp_path):
    engine = make_engine(tmp_path / "t.db")
    init_db(engine)
    yield SessionFactory(engine)
    engine.dispose()


def rows(factory) -> dict[str, str]:
    with factory() as s:
        return {row.key: row.value_json for row in s.scalars(select(Setting))}


def test_defaults_when_table_is_empty(factory):
    assert SETTINGS_DEFAULTS == {
        "model_tag": None, "ai_force_cpu": True, "allow_dns_live": False,
        "ai_time_budget_min": 10, "retention_hours": 24,
    }
    assert read_settings(factory) == SETTINGS_DEFAULTS
    assert rows(factory) == {}


def test_write_subset_persists_and_merges_with_defaults(factory):
    merged = write_settings(factory, {"ai_force_cpu": False, "retention_hours": 48})
    assert merged == {**SETTINGS_DEFAULTS, "ai_force_cpu": False, "retention_hours": 48}
    assert read_settings(factory) == merged
    assert rows(factory) == {"ai_force_cpu": "false", "retention_hours": "48"}
    with factory() as s:
        assert s.get(Setting, "ai_force_cpu").updated_at.tzinfo is UTC


def test_write_null_and_overwrite(factory):
    write_settings(factory, {"model_tag": "qwen2.5-coder:7b"})
    assert read_settings(factory)["model_tag"] == "qwen2.5-coder:7b"
    write_settings(factory, {"model_tag": None})
    assert read_settings(factory)["model_tag"] is None
    assert rows(factory)["model_tag"] == "null"


def test_extra_keys_round_trip(factory):
    write_settings(factory, {"gen_tok_s": 23.5})
    assert read_settings(factory)["gen_tok_s"] == 23.5


def test_seed_imports_once(factory, tmp_path):
    seed = tmp_path / "settings.seed.json"
    seed.write_text(
        json.dumps({"model_tag": "qwen2.5-coder:7b", "gen_tok_s": 23.5, "prefill_tok_s": 410}),
        encoding="utf-8",
    )
    assert SEED_KEYS == ("model_tag", "gen_tok_s", "prefill_tok_s")
    assert seed_settings_if_empty(factory, seed) is True
    values = read_settings(factory)
    assert values["model_tag"] == "qwen2.5-coder:7b"
    assert values["gen_tok_s"] == 23.5 and values["prefill_tok_s"] == 410.0
    seed.write_text(json.dumps({"model_tag": "qwen2.5-coder:1.5b"}), encoding="utf-8")
    assert seed_settings_if_empty(factory, seed) is False  # model_tag row exists: never re-seeded
    assert read_settings(factory)["model_tag"] == "qwen2.5-coder:7b"


def test_seed_skipped_when_user_already_chose_a_model(factory, tmp_path):
    write_settings(factory, {"model_tag": None})  # explicit "no model" counts as a choice
    seed = tmp_path / "settings.seed.json"
    seed.write_text(json.dumps({"model_tag": "qwen2.5-coder:7b"}), encoding="utf-8")
    assert seed_settings_if_empty(factory, seed) is False
    assert read_settings(factory)["model_tag"] is None


def test_seed_missing_file_is_ignored(factory, tmp_path):
    assert seed_settings_if_empty(factory, tmp_path / "nope.json") is False
    assert rows(factory) == {}


@pytest.mark.parametrize("payload", [b"{truncated", b"[]", b"null", b"", b"\xff\xfe", b'"str"'])
def test_seed_corrupt_file_is_ignored(factory, tmp_path, payload):
    seed = tmp_path / "settings.seed.json"
    seed.write_bytes(payload)
    assert seed_settings_if_empty(factory, seed) is False
    assert rows(factory) == {}


def test_seed_ignores_wrong_types_and_unknown_models(factory, tmp_path):
    seed = tmp_path / "settings.seed.json"
    seed.write_text(
        json.dumps({"model_tag": 5, "gen_tok_s": "fast", "prefill_tok_s": True, "other": 1}),
        encoding="utf-8",
    )
    assert seed_settings_if_empty(factory, seed) is False
    assert rows(factory) == {}
    seed.write_text(json.dumps({"model_tag": "llama3.2:3b", "gen_tok_s": 9}), encoding="utf-8")
    assert seed_settings_if_empty(factory, seed) is True
    assert rows(factory) == {"gen_tok_s": "9.0"}
```

- [ ] **Step 2: Run them to verify they fail**

Run: `uv run pytest tests/unit/test_settings_store.py -v`
Expected: FAIL during collection with `ModuleNotFoundError: No module named 'app.db.settings_store'`

- [ ] **Step 3: Write settings_store.py**

`backend/app/db/settings_store.py`:

```python
"""Settings table (key -> JSON value) with defaults, plus the one-time calibration seed import."""

import json
import logging
from pathlib import Path

from sqlalchemy import select
from sqlalchemy.orm import Session, sessionmaker

from app.capabilities import ALLOWED_MODELS
from app.db.models import Setting, utcnow

logger = logging.getLogger("vibescan.settings")

SETTINGS_DEFAULTS: dict[str, object] = {
    "model_tag": None,
    "ai_force_cpu": True,
    "allow_dns_live": False,
    "ai_time_budget_min": 10,
    "retention_hours": 24,
}
SEED_KEYS = ("model_tag", "gen_tok_s", "prefill_tok_s")

_INVALID = object()


def read_settings(session_factory: sessionmaker[Session]) -> dict[str, object]:
    values: dict[str, object] = dict(SETTINGS_DEFAULTS)
    with session_factory() as session:
        for row in session.scalars(select(Setting)):
            try:
                values[row.key] = json.loads(row.value_json)
            except ValueError:
                logger.warning("Ignoring unreadable setting %r", row.key)
    return values


def write_settings(
    session_factory: sessionmaker[Session], values: dict[str, object]
) -> dict[str, object]:
    now = utcnow()
    with session_factory() as session:
        for key, value in values.items():
            encoded = json.dumps(value)
            row = session.get(Setting, key)
            if row is None:
                session.add(Setting(key=key, value_json=encoded, updated_at=now))
            else:
                row.value_json = encoded
                row.updated_at = now
        session.commit()
    return read_settings(session_factory)


def _seed_value(key: str, value: object) -> object:
    if key == "model_tag":
        if value is None or (isinstance(value, str) and value in ALLOWED_MODELS):
            return value
        return _INVALID
    if isinstance(value, bool) or not isinstance(value, int | float):
        return _INVALID
    return float(value)


def seed_settings_if_empty(session_factory: sessionmaker[Session], seed_path: Path) -> bool:
    """Import calibrate.py's seed once (only while no model_tag row exists); True if written."""
    with session_factory() as session:
        if session.get(Setting, "model_tag") is not None:
            return False
    try:
        data = json.loads(seed_path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return False
    except (OSError, ValueError) as exc:
        logger.warning("Ignoring unreadable %s (%s)", seed_path, exc)
        return False
    if not isinstance(data, dict):
        logger.warning("Ignoring %s: expected a JSON object", seed_path)
        return False
    values: dict[str, object] = {}
    for key in SEED_KEYS:
        if key in data:
            value = _seed_value(key, data[key])
            if value is _INVALID:
                logger.warning("Ignoring seed key %r with unexpected value %r", key, data[key])
            else:
                values[key] = value
    if not values:
        return False
    write_settings(session_factory, values)
    logger.info("Imported %s from %s", ", ".join(values), seed_path)
    return True
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `uv run pytest tests/unit/test_settings_store.py -v`
Expected: `14 passed` (6 corrupt payloads + 8 others)

Run: `uv run ruff check .`
Expected: `All checks passed!`

- [ ] **Step 5: Commit**

```bash
git add backend/app/db/settings_store.py backend/tests/unit/test_settings_store.py
git commit -m "feat: settings table store with defaults and one-time calibration seed import

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---

### Task B-12: Request dependencies and the application factory (`app/api/deps.py`, `app/main.py`)

**Files:**
- Create: `backend/app/api/deps.py`
- Create: `backend/app/main.py`
- Modify: `backend/tests/helpers.py` (add `stamp_schema_version`)
- Modify: `backend/tests/conftest.py` (add the autouse `capabilities_file` fixture)
- Test: `backend/tests/unit/test_deps.py`
- Test: `backend/tests/integration/test_main.py`

**Interfaces:**
- Consumes: `Settings`, `get_settings` (B-02); `ApiError`, `install_error_handlers` (B-04); `SCHEMA_HINT`, `SchemaMismatch`, `SessionFactory`, `init_db`, `make_engine` (B-06); `LocalOnlyMiddleware`, `SecurityHeadersMiddleware` (B-07); `Capabilities`, `load_capabilities` (B-08); `seed_settings_if_empty` (B-11); `RequestBodyLimitMiddleware` from `starlette.middleware.body_limit`.
- Produces:
  - `app/api/deps.py`: `get_app_settings(request) -> Settings`; `get_session_factory(request) -> sessionmaker[Session]` (raises `ApiError(503, "schema_mismatch", …, SCHEMA_HINT)` when `app.state.schema_ok` is false or the factory is missing); `get_capabilities(request) -> Capabilities`; `get_runner(request)` (`getattr(request.app.state, "runner", None)`); aliases `SettingsDep`, `SessionFactoryDep`, `CapabilitiesDep` (`Annotated[..., Depends(...)]`).
  - `app/main.py`: `build_lifespan(settings)` (sets `app.state.settings`, `engine`, `schema_ok`, `schema_error`, `session_factory` (None on mismatch), `capabilities`; imports the seed; disposes the engine on shutdown); `register_routers(app)` (one `include_router` line per API module — empty until B-13); `register_api_fallback(app)` (catch-all `/api/{rest:path}` → 404 `not_found`, or 405 `method_not_allowed` when another API route matches the path, so `/api/*` never falls through to the SPA's `index.html`); `create_app(settings: Settings | None = None) -> FastAPI`; module-level `app = create_app()`; constants `BODY_LIMIT_SLACK = 1 MiB`, `SEED_FILENAME = "settings.seed.json"`, `API_FALLBACK_PATH = "/api/{rest:path}"`.
  - `tests/helpers.py`: `stamp_schema_version(db_path: Path, version: int) -> None` (creates the schema, then sets `PRAGMA user_version`).
  - `tests/conftest.py`: autouse fixture `capabilities_file(tmp_data_dir) -> Path` writing a default `capabilities.json` (Bandit 1.9.4 available, Semgrep "not installed") so no app start-up in the suite shells out to `bandit --version`; tests that assert on these values request it by name.
- The contract middleware order is kept verbatim: `add_middleware(SecurityHeadersMiddleware)`, then `LocalOnlyMiddleware`, then `RequestBodyLimitMiddleware` (so the body limit is outermost).

- [ ] **Step 1: Extend the test helpers and conftest**

Append to `backend/tests/helpers.py` (keep `make_zip` and `make_tar`; add the import at the top of the file and the function at the bottom):

```python
from app.db.session import init_db, make_engine


def stamp_schema_version(db_path: Path, version: int) -> None:
    """Create the schema at db_path (if needed) and set PRAGMA user_version to `version`."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    engine = make_engine(db_path)
    try:
        init_db(engine)
        with engine.begin() as conn:
            conn.exec_driver_sql(f"PRAGMA user_version = {int(version)}")
    finally:
        engine.dispose()
```

(Import order after the edit, as ruff wants it: `io`, `tarfile`, `time`, `zipfile`, `from pathlib import Path`, blank line, `from app.db.session import init_db, make_engine`.)

Replace `backend/tests/conftest.py` with:

```python
"""Shared fixtures (contract): tmp_data_dir, settings, app, client, session_factory.

Plus `capabilities_file` (autouse): a default data/capabilities.json so app start-up in tests
never probes Bandit with a subprocess.
"""

import json
from collections.abc import Iterator
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.config import Settings, get_settings

FIXTURE_PROJECTS = Path(__file__).parent / "fixtures" / "projects"

DEFAULT_CAPABILITIES = {
    "semgrep": {"available": False, "version": None, "reason": "not installed"},
    "bandit": {"available": True, "version": "1.9.4"},
    "written_at": "2026-10-16T12:00:00Z",
}


@pytest.fixture
def tmp_data_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    data = tmp_path / "data"
    monkeypatch.setenv("VIBESCAN_DATA_DIR", str(data))
    get_settings.cache_clear()
    yield data
    get_settings.cache_clear()


@pytest.fixture(autouse=True)
def capabilities_file(tmp_data_dir: Path) -> Path:
    tmp_data_dir.mkdir(parents=True, exist_ok=True)
    path = tmp_data_dir / "capabilities.json"
    path.write_text(json.dumps(DEFAULT_CAPABILITIES), encoding="utf-8")
    return path


@pytest.fixture
def settings(tmp_data_dir: Path) -> Settings:
    return get_settings()


@pytest.fixture
def app(settings: Settings) -> FastAPI:
    from app.main import create_app  # lazy: lets this file load before main.py exists (B-12)

    return create_app(settings)


@pytest.fixture
def client(app: FastAPI) -> Iterator[TestClient]:
    with TestClient(app, base_url="http://127.0.0.1", headers={"X-VibeScan": "1"}) as c:
        yield c


@pytest.fixture
def session_factory(app: FastAPI, client: TestClient):
    return app.state.session_factory
```

Run: `uv run pytest tests/unit -q`
Expected: everything from B-01..B-11 still passes (the autouse fixture only adds a tmp data dir per test).

- [ ] **Step 2: Write the failing dependency tests**

`backend/tests/unit/test_deps.py`:

```python
from types import SimpleNamespace

import pytest

from app.api.deps import get_app_settings, get_capabilities, get_runner, get_session_factory
from app.capabilities import Capabilities
from app.db.session import SCHEMA_HINT
from app.errors import ApiError


def fake_request(**state):
    return SimpleNamespace(app=SimpleNamespace(state=SimpleNamespace(**state)))


def test_reads_settings_capabilities_and_factory_from_app_state():
    caps = Capabilities(bandit_available=True, bandit_version="1.9.4")
    factory = object()
    req = fake_request(settings="S", capabilities=caps, session_factory=factory, schema_ok=True)
    assert get_app_settings(req) == "S"
    assert get_capabilities(req) is caps
    assert get_session_factory(req) is factory
    assert get_runner(req) is None


def test_session_factory_is_503_schema_mismatch_when_db_unusable():
    with pytest.raises(ApiError) as excinfo:
        get_session_factory(fake_request(session_factory=None, schema_ok=False))
    err = excinfo.value
    assert (err.status, err.code, err.hint) == (503, "schema_mismatch", SCHEMA_HINT)
    with pytest.raises(ApiError):
        get_session_factory(fake_request(session_factory=object(), schema_ok=False))


def test_runner_is_returned_once_installed():
    runner = object()
    assert get_runner(fake_request(runner=runner)) is runner
```

- [ ] **Step 3: Write the failing application tests**

`backend/tests/integration/test_main.py`:

```python
import json
import logging

from fastapi.testclient import TestClient
from starlette.middleware.body_limit import RequestBodyLimitMiddleware

from app.config import Settings
from app.db.session import SCHEMA_HINT
from app.db.settings_store import read_settings
from app.main import create_app
from app.security import LocalOnlyMiddleware, SecurityHeadersMiddleware
from tests.helpers import stamp_schema_version

UI_HEADERS = {"X-VibeScan": "1"}


def start(settings: Settings) -> TestClient:
    """A client whose lifespan runs when used as a context manager (same as the fixture)."""
    return TestClient(create_app(settings), base_url="http://127.0.0.1", headers=UI_HEADERS)


def fake_build(tmp_path, monkeypatch):
    web = tmp_path / "web"
    web.mkdir()
    (web / "index.html").write_text(
        "<!doctype html><title>VibeScan</title><div id=app></div>", encoding="utf-8"
    )
    (web / "flutter_bootstrap.js").write_text("// bootstrap", encoding="utf-8")
    monkeypatch.setattr(Settings, "static_dir", property(lambda self: web))
    return web


def test_app_starts_and_exposes_state(app, client, settings, capabilities_file):
    state = app.state
    assert state.settings is settings
    assert state.schema_ok is True and state.schema_error is None
    assert state.session_factory is not None and state.engine is not None
    assert state.capabilities.bandit_version == "1.9.4"
    assert state.capabilities.semgrep_available is False
    assert getattr(state, "runner", None) is None
    assert settings.uploads_dir.is_dir() and settings.ws_dir.is_dir() and settings.logs_dir.is_dir()


def test_docs_routes_are_disabled(app, client):
    assert app.docs_url is None and app.redoc_url is None and app.openapi_url is None
    for path in ("/docs", "/redoc", "/openapi.json"):
        r = client.get(path)
        assert r.status_code == 404, path
        assert r.json()["error"]["code"] == "not_found"


def test_unknown_api_route_returns_404_envelope(client):
    r = client.get("/api/nowhere/deeper")
    assert r.status_code == 404
    err = r.json()["error"]
    assert err["code"] == "not_found"
    assert "/api/nowhere/deeper" in err["message"] and err["hint"]
    assert r.headers["content-security-policy"].startswith("default-src 'self'")
    assert client.delete("/api/nowhere").status_code == 404


def test_guards_are_wired(client):
    r = client.get("/api/nowhere", headers={"Host": "evil.example"})
    assert r.status_code == 400 and r.json()["error"]["code"] == "bad_host"
    r = client.post("/api/nowhere", headers={"X-VibeScan": "0"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "missing_client_header"


def test_middleware_order_and_body_limit(app, settings):
    assert [m.cls for m in app.user_middleware] == [
        RequestBodyLimitMiddleware,
        LocalOnlyMiddleware,
        SecurityHeadersMiddleware,
    ]
    limit = app.user_middleware[0].kwargs["max_body_size"]
    assert limit == settings.max_upload_bytes + 1024 * 1024


def test_index_and_spa_fallback_when_build_exists(settings, tmp_path, monkeypatch):
    fake_build(tmp_path, monkeypatch)
    with start(settings) as c:
        r = c.get("/")
        assert r.status_code == 200 and "<title>VibeScan</title>" in r.text
        assert r.headers["content-type"].startswith("text/html")
        assert r.headers["cache-control"] == "max-age=0, must-revalidate"
        assert c.get("/flutter_bootstrap.js").text == "// bootstrap"
        deep = c.get("/scans/0123abcd/findings")  # go_router path URL on reload
        assert deep.status_code == 200 and "<title>VibeScan</title>" in deep.text
        api = c.get("/api/nowhere")  # the API never falls back to index.html
        assert api.status_code == 404 and api.json()["error"]["code"] == "not_found"


def test_root_is_404_envelope_without_build(settings, tmp_path, monkeypatch):
    monkeypatch.setattr(Settings, "static_dir", property(lambda self: tmp_path / "missing"))
    with start(settings) as c:
        r = c.get("/")
        assert r.status_code == 404 and r.json()["error"]["code"] == "not_found"


def test_schema_mismatch_keeps_server_alive(settings, caplog):
    stamp_schema_version(settings.db_path, 99)
    caplog.set_level(logging.ERROR, logger="vibescan.main")
    with start(settings) as c:
        state = c.app.state
        assert state.schema_ok is False and state.session_factory is None
        assert "99" in state.schema_error
        assert c.get("/api/nowhere").status_code == 404  # still answering requests
        assert c.get("/docs").status_code == 404
    assert SCHEMA_HINT in caplog.text and "99" in caplog.text


def test_seed_file_is_imported_at_startup(settings):
    seed = {"model_tag": "qwen2.5-coder:7b", "gen_tok_s": 23.5, "prefill_tok_s": 410}
    (settings.data_dir / "settings.seed.json").write_text(json.dumps(seed), encoding="utf-8")
    with start(settings) as c:
        values = read_settings(c.app.state.session_factory)
    assert values["model_tag"] == "qwen2.5-coder:7b"
    assert values["gen_tok_s"] == 23.5 and values["prefill_tok_s"] == 410.0


def test_restart_on_same_database_is_fine(settings):
    with start(settings) as c:
        assert c.app.state.schema_ok is True
    with start(settings) as c:
        assert c.app.state.schema_ok is True
```

- [ ] **Step 4: Run them to verify they fail**

Run: `uv run pytest tests/unit/test_deps.py tests/integration/test_main.py -v`
Expected: FAIL during collection with `ModuleNotFoundError: No module named 'app.api.deps'` and `No module named 'app.main'`

Also confirm the FastAPI floor provides the SPA helper the contract relies on:

Run: `uv run python -c "from fastapi import FastAPI; print(callable(getattr(FastAPI, 'frontend', None)))"`
Expected: `True`. If it prints `False`, stop and report it to the plan owner: the contract's `app.frontend(...)` line (spec §4, FastAPI ≥ 0.138) is wrong for the locked version; do not substitute `StaticFiles` silently.

- [ ] **Step 5: Write deps.py**

`backend/app/api/deps.py`:

```python
"""FastAPI dependencies that read request.app.state (populated by main.build_lifespan)."""

from typing import Annotated, Any

from fastapi import Depends, Request
from sqlalchemy.orm import Session, sessionmaker

from app.capabilities import Capabilities
from app.config import Settings
from app.db.session import SCHEMA_HINT
from app.errors import ApiError


def get_app_settings(request: Request) -> Settings:
    return request.app.state.settings


def get_session_factory(request: Request) -> sessionmaker[Session]:
    state = request.app.state
    factory = getattr(state, "session_factory", None)
    if factory is None or not getattr(state, "schema_ok", False):
        raise ApiError(
            503,
            "schema_mismatch",
            "The local database was created by a different VibeScan version",
            SCHEMA_HINT,
        )
    return factory


def get_capabilities(request: Request) -> Capabilities:
    return request.app.state.capabilities


def get_runner(request: Request) -> Any:
    """The JobRunner once the jobs part installs it in the lifespan; None until then."""
    return getattr(request.app.state, "runner", None)


SettingsDep = Annotated[Settings, Depends(get_app_settings)]
SessionFactoryDep = Annotated[sessionmaker[Session], Depends(get_session_factory)]
CapabilitiesDep = Annotated[Capabilities, Depends(get_capabilities)]
```

- [ ] **Step 6: Write main.py**

`backend/app/main.py`:

```python
"""Application factory: lifespan (engine, schema guard, seed, capabilities), guards, routers, UI."""

import asyncio
import logging
from collections.abc import AsyncIterator, Callable
from contextlib import AbstractAsyncContextManager, asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.routing import APIRoute
from starlette.middleware.body_limit import RequestBodyLimitMiddleware

from app.capabilities import load_capabilities
from app.config import Settings, get_settings
from app.db.session import SCHEMA_HINT, SchemaMismatch, SessionFactory, init_db, make_engine
from app.db.settings_store import seed_settings_if_empty
from app.errors import ApiError, install_error_handlers
from app.security import LocalOnlyMiddleware, SecurityHeadersMiddleware

logger = logging.getLogger("vibescan.main")

BODY_LIMIT_SLACK = 1024 * 1024  # multipart framing on top of Settings.max_upload_bytes
SEED_FILENAME = "settings.seed.json"
API_FALLBACK_PATH = "/api/{rest:path}"
API_METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"]


def build_lifespan(settings: Settings) -> Callable[[FastAPI], AbstractAsyncContextManager[None]]:
    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        settings.ensure_dirs()
        engine = make_engine(settings.db_path)
        app.state.settings = settings
        app.state.engine = engine
        app.state.schema_ok = True
        app.state.schema_error = None
        app.state.session_factory = None
        try:
            await asyncio.to_thread(init_db, engine)
        except SchemaMismatch as exc:
            # Keep serving: /api/health reports schema_ok=false and DB routes answer 503 with
            # the hint, instead of the process dying before the browser can show anything.
            app.state.schema_ok = False
            app.state.schema_error = str(exc)
            logger.error("%s. %s", exc, SCHEMA_HINT)
        else:
            app.state.session_factory = SessionFactory(engine)
            await asyncio.to_thread(
                seed_settings_if_empty,
                app.state.session_factory,
                settings.data_dir / SEED_FILENAME,
            )
        app.state.capabilities = await asyncio.to_thread(
            load_capabilities, settings.capabilities_path
        )
        # The jobs part starts app.state.runner here, only when app.state.schema_ok is True.
        try:
            yield
        finally:
            engine.dispose()

    return lifespan


def register_routers(app: FastAPI) -> None:
    """One include_router line per API module; B-13 adds system, parts I and P add theirs."""


def _allowed_methods(app: FastAPI, path: str) -> set[str]:
    allowed: set[str] = set()
    for route in app.routes:
        if (
            isinstance(route, APIRoute)
            and route.path != API_FALLBACK_PATH
            and route.path_regex.match(path)
        ):
            allowed |= set(route.methods or ())
    return allowed


def register_api_fallback(app: FastAPI) -> None:
    """Unknown /api paths answer with the JSON envelope instead of the SPA's index.html."""

    async def api_fallback(request: Request, rest: str) -> None:
        allowed = _allowed_methods(request.app, request.url.path)
        if allowed:
            raise ApiError(
                405,
                "method_not_allowed",
                f"{request.method} is not allowed on /api/{rest}",
                f"Allowed: {', '.join(sorted(allowed))}",
            )
        raise ApiError(
            404,
            "not_found",
            f"No API route /api/{rest}",
            "The page and the backend may be different versions; restart VibeScan with run",
        )

    app.add_api_route(
        API_FALLBACK_PATH, api_fallback, methods=API_METHODS, include_in_schema=False
    )


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings if settings is not None else get_settings()
    settings.ensure_dirs()
    app = FastAPI(
        title="VibeScan",
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=build_lifespan(settings),
    )
    # Contract order: last added is outermost, so the body limit wraps everything.
    app.add_middleware(SecurityHeadersMiddleware)
    app.add_middleware(LocalOnlyMiddleware)
    app.add_middleware(
        RequestBodyLimitMiddleware, max_body_size=settings.max_upload_bytes + BODY_LIMIT_SLACK
    )
    install_error_handlers(app)
    register_routers(app)
    register_api_fallback(app)
    if settings.static_dir.is_dir():
        app.frontend("/", directory=str(settings.static_dir), fallback="index.html")
    else:
        logger.warning(
            "No frontend build at %s; only /api is served (run scripts/build_frontend)",
            settings.static_dir,
        )
    return app


app = create_app()
```

- [ ] **Step 7: Run the tests to verify they pass**

Run: `uv run pytest tests/unit/test_deps.py tests/integration/test_main.py -v`
Expected: `13 passed`

Run: `uv run pytest -q`
Expected: all tests pass (conftest changed, so the whole suite must be green).

Run: `uv run ruff check .`
Expected: `All checks passed!`

Run (from `backend/`): `uv run python -m uvicorn app.main:app --host 127.0.0.1 --port 8000` in one terminal, then in another `curl -s -i http://127.0.0.1:8000/api/nowhere | head -1`
Expected: `HTTP/1.1 404 Not Found` with the JSON envelope; stop the server with Ctrl+C. (`/api/health` arrives in B-13.)

- [ ] **Step 8: Commit**

```bash
git add backend/app/api/deps.py backend/app/main.py backend/tests/conftest.py backend/tests/helpers.py \
  backend/tests/unit/test_deps.py backend/tests/integration/test_main.py
git commit -m "feat: create_app() with lifespan, schema guard that keeps serving, guards, API fallback and SPA mount

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---

### Task B-13: System router — `GET /api/health` and `GET /api/categories` (`app/api/system.py`)

**Files:**
- Create: `backend/app/api/system.py`
- Modify: `backend/app/main.py` (`register_routers` includes the system router)
- Test: `backend/tests/integration/test_system_health.py`

**Interfaces:**
- Consumes: `CapabilitiesDep`, `SettingsDep` (B-12); `HealthOut`, `OllamaStatusOut`, `SemgrepStatusOut`, `ToolStatusOut`, `CategoryOut` (B-10); `probe_ollama` (B-08); `SETTINGS_DEFAULTS`, `read_settings` (B-11); `CATEGORY_META`, `REAL_CATEGORIES`, `detectors_for` (B-09); `stamp_schema_version` (B-12 helpers).
- Produces: `router = APIRouter(prefix="/api", tags=["system"])`; `GET /api/health` → `HealthOut` (`db` = `SELECT 1` on `app.state.engine`; `schema_ok` from `app.state`; `status` `"ok"` when both hold else `"degraded"`; `ollama` from `probe_ollama(settings.ollama_url)` with `model` = the stored `model_tag` when Ollama lists it, otherwise the probe's first installed allow-listed tag; `tok_s` = stored `gen_tok_s`; `cpu_only` = stored `ai_force_cpu`; `semgrep`/`bandit` from `app.state.capabilities`); `GET /api/categories` → the 12 real categories in `order`, `detectors` from `detectors_for(...)`, `available = bool(detectors)` (works even when the schema mismatched: it does not touch the DB). B-14 appends the settings routes to this same module. Helpers `_db_ping(engine) -> bool`, `_as_tok_s(value) -> float | None`.

- [ ] **Step 1: Write the failing tests**

`backend/tests/integration/test_system_health.py`:

```python
import json

import httpx
import respx
from fastapi.testclient import TestClient

from app.config import Settings
from app.db.settings_store import write_settings
from app.findings.categories import REAL_CATEGORIES
from app.main import create_app
from tests.helpers import stamp_schema_version

UI_HEADERS = {"X-VibeScan": "1"}
TAGS = {
    "models": [
        {"name": "qwen2.5-coder:7b", "model": "qwen2.5-coder:7b"},
        {"name": "llama3.2:3b", "model": "llama3.2:3b"},
    ]
}
SEMGREP_CAPS = {
    "semgrep": {"available": True, "version": "1.181.0", "reason": None},
    "bandit": {"available": False, "version": None},
    "written_at": "2026-10-16T12:00:00Z",
}


def start(settings: Settings) -> TestClient:
    return TestClient(create_app(settings), base_url="http://127.0.0.1", headers=UI_HEADERS)


def ollama_down(settings: Settings) -> respx.MockRouter:
    mock = respx.mock(base_url=settings.ollama_url, assert_all_called=False)
    mock.get("/api/version").mock(side_effect=httpx.ConnectError("connection refused"))
    return mock


def ollama_up(settings: Settings) -> respx.MockRouter:
    mock = respx.mock(base_url=settings.ollama_url, assert_all_called=False)
    mock.get("/api/version").mock(return_value=httpx.Response(200, json={"version": "0.40.5"}))
    mock.get("/api/tags").mock(return_value=httpx.Response(200, json=TAGS))
    return mock


def test_health_shape_when_ollama_down(client, settings, capabilities_file):
    with ollama_down(settings):
        r = client.get("/api/health")
    assert r.status_code == 200
    assert r.json() == {
        "status": "ok",
        "db": True,
        "schema_ok": True,
        "data_dir": str(settings.data_dir),
        "ollama": {
            "reachable": False, "version": None, "model": None, "tok_s": None, "cpu_only": True,
        },
        "semgrep": {"available": False, "version": None, "reason": "not installed"},
        "bandit": {"available": True, "version": "1.9.4"},
    }


def test_health_reports_ollama_model_and_calibration(settings):
    seed = {"model_tag": "qwen2.5-coder:7b", "gen_tok_s": 23.5, "prefill_tok_s": 410}
    (settings.data_dir / "settings.seed.json").write_text(json.dumps(seed), encoding="utf-8")
    with start(settings) as c, ollama_up(settings):
        body = c.get("/api/health").json()
    assert body["ollama"] == {
        "reachable": True, "version": "0.40.5", "model": "qwen2.5-coder:7b", "tok_s": 23.5,
        "cpu_only": True,
    }


def test_health_cpu_only_follows_ai_force_cpu(client, session_factory, settings):
    write_settings(session_factory, {"ai_force_cpu": False})
    with ollama_up(settings):
        assert client.get("/api/health").json()["ollama"]["cpu_only"] is False


def test_health_falls_back_to_installed_allow_listed_model(client, session_factory, settings):
    write_settings(session_factory, {"model_tag": "qwen2.5-coder:1.5b"})  # chosen, not installed
    with ollama_up(settings):
        assert client.get("/api/health").json()["ollama"]["model"] == "qwen2.5-coder:7b"


def test_health_when_schema_mismatch(settings):
    stamp_schema_version(settings.db_path, 99)
    with start(settings) as c, ollama_down(settings):
        r = c.get("/api/health")
    assert r.status_code == 200
    body = r.json()
    assert body["status"] == "degraded" and body["db"] is True and body["schema_ok"] is False
    assert body["ollama"]["cpu_only"] is True and body["ollama"]["tok_s"] is None
    assert body["bandit"] == {"available": True, "version": "1.9.4"}


def test_health_reflects_capabilities_file(settings, capabilities_file):
    capabilities_file.write_text(json.dumps(SEMGREP_CAPS), encoding="utf-8")
    with start(settings) as c, ollama_down(settings):
        body = c.get("/api/health").json()
    assert body["semgrep"] == {"available": True, "version": "1.181.0", "reason": None}
    assert body["bandit"] == {"available": False, "version": None}


def test_post_health_is_405_envelope(client):
    r = client.post("/api/health")
    assert r.status_code == 405
    err = r.json()["error"]
    assert err["code"] == "method_not_allowed" and "GET" in err["hint"]


def test_categories_are_twelve_in_order_with_bandit_detectors(client):
    r = client.get("/api/categories")
    assert r.status_code == 200
    items = r.json()
    assert [i["id"] for i in items] == [c.value for c in REAL_CATEGORIES]
    expected_keys = {"id", "label", "owasp", "description", "available", "detectors"}
    assert all(set(i) == expected_keys for i in items)
    by_id = {i["id"]: i for i in items}
    assert by_id["injection"]["label"] == "Injection / SQL injection"
    assert by_id["injection"]["owasp"] == "A03:2021"
    assert by_id["injection"]["detectors"] == ["bandit"] and by_id["injection"]["available"]
    assert {i["id"] for i in items if i["available"]} == {
        "injection", "payload_svg", "jwt", "session", "dos", "exposure", "protocols",
    }
    assert by_id["rate_limit"]["available"] is False and by_id["rate_limit"]["detectors"] == []


def test_categories_add_semgrep_when_available(settings, capabilities_file):
    capabilities_file.write_text(json.dumps(SEMGREP_CAPS), encoding="utf-8")
    with start(settings) as c:
        by_id = {i["id"]: i for i in c.get("/api/categories").json()}
    assert by_id["injection"]["detectors"] == ["semgrep"]
    assert by_id["api_auth"]["detectors"] == ["semgrep"] and by_id["api_auth"]["available"]
    assert by_id["rate_limit"]["available"] is False and by_id["mfa"]["available"] is False


def test_categories_work_even_on_schema_mismatch(settings):
    stamp_schema_version(settings.db_path, 99)
    with start(settings) as c:
        assert len(c.get("/api/categories").json()) == 12
```

- [ ] **Step 2: Run them to verify they fail**

Run: `uv run pytest tests/integration/test_system_health.py -v`
Expected: `10 failed` — `GET /api/health` and `GET /api/categories` hit the API fallback and return 404 (`assert 404 == 200`).

- [ ] **Step 3: Write system.py (health and categories)**

`backend/app/api/system.py`:

```python
"""System endpoints: /api/health, /api/categories (B-14 adds GET/PATCH /api/settings here)."""

from fastapi import APIRouter, Request
from sqlalchemy import Engine
from sqlalchemy.exc import SQLAlchemyError
from starlette.concurrency import run_in_threadpool

from app.api.deps import CapabilitiesDep, SettingsDep
from app.api.schemas import (
    CategoryOut,
    HealthOut,
    OllamaStatusOut,
    SemgrepStatusOut,
    ToolStatusOut,
)
from app.capabilities import probe_ollama
from app.db.settings_store import SETTINGS_DEFAULTS, read_settings
from app.findings.categories import CATEGORY_META, REAL_CATEGORIES, detectors_for

router = APIRouter(prefix="/api", tags=["system"])


def _db_ping(engine: Engine) -> bool:
    try:
        with engine.connect() as conn:
            conn.exec_driver_sql("SELECT 1")
    except SQLAlchemyError:
        return False
    return True


def _as_tok_s(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value)


@router.get("/health", response_model=HealthOut)
async def health(request: Request, settings: SettingsDep, caps: CapabilitiesDep) -> HealthOut:
    state = request.app.state
    db_ok = await run_in_threadpool(_db_ping, state.engine)
    schema_ok = bool(state.schema_ok) and state.session_factory is not None
    if schema_ok:
        stored = await run_in_threadpool(read_settings, state.session_factory)
    else:
        stored = dict(SETTINGS_DEFAULTS)
    ollama = await probe_ollama(settings.ollama_url)
    chosen = stored.get("model_tag")
    model = chosen if isinstance(chosen, str) and chosen in ollama["models"] else ollama["model"]
    return HealthOut(
        status="ok" if db_ok and schema_ok else "degraded",
        db=db_ok,
        schema_ok=schema_ok,
        data_dir=str(settings.data_dir),
        ollama=OllamaStatusOut(
            reachable=ollama["reachable"],
            version=ollama["version"],
            model=model,
            tok_s=_as_tok_s(stored.get("gen_tok_s")),
            cpu_only=bool(stored.get("ai_force_cpu", True)),
        ),
        semgrep=SemgrepStatusOut(
            available=caps.semgrep_available,
            version=caps.semgrep_version,
            reason=caps.semgrep_reason,
        ),
        bandit=ToolStatusOut(available=caps.bandit_available, version=caps.bandit_version),
    )


@router.get("/categories", response_model=list[CategoryOut])
async def list_categories(caps: CapabilitiesDep) -> list[CategoryOut]:
    items: list[CategoryOut] = []
    for category in REAL_CATEGORIES:
        meta = CATEGORY_META[category]
        detectors = detectors_for(
            category, bandit=caps.bandit_available, semgrep=caps.semgrep_available
        )
        items.append(
            CategoryOut(
                id=category.value,
                label=meta["label"],
                owasp=meta["owasp"],
                description=meta["description"],
                available=bool(detectors),
                detectors=detectors,
            )
        )
    return items
```

- [ ] **Step 4: Include the router in main.py**

In `backend/app/main.py` add this import as the first line of the `app.` import block (directly above `from app.capabilities import load_capabilities`; ruff's isort rule wants `app.api` before `app.capabilities`):

```python
from app.api import system
```

and replace the `register_routers` function with:

```python
def register_routers(app: FastAPI) -> None:
    """One include_router line per API module; parts I and P add uploads, scans, findings."""
    app.include_router(system.router)
```

- [ ] **Step 5: Run the tests to verify they pass**

Run: `uv run pytest tests/integration/test_system_health.py -v`
Expected: `10 passed`

Run: `uv run pytest -q`
Expected: all green (B-12's `test_main.py` still passes: `/api/nowhere` is still a 404, `/api/health` is now routed).

Run: `uv run ruff check .`
Expected: `All checks passed!`

Run: `uv run python -m uvicorn app.main:app --host 127.0.0.1 --port 8000` in one terminal, then `curl -s http://127.0.0.1:8000/api/health` in another
Expected: one JSON line with `"status":"ok"`, `"schema_ok":true`, a `"bandit"` object with the real installed version, and `"reachable":false` for Ollama unless it is running; Ctrl+C the server.

- [ ] **Step 6: Commit**

```bash
git add backend/app/api/system.py backend/app/main.py backend/tests/integration/test_system_health.py
git commit -m "feat: GET /api/health and GET /api/categories with capability-derived detectors

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---

### Task B-14: Settings endpoints — `GET /api/settings` and `PATCH /api/settings`

**Files:**
- Modify: `backend/app/api/system.py` (two routes appended)
- Test: `backend/tests/integration/test_system_settings.py`

**Interfaces:**
- Consumes: `SessionFactoryDep` (B-12); `SettingsOut`, `SettingsPatch` (B-10); `SETTINGS_DEFAULTS`, `read_settings`, `write_settings` (B-11); `ApiError` (B-04); `stamp_schema_version` (B-12 helpers).
- Produces: `GET /api/settings` → `SettingsOut` (defaults overlaid with stored values; extra stored keys such as `gen_tok_s` are not exposed); `PATCH /api/settings` with any subset → persists only the keys present in the body (`model_dump(exclude_unset=True)`, so `"model_tag": null` clears the model) and returns the full `SettingsOut`; an empty body is 422 `validation_error` with a hint listing the keys; bad values are 422 via `SettingsPatch`; on schema mismatch both answer 503 `schema_mismatch` through `SessionFactoryDep`. Route functions `show_settings`, `update_settings`.

- [ ] **Step 1: Write the failing tests**

`backend/tests/integration/test_system_settings.py`:

```python
import pytest
from fastapi.testclient import TestClient

from app.config import Settings
from app.db.session import SCHEMA_HINT
from app.db.settings_store import read_settings, write_settings
from app.main import create_app
from tests.helpers import stamp_schema_version

UI_HEADERS = {"X-VibeScan": "1"}
DEFAULTS = {
    "model_tag": None, "ai_force_cpu": True, "allow_dns_live": False,
    "ai_time_budget_min": 10, "retention_hours": 24,
}


def start(settings: Settings) -> TestClient:
    return TestClient(create_app(settings), base_url="http://127.0.0.1", headers=UI_HEADERS)


def test_get_returns_defaults_and_only_contract_keys(client, session_factory):
    assert client.get("/api/settings").json() == DEFAULTS
    write_settings(session_factory, {"gen_tok_s": 23.5})  # calibration data is not a user setting
    assert client.get("/api/settings").json() == DEFAULTS


def test_patch_subset_is_persisted_and_returned_in_full(client, session_factory):
    r = client.patch("/api/settings", json={"ai_force_cpu": False, "ai_time_budget_min": 25})
    assert r.status_code == 200
    assert r.json() == {**DEFAULTS, "ai_force_cpu": False, "ai_time_budget_min": 25}
    assert client.get("/api/settings").json() == r.json()
    stored = read_settings(session_factory)
    assert stored["ai_force_cpu"] is False and stored["ai_time_budget_min"] == 25
    assert stored["retention_hours"] == 24  # untouched keys stay at defaults


def test_patch_model_tag_set_and_clear(client):
    r = client.patch("/api/settings", json={"model_tag": "qwen2.5-coder:1.5b"})
    assert r.json()["model_tag"] == "qwen2.5-coder:1.5b"
    r = client.patch("/api/settings", json={"model_tag": None})
    assert r.status_code == 200 and r.json()["model_tag"] is None
    assert client.get("/api/settings").json()["model_tag"] is None


def test_settings_survive_restart(settings):
    with start(settings) as c:
        assert c.patch("/api/settings", json={"retention_hours": 72}).status_code == 200
    with start(settings) as c:
        assert c.get("/api/settings").json()["retention_hours"] == 72


@pytest.mark.parametrize(
    "body",
    [
        {"model_tag": "llama3.2:3b"},
        {"ai_time_budget_min": 0},
        {"retention_hours": 1000},
        {"bogus": 1},
        {"ai_force_cpu": "yes"},
    ],
)
def test_patch_rejects_invalid_values_with_422(client, body):
    r = client.patch("/api/settings", json=body)
    assert r.status_code == 422
    assert r.json()["error"]["code"] == "validation_error"
    assert client.get("/api/settings").json() == DEFAULTS  # nothing persisted


def test_patch_empty_body_is_422_with_key_list(client):
    r = client.patch("/api/settings", json={})
    assert r.status_code == 422
    err = r.json()["error"]
    assert err["code"] == "validation_error" and "model_tag" in err["hint"]


def test_patch_needs_client_header_and_json_content_type(client):
    r = client.patch("/api/settings", json={"retention_hours": 2}, headers={"X-VibeScan": "0"})
    assert r.status_code == 403 and r.json()["error"]["code"] == "missing_client_header"
    r = client.patch(
        "/api/settings",
        content=b"retention_hours=2",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    assert r.status_code == 415 and r.json()["error"]["code"] == "unsupported_media_type"
    assert client.get("/api/settings").json()["retention_hours"] == 24


def test_settings_endpoints_return_503_on_schema_mismatch(settings):
    stamp_schema_version(settings.db_path, 99)
    with start(settings) as c:
        responses = [c.get("/api/settings"), c.patch("/api/settings", json={"retention_hours": 2})]
    for r in responses:
        assert r.status_code == 503
        err = r.json()["error"]
        assert err["code"] == "schema_mismatch" and err["hint"] == SCHEMA_HINT and err["message"]


def test_corrupt_seed_file_does_not_break_startup(settings):
    seed = settings.data_dir / "settings.seed.json"
    seed.write_bytes(b'{"model_tag": "qwen2.5-coder:7b", "gen_tok_s": 2')  # killed mid-write
    with start(settings) as c:
        assert c.app.state.schema_ok is True
        assert c.get("/api/settings").json() == DEFAULTS
```

- [ ] **Step 2: Run them to verify they fail**

Run: `uv run pytest tests/integration/test_system_settings.py -v`
Expected: `13 failed` — every `/api/settings` call returns 404 from the API fallback (`assert 404 == 200` / `assert 404 == 422` / `assert 404 == 503`).

- [ ] **Step 3: Add the settings routes to system.py**

Change the module docstring's first line in `backend/app/api/system.py` to:

```python
"""System endpoints: /api/health, /api/categories, GET/PATCH /api/settings."""
```

Change these three import lines:

```python
from app.api.deps import CapabilitiesDep, SessionFactoryDep, SettingsDep
from app.api.schemas import (
    CategoryOut,
    HealthOut,
    OllamaStatusOut,
    SemgrepStatusOut,
    SettingsOut,
    SettingsPatch,
    ToolStatusOut,
)
from app.db.settings_store import SETTINGS_DEFAULTS, read_settings, write_settings
```

and add, right after `from app.db.settings_store import ...`:

```python
from app.errors import ApiError
```

Append at the end of the file:

```python
@router.get("/settings", response_model=SettingsOut)
async def show_settings(session_factory: SessionFactoryDep) -> SettingsOut:
    values = await run_in_threadpool(read_settings, session_factory)
    return SettingsOut.model_validate(values)


@router.patch("/settings", response_model=SettingsOut)
async def update_settings(patch: SettingsPatch, session_factory: SessionFactoryDep) -> SettingsOut:
    changes = patch.model_dump(exclude_unset=True)
    if not changes:
        raise ApiError(
            422,
            "validation_error",
            "Empty settings patch",
            "Send at least one of: " + ", ".join(SETTINGS_DEFAULTS),
        )
    values = await run_in_threadpool(write_settings, session_factory, changes)
    return SettingsOut.model_validate(values)
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `uv run pytest tests/integration/test_system_settings.py -v`
Expected: `13 passed`

Run: `uv run ruff check .`
Expected: `All checks passed!`

- [ ] **Step 5: Commit**

```bash
git add backend/app/api/system.py backend/tests/integration/test_system_settings.py
git commit -m "feat: GET/PATCH /api/settings persisted in the settings table

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---

### Task B-15: Green gate and backend developer note

**Files:**
- Create: `backend/README.md`

**Interfaces:**
- Consumes: everything in B-01..B-14.
- Produces: a lint-clean, fully passing backend core and a short note telling the next engineer how to run tests and the dev server. No code changes; if the gate fails, fix the owning task's code under its own tests before writing the note.

- [ ] **Step 1: Run the full gate**

Run: `uv run ruff check .`
Expected: `All checks passed!`

Run: `uv run pytest -q`
Expected: last line `<N> passed` (plus `1 skipped` when the semgrep extra is absent); no warnings about unawaited coroutines or unclosed engines. Roughly: helpers 2, config 6, ids 3, errors 6, models 5, session 5, security 24, capabilities 21, categories 5, schemas 29, settings_store 14, deps 3, main 10, system health 10, system settings 13.

Run: `uv run pytest -q -p no:randomly tests/integration` twice in a row
Expected: both green (every test owns a fresh `tmp_data_dir`; nothing leaks between runs or into `<repo>/data`).

Run (from the repo root): `git status --short`
Expected: only `backend/README.md` once Step 2 is written; `backend/.venv/` and `data/` never appear (they are git-ignored; if they do, stop and fix the root `.gitignore` before committing).

- [ ] **Step 2: Write the developer note**

`backend/README.md`:

```markdown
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
    app/api/             schemas.py (Pydantic), deps.py (request.app.state), system.py (/api/health, /api/categories, /api/settings)
    app/db/              models.py, session.py (WAL + PRAGMA user_version guard), settings_store.py
    app/security.py      LocalOnlyMiddleware, SecurityHeadersMiddleware
    app/capabilities.py  capabilities.json loader, Bandit/Semgrep/Ollama probes
    app/findings/        categories.py (the 12 categories)
    tests/               conftest.py fixtures: tmp_data_dir, settings, app, client, session_factory

## Database

SQLite at `data/vibescan.db`, `PRAGMA user_version` = `app.db.session.SCHEMA_VERSION`. A file from
another version makes the server start in degraded mode: `/api/health` reports `schema_ok: false`
and database-backed routes answer `503 schema_mismatch`. There are no migrations: delete
`data/vibescan.db` (it is a cache) and rescan.
```

- [ ] **Step 3: Verify the note's commands**

Run: `uv run python -c "import app.main; print('import ok')"`
Expected: `import ok` (the module-level `app = create_app()` builds against the real `data/` dir).

Run: `uv run ruff check .`
Expected: `All checks passed!` (README is Markdown; this confirms nothing else changed.)

- [ ] **Step 4: Commit**

```bash
git add backend/README.md
git commit -m "docs: backend developer note (tests, lint, dev server, degraded mode)

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---

## Self-review (writer's checklist, done)

- Spec coverage for this part: §4 (loopback bind, docs disabled, `app.frontend`, hardening headers and guards, no CORS) → B-07, B-12; §6 (tables, pragmas, `user_version` guard, `schema_mismatch` hint) → B-05, B-06, B-12, B-14; §7 health/categories/settings rows → B-13, B-14; capabilities probe and allow-list → B-08; uploads, scans, findings, jobs → later parts (I, P), which add one `include_router` line each to `register_routers`.
- Type consistency: `SessionFactory(engine)` is a function returning `sessionmaker[Session]` everywhere (B-06, B-11, B-12, B-13); `Capabilities` field names match between B-08 and B-13; `SCHEMA_HINT` is the single hint string (B-06, B-12, B-14); `REAL_CATEGORIES` order drives both `GET /api/categories` and `ScanCreateIn` validation.
- Review Focus mapping: 1 → B-06 `test_db_path_with_spaces_and_unicode`; 2 → B-12 `test_schema_mismatch_keeps_server_alive`, B-13 `test_health_when_schema_mismatch`, B-14 `test_settings_endpoints_return_503_on_schema_mismatch`; 3 → B-08 `test_corrupt_json_falls_back_to_probe_instead_of_crashing`; 4 → B-11 `test_seed_corrupt_file_is_ignored`, B-14 `test_corrupt_seed_file_does_not_break_startup`; 5 → B-08 `test_probe_ollama_non_ollama_service_is_unreachable`, `test_probe_ollama_timeout_is_unreachable`.
- Names defined beyond the contract (each declared in its task's Produces block): `error_response`, `HTTP_STATUS_CODES` (B-04); `UTCDateTime`, `utcnow` (B-05); `SCHEMA_HINT` (B-06); `host_without_port`, `NO_CACHE_PATHS`, `LocalOnlyMiddleware.check` (B-07); `MISSING_REASON`, `Capabilities.to_dict` (B-08); `REAL_CATEGORIES`, `BANDIT_CATEGORIES`, `NO_SEMGREP_RULES`, `detectors_for` (B-09); `SemgrepStatusOut`, `ErrorDetail`, `SEVERITIES`, `FINDING_STATUSES`, `REAL_CATEGORY_IDS` (B-10); `SETTINGS_DEFAULTS`, `SEED_KEYS`, `read_settings`, `write_settings`, `seed_settings_if_empty` (B-11); `get_capabilities`, `SettingsDep`, `SessionFactoryDep`, `CapabilitiesDep`, `build_lifespan`, `register_routers`, `register_api_fallback`, `app.state.engine/schema_ok/schema_error/capabilities`, `stamp_schema_version`, `capabilities_file` (B-12).
