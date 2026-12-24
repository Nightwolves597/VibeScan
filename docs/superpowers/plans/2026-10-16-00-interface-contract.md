# M0+M1 Interface Contract (binding for every task in every plan part)

> **Design pass (2026-10-29):** `2026-10-29-00-design-pass-contract.md` extends this contract (schema v2, projects, stats, filters, settings, coverage reasons). Where the two differ, the addendum wins; the backend plan `2026-10-29-01-design-pass-backend.md` records the decisions it took where the addendum left a choice.

Spec: `docs/superpowers/specs/2026-10-16-vibescan-design.md`. This contract fixes names, signatures, shapes and paths so that tasks written by different people fit together. If a task needs something not listed here, it must define it in its own **Interfaces → Produces** block and must not rename anything listed here.

Scope of M0+M1: fresh clone → `setup` → `run` → browser opens → upload a zip → Full scan with **Bandit only** (Semgrep, AI, network, email are later plans; the skeleton only *probes* whether Semgrep/Ollama exist) → findings list and detail in the Flutter UI → cancel / delete. Everything local, nothing executed from the upload.

## Repo paths

```
backend/pyproject.toml  backend/uv.lock  backend/.python-version (contains: 3.13)
backend/app/__init__.py
backend/app/main.py          create_app() -> FastAPI ; app = create_app()
backend/app/config.py        Settings, get_settings()
backend/app/ids.py           new_id() -> str (26 lowercase hex, time-ordered) ; short_id() -> str (8 lowercase hex)
backend/app/errors.py        ApiError, install_error_handlers(app)
backend/app/security.py      LocalOnlyMiddleware, SecurityHeadersMiddleware
backend/app/capabilities.py  Capabilities, load_capabilities(), probe_bandit(), probe_ollama()
backend/app/db/__init__.py
backend/app/db/models.py     Base, Setting, Upload, Scan, ScanFile, Finding, ScanEvent
backend/app/db/session.py    SCHEMA_VERSION = 2, make_engine(db_path), init_db(engine), SessionFactory
backend/app/api/__init__.py
backend/app/api/schemas.py   Pydantic response/request models (below)
backend/app/api/system.py    router: GET /api/health, GET /api/categories, GET /api/settings, PATCH /api/settings
backend/app/api/uploads.py   router: POST /api/uploads
backend/app/api/scans.py     router: POST /api/scans, GET /api/scans, GET /api/scans/{scan_id}, POST .../cancel, DELETE, GET .../findings, GET .../diagnostics
backend/app/api/findings.py  router: GET /api/findings/{finding_id}, PATCH /api/findings/{finding_id}
backend/app/jobs/__init__.py
backend/app/jobs/cancel.py   CancelToken
backend/app/jobs/procs.py    ProcResult, run_hardened(), scanner_env(), venv_python()
backend/app/jobs/runner.py   JobRunner
backend/app/jobs/pipeline.py run_scan(), emit()
backend/app/intake/__init__.py
backend/app/intake/limits.py Limits (dataclass), limits_from_settings()
backend/app/intake/sniff.py  Kind, detect_kind()
backend/app/intake/receive.py save_upload_stream()
backend/app/intake/prewalk.py Entry, Skipped, PrewalkResult, UploadRejected, normalise_name(), check_name(), prewalk()
backend/app/intake/extract.py ExtractStats, BombDetected, extract()
backend/app/intake/quarantine.py quarantine_scanner_configs()
backend/app/intake/workspace.py Workspace, create_workspace(), make_readonly(), remove_tree()
backend/app/intake/inventory.py FileInfo, LANGUAGE_BY_EXT, build_inventory()
backend/app/scanners/__init__.py
backend/app/scanners/bandit_runner.py run_bandit()
backend/app/scanners/parsers.py BanditIssue, parse_bandit_json()
backend/app/findings/__init__.py
backend/app/findings/categories.py Category, CATEGORY_META, CWE_TO_CATEGORY, BANDIT_TEST_TO_CATEGORY, category_for_bandit()
backend/app/findings/schema.py FindingDraft
backend/app/findings/normalize.py normalize_bandit(), read_context()
backend/app/findings/dedupe.py fingerprint(), dedupe()
backend/app/findings/scoring.py SEVERITY_WEIGHTS, CONFIDENCE_FACTORS, compute_summary()
backend/rules/bandit.yaml                 Bandit config passed with -c (skips nothing; sets no excludes)
backend/rules/custom/smoke.yaml           one trivial Semgrep rule used only by the setup capability smoke test
backend/static/web/                       committed Flutter build output (+ .build-stamp)
backend/tests/conftest.py                 fixtures: tmp_data_dir, settings, app, client, session_factory
backend/tests/unit/…  backend/tests/integration/…  backend/tests/smoke/…
backend/tests/fixtures/projects/flask-vibe/      intentionally vulnerable Flask app (source files only, no zip committed)
backend/tests/fixtures/projects/clean-control/   clean Flask app (zero HIGH/CRITICAL expected)
backend/tests/fixtures/smoke/vuln.py             one-file target for the setup smoke scans
scripts/fetch_rules.py  scripts/pull_model.py  scripts/calibrate.py  scripts/smoke_test.py  scripts/doctor.py
scripts/build_frontend.sh  scripts/build_frontend.ps1
setup.cmd  setup.ps1  run.cmd  run.ps1  setup.sh  run.sh
frontend/pubspec.yaml  frontend/web/index.html  frontend/web/flutter_bootstrap.js  frontend/web_dev_config.yaml
frontend/lib/main.dart  frontend/lib/app.dart
frontend/lib/core/{api_client,models,providers,theme,responsive,format}.dart
frontend/lib/features/dashboard/dashboard_page.dart
frontend/lib/features/scan_new/new_scan_page.dart
frontend/lib/features/scan_progress/scan_page.dart
frontend/lib/features/findings/{findings_page,finding_detail_page,finding_tile,severity_badge}.dart
frontend/lib/features/settings/settings_page.dart
frontend/lib/features/shell/app_shell.dart
frontend/assets/fonts/{Inter-*.ttf,JetBrainsMono-*.ttf}  frontend/assets/lottie/{radar_scan,success_check,empty_box}.json  frontend/assets/lottie/LICENSES.md
.github/workflows/ci.yml
```

Data root (git-ignored): `<repo>/data/` → `data/vibescan.db`, `data/uploads/`, `data/ws/<short_id>/{src,scratch}`, `data/logs/`, `data/capabilities.json`, `data/models/` (Ollama models). Override with env `VIBESCAN_DATA_DIR`.

## Python toolchain and dependencies

- Python 3.13 via uv. `backend/pyproject.toml` uses hatchling, `[tool.hatch.build.targets.wheel] packages = ["app"]`, `requires-python = ">=3.12,<3.14"` (3.14 excluded; see B-01 ruling).
- Core deps (pin with `>=` floors at these versions): fastapi 0.138.0 (upper bound `<1`; semgrep 1.181.0 pins `opentelemetry-api<1.38`, which excludes fastapi ≥0.143 — uv selected 0.141.1), starlette 1.8.0 (`<2`; selected 1.9.0), uvicorn 0.54.0, pydantic 2.14.1, pydantic-settings 2.16.0, sqlalchemy 2.1.4, python-multipart 0.0.32, httpx 0.28.1, psutil 7.2.2, defusedxml 0.7.1, puremagic 2.2.0, pathspec 1.1.1, regex (latest), bandit 1.9.4, `pywin32>=311; sys_platform == 'win32'`.
- Optional extra: `[project.optional-dependencies] semgrep = ["semgrep>=1.181.0,!=1.179.0,<2; platform_machine != 'ARM64'"]`.
- Dev group `[dependency-groups] dev = [pytest>=9.1, pytest-asyncio>=1.4, ruff>=0.17, respx>=0.22]`. Ruff: `line-length = 100`, rules `E F I B UP`, `[tool.ruff.lint.per-file-ignores] "tests/**" = ["E501"]` (test files may exceed 100 chars; app/ and scripts/ must wrap).
- Commands: `cd backend && uv sync --frozen --extra semgrep` (dev adds the dev group by default), tests `uv run pytest -q`, lint `uv run ruff check .`.
- Run server (dev): `cd backend && uv run python -m uvicorn app.main:app --host 127.0.0.1 --port 8000`. Run scripts in production use `backend/.venv/bin/python` (POSIX) or `backend\.venv\Scripts\python.exe` (Windows) directly, never `uv run`.

## config.py

```python
from functools import lru_cache
from pathlib import Path
from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict

REPO_ROOT = Path(__file__).resolve().parents[2]

class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="VIBESCAN_", env_file=REPO_ROOT / "backend" / ".env", extra="ignore")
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
    def db_path(self) -> Path: return self.data_dir / "vibescan.db"
    @property
    def uploads_dir(self) -> Path: return self.data_dir / "uploads"
    @property
    def ws_dir(self) -> Path: return self.data_dir / "ws"
    @property
    def logs_dir(self) -> Path: return self.data_dir / "logs"
    @property
    def capabilities_path(self) -> Path: return self.data_dir / "capabilities.json"
    @property
    def static_dir(self) -> Path: return REPO_ROOT / "backend" / "static" / "web"
    @property
    def rules_dir(self) -> Path: return REPO_ROOT / "backend" / "rules"

    def ensure_dirs(self) -> None: ...  # mkdir -p data_dir, uploads_dir, ws_dir, logs_dir

@lru_cache
def get_settings() -> Settings: ...
```

Tests set `VIBESCAN_DATA_DIR` to a tmp dir and call `get_settings.cache_clear()`.

## errors.py

```python
class ApiError(Exception):
    def __init__(self, status: int, code: str, message: str, hint: str = ""): ...
def install_error_handlers(app: FastAPI) -> None  # ApiError -> JSON {"error": {"code","message","hint"}} with status; RequestValidationError -> 422 code "validation_error"; unhandled -> 500 code "internal_error" (message generic, details logged)
```

Error codes used in M0+M1: `bad_host`, `missing_client_header`, `cross_site_blocked`, `unsupported_media_type`, `upload_too_large`, `unsupported_type`, `archive_rejected`, `not_found`, `conflict`, `schema_mismatch`, `validation_error`, `internal_error`.

## security.py

```python
ALLOWED_HOSTS = {"127.0.0.1", "localhost", "[::1]"}
CLIENT_HEADER = "x-vibescan"   # value must be "1"
MUTATING = {"POST", "PUT", "PATCH", "DELETE"}

class LocalOnlyMiddleware(BaseHTTPMiddleware):
    # 1. Host header (without port) must be in ALLOWED_HOSTS else 400 bad_host
    # 2. For MUTATING requests: header X-VibeScan: 1 required else 403 missing_client_header
    # 3. If Sec-Fetch-Site header present and not in {"same-origin","none"} -> 403 cross_site_blocked
    # 4. For MUTATING requests with a body: Content-Type must start with application/json or multipart/form-data else 415 unsupported_media_type

CSP = "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; worker-src 'self' blob:"

class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    # adds Content-Security-Policy: CSP, X-Content-Type-Options: nosniff, Referrer-Policy: no-referrer, X-Frame-Options: DENY
    # adds Cache-Control: max-age=0, must-revalidate when path in {"/", "/index.html", "/flutter_bootstrap.js", "/version.json"}
```

## main.py

```python
def create_app(settings: Settings | None = None) -> FastAPI
# - settings = settings or get_settings(); settings.ensure_dirs()
# - FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
# - lifespan: engine = make_engine(settings.db_path); init_db(engine); app.state.session_factory = SessionFactory(engine); app.state.settings = settings; app.state.runner = JobRunner(app.state.session_factory, settings); await runner.start(); yield; await runner.stop()
# - add_middleware(SecurityHeadersMiddleware); add_middleware(LocalOnlyMiddleware); add_middleware(RequestBodyLimitMiddleware, max_body_size=settings.max_upload_bytes + 1024*1024)   (from starlette.middleware.body_limit)
# - install_error_handlers(app); include routers system, uploads, scans, findings (all paths already start with /api)
# - if settings.static_dir.is_dir(): app.frontend("/", directory=str(settings.static_dir), fallback="index.html")
app = create_app()
```

Dependencies for routers: `get_session_factory(request) -> SessionFactory`, `get_app_settings(request) -> Settings`, `get_runner(request) -> JobRunner` read from `request.app.state`.

## ids.py

```python
def new_id() -> str      # f"{int(time.time()*1000):012x}{secrets.token_hex(7)}"  -> 26 chars
def short_id() -> str    # secrets.token_hex(4) -> 8 chars
```

## db/models.py (SQLAlchemy 2.1, `Mapped[...]` / `mapped_column`)

Status/enum values are plain `str` columns with these allowed values:
- Upload.kind: `zip | tgz | tar | single`; Upload.status: `received | accepted | rejected`
- Scan.mode: `targeted | full | network | email`; Scan.status: `queued | running | done | failed | cancelled`; Scan.phase: `queued | extract | inventory | bandit | semgrep | analyzers | ai_triage | ai_review | summary | done`
- Finding.severity: `critical | high | medium | low | info`; Finding.confidence: `high | medium | low`; Finding.source_tool: `semgrep | bandit | analyzer | ai | network | emailauth`; Finding.status: `open | confirmed | fixed | false_positive | accepted_risk | dismissed`
- ScanEvent.level: `info | warn | error`

```python
class Base(DeclarativeBase): pass

class Setting(Base):            # settings
    key: Mapped[str] = mapped_column(primary_key=True)
    value_json: Mapped[str]
    updated_at: Mapped[datetime]

class Upload(Base):             # uploads
    id: Mapped[str] = mapped_column(primary_key=True)          # new_id()
    display_name: Mapped[str]
    size_bytes: Mapped[int]
    sha256: Mapped[str]
    kind: Mapped[str]
    status: Mapped[str]
    reject_reason: Mapped[str | None]
    entry_count: Mapped[int]
    declared_bytes: Mapped[int]
    skipped_json: Mapped[str]                                   # json list of {"name","reason"}
    stored_path: Mapped[str | None]                             # archive file path until extracted, then None
    created_at: Mapped[datetime]

class Scan(Base):               # scans
    id: Mapped[str] = mapped_column(primary_key=True)
    upload_id: Mapped[str | None] = mapped_column(ForeignKey("uploads.id", ondelete="SET NULL"))
    mode: Mapped[str]
    categories_json: Mapped[str]                                # json list of category ids
    status: Mapped[str]
    phase: Mapped[str]
    progress_pct: Mapped[int]
    workspace_path: Mapped[str | None]
    model_tag: Mapped[str | None]
    capabilities_json: Mapped[str]                              # snapshot of Capabilities
    routes_json: Mapped[str]                                    # "[]" in M1
    ai_stats_json: Mapped[str]                                  # "{}" in M1
    network_json: Mapped[str]                                   # "{}" in M1
    summary_json: Mapped[str]                                   # compute_summary() output or "{}"
    error_text: Mapped[str | None]
    created_at: Mapped[datetime]
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]

class ScanFile(Base):           # scan_files
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    rel_path: Mapped[str]; language: Mapped[str | None]; framework_hints: Mapped[str]  # json list
    size_bytes: Mapped[int]; line_count: Mapped[int]; skipped_reason: Mapped[str | None]

class Finding(Base):            # findings ; UniqueConstraint("scan_id","fingerprint"); Index("ix_findings_scan_sev","scan_id","severity"); Index("ix_findings_scan_cat","scan_id","category")
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    fingerprint: Mapped[str]; category: Mapped[str]; title: Mapped[str]
    severity: Mapped[str]; severity_static: Mapped[str | None]; severity_ai: Mapped[str | None]
    confidence: Mapped[str]; cwe: Mapped[str | None]; owasp: Mapped[str | None]
    file: Mapped[str | None]; line_start: Mapped[int | None]; line_end: Mapped[int | None]
    snippet: Mapped[str]; context_json: Mapped[str]              # json list[str], each ≤ 400 chars
    evidence_json: Mapped[str]; remediation: Mapped[str]
    source_tool: Mapped[str]; rule_id: Mapped[str]
    ai_verdict: Mapped[str | None]; ai_json: Mapped[str | None]; grounded: Mapped[bool | None]
    status: Mapped[str]; note: Mapped[str | None]
    created_at: Mapped[datetime]

class ScanEvent(Base):          # scan_events
    id: Mapped[int] = mapped_column(primary_key=True, autoincrement=True)
    scan_id: Mapped[str] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True)
    ts: Mapped[datetime]; phase: Mapped[str]; level: Mapped[str]; message: Mapped[str]; progress_pct: Mapped[int | None]
```

## db/session.py

```python
SCHEMA_VERSION = 2   # v1 forward-migrates via app/db/migrations.py; other versions -> schema_mismatch
class SchemaMismatch(Exception): ...
def make_engine(db_path: Path) -> Engine   # sqlite:///<path>, connect_args={"timeout": 30, "check_same_thread": False}; "connect" event sets PRAGMA journal_mode=WAL, synchronous=NORMAL, foreign_keys=ON
def init_db(engine: Engine) -> None        # Base.metadata.create_all; if PRAGMA user_version == 0: set to SCHEMA_VERSION; elif != SCHEMA_VERSION: raise SchemaMismatch
SessionFactory = sessionmaker[Session]     # sessionmaker(bind=engine, expire_on_commit=False)
def SessionFactory(engine) -> sessionmaker ... (a function returning the sessionmaker is acceptable; name it exactly SessionFactory)
```

All DB access from async endpoints happens through `await asyncio.to_thread(fn, ...)` or `starlette.concurrency.run_in_threadpool`; sessions are short-lived (`with session_factory() as s:`).

## jobs/cancel.py

```python
class CancelToken:
    def set(self) -> None
    def is_set(self) -> bool
```

## jobs/procs.py

```python
@dataclass
class ProcResult:
    returncode: int | None
    stdout: bytes
    stderr: bytes
    duration_s: float
    timed_out: bool = False
    killed_for_memory: bool = False
    cancelled: bool = False

def venv_python() -> str                   # sys.executable (the backend always runs from its venv)
def scanner_env(scratch: Path) -> dict[str, str]
# PATH = dirname(sys.executable) + os.defpath ; LANG=C.UTF-8 ; PYTHONDONTWRITEBYTECODE=1 ; PYTHONSAFEPATH=1 ; PYTHONIOENCODING=utf-8
# SEMGREP_SEND_METRICS=off ; SEMGREP_ENABLE_VERSION_CHECK=0 ; TEMP=TMP=TMPDIR=HOME=str(scratch)
# on win32 also: SYSTEMROOT, SYSTEMDRIVE copied from os.environ; USERPROFILE=HOMEPATH-less: USERPROFILE=str(scratch), HOMEDRIVE=scratch.drive, HOMEPATH=str(scratch)[len(drive):], APPDATA=LOCALAPPDATA=str(scratch)
# never copies *_PROXY, *_TOKEN, GIT_*, AWS_*, SSH_*

def run_hardened(argv: list[str], *, cwd: Path, timeout_s: int, env: dict[str, str], memory_cap_bytes: int, cancel: CancelToken | None = None, poll_s: float = 0.25) -> ProcResult
# subprocess.Popen(argv, cwd=cwd, env=env, stdin=DEVNULL, stdout=PIPE, stderr=PIPE, shell=False, close_fds=True,
#   start_new_session=True on POSIX ; creationflags=CREATE_NO_WINDOW|CREATE_NEW_PROCESS_GROUP on Windows)
# reader threads drain stdout/stderr; watchdog loop every poll_s: timeout -> kill_tree, timed_out=True ; psutil RSS of largest process in tree > memory_cap_bytes -> kill_tree, killed_for_memory=True ; cancel.is_set() -> kill_tree, cancelled=True
def kill_tree(proc: subprocess.Popen) -> None   # POSIX: os.killpg(proc.pid, SIGKILL) ; Windows: taskkill /PID <pid> /T /F ; then psutil children(recursive=True).kill() for survivors
def default_memory_cap() -> int                  # min(2 GiB, psutil.virtual_memory().total // 4)
```

## jobs/runner.py and jobs/pipeline.py

```python
class JobRunner:
    def __init__(self, session_factory, settings: Settings): ...
    async def start(self) -> None        # creates the single worker task
    async def stop(self) -> None         # cancels worker, awaits it
    async def enqueue(self, scan_id: str) -> None
    def request_cancel(self, scan_id: str) -> bool   # True if scan is queued/running
    def token_for(self, scan_id: str) -> CancelToken

# pipeline.py
def emit(session_factory, scan_id: str, phase: str, message: str, *, level: str = "info", progress_pct: int | None = None) -> None   # inserts ScanEvent, updates Scan.phase/progress_pct
def run_scan(scan_id: str, session_factory, settings: Settings, cancel: CancelToken) -> None   # synchronous; JobRunner calls it via asyncio.to_thread
# phases and progress: extract 5→20, inventory 20→30, bandit 30→80, summary 80→100
# on UploadRejected/BombDetected/exception: status failed, error_text set, phase kept, event level error
# on cancel: status cancelled
# always: upload archive deleted after successful extraction (Upload.stored_path = None); workspace kept (retention handled later)
```

Coverage dict produced by run_scan for `compute_summary`: `{category_id: "ran" | "partial" | "skipped" | "n/a"}`. In M1: Bandit-covered categories (`injection, xss_csrf_ssrf, payload_svg, jwt, session, dos, exposure, protocols`; xss_csrf_ssrf via B701-B704) → `"ran"` when Bandit ran, else `"skipped"`; `rate_limit, mfa, api_auth` → `"skipped"` (no detector yet); `email_auth` → `"n/a"`.

## intake

```python
# limits.py
@dataclass(frozen=True)
class Limits: max_upload_bytes: int; max_declared_bytes: int; max_entries: int; max_file_bytes: int; max_ratio: int; max_depth: int; max_path_chars: int
def limits_from_settings(s: Settings) -> Limits

# sniff.py
Kind = Literal["zip", "tgz", "tar", "single"]
class UnsupportedType(Exception): ...
SINGLE_FILE_EXTS = {".py",".js",".ts",".tsx",".jsx",".php",".rb",".go",".java",".dart",".yml",".yaml",".json",".env",".toml",".ini",".cfg",".html",".svg",".txt",".md",".sql",".sh",".ps1",".cmd",".dockerfile"}
def detect_kind(path: Path, filename: str) -> Kind   # puremagic magic bytes first (zip: PK\x03\x04 ; gzip: \x1f\x8b ; tar: 'ustar' at offset 257), then extension; text single files must have no NUL in first 8 KiB

# receive.py
class UploadTooLarge(Exception): ...
async def save_upload_stream(upload: UploadFile, dest: Path, max_bytes: int) -> tuple[int, str]   # reads 1 MiB chunks, writes dest, returns (size, sha256 hex); raises UploadTooLarge (dest removed)

# prewalk.py
SKIP_DIR_NAMES = {"node_modules",".git",".venv","venv","site-packages","dist","build",".next",".nuxt",".svelte-kit","coverage","__pycache__",".dart_tool","Pods","target","bin","obj"}
SKIP_FILE_SUFFIXES = (".min.js", ".map", ".d.ts")
NESTED_ARCHIVE_SUFFIXES = (".zip",".tar",".tar.gz",".tgz",".tar.bz2",".jar",".whl",".7z",".rar")
WINDOWS_RESERVED = {"CON","PRN","AUX","NUL"} | {f"COM{i}" for i in range(1,10)} | {f"LPT{i}" for i in range(1,10)}
@dataclass class Entry: name: str; size: int; compressed: int; is_dir: bool
@dataclass class Skipped: name: str; reason: str
@dataclass class PrewalkResult: entries: list[Entry]; skipped: list[Skipped]; declared_bytes: int; entry_count: int; nested_archives: list[str]
class UploadRejected(Exception): code: str = "archive_rejected"; message: str; hint: str
def normalise_name(raw: str) -> str          # bytes->str already done by zipfile/tarfile; replace "\\" with "/", strip leading "./" and "/", collapse "//"
def check_name(name: str, limits: Limits) -> str | None
#   raises UploadRejected on escape: absolute path, drive letter (r"^[A-Za-z]:"), UNC, any ".." component, depth > max_depth
#   returns skip reason string for: NUL/control char ("control_char"), reserved name ("windows_reserved"), trailing dot/space ("trailing_dot_space"), component > 255 ("component_too_long"), len(name) > max_path_chars ("path_too_long"), skip dir ("skipped_dir:<dirname>"), skip suffix ("skipped_suffix"), nested archive ("nested_archive")
#   returns None when accepted
def prewalk(archive: Path, kind: Kind, limits: Limits) -> PrewalkResult
#   zip: zipfile.ZipFile(archive).infolist(); reject encrypted (flag_bits & 0x1 -> "encrypted") ; symlink/device via (external_attr >> 16) & 0o170000 in {0o120000, 0o020000, 0o060000, 0o010000, 0o140000} -> skip "symlink_or_special"
#   tar: tarfile.open(archive).getmembers(); issym/islnk/isdev/isfifo -> skip "symlink_or_special"
#   casefold collisions -> skip the later one "casefold_collision" ; per-file size > max_file_bytes -> skip "file_too_large" ; ratio file_size/max(compress_size,1) > max_ratio -> skip "ratio_too_high" (zip only)
#   totals over accepted entries: entry_count > max_entries -> reject "too_many_files" ; declared_bytes > max_declared_bytes -> reject "too_large_uncompressed"
#   single: one Entry with the filename

# extract.py
@dataclass class ExtractStats: files_written: int; bytes_written: int
class BombDetected(Exception): ...
def extract(archive: Path, kind: Kind, pre: PrewalkResult, dest_src: Path, limits: Limits) -> ExtractStats
#   only entries in pre.entries; zip: zf.open(info) read 64 KiB chunks, running total > limits.max_declared_bytes or per-file > info.file_size -> BombDetected
#   tar: tarfile members filtered by pre.entries names; apply tarfile.data_filter(member, str(dest_src)) explicitly; stream member via extractfile() in 64 KiB chunks with the same counters
#   single: copy the file to dest_src/<filename>
#   never calls extractall; creates parent dirs; files written with mode 0o600 then make_readonly() applied by caller

# quarantine.py
QUARANTINE_FILES = {".semgrepignore", ".semgrep.yml", ".semgrep.yaml", ".bandit", "bandit.yaml"}
QUARANTINE_DIRS = {".semgrep"}
def quarantine_scanner_configs(src: Path) -> list[str]   # renames matches to "<name>.vibescan-quarantined" (dirs too); returns rel paths found

# workspace.py
@dataclass class Workspace: root: Path; src: Path; scratch: Path
def create_workspace(ws_dir: Path) -> Workspace     # root = ws_dir / short_id(); mkdir src, scratch; root mode 0o700
def make_readonly(src: Path) -> None                 # files 0o444, dirs 0o555 (Windows: os.chmod(p, stat.S_IREAD) on files; dirs unchanged)
def remove_tree(path: Path) -> None                  # shutil.rmtree(path, onexc=_chmod_and_retry) ; ignore if missing

# inventory.py
LANGUAGE_BY_EXT = {".py":"python",".js":"javascript",".mjs":"javascript",".cjs":"javascript",".ts":"typescript",".tsx":"typescript",".jsx":"javascript",".php":"php",".rb":"ruby",".go":"go",".java":"java",".kt":"kotlin",".dart":"dart",".yml":"yaml",".yaml":"yaml",".json":"json",".html":"html",".svg":"svg",".sql":"sql",".sh":"shell",".ps1":"powershell",".toml":"toml",".env":"dotenv",".ini":"ini",".cfg":"ini",".md":"markdown",".txt":"text"}
@dataclass class FileInfo: rel_path: str; language: str | None; framework_hints: list[str]; size_bytes: int; line_count: int; skipped_reason: str | None
def build_inventory(src: Path) -> list[FileInfo]
#   os.walk(followlinks=False); rel paths with "/" separators; binary (NUL in first 8 KiB) -> skipped_reason "binary"; size > 1 MiB -> "too_large"; otherwise count lines
#   framework_hints: "flask" if any file imports flask; "fastapi"; "django" (manage.py or settings.py with INSTALLED_APPS); "express" (package.json dependencies has express); "nextjs" (next in deps); detect from manifests/imports; empty list otherwise
```

## scanners

```python
# parsers.py
@dataclass class BanditIssue: test_id: str; test_name: str; severity: str; confidence: str; text: str; filename: str; line_number: int; line_range: list[int]; code: str; cwe_id: int | None; more_info: str
def parse_bandit_json(data: bytes) -> tuple[list[BanditIssue], list[str]]   # (issues, errors) ; errors = [f"{e['filename']}: {e['reason']}" for e in doc.get("errors", [])] ; tolerate missing issue_cwe

# bandit_runner.py
BANDIT_CATEGORY_TESTS: dict[str, list[str]]   # category id -> Bandit test ids (used by targeted mode; see categories.BANDIT_TEST_TO_CATEGORY)
def run_bandit(ws: Workspace, settings: Settings, cancel: CancelToken, test_ids: list[str] | None = None) -> tuple[ProcResult, Path]
#   argv = [venv_python(), "-I", "-m", "bandit", "-r", str(ws.src), "-f", "json", "-o", str(out), "--exit-zero", "-q", "--ignore-nosec", "-c", str(settings.rules_dir / "bandit.yaml"), "-x", "*/.git/*,*/node_modules/*,*/__pycache__/*"] + (["-t", ",".join(test_ids)] if test_ids else [])
#   out = ws.scratch / "bandit.json" ; run_hardened(argv, cwd=ws.scratch, timeout_s=settings.scanner_timeout_s, env=scanner_env(ws.scratch), memory_cap_bytes=default_memory_cap(), cancel=cancel)
#   If test_ids is an empty list -> do not run (caller skips Bandit for categories with no Bandit tests)
```

## findings

```python
# categories.py
class Category(StrEnum):
    injection = "injection"; xss_csrf_ssrf = "xss_csrf_ssrf"; payload_svg = "payload_svg"; jwt = "jwt"; session = "session"
    rate_limit = "rate_limit"; dos = "dos"; exposure = "exposure"; protocols = "protocols"; mfa = "mfa"; api_auth = "api_auth"
    email_auth = "email_auth"; meta = "meta"; uncategorised = "uncategorised"
CATEGORY_META: dict[Category, dict]   # {"label": str, "owasp": str, "description": str, "order": int} for the 12 real categories + meta + uncategorised
CWE_TO_CATEGORY: dict[int, Category]  # exactly the table in spec §14 step 3
BANDIT_TEST_TO_CATEGORY: dict[str, Category]
#   injection: B608 B602 B603 B604 B605 B606 B607 B307 B102 B609 B610 B611
#   payload_svg: B301 B302 B403 B506 B202 B313 B314 B315 B316 B317 B318 B319 B320 B405 B406 B407 B408 B409 B410 B411
#   jwt: (B105 B106 B107 only when the code line matches r"(?i)jwt|secret|token" ; otherwise exposure)
#   session: B311 (only when the code line matches r"(?i)token|otp|session|secret|nonce|code" ; otherwise severity info, category session)
#   dos: B113
#   exposure: B201 B104 B108 B105 B106 B107
#   protocols: B501 B502 B503 B504 B505 B506? (no: B506 is payload) B507 B323 B310 B312 B321 B401 B402 B303 B324 B304 B305
#   anything else: by cwe_id via CWE_TO_CATEGORY, else uncategorised
def category_for_bandit(test_id: str, cwe_id: int | None, code_line: str) -> Category

# schema.py
@dataclass
class FindingDraft:
    category: str; title: str; severity: str; confidence: str; cwe: str | None; owasp: str | None
    file: str | None; line_start: int | None; line_end: int | None; snippet: str; context: list[str]
    evidence: dict; remediation: str; source_tool: str; rule_id: str
    severity_static: str | None = None

# normalize.py
BANDIT_SEVERITY = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low", "UNDEFINED": "info"}
BANDIT_CONFIDENCE = {"HIGH": "high", "MEDIUM": "medium", "LOW": "low", "UNDEFINED": "low"}
def read_context(src: Path, rel_path: str, line_start: int, line_end: int, radius: int = 10, max_line_chars: int = 400) -> list[str]   # lines (line_start-radius .. line_end+radius), each truncated with "…" marker; errors='replace'
def normalize_bandit(issues: list[BanditIssue], src: Path) -> list[FindingDraft]
#   file = issue.filename relative to src with "/" separators ; snippet = issue.code with Bandit's leading "N " line-number prefixes stripped, ≤ 20 lines, each ≤ 400 chars
#   title = issue.test_name humanised (e.g. "hardcoded_sql_expressions" -> "Hardcoded SQL expressions") ; remediation = issue.text + "\n\nSee: " + more_info
#   cwe = f"CWE-{cwe_id}" if cwe_id else None ; owasp from CATEGORY_META of the category ; evidence = {"tool":"bandit","test_id":...,"more_info":...}
#   path-based confidence drop: if file matches r"(^|/)(tests?|__tests__|fixtures)/|\.spec\.|_test\.py$|\.example$|settings/dev\.py$" -> confidence lowered one step
#   severity_static = severity

# dedupe.py
def fingerprint(d: FindingDraft) -> str   # sha1 of f"{category}|{file}|{line_start}|{cwe}|{normalised snippet[:200]}" where normalised = whitespace collapsed
def dedupe(drafts: list[FindingDraft]) -> list[FindingDraft]   # drop same fingerprint; keep first

# scoring.py
SEVERITY_WEIGHTS = {"critical": 10.0, "high": 5.0, "medium": 2.0, "low": 0.5, "info": 0.0}
CONFIDENCE_FACTORS = {"high": 1.0, "medium": 0.7, "low": 0.4}
def grade_for(risk: float) -> str   # A < 5, B < 15, C < 35, D < 70, else F
# compute_summary addendum: `incomplete` is True when NO category in `coverage` is "ran" (Bandit unavailable, timed out/killed
# with no JSON, invalid/oversized output, targeted run with no Bandit tests, no or only skipped Python files); then `grade` is None
# (risk is still computed). Clients must render grade null as "not graded: nothing was scanned", never as an A.
def compute_summary(findings: list[FindingDraft] | list[Finding], coverage: dict[str, str], extra: dict | None = None) -> dict
#   {"risk": float (min 100), "grade": str | None, "incomplete": bool, "by_severity": {sev: n}, "by_category": {cat: n}, "total": n,
#    "top": [{"title","severity","category","file","line_start"} x5 by weight], "coverage": coverage, "scanner_errors": extra.get("scanner_errors", []), "ai": extra.get("ai", {})}
# The pipeline also writes `by_status` (counts per status), `coverage_reasons` ({category: code} for skipped / n/a categories) and
# `files_scanned` (files handed to the scanner stage, 0 when none) into the stored summary.
```

## capabilities.py

```python
@dataclass
class Capabilities:
    semgrep_available: bool = False; semgrep_version: str | None = None; semgrep_reason: str | None = None
    bandit_available: bool = False; bandit_version: str | None = None
    written_at: str | None = None
def load_capabilities(path: Path) -> Capabilities        # read data/capabilities.json written by setup; if missing -> probe_bandit() only
def probe_bandit() -> tuple[bool, str | None]            # subprocess [sys.executable, "-I", "-m", "bandit", "--version"], timeout 30, parse first line "bandit 1.9.4"
def probe_semgrep() -> tuple[bool, str | None, str | None]   # [sys.executable, "-I", "-m", "semgrep", "--version"] ; (available, version, reason)
async def probe_ollama(url: str) -> dict                 # httpx.AsyncClient(trust_env=False, timeout=3): GET {url}/api/version and /api/tags -> {"reachable": bool, "version": str|None, "models": [tags], "model": first allow-listed tag or None}
ALLOWED_MODELS = ("qwen2.5-coder:7b", "qwen2.5-coder:1.5b")
```

`data/capabilities.json` shape (written by setup scripts, read by backend): `{"semgrep": {"available": true, "version": "1.181.0", "reason": null}, "bandit": {"available": true, "version": "1.9.4"}, "written_at": "2026-10-16T12:00:00Z"}`.

## API JSON shapes (api/schemas.py — Pydantic v2 models with these exact field names)

- `HealthOut`: `{"status":"ok","db":true,"schema_ok":true,"data_dir":"…","ollama":{"reachable":false,"version":null,"model":null,"tok_s":null,"cpu_only":true},"semgrep":{"available":false,"version":null,"reason":"not installed"},"bandit":{"available":true,"version":"1.9.4"}}`
- `CategoryOut`: `{"id":"injection","label":"Injection / SQL injection","owasp":"A03:2021","description":"…","available":true,"detectors":["bandit"]}` — `GET /api/categories` returns a list of the 12 real categories ordered by `order`.
- `SettingsOut` / `SettingsPatch`: `{"model_tag": "qwen2.5-coder:7b"|null, "ai_force_cpu": true, "allow_dns_live": false, "ai_time_budget_min": 10, "retention_hours": 24}` (PATCH accepts any subset). The design pass adds `theme` (`system | light | dark`), `glass` (`off | floating | everywhere`) and `display_name` (str, default `""`).
- `UploadOut` (201): `{"upload_id","display_name","size_bytes","sha256","kind","entry_count","declared_bytes","skipped":[{"name","reason"}],"nested_archives":[…]}`. Multipart field name: `file`. Errors: 413 `upload_too_large`, 415 `unsupported_type`, 422 `archive_rejected`.
- `ScanCreateIn`: `{"upload_id": str, "mode": "full"|"targeted", "categories": [category ids] (required when targeted, ignored when full), "ai": {"triage": bool, "review": bool} (optional, default false/false)}` → 202 `ScanCreatedOut {"scan_id"}`. 404 `not_found` for unknown upload; 409 `conflict` if the upload was rejected.
- `ScanEventOut`: `{"ts","phase","level","message","progress_pct"}`
- **Scan events (typed).** `ScanEventOut` keeps `{ts, phase, level, message, progress_pct}` and
  gains optional nullable `type`, `finding_id`, `title`, `severity`, `file`, `line` (null on
  every existing event). From M2 the pipeline emits one event per persisted finding with
  `type: "finding"`, those fields filled, and `phase: "scan"`, `level: "info"`,
  `message: <title>`, for the waiting screen's live notifications. Clients ignore event types
  they do not know; until M2 no `finding` events are emitted.
- `GET /api/stats/overview` caps `top_rules` at 50 and counts each finding once in `fixed_last_7_days`. Project and display names reject the shared character set (U+0000-001F, U+007F-009F, U+061C, U+200B-200F, U+2028-202E, U+2060-206F, U+FEFF, U+E0000-E007F); lengths count code points.
- `ScanOut`: `{"id","upload_id","display_name","mode","categories":[…],"status","phase","progress_pct","created_at","started_at","finished_at","error":str|null,"summary":{…}|null,"coverage":{cat:status}|null,"events":[ScanEventOut (last 50)]}`
  - Design pass: `ScanOut` also carries `project_id`, `project_name` (`str | null`).
  - `ScanOut.summary.grade` is `"A".."F" | null` and `summary.incomplete` is a bool: `grade: null` + `incomplete: true` means no coverage category ran (nothing was scanned), shown as "not graded", never as an A. Coverage after a Bandit timeout/kill with no JSON is `"skipped"`; invalid or oversized (> 64 MiB) output is `"partial"`.
- `GET /api/scans` → `{"items":[ScanOut]}` newest first. `POST /api/scans/{id}/cancel` → 202 `{"status":"cancelling"}` (404 if unknown, 409 if already finished). `DELETE /api/scans/{id}` → 204 (also removes workspace).
- `FindingOut`: `{"id","scan_id","category","title","severity","severity_static","severity_ai","confidence","cwe","owasp","file","line_start","line_end","snippet","context":[str],"evidence":{…},"remediation","source_tool","rule_id","ai_verdict","grounded","status","note"}`; the design pass adds `status_changed_at`, `resolved_at` (`str | null`).
- `GET /api/scans/{id}/findings?offset=0&limit=50&severity=&category=&source=&status=&q=&sort=severity|file|category` → `FindingsPage {"total": int, "items": [FindingOut]}`; `sort=severity` orders critical→info then file, line.
- `PATCH /api/findings/{id}` body `{"status": one of the allowed statuses, "note": str|null}` → `FindingOut`.
- `GET /api/scans/{id}/diagnostics` → `DiagnosticsOut {"files":[{"rel_path","language","size_bytes","line_count","skipped_reason"}],"events":[ScanEventOut (all)],"scanner":{"bandit":{"returncode","duration_s","timed_out","killed_for_memory","errors":[str]}}}`
- Every error: `{"error":{"code","message","hint"}}`.

## Frontend contract (Flutter 3.47.7, Dart 3.13.5)

- pubspec dependencies: `go_router: ^18.1.0`, `flutter_riverpod: ^3.4.3`, `http: ^1.6.0`, `file_picker: ^13.1.0`, `desktop_drop: ^0.8.4`, `lottie: ^3.6.1`, `flutter_animate: ^4.5.2`, `responsive_framework: ^1.5.1`, `flutter_markdown_plus: ^1.0.12`, `re_highlight: ^0.0.3`, `web: ^1.1.1`, `url_launcher: ^6.3.3`, `flutter_web_plugins` (sdk). No google_fonts, no dio, no material_ui.
- `ApiClient` (`core/api_client.dart`): `ApiClient({Uri? base})` defaults to `Uri.base.origin`; adds header `X-VibeScan: 1` and `Accept: application/json` to every request; methods `Future<Health> health()`, `Future<List<CategoryInfo>> categories()`, `Future<UploadResult> upload(String filename, Uint8List bytes)`, `Future<String> createScan({required String uploadId, required String mode, List<String> categories = const [], bool aiTriage = false, bool aiReview = false})`, `Future<List<ScanSummary>> scans()`, `Future<ScanSummary> scan(String id)`, `Future<void> cancelScan(String id)`, `Future<void> deleteScan(String id)`, `Future<FindingsPage> findings(String scanId, {int offset = 0, int limit = 50, String? severity, String? category, String? status, String? q, String sort = 'severity'})`, `Future<Finding> finding(int id)`, `Future<Finding> updateFinding(int id, {required String status, String? note})`, `Future<AppSettings> settings()`, `Future<AppSettings> patchSettings(Map<String, Object?> patch)`. Throws `ApiException(status, code, message, hint)` built from the error envelope.
- Models (`core/models.dart`) mirror the JSON shapes above with `fromJson` factories: `Health`, `CategoryInfo`, `UploadResult`, `ScanSummary` (+ `ScanEvent`), `FindingsPage`, `Finding`, `AppSettings`.
- Providers (`core/providers.dart`): `apiClientProvider`, `healthProvider` (auto-refresh every 10 s), `categoriesProvider`, `scansProvider`, `scanProvider(id)` (polls every 1.5 s while status is queued/running), `findingsProvider((scanId, filters))`, `settingsProvider`.
- Routes (go_router, `usePathUrlStrategy()`): `/`, `/scan/new`, `/scans/:id`, `/scans/:id/findings`, `/findings/:fid`, `/settings`. Shell with `NavigationRail` (≥ 801 px) or `NavigationBar` (smaller) in `features/shell/app_shell.dart`.
- Theme (`core/theme.dart`): Material 3 dark, `ColorScheme.fromSeed(seedColor: Color(0xFF3DDC97), brightness: Brightness.dark)`; `SeverityColors extends ThemeExtension<SeverityColors>` with `critical, high, medium, low, info` colours; fonts `Inter` (UI) and `JetBrainsMono` (code) declared in pubspec `fonts:`.
- Responsive (`core/responsive.dart`): `ResponsiveBreakpoints.builder(breakpoints: [Breakpoint(start: 0, end: 450, name: MOBILE), Breakpoint(start: 451, end: 800, name: TABLET), Breakpoint(start: 801, end: 1920, name: DESKTOP), Breakpoint(start: 1921, end: double.infinity, name: '4K')])`, `MaxWidthBox(maxWidth: 1400)`.
- Build: `flutter build web --release --csp --no-web-resources-cdn` from `frontend/`, output copied to `backend/static/web/`, plus `backend/static/web/.build-stamp` = sha256 over `frontend/lib/**` + `frontend/pubspec.lock` (scripts/build_frontend.sh|ps1). `web/flutter_bootstrap.js` sets `canvasKitBaseUrl: "/canvaskit/"`.
- Dev: `flutter run -d chrome --web-port 5173` with `frontend/web_dev_config.yaml` containing a proxy rule forwarding `/api/` to `http://127.0.0.1:8000/api/`.

## Scripts contract

- `scripts/fetch_rules.py [--check] [--dest backend/rules/vendor]` (stdlib only): downloads `https://semgrep.dev/c/p/default` → `default.yaml` and `https://semgrep.dev/c/p/nodejsscan` → `nodejsscan.yaml`, writes `LICENSE.txt` (Semgrep Rules License notice + URL) and `manifest.json` `{"packs":{"default":{"url","sha256","rules","fetched_at"},…}}`; dedupes rule ids across packs (drops duplicates from the second pack); `--check` only validates the manifest and counts. Exit 0 on success, 2 on network failure (setup treats as non-fatal warning).
- `scripts/pull_model.py [--url http://127.0.0.1:11434] [--tier auto|7b|1.5b]` (stdlib only): tier `auto` = `qwen2.5-coder:7b` if total RAM ≥ 15 GiB else `qwen2.5-coder:1.5b` (RAM via `/proc/meminfo`, `sysctl -n hw.memsize`, or `wmic`/PowerShell `Get-CimInstance` fallback through `ctypes` on Windows); streams `POST /api/pull {"model": tag, "stream": true}` printing a progress line; prints the chosen tag as the last line `MODEL=<tag>`.
- `scripts/calibrate.py [--url] --model <tag>` (stdlib only): one `POST /api/chat` with `stream:false`, `format: {"type":"object","properties":{"ok":{"type":"boolean"}},"required":["ok"]}`, `options: {"num_gpu": 0, "num_predict": 32, "temperature": 0}`, messages asking for `{"ok": true}`; verifies the JSON parses; prints `GEN_TOK_S=<float> PREFILL_TOK_S=<float>` from `eval_count/eval_duration` and `prompt_eval_count/prompt_eval_duration`; writes/updates `data/settings.seed.json` `{"model_tag": tag, "gen_tok_s":…, "prefill_tok_s":…}` which the backend imports into the `settings` table at startup when the table is empty.
- `scripts/smoke_test.py [--port auto]` (stdlib only): starts the backend (`backend/.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port N`), waits for `/api/health`, zips `backend/tests/fixtures/projects/flask-vibe` into a temp file, uploads it, creates a Full scan with AI off, polls until `done`, asserts `summary.total >= 8` and at least the categories `injection, exposure, protocols, payload_svg` have ≥ 1 finding, prints `SMOKE OK`, exit 0; non-zero with the failing step otherwise; always stops the server it started.
- `setup.ps1` / `setup.sh` steps and `run.ps1` / `run.sh` lifecycle exactly as spec §16, with these fixed file names: `.setup-done` (JSON `{"uv_lock_sha256","python","bandit","semgrep","ollama","model","completed_at"}`), `setup.log`, `data/run.lock` (single instance), `.tools/ollama/` (Windows standalone Ollama), `data/models/` (`OLLAMA_MODELS`).
- CI (`.github/workflows/ci.yml`): job `backend` matrix `[ubuntu-24.04, windows-latest]`: `astral-sh/setup-uv@v10.3.0`, `uv sync --frozen --extra semgrep`, `uv run ruff check .`, `uv run pytest -q`; `actions/checkout@v7` and `actions/upload-artifact@v7` throughout; job `frontend` on `ubuntu-24.04`: `subosito/flutter-action@v2` with `flutter-version: 3.47.7`, `flutter pub get`, `flutter analyze`, `flutter test`, and `python3 scripts/check_build_stamp.py` (fails when `backend/static/web/.build-stamp` ≠ sha256 of `frontend/lib/**` + `pubspec.lock`).

## Test fixtures contract (backend/tests/conftest.py)

```python
@pytest.fixture
def tmp_data_dir(tmp_path, monkeypatch) -> Path       # monkeypatch.setenv("VIBESCAN_DATA_DIR", str(tmp_path / "data")); get_settings.cache_clear(); yield; get_settings.cache_clear()
@pytest.fixture
def settings(tmp_data_dir) -> Settings                # get_settings()
@pytest.fixture
def app(settings) -> FastAPI                          # create_app(settings)
@pytest.fixture
def client(app) -> TestClient                         # TestClient(app, base_url="http://127.0.0.1", headers={"X-VibeScan": "1"}) inside a `with` block so lifespan runs
@pytest.fixture
def session_factory(app, client)                      # app.state.session_factory
def make_zip(tmp_path: Path, files: dict[str, bytes], *, name="upload.zip") -> Path   # helper in tests/helpers.py; also make_tar()
FIXTURE_PROJECTS = Path(__file__).parent / "fixtures" / "projects"
```

Pytest config in `pyproject.toml`: `[tool.pytest.ini_options] testpaths = ["tests"] norecursedirs = ["fixtures"] asyncio_mode = "auto"`.

## Commit message convention

Conventional prefixes `feat: fix: test: chore: docs: build: ci:`; every commit message ends with the line `Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>`.
