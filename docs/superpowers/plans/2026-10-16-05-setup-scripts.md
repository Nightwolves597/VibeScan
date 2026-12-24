# Setup/Run Scripts, Model Tooling and CI Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Give a non-expert a one-shot `setup` and a one-click `run` on Windows 10/11 x64 and macOS/Linux that installs uv + Python 3.13 + the backend, probes Semgrep/Bandit into `data/capabilities.json`, installs/reuses a local Ollama, pulls and calibrates the model, gates on an end-to-end smoke test, and later starts/stops the whole stack cleanly; plus the stdlib model scripts, a doctor script and the CI workflow that proves all of it on ubuntu and windows runners.

**Architecture:** Three layers. (1) Stdlib-only Python scripts under `scripts/` (`pull_model.py`, `calibrate.py`, `doctor.py`) do everything that needs JSON/HTTP, tested with an in-process fake Ollama (`http.server`). (2) Thin shell wrappers (`setup.sh`/`run.sh` in bash, `setup.ps1`/`run.ps1` in Windows PowerShell 5.1, `setup.cmd`/`run.cmd` launchers) orchestrate check → act → verify steps, log to `setup.log`, and expose `--dry-run`/`-DryRun` so their step list is unit-testable without network or installs. (3) `.github/workflows/ci.yml` runs the backend tests on both OSes, `bash -n` + dry-run for bash, and `PSParser::Tokenize` + `-DryRun` for PowerShell.

**Tech Stack:** Python 3.13 (stdlib only in `scripts/`), pytest 9 (backend venv), bash 3.2+ compatible scripts (macOS default bash is 3.2; we only use arrays/`printf %q`/`$(...)`), Windows PowerShell 5.1 (no PS7 syntax), cmd launchers, GitHub Actions (`astral-sh/setup-uv@v6`, `subosito/flutter-action@v2`), Semgrep 1.181 (`--metrics=off --disable-version-check`), Bandit 1.9.4, Ollama ≥ 0.40.4, uv 0.11.

**Spec:** `docs/superpowers/specs/2026-10-16-vibescan-design.md` (§16 Setup and run scripts, §13 model selection/calibration, §17 testing, §19 verification) and the binding contract `docs/superpowers/plans/2026-10-16-00-interface-contract.md` (sections "Scripts contract", "capabilities.py", "Repo paths", "Commit message convention").

## Global Constraints

Copied verbatim from the spec/contract; every task below implicitly includes them.

- Python: "3.13 via uv (`requires-python >=3.12,<3.15`). Not 3.14 (pydantic "initial" support, wheel gaps). Dev machine's 3.11/3.14 irrelevant: uv downloads 3.13."
- Backend bind: "Backend `python -m uvicorn app.main:app --host 127.0.0.1 --port 8000..8010` (1 worker, no reload)" — started "via `backend/.venv` python directly (no `uv run`)". Run scripts use `backend/.venv/bin/python` (POSIX) or `backend\.venv\Scripts\python.exe` (Windows), never `uv run`.
- Offline: "After setup: no cloud, no external API, no telemetry. Semgrep `--metrics=off --disable-version-check`, rules vendored at setup, Flutter built with `--no-web-resources-cdn`, fonts vendored, FastAPI `/docs` disabled, `OLLAMA_NO_CLOUD=1`, httpx `trust_env=False`, run scripts never call `uv sync`. Only user-initiated network scan / live DNS send traffic."
- Sandbox: "No Docker anywhere. Static-analysis-only pipeline: uploaded code is parsed, never executed, imported, built, or dependency-installed. Safe extraction, exec bits stripped, **all** scanners and analyzers run in hardened child processes (timeout, memory watchdog, scrubbed env, tree-kill)." The setup smoke scans only ever target `backend/tests/fixtures/smoke/` (our own file) and run the scanners as `<venv python> -I -m semgrep|bandit`.
- Ollama: "macOS: Homebrew formula `ollama` (CLI, no auto-updater). Windows: standalone `ollama-windows-amd64.zip` unpacked under the repo's `.tools/ollama/` and started by `run.ps1` with explicit env, so no tray app, no updater, no autostart, no changes to a user's existing Ollama. If an Ollama already answers on 127.0.0.1:11434 it is reused." Env when we start it: `OLLAMA_NO_CLOUD=1 OLLAMA_NUM_PARALLEL=1 OLLAMA_MAX_LOADED_MODELS=1 OLLAMA_MODELS=<repo>/data/models`; "require ≥ 0.40.4".
- Model: "Two tiers by total RAM … ≥ 15 GiB → `qwen2.5-coder:7b` … else `qwen2.5-coder:1.5b`. Allow-list only these two tags".
- Data root: "`<repo>/data/` (git-ignored; one folder to wipe), override `VIBESCAN_DATA_DIR`. Workspaces use 8-char ids and a 240-char path guard. README tells Windows users to put the repo at `C:\Users\<you>\vibescan`."
- Fixed file names (contract): `.setup-done` (JSON `{"uv_lock_sha256","python","bandit","semgrep","ollama","model","completed_at"}`), `setup.log`, `data/run.lock`, `.tools/ollama/`, `data/models/`, `data/capabilities.json` with shape `{"semgrep": {"available": true, "version": "1.181.0", "reason": null}, "bandit": {"available": true, "version": "1.9.4"}, "written_at": "2026-10-16T12:00:00Z"}`.
- Windows scripts: "`setup.ps1` targets **Windows PowerShell 5.1**: no PS7-only syntax, `[Net.ServicePointManager]::SecurityProtocol = Tls12`, `$ProgressPreference='SilentlyContinue'` around downloads, every step check → act → verify, logged to `setup.log`". No `&&`/`||` pipeline chains, no `??`, no ternary, no `-Parallel`.
- Line endings (`.gitattributes`, already committed): `*.cmd text eol=crlf`, `*.ps1 text eol=crlf`, `*.sh text eol=lf`. Write `.cmd`/`.ps1` files with CRLF and `.sh` with LF.
- Paths via `pathlib`; no `shell=True`; no symlink following; never execute uploaded code. All subprocess calls use argv lists.
- Tests: pytest from `backend/` (`cd backend && uv run pytest -q`); OS-specific tests use `pytest.mark.skipif` on `sys.platform`. Script tests spawn the scripts with `sys.executable -I` so they prove the stdlib-only claim.
- Commit convention: "Conventional prefixes `feat: fix: test: chore: docs: build: ci:`; every commit message ends with the line `Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>`."

## Review Focus

Five input classes a real user will hit that the spec is silent on. Each line has a pinning test added to the owning task.

1. **Ollama's `/api/pull` stream carries an `{"error": …}` line** (typo'd tag, disk full, "pull model manifest: file does not exist"). Expected: `pull_model.py` exits 3 with the error text and never prints `MODEL=`; setup stops with a clear message instead of calibrating a model that does not exist. → Task S-03 `test_pull_error_line_exits_3`.
2. **Calibration reply without usable timing** (`eval_duration` 0/missing, or the model answers prose instead of JSON). Expected: `calibrate.py` exits 3 with a plain message, no `ZeroDivisionError` traceback, no half-written `settings.seed.json`. → Task S-04 `test_calibrate_missing_timing_exits_3_without_traceback` and `test_calibrate_rejects_non_json_reply`.
3. **Repo folder path contains spaces** (`/Users/x/My Projects/vibescan`, `C:\Users\John Smith\vibescan`). Expected: every path in `setup.sh`/`run.sh` is quoted, so the dry run from such a folder succeeds and prints the right paths. → Task S-06 `test_setup_dry_run_from_path_with_spaces`.
4. **Stale `data/run.lock` left by a crashed or power-cut previous run.** Expected: `run.sh`/`run.ps1` detect the recorded PID is dead, reclaim the lock and start; a live PID still refuses with "already running (pid N)". → Task S-07 `test_run_reclaims_stale_lock` and `test_run_refuses_when_lock_held`.
5. **`backend/uv.lock` changed after `git pull` (or the user ran `uv lock`)** while `.setup-done` still exists. Expected: run refuses with "run ./setup.sh again" / "Run setup.cmd again" instead of starting an outdated venv. → Task S-07 `test_run_refuses_when_uv_lock_changed` (bash) and Task S-10 `test_run_ps1_refuses_when_uv_lock_changed` (PowerShell, Windows only).

---

## File map

| Path | Responsibility | Task |
|---|---|---|
| `backend/rules/custom/smoke.yaml`, `backend/rules/custom/smoke.py` | One trivial Semgrep rule (`eval(...)`) and its `# ruleid:` fixture so `semgrep --test rules/custom` stays green | S-01 |
| `backend/tests/fixtures/smoke/vuln.py` | One-file target hit by both Semgrep (smoke rule) and Bandit (B307, B105) | S-01 |
| `backend/tests/script_helpers.py` | `load_script()`, `FakeOllama` threaded fake server, `closed_port()` | S-02 |
| `scripts/pull_model.py` | RAM tiering + streamed `/api/pull`, prints `MODEL=<tag>` | S-03 |
| `scripts/calibrate.py` | One structured `/api/chat`, tok/s, `data/settings.seed.json` | S-04 |
| `scripts/doctor.py` | Versions, data dir, capabilities, `--check-tools` exit code | S-05 |
| `setup.sh` | macOS/Linux setup with `--force --skip-model --dry-run` | S-06 |
| `run.sh` | macOS/Linux lifecycle with `--dry-run --no-browser` | S-07 |
| `setup.cmd`, `run.cmd` | Double-click launchers for the `.ps1` scripts | S-08 |
| `setup.ps1` | Windows setup, PowerShell 5.1, `-Force -SkipModel -DryRun -EnableLongPaths` | S-09 |
| `run.ps1` | Windows lifecycle, `-DryRun -NoBrowser` | S-10 |
| `.github/workflows/ci.yml` | backend matrix, frontend, bash and PowerShell script checks | S-11 |
| `README.md` | Quick start for Windows and macOS/Linux, what setup downloads | S-12 |

Every test path below is relative to the repo root; every test command is run from `backend/` (`cd backend && uv run pytest …`). `REPO_ROOT` in tests is `Path(__file__).resolve().parents[3]` for files in `backend/tests/unit/`.

---

### Task S-01: Smoke Semgrep rule and smoke fixture

**Files:**
- Create: `backend/rules/custom/smoke.yaml`
- Create: `backend/rules/custom/smoke.py`
- Create: `backend/tests/fixtures/smoke/vuln.py`
- Test: `backend/tests/unit/test_smoke_fixture.py`

**Interfaces:**
- Consumes: nothing from other tasks (PyYAML is available in the venv as a Bandit dependency; `yaml.safe_load` only).
- Produces: Semgrep rule id `vibescan-smoke-eval` (pattern `eval(...)`, language python, severity WARNING); fixture file `backend/tests/fixtures/smoke/vuln.py` containing `eval(input(` (Semgrep smoke rule + Bandit B307) and `DB_PASSWORD = "..."` (Bandit B105). Setup scripts (S-06, S-09) grep for `vibescan-smoke-eval` in the Semgrep JSON and `"B307"` in the Bandit JSON.

- [ ] **Step 1: Write the failing tests**

```python
# backend/tests/unit/test_smoke_fixture.py
"""The setup capability smoke scans target exactly these two files; pin their content."""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
RULE = REPO_ROOT / "backend" / "rules" / "custom" / "smoke.yaml"
RULE_FIXTURE = REPO_ROOT / "backend" / "rules" / "custom" / "smoke.py"
SMOKE_DIR = REPO_ROOT / "backend" / "tests" / "fixtures" / "smoke"
VULN = SMOKE_DIR / "vuln.py"


def test_smoke_rule_yaml_shape():
    doc = yaml.safe_load(RULE.read_text(encoding="utf-8"))
    assert list(doc) == ["rules"]
    assert len(doc["rules"]) == 1
    rule = doc["rules"][0]
    assert rule["id"] == "vibescan-smoke-eval"
    assert rule["languages"] == ["python"]
    assert rule["severity"] == "WARNING"
    assert rule["pattern"] == "eval(...)"
    assert rule["metadata"]["vibescan"]["category"] == "injection"
    assert rule["metadata"]["license"] == "MIT"


def test_smoke_rule_has_ruleid_fixture_for_semgrep_test():
    text = RULE_FIXTURE.read_text(encoding="utf-8")
    assert "# ruleid: vibescan-smoke-eval" in text
    assert "# ok: vibescan-smoke-eval" in text


def test_smoke_fixture_contains_both_triggers():
    text = VULN.read_text(encoding="utf-8")
    assert "eval(input(" in text, "Semgrep smoke rule and Bandit B307 need an eval(input(...)) call"
    assert 'DB_PASSWORD = "' in text, "Bandit B105 needs a hardcoded password string"
    assert (SMOKE_DIR / "__init__.py").exists() is False, "fixture dir must not be importable as a package"


def _scanner_env() -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.endswith("_PROXY")}
    env["SEMGREP_SEND_METRICS"] = "off"
    env["SEMGREP_ENABLE_VERSION_CHECK"] = "0"
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def test_bandit_hits_smoke_fixture(tmp_path):
    out = tmp_path / "bandit.json"
    argv = [sys.executable, "-I", "-m", "bandit", "-r", str(SMOKE_DIR), "-f", "json", "-o", str(out), "--exit-zero", "-q"]
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=300, cwd=str(tmp_path), env=_scanner_env())
    assert proc.returncode == 0, proc.stderr
    doc = json.loads(out.read_text(encoding="utf-8"))
    test_ids = {issue["test_id"] for issue in doc["results"]}
    assert {"B307", "B105"} <= test_ids, test_ids


@pytest.mark.skipif(importlib.util.find_spec("semgrep") is None, reason="semgrep extra not installed on this platform")
def test_semgrep_hits_smoke_fixture(tmp_path):
    argv = [sys.executable, "-I", "-m", "semgrep", "scan", "--config", str(RULE), "--metrics=off",
            "--disable-version-check", "--json", "--quiet", str(SMOKE_DIR)]
    proc = subprocess.run(argv, capture_output=True, text=True, timeout=600, cwd=str(tmp_path), env=_scanner_env())
    assert proc.returncode == 0, proc.stderr
    doc = json.loads(proc.stdout)
    check_ids = [r["check_id"] for r in doc["results"]]
    assert len(check_ids) == 1, check_ids
    assert check_ids[0].endswith("vibescan-smoke-eval")
    assert doc["results"][0]["path"].replace("\\", "/").endswith("smoke/vuln.py")
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cd backend && uv run pytest tests/unit/test_smoke_fixture.py -v`
Expected: 5 FAIL/ERROR with `FileNotFoundError: ... rules/custom/smoke.yaml` (the first three) and `assert {'B307', 'B105'} <= set()` or a Bandit "no files" error for the Bandit test; the Semgrep test fails or is skipped depending on the platform.

- [ ] **Step 3: Create the rule, its ruleid fixture and the smoke target**

```yaml
# backend/rules/custom/smoke.yaml
# Used only by the setup capability smoke test (setup.sh / setup.ps1) to prove Semgrep runs on this machine.
rules:
  - id: vibescan-smoke-eval
    languages: [python]
    severity: WARNING
    message: "Smoke test: eval() call detected (this rule only verifies that Semgrep runs on this machine)"
    pattern: eval(...)
    metadata:
      category: security
      cwe: "CWE-95: Improper Neutralization of Directives in Dynamically Evaluated Code ('Eval Injection')"
      license: MIT
      vibescan:
        category: injection
```

```python
# backend/rules/custom/smoke.py
# Fixture for `semgrep --test rules/custom`. Never imported or executed.
import ast


def bad(expr: str) -> object:
    # ruleid: vibescan-smoke-eval
    return eval(expr)


def good(expr: str) -> object:
    # ok: vibescan-smoke-eval
    return ast.literal_eval(expr)
```

```python
# backend/tests/fixtures/smoke/vuln.py
"""Intentionally vulnerable one-file target for the setup capability smoke scans.

Semgrep (backend/rules/custom/smoke.yaml) must report the eval() call.
Bandit must report B307 (eval) and B105 (hardcoded password string).
This file is never imported, executed or installed by VibeScan.
"""

DB_PASSWORD = "hunter2-super-secret"  # Bandit B105 hardcoded_password_string


def run_user_expression() -> object:
    return eval(input("expr> "))  # Semgrep vibescan-smoke-eval + Bandit B307


if __name__ == "__main__":
    run_user_expression()
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `cd backend && uv run pytest tests/unit/test_smoke_fixture.py -v`
Expected: PASS for the YAML, ruleid, content and Bandit tests; the Semgrep test PASSes where the `semgrep` extra is installed and is SKIPPED elsewhere (ARM64 Windows).

- [ ] **Step 5: Verify the rule with Semgrep's own validators (where installed)**

Run: `cd backend && uv run python -I -m semgrep --validate --config rules/custom/smoke.yaml --metrics=off --disable-version-check && uv run python -I -m semgrep --test --config rules/custom/smoke.yaml rules/custom/smoke.py --metrics=off --disable-version-check`
Expected: `1 rule validated` style success and `1/1: ✓ All tests passed` (exact wording varies by Semgrep version; exit code 0 is the gate). Skip this step on ARM64 Windows.

- [ ] **Step 6: Commit**

```bash
git add backend/rules/custom/smoke.yaml backend/rules/custom/smoke.py backend/tests/fixtures/smoke/vuln.py backend/tests/unit/test_smoke_fixture.py
git commit -m "feat: add Semgrep smoke rule and one-file smoke fixture for setup capability probes

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---

### Task S-02: Test helpers for the stdlib scripts (fake Ollama server)

**Files:**
- Create: `backend/tests/script_helpers.py`
- Test: `backend/tests/unit/test_script_helpers.py`

**Interfaces:**
- Consumes: nothing.
- Produces (used by S-03, S-04, S-05 tests):
  - `REPO_ROOT: Path`, `SCRIPTS_DIR: Path` (= `REPO_ROOT / "scripts"`).
  - `load_script(name: str) -> types.ModuleType` — imports `scripts/<name>.py` as module `vibescan_script_<name>` without running `main()`.
  - `closed_port() -> int` — a loopback TCP port that nothing listens on.
  - `class FakeOllama(*, pull_lines: list[dict] | None = None, chat_response: dict | None = None, chat_status: int = 200, tags: Iterable[str] = (), version: str = "0.40.5")` — context manager; `.url -> str` (`http://127.0.0.1:<port>`); `.requests: list[tuple[str, str, dict | None]]` records `(method, path, json_body)`. Serves `GET /api/tags` → `{"models":[{"name":tag,"model":tag}]}`, `GET /api/version` → `{"version": version}`, `GET /api/ps` → `{"models": []}`, `POST /api/pull` → NDJSON stream of `pull_lines`, `POST /api/chat` → `chat_response` with `chat_status`, `POST /api/generate` → `{"done": true}` (what `ollama stop` sends); anything else 404 `{"error":"not found"}`.
  - `run_script(name: str, *args: str, env: dict[str, str] | None = None, timeout: float = 120) -> subprocess.CompletedProcess[str]` — runs `[sys.executable, "-I", SCRIPTS_DIR/name.py, *args]` with `capture_output=True, text=True`.

- [ ] **Step 1: Write the failing test**

```python
# backend/tests/unit/test_script_helpers.py
from __future__ import annotations

import json
import socket
import urllib.request

from tests.script_helpers import FakeOllama, closed_port


def test_fake_ollama_serves_tags_version_and_pull_stream():
    lines = [{"status": "pulling manifest"}, {"status": "success"}]
    with FakeOllama(pull_lines=lines, tags=["qwen2.5-coder:1.5b"], version="0.40.5") as fake:
        with urllib.request.urlopen(f"{fake.url}/api/tags", timeout=5) as resp:
            tags = json.loads(resp.read())
        assert tags == {"models": [{"name": "qwen2.5-coder:1.5b", "model": "qwen2.5-coder:1.5b"}]}
        with urllib.request.urlopen(f"{fake.url}/api/version", timeout=5) as resp:
            assert json.loads(resp.read()) == {"version": "0.40.5"}
        req = urllib.request.Request(f"{fake.url}/api/pull", data=json.dumps({"model": "x", "stream": True}).encode(),
                                     headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=5) as resp:
            streamed = [json.loads(line) for line in resp if line.strip()]
        assert streamed == lines
    assert fake.requests[0] == ("GET", "/api/tags", None)
    assert fake.requests[-1] == ("POST", "/api/pull", {"model": "x", "stream": True})


def test_fake_ollama_chat_status_and_unknown_path():
    with FakeOllama(chat_response={"message": {"content": "{}"}}, chat_status=404) as fake:
        req = urllib.request.Request(f"{fake.url}/api/chat", data=b"{}", headers={"Content-Type": "application/json"}, method="POST")
        try:
            urllib.request.urlopen(req, timeout=5)
        except urllib.error.HTTPError as exc:  # noqa: F821 - urllib.error imported via urllib.request
            assert exc.code == 404
        else:
            raise AssertionError("expected HTTP 404")


def test_closed_port_refuses_connections():
    port = closed_port()
    sock = socket.socket()
    sock.settimeout(1)
    try:
        assert sock.connect_ex(("127.0.0.1", port)) != 0
    finally:
        sock.close()
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `cd backend && uv run pytest tests/unit/test_script_helpers.py -v`
Expected: `ModuleNotFoundError: No module named 'tests.script_helpers'` (if `tests/__init__.py` does not exist in this repo, also create an empty `backend/tests/__init__.py` so `from tests.script_helpers import …` resolves with `testpaths = ["tests"]`; the conftest's `tests/helpers.py` from the intake plan uses the same import style).

- [ ] **Step 3: Write the helpers**

```python
# backend/tests/script_helpers.py
"""Helpers for testing the stdlib-only scripts in <repo>/scripts."""
from __future__ import annotations

import importlib.util
import json
import socket
import subprocess
import sys
import threading
from collections.abc import Iterable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from types import ModuleType

REPO_ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = REPO_ROOT / "scripts"


def load_script(name: str) -> ModuleType:
    """Import scripts/<name>.py as a module without running its main()."""
    path = SCRIPTS_DIR / f"{name}.py"
    spec = importlib.util.spec_from_file_location(f"vibescan_script_{name}", path)
    assert spec is not None and spec.loader is not None, path
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def closed_port() -> int:
    """Return a loopback port that nothing listens on (bound then released)."""
    sock = socket.socket()
    try:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])
    finally:
        sock.close()


def run_script(name: str, *args: str, env: dict[str, str] | None = None, timeout: float = 120) -> subprocess.CompletedProcess[str]:
    argv = [sys.executable, "-I", str(SCRIPTS_DIR / f"{name}.py"), *args]
    return subprocess.run(argv, capture_output=True, text=True, timeout=timeout, env=env, cwd=str(REPO_ROOT))


class FakeOllama:
    """In-process fake of the Ollama HTTP API endpoints the scripts use. Records every request."""

    def __init__(self, *, pull_lines: list[dict] | None = None, chat_response: dict | None = None,
                 chat_status: int = 200, tags: Iterable[str] = (), version: str = "0.40.5") -> None:
        self.pull_lines = pull_lines if pull_lines is not None else [{"status": "success"}]
        self.chat_response = chat_response if chat_response is not None else {}
        self.chat_status = chat_status
        self.tags = list(tags)
        self.version = version
        self.requests: list[tuple[str, str, dict | None]] = []
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args: object) -> None:  # silence the default stderr access log
                return

            def _read_json(self) -> dict | None:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                return json.loads(raw) if raw else None

            def _send_json(self, status: int, obj: dict) -> None:
                data = json.dumps(obj).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self) -> None:  # noqa: N802 - http.server naming
                fake.requests.append(("GET", self.path, None))
                if self.path == "/api/tags":
                    self._send_json(200, {"models": [{"name": t, "model": t} for t in fake.tags]})
                elif self.path == "/api/version":
                    self._send_json(200, {"version": fake.version})
                elif self.path == "/api/ps":
                    self._send_json(200, {"models": []})
                else:
                    self._send_json(404, {"error": "not found"})

            def do_POST(self) -> None:  # noqa: N802
                body = self._read_json()
                fake.requests.append(("POST", self.path, body))
                if self.path == "/api/pull":
                    self.send_response(200)
                    self.send_header("Content-Type", "application/x-ndjson")
                    self.end_headers()
                    for line in fake.pull_lines:
                        self.wfile.write((json.dumps(line) + "\n").encode())
                        self.wfile.flush()
                elif self.path == "/api/chat":
                    self._send_json(fake.chat_status, fake.chat_response)
                elif self.path == "/api/generate":
                    self._send_json(200, {"done": True})
                else:
                    self._send_json(404, {"error": "not found"})

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, name="fake-ollama", daemon=True)

    @property
    def url(self) -> str:
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    def __enter__(self) -> FakeOllama:
        self._thread.start()
        return self

    def __exit__(self, *exc: object) -> bool:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)
        return False
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `cd backend && uv run pytest tests/unit/test_script_helpers.py -v`
Expected: 3 PASS.

- [ ] **Step 5: Commit**

```bash
git add backend/tests/script_helpers.py backend/tests/unit/test_script_helpers.py
git commit -m "test: add stdlib-script test helpers with an in-process fake Ollama server

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---

### Task S-03: `scripts/pull_model.py` (RAM tier + streamed pull)

**Files:**
- Create: `scripts/pull_model.py`
- Test: `backend/tests/unit/test_pull_model.py`

**Interfaces:**
- Consumes: `tests.script_helpers.{FakeOllama, closed_port, load_script, run_script}` (S-02).
- Produces (contract "Scripts contract" + these names): CLI `pull_model.py [--url http://127.0.0.1:11434] [--tier auto|7b|1.5b] [--timeout 120]`; last stdout line `MODEL=<tag>` on success; exit codes `0` ok, `2` Ollama unreachable, `3` pull reported an error or ended without `success`. Module names used by tests and by S-05: `MODEL_7B = "qwen2.5-coder:7b"`, `MODEL_SMALL = "qwen2.5-coder:1.5b"`, `TIER_THRESHOLD_BYTES = 15 * 1024**3`, `total_ram_bytes() -> int`, `parse_meminfo(text: str) -> int`, `choose_tier(total_bytes: int, requested: str = "auto") -> str`, `pull(url: str, tag: str, *, timeout: float, out=sys.stdout) -> None` raising `PullError` / `OllamaUnreachable`, `main(argv: list[str] | None = None) -> int`.

- [ ] **Step 1: Write the failing tests**

```python
# backend/tests/unit/test_pull_model.py
from __future__ import annotations

import pytest

from tests.script_helpers import FakeOllama, closed_port, load_script, run_script

pm = load_script("pull_model")
GIB = 1024**3


def test_choose_tier_thresholds():
    assert pm.choose_tier(18 * GIB) == "qwen2.5-coder:7b"
    assert pm.choose_tier(15 * GIB) == "qwen2.5-coder:7b"
    assert pm.choose_tier(15 * GIB - 1) == "qwen2.5-coder:1.5b"
    assert pm.choose_tier(8 * GIB) == "qwen2.5-coder:1.5b"
    assert pm.choose_tier(0) == "qwen2.5-coder:1.5b", "unknown RAM must choose the small model"
    assert pm.choose_tier(2 * GIB, "7b") == "qwen2.5-coder:7b"
    assert pm.choose_tier(64 * GIB, "1.5b") == "qwen2.5-coder:1.5b"


def test_parse_meminfo():
    text = "MemTotal:       16318476 kB\nMemFree:         1234 kB\n"
    assert pm.parse_meminfo(text) == 16318476 * 1024
    assert pm.parse_meminfo("garbage") == 0


def test_total_ram_bytes_on_this_machine_is_plausible():
    total = pm.total_ram_bytes()
    assert 1 * GIB <= total <= 4096 * GIB


def test_pull_streams_progress_and_prints_model_tag():
    lines = [
        {"status": "pulling manifest"},
        {"status": "pulling sha256:abc", "digest": "sha256:abc", "total": 1000, "completed": 500},
        {"status": "pulling sha256:abc", "digest": "sha256:abc", "total": 1000, "completed": 1000},
        {"status": "verifying sha256 digest"},
        {"status": "writing manifest"},
        {"status": "success"},
    ]
    with FakeOllama(pull_lines=lines) as fake:
        proc = run_script("pull_model", "--url", fake.url, "--tier", "1.5b")
    assert proc.returncode == 0, proc.stderr
    out_lines = proc.stdout.strip().splitlines()
    assert out_lines[-1] == "MODEL=qwen2.5-coder:1.5b"
    assert any("50%" in line for line in out_lines), out_lines
    assert any("success" in line for line in out_lines), out_lines
    method, path, body = fake.requests[-1]
    assert (method, path) == ("POST", "/api/pull")
    assert body == {"model": "qwen2.5-coder:1.5b", "stream": True}


def test_pull_error_line_exits_3():
    lines = [{"status": "pulling manifest"}, {"error": "pull model manifest: file does not exist"}]
    with FakeOllama(pull_lines=lines) as fake:
        proc = run_script("pull_model", "--url", fake.url, "--tier", "1.5b")
    assert proc.returncode == 3
    assert "MODEL=" not in proc.stdout
    assert "file does not exist" in proc.stderr
    assert "Traceback" not in proc.stderr


def test_pull_stream_without_success_exits_3():
    with FakeOllama(pull_lines=[{"status": "pulling manifest"}]) as fake:
        proc = run_script("pull_model", "--url", fake.url, "--tier", "1.5b")
    assert proc.returncode == 3
    assert "without reporting success" in proc.stderr


def test_unreachable_ollama_exits_2():
    proc = run_script("pull_model", "--url", f"http://127.0.0.1:{closed_port()}", "--tier", "1.5b", "--timeout", "2")
    assert proc.returncode == 2
    assert "cannot reach Ollama" in proc.stderr


def test_bad_tier_is_rejected_by_argparse():
    proc = run_script("pull_model", "--tier", "70b")
    assert proc.returncode == 2  # argparse usage error
    assert "invalid choice" in proc.stderr


@pytest.mark.parametrize("ram_gib,expected", [(18, "qwen2.5-coder:7b"), (8, "qwen2.5-coder:1.5b")])
def test_main_uses_detected_ram_for_auto_tier(monkeypatch, capsys, ram_gib, expected):
    monkeypatch.setattr(pm, "total_ram_bytes", lambda: ram_gib * GIB)
    with FakeOllama(pull_lines=[{"status": "success"}]) as fake:
        rc = pm.main(["--url", fake.url])
    assert rc == 0
    assert capsys.readouterr().out.strip().splitlines()[-1] == f"MODEL={expected}"
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cd backend && uv run pytest tests/unit/test_pull_model.py -v`
Expected: collection error `AssertionError: .../scripts/pull_model.py` from `load_script` (file missing).

- [ ] **Step 3: Write the script**

```python
#!/usr/bin/env python3
# scripts/pull_model.py
"""Pull the VibeScan model into a local Ollama. Standard library only.

Usage: pull_model.py [--url http://127.0.0.1:11434] [--tier auto|7b|1.5b] [--timeout SECONDS]

Chooses the model tier from total RAM (>= 15 GiB -> qwen2.5-coder:7b, else qwen2.5-coder:1.5b),
streams POST /api/pull printing one progress line per change, and prints `MODEL=<tag>` as the
last line on success.

Exit codes: 0 ok, 2 Ollama unreachable, 3 the pull reported an error or never reported success.
"""
from __future__ import annotations

import argparse
import ctypes
import json
import platform
import subprocess
import sys
import urllib.error
import urllib.request

MODEL_7B = "qwen2.5-coder:7b"
MODEL_SMALL = "qwen2.5-coder:1.5b"
GIB = 1024**3
TIER_THRESHOLD_BYTES = 15 * GIB
DEFAULT_URL = "http://127.0.0.1:11434"


class PullError(Exception):
    """Ollama answered but the pull failed."""


class OllamaUnreachable(Exception):
    """No Ollama answered at the given URL."""


def parse_meminfo(text: str) -> int:
    for line in text.splitlines():
        if line.startswith("MemTotal:"):
            parts = line.split()
            if len(parts) >= 2 and parts[1].isdigit():
                return int(parts[1]) * 1024
    return 0


class _MemoryStatusEx(ctypes.Structure):
    _fields_ = [
        ("dwLength", ctypes.c_uint32), ("dwMemoryLoad", ctypes.c_uint32),
        ("ullTotalPhys", ctypes.c_uint64), ("ullAvailPhys", ctypes.c_uint64),
        ("ullTotalPageFile", ctypes.c_uint64), ("ullAvailPageFile", ctypes.c_uint64),
        ("ullTotalVirtual", ctypes.c_uint64), ("ullAvailVirtual", ctypes.c_uint64),
        ("ullAvailExtendedVirtual", ctypes.c_uint64),
    ]


def _windows_ram_bytes() -> int:
    try:
        status = _MemoryStatusEx()
        status.dwLength = ctypes.sizeof(_MemoryStatusEx)
        kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
        if kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
            return int(status.ullTotalPhys)
    except (AttributeError, OSError):
        pass
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-Command", "(Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory"],
            capture_output=True, text=True, timeout=30, check=False,
        )
        return int(proc.stdout.strip() or 0)
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return 0


def total_ram_bytes() -> int:
    """Total physical RAM in bytes, or 0 when it cannot be determined."""
    system = platform.system()
    if system == "Linux":
        try:
            with open("/proc/meminfo", encoding="ascii", errors="replace") as fh:
                return parse_meminfo(fh.read())
        except OSError:
            return 0
    if system == "Darwin":
        try:
            proc = subprocess.run(["sysctl", "-n", "hw.memsize"], capture_output=True, text=True, timeout=10, check=False)
            return int(proc.stdout.strip() or 0)
        except (OSError, ValueError, subprocess.TimeoutExpired):
            return 0
    if system == "Windows":
        return _windows_ram_bytes()
    return 0


def choose_tier(total_bytes: int, requested: str = "auto") -> str:
    if requested == "7b":
        return MODEL_7B
    if requested == "1.5b":
        return MODEL_SMALL
    return MODEL_7B if total_bytes >= TIER_THRESHOLD_BYTES else MODEL_SMALL


def _format_event(event: dict) -> str:
    status = str(event.get("status", ""))
    total = event.get("total")
    completed = event.get("completed")
    if isinstance(total, int) and total > 0 and isinstance(completed, int):
        pct = min(100, completed * 100 // total)
        return f"{status} {pct:3d}% ({completed // (1024 * 1024)} / {total // (1024 * 1024)} MiB)"
    return status


def pull(url: str, tag: str, *, timeout: float, out=sys.stdout) -> None:
    """Stream POST /api/pull; raise PullError on an error line or a stream that never says success."""
    body = json.dumps({"model": tag, "stream": True}).encode()
    req = urllib.request.Request(f"{url}/api/pull", data=body, headers={"Content-Type": "application/json"}, method="POST")
    last_line = ""
    saw_success = False
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - loopback URL chosen by the caller
            for raw in resp:
                raw = raw.strip()
                if not raw:
                    continue
                try:
                    event = json.loads(raw)
                except json.JSONDecodeError:
                    continue
                if not isinstance(event, dict):
                    continue
                if "error" in event:
                    raise PullError(str(event["error"]))
                line = _format_event(event)
                if line and line != last_line:
                    print(f"[pull] {line}", file=out, flush=True)
                    last_line = line
                if event.get("status") == "success":
                    saw_success = True
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:300]
        raise PullError(f"HTTP {exc.code} from {url}/api/pull: {detail}") from exc
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise OllamaUnreachable(f"cannot reach Ollama at {url}: {exc}") from exc
    if not saw_success:
        raise PullError("the pull stream ended without reporting success")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Pull the VibeScan model into a local Ollama (stdlib only).")
    parser.add_argument("--url", default=DEFAULT_URL, help="Ollama base URL (default %(default)s)")
    parser.add_argument("--tier", choices=["auto", "7b", "1.5b"], default="auto")
    parser.add_argument("--timeout", type=float, default=120.0, help="seconds to wait for each streamed progress line")
    args = parser.parse_args(argv)
    url = args.url.rstrip("/")
    total = total_ram_bytes()
    tag = choose_tier(total, args.tier)
    print(f"[pull] total RAM {total / GIB:.1f} GiB -> model {tag}", flush=True)
    try:
        pull(url, tag, timeout=args.timeout)
    except OllamaUnreachable as exc:
        print(f"ERROR: {exc}", file=sys.stderr, flush=True)
        return 2
    except PullError as exc:
        print(f"ERROR: pull of {tag} failed: {exc}", file=sys.stderr, flush=True)
        return 3
    print(f"MODEL={tag}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `cd backend && uv run pytest tests/unit/test_pull_model.py -v`
Expected: 10 PASS (the `argparse` test exits 2 because argparse uses exit code 2 for usage errors; that is distinct from our "unreachable" meaning only by message, which the tests check).

- [ ] **Step 5: Commit**

```bash
chmod +x scripts/pull_model.py
git add scripts/pull_model.py backend/tests/unit/test_pull_model.py
git commit -m "feat: add stdlib pull_model.py with RAM tiering and streamed Ollama pull

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---

### Task S-04: `scripts/calibrate.py` (structured chat probe, tok/s, settings seed)

**Files:**
- Create: `scripts/calibrate.py`
- Test: `backend/tests/unit/test_calibrate.py`

**Interfaces:**
- Consumes: `tests.script_helpers.{FakeOllama, closed_port, load_script, run_script}` (S-02).
- Produces (contract "Scripts contract" + these names): CLI `calibrate.py [--url http://127.0.0.1:11434] --model <tag> [--data-dir PATH] [--timeout 600]`; stdout line `GEN_TOK_S=<float> PREFILL_TOK_S=<float>`; writes/merges `<data-dir>/settings.seed.json` = `{"model_tag": tag, "gen_tok_s": float, "prefill_tok_s": float, "calibrated_at": iso8601}` (other keys already in the file are preserved; the backend imports this file into the `settings` table at startup when the table is empty — that import belongs to the backend plan). `--data-dir` defaults to `$VIBESCAN_DATA_DIR` or `<repo>/data`. Exit codes `0` ok, `2` Ollama unreachable, `3` reply unusable (non-JSON content, schema mismatch, Ollama `error`, HTTP error, missing/zero timing). Module names: `FORMAT_SCHEMA`, `OPTIONS`, `build_request(model: str) -> dict`, `tokens_per_second(count, duration_ns) -> float`, `calibrate(url: str, model: str, *, timeout: float) -> dict`, `write_seed(data_dir: Path, result: dict) -> Path`, `CalibrationError`, `OllamaUnreachable`, `main(argv) -> int`.

- [ ] **Step 1: Write the failing tests**

```python
# backend/tests/unit/test_calibrate.py
from __future__ import annotations

import json

from tests.script_helpers import FakeOllama, closed_port, load_script, run_script

cal = load_script("calibrate")
TAG = "qwen2.5-coder:1.5b"


def good_reply(**overrides) -> dict:
    doc = {
        "model": TAG, "created_at": "2026-10-16T12:00:00Z",
        "message": {"role": "assistant", "content": '{"ok": true}'},
        "done": True, "done_reason": "stop",
        "total_duration": 5_000_000_000, "load_duration": 1_000_000_000,
        "prompt_eval_count": 40, "prompt_eval_duration": 1_000_000_000,
        "eval_count": 8, "eval_duration": 2_000_000_000,
    }
    doc.update(overrides)
    return doc


def test_build_request_matches_contract():
    req = cal.build_request(TAG)
    assert req["model"] == TAG
    assert req["stream"] is False
    assert req["format"] == {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"]}
    assert req["options"] == {"num_gpu": 0, "num_predict": 32, "temperature": 0}
    assert req["keep_alive"] == 0
    assert req["messages"][-1]["role"] == "user"
    assert '{"ok": true}' in req["messages"][-1]["content"]
    assert "think" not in req and "tools" not in req


def test_tokens_per_second_guards_bad_input():
    assert cal.tokens_per_second(8, 2_000_000_000) == 4.0
    assert cal.tokens_per_second(0, 2_000_000_000) == 0.0
    assert cal.tokens_per_second(8, 0) == 0.0
    assert cal.tokens_per_second(None, None) == 0.0
    assert cal.tokens_per_second("8", 1) == 0.0


def test_calibrate_prints_tok_s_and_writes_seed(tmp_path):
    with FakeOllama(chat_response=good_reply()) as fake:
        proc = run_script("calibrate", "--url", fake.url, "--model", TAG, "--data-dir", str(tmp_path))
    assert proc.returncode == 0, proc.stderr
    assert "GEN_TOK_S=4.0 PREFILL_TOK_S=40.0" in proc.stdout
    seed = json.loads((tmp_path / "settings.seed.json").read_text(encoding="utf-8"))
    assert seed["model_tag"] == TAG
    assert seed["gen_tok_s"] == 4.0
    assert seed["prefill_tok_s"] == 40.0
    assert seed["calibrated_at"].endswith("Z")
    method, path, body = fake.requests[-1]
    assert (method, path) == ("POST", "/api/chat")
    assert body["stream"] is False
    assert body["options"]["num_gpu"] == 0
    assert body["format"]["required"] == ["ok"]


def test_seed_merge_keeps_other_keys(tmp_path):
    (tmp_path / "settings.seed.json").write_text(json.dumps({"ai_force_cpu": True, "gen_tok_s": 1.0}), encoding="utf-8")
    cal.write_seed(tmp_path, {"model_tag": TAG, "gen_tok_s": 4.0, "prefill_tok_s": 40.0, "calibrated_at": "2026-10-16T12:00:00Z"})
    seed = json.loads((tmp_path / "settings.seed.json").read_text(encoding="utf-8"))
    assert seed == {"ai_force_cpu": True, "model_tag": TAG, "gen_tok_s": 4.0, "prefill_tok_s": 40.0, "calibrated_at": "2026-10-16T12:00:00Z"}
    assert not (tmp_path / "settings.seed.json.tmp").exists()


def test_seed_merge_recovers_from_corrupt_file(tmp_path):
    (tmp_path / "settings.seed.json").write_text("{not json", encoding="utf-8")
    cal.write_seed(tmp_path, {"model_tag": TAG, "gen_tok_s": 4.0, "prefill_tok_s": 40.0, "calibrated_at": "x"})
    assert json.loads((tmp_path / "settings.seed.json").read_text(encoding="utf-8"))["model_tag"] == TAG


def test_calibrate_rejects_non_json_reply(tmp_path):
    reply = good_reply(message={"role": "assistant", "content": "Sure! Everything is ok."})
    with FakeOllama(chat_response=reply) as fake:
        proc = run_script("calibrate", "--url", fake.url, "--model", TAG, "--data-dir", str(tmp_path))
    assert proc.returncode == 3
    assert "not valid JSON" in proc.stderr
    assert not (tmp_path / "settings.seed.json").exists()


def test_calibrate_missing_timing_exits_3_without_traceback(tmp_path):
    reply = good_reply(eval_duration=0)
    with FakeOllama(chat_response=reply) as fake:
        proc = run_script("calibrate", "--url", fake.url, "--model", TAG, "--data-dir", str(tmp_path))
    assert proc.returncode == 3
    assert "Traceback" not in proc.stderr
    assert "timing" in proc.stderr
    assert not (tmp_path / "settings.seed.json").exists()


def test_calibrate_ollama_error_payload_exits_3(tmp_path):
    with FakeOllama(chat_response={"error": "model 'qwen2.5-coder:1.5b' not found"}, chat_status=404) as fake:
        proc = run_script("calibrate", "--url", fake.url, "--model", TAG, "--data-dir", str(tmp_path))
    assert proc.returncode == 3
    assert "not found" in proc.stderr


def test_calibrate_unreachable_exits_2(tmp_path):
    proc = run_script("calibrate", "--url", f"http://127.0.0.1:{closed_port()}", "--model", TAG, "--data-dir", str(tmp_path), "--timeout", "2")
    assert proc.returncode == 2
    assert "cannot reach Ollama" in proc.stderr


def test_model_argument_is_required():
    proc = run_script("calibrate")
    assert proc.returncode == 2
    assert "--model" in proc.stderr
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cd backend && uv run pytest tests/unit/test_calibrate.py -v`
Expected: collection error `AssertionError: .../scripts/calibrate.py` from `load_script`.

- [ ] **Step 3: Write the script**

```python
#!/usr/bin/env python3
# scripts/calibrate.py
"""Calibrate the pulled model on CPU and record tokens per second. Standard library only.

Usage: calibrate.py [--url http://127.0.0.1:11434] --model <tag> [--data-dir PATH] [--timeout SECONDS]

Sends one non-streaming POST /api/chat with a JSON-schema `format`, num_gpu 0 and num_predict 32,
checks the reply parses as JSON matching the schema, prints
`GEN_TOK_S=<float> PREFILL_TOK_S=<float>` and writes <data-dir>/settings.seed.json
(merged into any existing file). The backend imports that seed into its settings table on first start.

Exit codes: 0 ok, 2 Ollama unreachable, 3 the reply was unusable (not JSON, schema mismatch,
Ollama error, HTTP error, or no timing information).
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_URL = "http://127.0.0.1:11434"
FORMAT_SCHEMA: dict = {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"]}
OPTIONS: dict = {"num_gpu": 0, "num_predict": 32, "temperature": 0}


class CalibrationError(Exception):
    """Ollama answered but the reply cannot be used."""


class OllamaUnreachable(Exception):
    """No Ollama answered at the given URL."""


def default_data_dir() -> Path:
    override = os.environ.get("VIBESCAN_DATA_DIR")
    return Path(override) if override else REPO_ROOT / "data"


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_request(model: str) -> dict:
    return {
        "model": model,
        "stream": False,
        "format": FORMAT_SCHEMA,
        "options": OPTIONS,
        "keep_alive": 0,
        "messages": [
            {"role": "system", "content": "You answer only with JSON that matches the given schema."},
            {"role": "user", "content": 'Reply with exactly {"ok": true}'},
        ],
    }


def tokens_per_second(count: object, duration_ns: object) -> float:
    if isinstance(count, bool) or isinstance(duration_ns, bool):
        return 0.0
    if not isinstance(count, (int, float)) or not isinstance(duration_ns, (int, float)):
        return 0.0
    if count <= 0 or duration_ns <= 0:
        return 0.0
    return round(count / (duration_ns / 1e9), 2)


def calibrate(url: str, model: str, *, timeout: float) -> dict:
    payload = json.dumps(build_request(model)).encode()
    req = urllib.request.Request(f"{url}/api/chat", data=payload, headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - loopback URL chosen by the caller
            raw = resp.read()
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode("utf-8", errors="replace")[:300]
        raise CalibrationError(f"HTTP {exc.code} from /api/chat: {detail}") from exc
    except (urllib.error.URLError, OSError, TimeoutError) as exc:
        raise OllamaUnreachable(f"cannot reach Ollama at {url}: {exc}") from exc
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise CalibrationError("response from /api/chat is not JSON") from exc
    if not isinstance(doc, dict):
        raise CalibrationError("response from /api/chat is not a JSON object")
    if "error" in doc:
        raise CalibrationError(str(doc["error"]))
    message = doc.get("message") or {}
    content = message.get("content", "") if isinstance(message, dict) else ""
    try:
        answer = json.loads(content)
    except (json.JSONDecodeError, TypeError) as exc:
        raise CalibrationError(f"model reply is not valid JSON: {str(content)[:120]!r}") from exc
    if not isinstance(answer, dict) or "ok" not in answer:
        raise CalibrationError(f"model reply does not match the schema: {str(content)[:120]!r}")
    gen = tokens_per_second(doc.get("eval_count"), doc.get("eval_duration"))
    prefill = tokens_per_second(doc.get("prompt_eval_count"), doc.get("prompt_eval_duration"))
    if gen <= 0.0:
        raise CalibrationError("response carried no usable timing (eval_count/eval_duration); is the model loaded?")
    return {"model_tag": model, "gen_tok_s": gen, "prefill_tok_s": prefill,
            "done_reason": doc.get("done_reason"), "calibrated_at": now_iso()}


def write_seed(data_dir: Path, result: dict) -> Path:
    data_dir.mkdir(parents=True, exist_ok=True)
    path = data_dir / "settings.seed.json"
    existing: dict = {}
    if path.exists():
        try:
            loaded = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(loaded, dict):
                existing = loaded
        except (json.JSONDecodeError, OSError):
            existing = {}
    existing.update({
        "model_tag": result["model_tag"],
        "gen_tok_s": result["gen_tok_s"],
        "prefill_tok_s": result["prefill_tok_s"],
        "calibrated_at": result["calibrated_at"],
    })
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(existing, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    return path


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Calibrate the VibeScan model on CPU (stdlib only).")
    parser.add_argument("--url", default=DEFAULT_URL)
    parser.add_argument("--model", required=True, help="model tag reported by pull_model.py (MODEL=<tag>)")
    parser.add_argument("--data-dir", type=Path, default=None, help="defaults to $VIBESCAN_DATA_DIR or <repo>/data")
    parser.add_argument("--timeout", type=float, default=600.0, help="seconds to wait for the reply (first CPU load is slow)")
    args = parser.parse_args(argv)
    data_dir = args.data_dir or default_data_dir()
    print(f"[calibrate] asking {args.model} for a structured reply on CPU (num_gpu=0) ...", flush=True)
    try:
        result = calibrate(args.url.rstrip("/"), args.model, timeout=args.timeout)
    except OllamaUnreachable as exc:
        print(f"ERROR: {exc}", file=sys.stderr, flush=True)
        return 2
    except CalibrationError as exc:
        print(f"ERROR: calibration of {args.model} failed: {exc}", file=sys.stderr, flush=True)
        return 3
    path = write_seed(data_dir, result)
    print(f"GEN_TOK_S={result['gen_tok_s']} PREFILL_TOK_S={result['prefill_tok_s']}", flush=True)
    print(f"[calibrate] wrote {path}", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `cd backend && uv run pytest tests/unit/test_calibrate.py -v`
Expected: 11 PASS.

- [ ] **Step 5: Commit**

```bash
chmod +x scripts/calibrate.py
git add scripts/calibrate.py backend/tests/unit/test_calibrate.py
git commit -m "feat: add stdlib calibrate.py recording CPU tok/s into data/settings.seed.json

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---

### Task S-05: `scripts/doctor.py` (versions, data dir, capabilities, `--check-tools`)

**Files:**
- Create: `scripts/doctor.py`
- Test: `backend/tests/unit/test_doctor.py`

**Interfaces:**
- Consumes: `tests.script_helpers.{FakeOllama, closed_port, load_script, run_script}` (S-02); `data/capabilities.json` shape from the contract; `.setup-done` shape from the contract; `data/settings.seed.json` from S-04.
- Produces: CLI `doctor.py [--check-tools] [--data-dir PATH] [--url http://127.0.0.1:11434]`. Prints a `VibeScan doctor` report (python, uv, bandit, semgrep, ollama versions; `python_path`; `data_dir`; pretty `capabilities.json`, `.setup-done`, `settings.seed.json` or `(missing)`). `--check-tools` exits 1 when Bandit does not run from the venv or `capabilities.json` is missing/says Bandit unavailable, 0 otherwise (Semgrep unavailable is only a warning line). Module names: `venv_python(repo_root: Path) -> Path`, `run_version(argv: list[str], timeout: float = 60) -> str | None`, `ollama_version(url: str, repo_root: Path) -> str | None`, `read_json(path: Path) -> object | None`, `collect(data_dir: Path, url: str, repo_root: Path) -> dict`, `check_tools(report: dict) -> list[str]`, `render(report: dict) -> str`, `main(argv) -> int`. `--check-egress` is a later plan (M2) and is intentionally absent here.

- [ ] **Step 1: Write the failing tests**

```python
# backend/tests/unit/test_doctor.py
from __future__ import annotations

import json
import sys
from pathlib import Path

from tests.script_helpers import REPO_ROOT, FakeOllama, closed_port, load_script, run_script

doctor = load_script("doctor")

CAPS_OK = {"semgrep": {"available": False, "version": None, "reason": "not installed"},
           "bandit": {"available": True, "version": "1.9.4"}, "written_at": "2026-10-16T12:00:00Z"}


def test_venv_python_prefers_backend_venv(tmp_path):
    sub = "Scripts/python.exe" if sys.platform == "win32" else "bin/python"
    fake = tmp_path / "backend" / ".venv" / sub
    fake.parent.mkdir(parents=True)
    fake.write_bytes(b"")
    assert doctor.venv_python(tmp_path) == fake
    assert doctor.venv_python(tmp_path / "nowhere") == Path(sys.executable)


def test_run_version_returns_first_line_or_none():
    assert doctor.run_version([sys.executable, "-c", "print('tool 1.2.3\\nmore')"]) == "tool 1.2.3"
    assert doctor.run_version([sys.executable, "-c", "import sys; sys.exit(1)"]) is None
    assert doctor.run_version(["definitely-not-a-real-binary-xyz", "--version"]) is None


def test_ollama_version_via_http_and_unreachable():
    with FakeOllama(version="0.40.5") as fake:
        assert doctor.ollama_version(fake.url, REPO_ROOT) == "0.40.5"
    offline = doctor.ollama_version(f"http://127.0.0.1:{closed_port()}", REPO_ROOT)
    # No server answers: either no CLI is installed (None) or the CLI version is reported as installed-but-not-running.
    assert offline is None or offline.endswith("(installed, not running)"), offline


def test_check_tools_rules():
    base = {"bandit": "bandit 1.9.4", "capabilities": CAPS_OK}
    assert doctor.check_tools(base) == []
    assert doctor.check_tools({**base, "bandit": None}) == ["bandit does not run from backend/.venv (run setup again)"]
    assert doctor.check_tools({**base, "capabilities": None}) == ["data/capabilities.json is missing (setup did not finish its smoke scans)"]
    bad = {**CAPS_OK, "bandit": {"available": False, "version": None}}
    assert doctor.check_tools({**base, "capabilities": bad}) == ["capabilities.json says Bandit is unavailable (run setup again)"]


def test_doctor_prints_report_sections(tmp_path):
    data_dir = tmp_path / "data"
    data_dir.mkdir()
    (data_dir / "capabilities.json").write_text(json.dumps(CAPS_OK), encoding="utf-8")
    proc = run_script("doctor", "--data-dir", str(data_dir), "--url", f"http://127.0.0.1:{closed_port()}")
    assert proc.returncode == 0, proc.stderr
    out = proc.stdout
    assert out.startswith("VibeScan doctor")
    for key in ("python", "uv", "bandit", "semgrep", "ollama", "data_dir", "capabilities.json", ".setup-done", "settings.seed.json"):
        assert key in out, key
    assert str(data_dir) in out
    assert '"written_at": "2026-10-16T12:00:00Z"' in out
    assert "settings.seed.json: (missing)" in out
    assert "ollama   : not reachable" in out


def test_check_tools_exit_1_when_capabilities_missing(tmp_path):
    proc = run_script("doctor", "--check-tools", "--data-dir", str(tmp_path), "--url", f"http://127.0.0.1:{closed_port()}")
    assert proc.returncode == 1
    assert "capabilities.json is missing" in proc.stdout + proc.stderr


def test_check_tools_exit_0_when_bandit_ok(tmp_path):
    (tmp_path / "capabilities.json").write_text(json.dumps(CAPS_OK), encoding="utf-8")
    proc = run_script("doctor", "--check-tools", "--data-dir", str(tmp_path), "--url", f"http://127.0.0.1:{closed_port()}")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "WARNING: Semgrep is not available" in proc.stdout
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cd backend && uv run pytest tests/unit/test_doctor.py -v`
Expected: collection error `AssertionError: .../scripts/doctor.py` from `load_script`.

- [ ] **Step 3: Write the script**

```python
#!/usr/bin/env python3
# scripts/doctor.py
"""Print what VibeScan setup produced and whether the tools run. Standard library only.

Usage: doctor.py [--check-tools] [--data-dir PATH] [--url http://127.0.0.1:11434]

Default: print versions of python (backend venv), uv, bandit, semgrep and ollama, the data dir,
data/capabilities.json, .setup-done and data/settings.seed.json.
--check-tools: additionally exit 1 when Bandit does not run from backend/.venv or
data/capabilities.json is missing or says Bandit is unavailable. Semgrep being unavailable is a warning only.
"""
from __future__ import annotations

import argparse
import json
import os
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_URL = "http://127.0.0.1:11434"


def default_data_dir() -> Path:
    override = os.environ.get("VIBESCAN_DATA_DIR")
    return Path(override) if override else REPO_ROOT / "data"


def venv_python(repo_root: Path = REPO_ROOT) -> Path:
    if sys.platform == "win32":
        candidate = repo_root / "backend" / ".venv" / "Scripts" / "python.exe"
    else:
        candidate = repo_root / "backend" / ".venv" / "bin" / "python"
    return candidate if candidate.exists() else Path(sys.executable)


def run_version(argv: list[str], timeout: float = 60.0) -> str | None:
    """First non-empty output line of a successful `<tool> --version`, else None."""
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired):
        return None
    if proc.returncode != 0:
        return None
    for line in (proc.stdout + "\n" + proc.stderr).splitlines():
        if line.strip():
            return line.strip()
    return None


def ollama_version(url: str, repo_root: Path = REPO_ROOT) -> str | None:
    try:
        with urllib.request.urlopen(f"{url}/api/version", timeout=3) as resp:  # noqa: S310 - loopback
            doc = json.loads(resp.read())
            version = doc.get("version") if isinstance(doc, dict) else None
            if version:
                return str(version)
    except (urllib.error.URLError, OSError, TimeoutError, json.JSONDecodeError):
        pass
    candidates: list[str] = []
    standalone = repo_root / ".tools" / "ollama" / ("ollama.exe" if sys.platform == "win32" else "ollama")
    if standalone.exists():
        candidates.append(str(standalone))
    found = shutil.which("ollama")
    if found:
        candidates.append(found)
    for exe in candidates:
        line = run_version([exe, "--version"], timeout=15)
        if line:
            for token in line.replace("version is", " ").split():
                if token[:1].isdigit():
                    return token + " (installed, not running)"
            return line + " (installed, not running)"
    return None


def read_json(path: Path) -> object | None:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def collect(data_dir: Path, url: str, repo_root: Path = REPO_ROOT) -> dict:
    py = venv_python(repo_root)
    uv = shutil.which("uv")
    return {
        "python": run_version([str(py), "--version"]),
        "python_path": str(py),
        "uv": run_version([uv, "--version"]) if uv else None,
        "bandit": run_version([str(py), "-I", "-m", "bandit", "--version"]),
        "semgrep": run_version([str(py), "-I", "-m", "semgrep", "--version"]),
        "ollama": ollama_version(url, repo_root),
        "ollama_url": url,
        "data_dir": str(data_dir),
        "capabilities": read_json(data_dir / "capabilities.json"),
        "setup_done": read_json(repo_root / ".setup-done"),
        "settings_seed": read_json(data_dir / "settings.seed.json"),
    }


def check_tools(report: dict) -> list[str]:
    problems: list[str] = []
    if not report.get("bandit"):
        problems.append("bandit does not run from backend/.venv (run setup again)")
    caps = report.get("capabilities")
    if not isinstance(caps, dict):
        problems.append("data/capabilities.json is missing (setup did not finish its smoke scans)")
    else:
        bandit = caps.get("bandit") if isinstance(caps.get("bandit"), dict) else {}
        if not bandit.get("available"):
            problems.append("capabilities.json says Bandit is unavailable (run setup again)")
    return problems


def _block(label: str, value: object) -> str:
    if value is None:
        return f"  {label}: (missing)"
    text = json.dumps(value, indent=2)
    return f"  {label}:\n" + "\n".join("    " + line for line in text.splitlines())


def render(report: dict) -> str:
    lines = ["VibeScan doctor"]
    lines.append(f"  python   : {report['python'] or 'not found'}  ({report['python_path']})")
    lines.append(f"  uv       : {report['uv'] or 'not found'}")
    lines.append(f"  bandit   : {report['bandit'] or 'not available'}")
    lines.append(f"  semgrep  : {report['semgrep'] or 'not available'}")
    lines.append(f"  ollama   : {report['ollama'] or 'not reachable'}  ({report['ollama_url']})")
    lines.append(f"  data_dir : {report['data_dir']}")
    lines.append(_block("capabilities.json", report["capabilities"]))
    lines.append(_block(".setup-done", report["setup_done"]))
    lines.append(_block("settings.seed.json", report["settings_seed"]))
    caps = report.get("capabilities")
    if isinstance(caps, dict) and not (caps.get("semgrep") or {}).get("available"):
        lines.append("  WARNING: Semgrep is not available on this machine; Bandit and built-in checks are used (coverage reduced).")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="VibeScan environment report (stdlib only).")
    parser.add_argument("--check-tools", action="store_true", help="exit 1 when a required scanner is unavailable")
    parser.add_argument("--data-dir", type=Path, default=None)
    parser.add_argument("--url", default=DEFAULT_URL)
    args = parser.parse_args(argv)
    report = collect(args.data_dir or default_data_dir(), args.url.rstrip("/"))
    print(render(report), flush=True)
    if not args.check_tools:
        return 0
    problems = check_tools(report)
    for problem in problems:
        print(f"  PROBLEM: {problem}", flush=True)
    if problems:
        return 1
    print("  tools OK", flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `cd backend && uv run pytest tests/unit/test_doctor.py -v`
Expected: 7 PASS. (`test_check_tools_exit_0_when_bandit_ok` relies on Bandit being importable from the interpreter `venv_python()` resolves to — the backend venv in a normal checkout, or `sys.executable` under `uv run`.)

- [ ] **Step 5: Commit**

```bash
chmod +x scripts/doctor.py
git add scripts/doctor.py backend/tests/unit/test_doctor.py
git commit -m "feat: add doctor.py environment report with --check-tools exit code

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---

### Task S-06: `setup.sh` (macOS/Linux one-time setup with `--dry-run`)

**Files:**
- Create: `setup.sh`
- Test: `backend/tests/unit/test_setup_sh.py`

**Interfaces:**
- Consumes: `scripts/pull_model.py` (`MODEL=<tag>` last line, exit 2/3), `scripts/calibrate.py --url --model --data-dir` (S-04), `scripts/fetch_rules.py` (exit 2 = network failure, non-fatal; from the Semgrep plan), `scripts/smoke_test.py` (exit 0 = `SMOKE OK`; from the Semgrep plan), `backend/rules/custom/smoke.yaml` and `backend/tests/fixtures/smoke/` (S-01), contract shapes of `data/capabilities.json` and `.setup-done`.
- Produces: `./setup.sh [--force] [--skip-model] [--dry-run]` (unknown option → exit 64). Dry run prints exactly ten lines `[dry-run] step N: <name>` (list below) plus indented `  would …` detail lines, performs no network access and writes nothing (no `setup.log`, no `data/`). Real run: logs everything to `<repo>/setup.log` via `tee`, writes `data/capabilities.json`, `data/logs/{semgrep-smoke.json,semgrep-smoke.err,bandit-smoke.json,ollama.log}`, `.setup-done`; exits 1 on any fatal step with `[setup] Full log: <path>`; exits 0 early with "already set up" when `.setup-done` matches `backend/uv.lock` and `--force` is absent. Stops Ollama at exit only if this script started it.

Step names (the test pins them verbatim):

```
[dry-run] step 1: preflight (OS, package manager, curl, disk, RAM, data dir)
[dry-run] step 2: install uv
[dry-run] step 3: install Python 3.13 and backend dependencies
[dry-run] step 4: capability smoke scans (Semgrep, Bandit) -> data/capabilities.json
[dry-run] step 5: fetch Semgrep rule packs (non-fatal)
[dry-run] step 6: install Ollama
[dry-run] step 7: start or reuse Ollama
[dry-run] step 8: pull and calibrate the model
[dry-run] step 9: end-to-end smoke test (scripts/smoke_test.py)
[dry-run] step 10: write .setup-done
```

With `--skip-model`, line 8 reads `[dry-run] step 8: pull and calibrate the model (skipped: --skip-model)`.

- [ ] **Step 1: Write the failing tests**

```python
# backend/tests/unit/test_setup_sh.py
from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
SETUP_SH = REPO_ROOT / "setup.sh"

pytestmark = pytest.mark.skipif(sys.platform == "win32" or shutil.which("bash") is None, reason="bash scripts run on POSIX only")

EXPECTED_STEPS = [
    "[dry-run] step 1: preflight (OS, package manager, curl, disk, RAM, data dir)",
    "[dry-run] step 2: install uv",
    "[dry-run] step 3: install Python 3.13 and backend dependencies",
    "[dry-run] step 4: capability smoke scans (Semgrep, Bandit) -> data/capabilities.json",
    "[dry-run] step 5: fetch Semgrep rule packs (non-fatal)",
    "[dry-run] step 6: install Ollama",
    "[dry-run] step 7: start or reuse Ollama",
    "[dry-run] step 8: pull and calibrate the model",
    "[dry-run] step 9: end-to-end smoke test (scripts/smoke_test.py)",
    "[dry-run] step 10: write .setup-done",
]


def copy_repo_skeleton(dest: Path) -> Path:
    """A throwaway repo containing only what the scripts look at, so dry runs never touch the real checkout."""
    dest.mkdir(parents=True)
    shutil.copy(REPO_ROOT / "setup.sh", dest / "setup.sh")
    (dest / "backend").mkdir()
    (dest / "backend" / "uv.lock").write_text("version = 1\n", encoding="utf-8")
    (dest / "scripts").mkdir()
    return dest


def run_bash(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k != "VIBESCAN_DATA_DIR"}
    return subprocess.run(["bash", str(script), *args], capture_output=True, text=True, timeout=120, cwd=str(script.parent), env=env)


def step_lines(stdout: str) -> list[str]:
    return [line for line in stdout.splitlines() if line.startswith("[dry-run] step ")]


def test_setup_sh_passes_bash_syntax_check():
    proc = subprocess.run(["bash", "-n", str(SETUP_SH)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr


def test_setup_sh_is_executable_with_lf_endings_and_strict_mode():
    data = SETUP_SH.read_bytes()
    assert b"\r\n" not in data
    assert data.startswith(b"#!/usr/bin/env bash\n")
    assert b"set -euo pipefail" in data
    assert os.access(SETUP_SH, os.X_OK)


def test_setup_dry_run_lists_all_steps_in_order_and_writes_nothing(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    proc = run_bash(repo / "setup.sh", "--dry-run")
    assert proc.returncode == 0, proc.stderr
    assert step_lines(proc.stdout) == EXPECTED_STEPS
    assert not (repo / "setup.log").exists()
    assert not (repo / "data").exists()
    assert not (repo / ".setup-done").exists()


def test_setup_dry_run_skip_model_marks_step_8(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    proc = run_bash(repo / "setup.sh", "--dry-run", "--skip-model")
    assert proc.returncode == 0, proc.stderr
    lines = step_lines(proc.stdout)
    assert lines[7] == "[dry-run] step 8: pull and calibrate the model (skipped: --skip-model)"
    assert len(lines) == 10


def test_setup_dry_run_shows_hardened_scanner_commands(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    out = run_bash(repo / "setup.sh", "--dry-run").stdout
    assert "-I -m semgrep scan --config" in out
    assert "--metrics=off --disable-version-check" in out
    assert "-I -m bandit -r" in out
    assert "--exit-zero" in out
    assert "uv sync --frozen --no-dev --extra semgrep" in out
    assert "retry" in out and "uv sync --frozen --no-dev\n" in out + "\n"
    assert "OLLAMA_NO_CLOUD=1 OLLAMA_NUM_PARALLEL=1 OLLAMA_MAX_LOADED_MODELS=1" in out
    assert "OLLAMA_MODELS=" in out and "/data/models" in out
    assert "pull_model.py" in out and "calibrate.py" in out and "smoke_test.py" in out and "fetch_rules.py" in out
    assert "uv run" not in out, "setup must never call uv run"


def test_setup_dry_run_from_path_with_spaces(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibe scan" / "my repo")
    proc = run_bash(repo / "setup.sh", "--dry-run")
    assert proc.returncode == 0, proc.stderr
    assert step_lines(proc.stdout) == EXPECTED_STEPS
    assert "vibe\\ scan/my\\ repo" in proc.stdout, "paths must be quoted (printf %q) so spaces survive"


def test_setup_dry_run_respects_vibescan_data_dir(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    env = {k: v for k, v in os.environ.items()}
    env["VIBESCAN_DATA_DIR"] = str(tmp_path / "elsewhere")
    proc = subprocess.run(["bash", str(repo / "setup.sh"), "--dry-run"], capture_output=True, text=True, timeout=120, cwd=str(repo), env=env)
    assert proc.returncode == 0, proc.stderr
    assert str(tmp_path / "elsewhere") + "/capabilities.json" in proc.stdout


def test_setup_unknown_option_exits_64(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    proc = run_bash(repo / "setup.sh", "--bogus")
    assert proc.returncode == 64
    assert "unknown option: --bogus" in proc.stderr


def test_setup_help_prints_usage(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    proc = run_bash(repo / "setup.sh", "--help")
    assert proc.returncode == 0
    assert "--skip-model" in proc.stdout and "--dry-run" in proc.stdout and "--force" in proc.stdout
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cd backend && uv run pytest tests/unit/test_setup_sh.py -v`
Expected: `bash: .../setup.sh: No such file or directory` → non-zero return codes and `FileNotFoundError` in the copy helper.

- [ ] **Step 3: Write `setup.sh` (part 1 of 2: header, helpers, steps 1–4)**

Create `setup.sh` at the repo root with LF line endings. The file continues in Step 4; both parts form one file.

```bash
#!/usr/bin/env bash
# VibeScan one-time setup for macOS and Linux.
#
# Usage: ./setup.sh [--force] [--skip-model] [--dry-run]
#   --force       redo every step even if .setup-done matches backend/uv.lock
#   --skip-model  do not pull or calibrate the Ollama model
#   --dry-run     print each step without downloading, installing or writing anything
#
# Everything is logged to <repo>/setup.log. Safe to re-run: every step checks before it acts.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND="$REPO_ROOT/backend"
DATA_DIR="${VIBESCAN_DATA_DIR:-$REPO_ROOT/data}"
VENV_PY="$BACKEND/.venv/bin/python"
OLLAMA_URL="http://127.0.0.1:11434"
MIN_OLLAMA="0.40.4"
LOG_FILE="$REPO_ROOT/setup.log"
OS_NAME="$(uname -s)"

FORCE=0
SKIP_MODEL=0
DRY_RUN=0
STARTED_OLLAMA=0
OLLAMA_PID=""
MODEL_TAG=""
PYTHON_VERSION=""
BANDIT_VERSION=""
SEMGREP_VERSION=""
OLLAMA_VERSION=""

usage() { sed -n '2,9p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

for arg in "$@"; do
  case "$arg" in
    --force) FORCE=1 ;;
    --skip-model) SKIP_MODEL=1 ;;
    --dry-run) DRY_RUN=1 ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'unknown option: %s\n' "$arg" >&2; usage >&2; exit 64 ;;
  esac
done

export PATH="${HOME:-/tmp}/.local/bin:$PATH"
# Ollama env: applies to any `ollama serve` this script starts and to the `ollama` CLI client.
export OLLAMA_NO_CLOUD=1 OLLAMA_NUM_PARALLEL=1 OLLAMA_MAX_LOADED_MODELS=1
export OLLAMA_MODELS="$DATA_DIR/models" OLLAMA_HOST="127.0.0.1:11434"
export SEMGREP_SEND_METRICS=off SEMGREP_ENABLE_VERSION_CHECK=0

log()  { printf '[setup] %s\n' "$*"; }
warn() { printf '[setup] WARNING: %s\n' "$*" >&2; }
die()  { printf '[setup] ERROR: %s\n' "$*" >&2; printf '[setup] Full log: %s\n' "$LOG_FILE" >&2; exit 1; }
dry()  { printf '  would %s\n' "$*"; }
dry_cmd() { printf '  would run:'; printf ' %q' "$@"; printf '\n'; }

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'
  else "$VENV_PY" -I -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"
  fi
}

# version_ge A B -> true when dotted version A >= B (bash 3.2 compatible, no sort -V)
version_ge() {
  local a_str="$1" b_str="$2" i x y
  local IFS=.
  local -a a=($a_str) b=($b_str)
  for i in 0 1 2; do
    x="${a[i]:-0}"; y="${b[i]:-0}"
    x="${x//[^0-9]/}"; y="${y//[^0-9]/}"
    if (( ${x:-0} > ${y:-0} )); then return 0; fi
    if (( ${x:-0} < ${y:-0} )); then return 1; fi
  done
  return 0
}

semver_of() { grep -oE '[0-9]+\.[0-9]+\.[0-9]+' <<<"$1" | head -n1 || true; }
ollama_reachable() { curl -fsS --max-time 2 "$OLLAMA_URL/api/tags" >/dev/null 2>&1; }
ollama_server_version() {
  local json
  json="$(curl -fsS --max-time 3 "$OLLAMA_URL/api/version" 2>/dev/null || true)"
  semver_of "$json"
}

marker_current() {
  [ -f "$REPO_ROOT/.setup-done" ] || return 1
  [ -x "$VENV_PY" ] || return 1
  [ -f "$DATA_DIR/capabilities.json" ] || return 1
  local want have
  want="$(sha256_file "$BACKEND/uv.lock")"
  have="$(sed -n 's/.*"uv_lock_sha256": *"\([0-9a-f]*\)".*/\1/p' "$REPO_ROOT/.setup-done" | head -n1)"
  [ -n "$have" ] && [ "$have" = "$want" ]
}

cleanup() {
  if [ "$STARTED_OLLAMA" -eq 1 ] && [ -n "$OLLAMA_PID" ]; then
    kill "$OLLAMA_PID" 2>/dev/null || true
  fi
}
trap cleanup EXIT

# run_step <number> <name> <function>; the function receives "dry" or "real"
run_step() {
  local n="$1" name="$2" fn="$3"
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] step %s: %s\n' "$n" "$name"
    "$fn" dry
  else
    log "step $n: $name"
    "$fn" real
  fi
}

step_preflight() {
  local mode="$1"
  if [ "$mode" = dry ]; then
    dry "check OS: $OS_NAME (macOS needs Homebrew; Linux needs curl)"
    dry "check >= 10 GB free disk under $REPO_ROOT"
    dry "measure total RAM via sysctl -n hw.memsize (macOS) or /proc/meminfo (Linux)"
    dry "create data dir $DATA_DIR"
    return 0
  fi
  case "$OS_NAME" in
    Darwin) command -v brew >/dev/null 2>&1 || die "Homebrew is required on macOS. Install it from https://brew.sh then run ./setup.sh again." ;;
    Linux) : ;;
    *) die "unsupported OS: $OS_NAME (use setup.cmd on Windows)" ;;
  esac
  command -v curl >/dev/null 2>&1 || die "curl is required (macOS ships it; on Linux install it with your package manager)"
  local free_kb
  free_kb="$(df -Pk "$REPO_ROOT" | awk 'NR==2 {print $4}')"
  if [ -n "$free_kb" ] && [ "$free_kb" -lt $((10 * 1024 * 1024)) ]; then
    die "at least 10 GB of free disk space is needed (found $((free_kb / 1024 / 1024)) GB)"
  fi
  local ram_bytes
  if [ "$OS_NAME" = Darwin ]; then
    ram_bytes="$(sysctl -n hw.memsize 2>/dev/null || echo 0)"
  else
    ram_bytes="$(awk '/MemTotal/ {print $2 * 1024}' /proc/meminfo 2>/dev/null || echo 0)"
  fi
  log "OS $OS_NAME, RAM $(( ${ram_bytes:-0} / 1024 / 1024 / 1024 )) GiB, free disk $(( ${free_kb:-0} / 1024 / 1024 )) GB"
  if [ "${#REPO_ROOT}" -gt 120 ]; then
    warn "repo path is long (${#REPO_ROOT} chars); workspace paths are capped at 240 chars"
  fi
  mkdir -p "$DATA_DIR" "$DATA_DIR/logs" "$DATA_DIR/models"
}

step_uv() {
  local mode="$1"
  if [ "$mode" = dry ]; then
    dry "check uv on PATH (including ${HOME:-/tmp}/.local/bin)"
    dry "run if missing: curl -LsSf https://astral.sh/uv/install.sh | sh"
    return 0
  fi
  if ! command -v uv >/dev/null 2>&1; then
    log "installing uv"
    curl -LsSf https://astral.sh/uv/install.sh | sh
    export PATH="${HOME:-/tmp}/.local/bin:$PATH"
    hash -r
  fi
  command -v uv >/dev/null 2>&1 || die "uv is not on PATH after installation; open a new terminal and run ./setup.sh again"
  log "$(uv --version)"
}

step_deps() {
  local mode="$1"
  if [ "$mode" = dry ]; then
    dry "run in $BACKEND: uv sync --frozen --no-dev --extra semgrep"
    dry "on failure retry once: uv sync --frozen --no-dev"
    return 0
  fi
  if (cd "$BACKEND" && uv sync --frozen --no-dev --extra semgrep); then
    log "backend dependencies installed (with the semgrep extra)"
  else
    warn "uv sync with the semgrep extra failed; retrying without it"
    (cd "$BACKEND" && uv sync --frozen --no-dev) || die "uv sync failed twice; check your internet connection and the log"
  fi
  [ -x "$VENV_PY" ] || die "$VENV_PY is missing after uv sync"
  PYTHON_VERSION="$("$VENV_PY" --version 2>&1)"
  log "$PYTHON_VERSION"
}

# write_capabilities <semgrep_ok 0|1> <semgrep_version> <semgrep_reason> <bandit_ok 0|1> <bandit_version>
write_capabilities() {
  "$VENV_PY" -I - "$DATA_DIR/capabilities.json" "$@" <<'PY'
import datetime, json, sys
path, s_ok, s_ver, s_reason, b_ok, b_ver = sys.argv[1:7]
doc = {
    "semgrep": {"available": s_ok == "1", "version": s_ver or None, "reason": s_reason or None},
    "bandit": {"available": b_ok == "1", "version": b_ver or None},
    "written_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
with open(path, "w", encoding="utf-8") as fh:
    json.dump(doc, fh, indent=2)
    fh.write("\n")
PY
}

step_capabilities() {
  local mode="$1"
  local smoke_dir="$BACKEND/tests/fixtures/smoke"
  local semgrep_cmd=("$VENV_PY" -I -m semgrep scan --config "$BACKEND/rules/custom/smoke.yaml" --metrics=off --disable-version-check --json --quiet "$smoke_dir")
  local bandit_cmd=("$VENV_PY" -I -m bandit -r "$smoke_dir" -f json --exit-zero -q)
  if [ "$mode" = dry ]; then
    dry_cmd "${semgrep_cmd[@]}"
    dry_cmd "${bandit_cmd[@]}"
    dry "write $DATA_DIR/capabilities.json"
    return 0
  fi
  local semgrep_ok=0 semgrep_reason="" bandit_ok=0
  SEMGREP_VERSION="$("$VENV_PY" -I -m semgrep --version 2>/dev/null | head -n1 || true)"
  if [ -n "$SEMGREP_VERSION" ]; then
    if "${semgrep_cmd[@]}" >"$DATA_DIR/logs/semgrep-smoke.json" 2>"$DATA_DIR/logs/semgrep-smoke.err" \
       && grep -q 'vibescan-smoke-eval' "$DATA_DIR/logs/semgrep-smoke.json"; then
      semgrep_ok=1
      log "Semgrep $SEMGREP_VERSION runs"
    else
      semgrep_reason="semgrep $SEMGREP_VERSION is installed but the smoke scan failed (see data/logs/semgrep-smoke.err)"
      warn "Semgrep could not run on this machine; coverage will be reduced."
    fi
  else
    semgrep_reason="not installed (the optional semgrep extra did not resolve on this platform)"
    warn "Semgrep is not installed; Bandit and built-in checks will be used."
  fi
  BANDIT_VERSION="$("$VENV_PY" -I -m bandit --version 2>/dev/null | head -n1 | awk '{print $2}' || true)"
  [ -n "$BANDIT_VERSION" ] || die "Bandit is missing from backend/.venv; uv sync did not complete"
  if "${bandit_cmd[@]}" >"$DATA_DIR/logs/bandit-smoke.json" 2>/dev/null && grep -q '"B307"' "$DATA_DIR/logs/bandit-smoke.json"; then
    bandit_ok=1
    log "Bandit $BANDIT_VERSION runs"
  else
    die "Bandit $BANDIT_VERSION is installed but could not scan backend/tests/fixtures/smoke"
  fi
  write_capabilities "$semgrep_ok" "$SEMGREP_VERSION" "$semgrep_reason" "$bandit_ok" "$BANDIT_VERSION"
  log "wrote $DATA_DIR/capabilities.json"
}
```

- [ ] **Step 4: Write `setup.sh` (part 2 of 2: steps 5–10 and `main`)**

Append directly after `step_capabilities` in the same file:

```bash
step_rules() {
  local mode="$1"
  local cmd=("$VENV_PY" -I "$REPO_ROOT/scripts/fetch_rules.py")
  if [ "$mode" = dry ]; then
    dry_cmd "${cmd[@]}"
    dry "treat exit code 2 (network failure) as a warning, not a failure"
    return 0
  fi
  local rc=0
  "${cmd[@]}" || rc=$?
  if [ "$rc" -eq 0 ]; then
    log "Semgrep rule packs vendored under backend/rules/vendor"
  elif [ "$rc" -eq 2 ]; then
    warn "could not download the Semgrep rule packs (network); only custom rules will run until you re-run ./setup.sh"
  else
    warn "fetch_rules.py exited $rc; only custom rules will run until you re-run ./setup.sh"
  fi
}

step_ollama_install() {
  local mode="$1"
  if [ "$mode" = dry ]; then
    if [ "$OS_NAME" = Darwin ]; then
      dry "run if ollama is missing or older than $MIN_OLLAMA: brew install ollama (or brew upgrade ollama)"
    else
      dry "run if ollama is missing or older than $MIN_OLLAMA: curl -fsSL https://ollama.com/install.sh | sh"
    fi
    return 0
  fi
  if ollama_reachable; then
    OLLAMA_VERSION="$(ollama_server_version)"
    log "an Ollama server already answers at $OLLAMA_URL (version ${OLLAMA_VERSION:-unknown}); it will be reused"
    if [ -n "$OLLAMA_VERSION" ] && ! version_ge "$OLLAMA_VERSION" "$MIN_OLLAMA"; then
      warn "the running Ollama $OLLAMA_VERSION is older than $MIN_OLLAMA; structured output may fail. Update it."
    fi
    return 0
  fi
  local have=""
  if command -v ollama >/dev/null 2>&1; then have="$(semver_of "$(ollama --version 2>&1 || true)")"; fi
  if [ -n "$have" ] && version_ge "$have" "$MIN_OLLAMA"; then
    log "ollama $have already installed"
  elif [ "$OS_NAME" = Darwin ]; then
    if [ -n "$have" ]; then
      log "upgrading ollama $have via Homebrew"
      brew upgrade ollama || brew install ollama
    else
      log "installing ollama via Homebrew"
      brew install ollama
    fi
  else
    log "installing ollama via https://ollama.com/install.sh (may ask for sudo)"
    curl -fsSL https://ollama.com/install.sh | sh
  fi
  hash -r
  command -v ollama >/dev/null 2>&1 || die "ollama is not on PATH after installation"
  have="$(semver_of "$(ollama --version 2>&1 || true)")"
  if [ -n "$have" ] && ! version_ge "$have" "$MIN_OLLAMA"; then
    die "ollama $have is older than the required $MIN_OLLAMA"
  fi
  OLLAMA_VERSION="$have"
  log "ollama $have ready"
}

step_ollama_start() {
  local mode="$1"
  if [ "$mode" = dry ]; then
    dry "reuse Ollama if GET $OLLAMA_URL/api/tags answers"
    dry "else run: OLLAMA_NO_CLOUD=1 OLLAMA_NUM_PARALLEL=1 OLLAMA_MAX_LOADED_MODELS=1 OLLAMA_MODELS=$DATA_DIR/models ollama serve (log $DATA_DIR/logs/ollama.log), wait <= 30 s"
    return 0
  fi
  if ollama_reachable; then
    log "reusing the running Ollama at $OLLAMA_URL"
    return 0
  fi
  mkdir -p "$DATA_DIR/models" "$DATA_DIR/logs"
  log "starting ollama serve (models stored in $DATA_DIR/models)"
  nohup ollama serve >"$DATA_DIR/logs/ollama.log" 2>&1 &
  OLLAMA_PID=$!
  STARTED_OLLAMA=1
  local i
  for i in $(seq 1 30); do
    if ollama_reachable; then
      OLLAMA_VERSION="$(ollama_server_version)"
      log "Ollama ${OLLAMA_VERSION:-?} is up (pid $OLLAMA_PID)"
      return 0
    fi
    sleep 1
  done
  die "Ollama did not answer within 30 s; see $DATA_DIR/logs/ollama.log"
}

step_model() {
  local mode="$1"
  local pull_cmd=("$VENV_PY" -I "$REPO_ROOT/scripts/pull_model.py" --url "$OLLAMA_URL")
  if [ "$mode" = dry ]; then
    if [ "$SKIP_MODEL" -eq 1 ]; then dry "skip (--skip-model)"; return 0; fi
    dry_cmd "${pull_cmd[@]}"
    dry_cmd "$VENV_PY" -I "$REPO_ROOT/scripts/calibrate.py" --url "$OLLAMA_URL" --model "<MODEL printed by pull_model.py>" --data-dir "$DATA_DIR"
    dry "run: ollama stop <MODEL>"
    return 0
  fi
  if [ "$SKIP_MODEL" -eq 1 ]; then log "skipping the model pull (--skip-model)"; return 0; fi
  local pull_out="$DATA_DIR/logs/pull_model.out"
  "${pull_cmd[@]}" | tee "$pull_out" || die "model pull failed (see above); check disk space and internet, then run ./setup.sh again"
  MODEL_TAG="$(sed -n 's/^MODEL=//p' "$pull_out" | tail -n1)"
  [ -n "$MODEL_TAG" ] || die "pull_model.py did not report MODEL=<tag>"
  "$VENV_PY" -I "$REPO_ROOT/scripts/calibrate.py" --url "$OLLAMA_URL" --model "$MODEL_TAG" --data-dir "$DATA_DIR" \
    || die "model calibration failed (see above)"
  ollama stop "$MODEL_TAG" >/dev/null 2>&1 || true
  log "model $MODEL_TAG pulled and calibrated"
}

step_smoke() {
  local mode="$1"
  local cmd=("$VENV_PY" -I "$REPO_ROOT/scripts/smoke_test.py")
  if [ "$mode" = dry ]; then
    dry_cmd "${cmd[@]}"
    dry "stop with an error unless it prints SMOKE OK"
    return 0
  fi
  "${cmd[@]}" || die "the end-to-end smoke test failed; VibeScan is not ready. See the output above."
}

step_marker() {
  local mode="$1"
  if [ "$mode" = dry ]; then
    dry "write $REPO_ROOT/.setup-done with uv_lock_sha256, python, bandit, semgrep, ollama, model, completed_at"
    return 0
  fi
  "$VENV_PY" -I - "$REPO_ROOT/.setup-done" "$(sha256_file "$BACKEND/uv.lock")" "$PYTHON_VERSION" "$BANDIT_VERSION" "$SEMGREP_VERSION" "$OLLAMA_VERSION" "$MODEL_TAG" <<'PY'
import datetime, json, sys
path, lock, py, bandit, semgrep, ollama, model = sys.argv[1:8]
doc = {
    "uv_lock_sha256": lock, "python": py or None, "bandit": bandit or None, "semgrep": semgrep or None,
    "ollama": ollama or None, "model": model or None,
    "completed_at": datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
}
with open(path, "w", encoding="utf-8") as fh:
    json.dump(doc, fh, indent=2)
    fh.write("\n")
PY
  log "wrote $REPO_ROOT/.setup-done"
}

main() {
  local model_step_name="pull and calibrate the model"
  if [ "$SKIP_MODEL" -eq 1 ]; then model_step_name="$model_step_name (skipped: --skip-model)"; fi
  if [ "$DRY_RUN" -eq 0 ]; then
    exec > >(tee -a "$LOG_FILE") 2>&1
    log "=== setup.sh started $(date -u +%Y-%m-%dT%H:%M:%SZ) (force=$FORCE skip_model=$SKIP_MODEL) ==="
    if [ "$FORCE" -eq 0 ] && marker_current; then
      log "already set up (.setup-done matches backend/uv.lock). Run ./run.sh, or ./setup.sh --force to redo everything."
      return 0
    fi
  fi
  run_step 1 "preflight (OS, package manager, curl, disk, RAM, data dir)" step_preflight
  run_step 2 "install uv" step_uv
  run_step 3 "install Python 3.13 and backend dependencies" step_deps
  run_step 4 "capability smoke scans (Semgrep, Bandit) -> data/capabilities.json" step_capabilities
  run_step 5 "fetch Semgrep rule packs (non-fatal)" step_rules
  run_step 6 "install Ollama" step_ollama_install
  run_step 7 "start or reuse Ollama" step_ollama_start
  run_step 8 "$model_step_name" step_model
  run_step 9 "end-to-end smoke test (scripts/smoke_test.py)" step_smoke
  run_step 10 "write .setup-done" step_marker
  if [ "$DRY_RUN" -eq 1 ]; then
    printf '[dry-run] nothing was executed or written\n'
  else
    log "Setup complete. Start VibeScan with ./run.sh"
  fi
}

main "$@"
```

Then make it executable: `chmod +x setup.sh`.

- [ ] **Step 5: Run the syntax check and the tests**

Run: `bash -n setup.sh && cd backend && uv run pytest tests/unit/test_setup_sh.py -v`
Expected: `bash -n` silent; 10 PASS. If `test_setup_dry_run_from_path_with_spaces` fails, a path was interpolated without `%q` — every `dry_cmd` must receive the array, never a pre-joined string.

- [ ] **Step 6: Run the real script once on the dev Mac (manual verification, not a unit test)**

Run: `./setup.sh --skip-model`
Expected: `setup.log` created; `data/capabilities.json` present with `"bandit": {"available": true, …}`; Semgrep smoke `available: true` on Apple Silicon; `.setup-done` written after `SMOKE OK`. Run `./setup.sh --skip-model` a second time → `already set up (.setup-done matches backend/uv.lock)` and exit 0. (Skip `--skip-model` when you have ~5 GB and 10 minutes for the model pull.)

- [ ] **Step 7: Commit**

```bash
chmod +x setup.sh
git add setup.sh backend/tests/unit/test_setup_sh.py
git commit -m "feat: add macOS/Linux setup.sh with dry-run, capability smoke scans and Ollama bootstrap

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---

### Task S-07: `run.sh` (macOS/Linux lifecycle with `--dry-run`)

**Files:**
- Create: `run.sh`
- Test: `backend/tests/unit/test_run_sh.py`

**Interfaces:**
- Consumes: `.setup-done` JSON written by S-06 (`uv_lock_sha256`), `backend/.venv/bin/python`, backend `GET /api/health` (contract), fixed name `data/run.lock`.
- Produces: `./run.sh [--dry-run] [--no-browser]`. Exit codes: `0` ok, `2` not set up / `uv.lock` changed / venv missing, `3` another instance holds `data/run.lock`, `4` no free port 8000–8010, `5` backend failed to answer `/api/health` in 60 s, `64` unknown option. Dry run really performs steps 1 (marker) and 2 (lock status, read-only), then prints steps 3–7 without starting anything. Real run writes `$$` into `data/run.lock`, starts Ollama only when nothing answers on 11434 and `ollama` exists, starts `backend/.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port <free>` from `backend/`, opens the browser with `open`/`xdg-open`, and on INT/TERM/EXIT stops uvicorn, stops Ollama only if it started it, and removes the lock it owns.

Step lines (the test pins these prefixes):

```
[dry-run] step 1: check .setup-done against backend/uv.lock
[dry-run] step 2: single-instance lock <data>/run.lock
[dry-run] step 3: ensure Ollama (reuse http://127.0.0.1:11434 or start ollama serve with OLLAMA_NO_CLOUD=1 OLLAMA_NUM_PARALLEL=1 OLLAMA_MAX_LOADED_MODELS=1 OLLAMA_MODELS=<data>/models)
[dry-run] step 4: pick the first free port in 8000-8010
[dry-run] step 5: start <repo>/backend/.venv/bin/python -m uvicorn app.main:app --host 127.0.0.1 --port <port>
[dry-run] step 6: wait for /api/health (<= 60 s) and open the browser
[dry-run] step 7: on exit: stop uvicorn, stop Ollama only if this script started it, remove <data>/run.lock
```

- [ ] **Step 1: Write the failing tests**

```python
# backend/tests/unit/test_run_sh.py
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
RUN_SH = REPO_ROOT / "run.sh"

pytestmark = pytest.mark.skipif(sys.platform == "win32" or shutil.which("bash") is None, reason="bash scripts run on POSIX only")

EXPECTED_PREFIXES = [
    "[dry-run] step 1: check .setup-done against backend/uv.lock",
    "[dry-run] step 2: single-instance lock ",
    "[dry-run] step 3: ensure Ollama (reuse http://127.0.0.1:11434 or start ollama serve with OLLAMA_NO_CLOUD=1 OLLAMA_NUM_PARALLEL=1 OLLAMA_MAX_LOADED_MODELS=1 OLLAMA_MODELS=",
    "[dry-run] step 4: pick the first free port in 8000-8010",
    "[dry-run] step 5: start ",
    "[dry-run] step 6: wait for /api/health (<= 60 s) and open the browser",
    "[dry-run] step 7: on exit: stop uvicorn, stop Ollama only if this script started it, remove ",
]


def make_ready_repo(dest: Path, *, marker: bool = True, venv: bool = True, lock_hash: str | None = None) -> Path:
    dest.mkdir(parents=True)
    shutil.copy(REPO_ROOT / "run.sh", dest / "run.sh")
    backend = dest / "backend"
    backend.mkdir()
    (backend / "uv.lock").write_text("version = 1\nrevision = 3\n", encoding="utf-8")
    if venv:
        py = backend / ".venv" / "bin" / "python"
        py.parent.mkdir(parents=True)
        py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        py.chmod(0o755)
    if marker:
        digest = lock_hash or hashlib.sha256((backend / "uv.lock").read_bytes()).hexdigest()
        (dest / ".setup-done").write_text(json.dumps({
            "uv_lock_sha256": digest, "python": "Python 3.13.9", "bandit": "1.9.4", "semgrep": None,
            "ollama": None, "model": None, "completed_at": "2026-10-16T00:00:00Z"}, indent=2) + "\n", encoding="utf-8")
    return dest


def run_bash(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k != "VIBESCAN_DATA_DIR"}
    return subprocess.run(["bash", str(script), *args], capture_output=True, text=True, timeout=120, cwd=str(script.parent), env=env)


def step_lines(stdout: str) -> list[str]:
    return [line for line in stdout.splitlines() if line.startswith("[dry-run] step ")]


def test_run_sh_passes_bash_syntax_check():
    proc = subprocess.run(["bash", "-n", str(RUN_SH)], capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr


def test_run_sh_is_executable_with_lf_endings_and_strict_mode():
    data = RUN_SH.read_bytes()
    assert b"\r\n" not in data
    assert data.startswith(b"#!/usr/bin/env bash\n")
    assert b"set -euo pipefail" in data
    assert b"trap cleanup INT TERM EXIT" in data
    assert os.access(RUN_SH, os.X_OK)


def test_run_dry_run_lists_steps_and_starts_nothing(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan")
    proc = run_bash(repo / "run.sh", "--dry-run")
    assert proc.returncode == 0, proc.stderr
    lines = step_lines(proc.stdout)
    assert len(lines) == 7
    for line, prefix in zip(lines, EXPECTED_PREFIXES, strict=True):
        assert line.startswith(prefix), (line, prefix)
    assert "-m uvicorn app.main:app --host 127.0.0.1 --port" in proc.stdout
    assert "uv run" not in proc.stdout and "uv sync" not in proc.stdout
    assert "[dry-run] nothing was started" in proc.stdout
    assert not (repo / "data" / "run.lock").exists()


def test_run_refuses_without_setup_marker(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan", marker=False)
    proc = run_bash(repo / "run.sh", "--dry-run")
    assert proc.returncode == 2
    assert "Run ./setup.sh first" in proc.stderr


def test_run_refuses_when_uv_lock_changed(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan", lock_hash="0" * 64)
    proc = run_bash(repo / "run.sh", "--dry-run")
    assert proc.returncode == 2
    assert "uv.lock changed since setup" in proc.stderr
    assert "Run ./setup.sh again" in proc.stderr


def test_run_refuses_when_venv_missing(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan", venv=False)
    proc = run_bash(repo / "run.sh", "--dry-run")
    assert proc.returncode == 2
    assert "backend/.venv is missing" in proc.stderr


def test_run_reclaims_stale_lock(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan")
    (repo / "data").mkdir()
    (repo / "data" / "run.lock").write_text("999999\n", encoding="utf-8")
    proc = run_bash(repo / "run.sh", "--dry-run")
    assert proc.returncode == 0, proc.stderr
    assert "stale lock from dead pid 999999; reclaiming it" in proc.stdout


def test_run_reclaims_garbage_lock(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan")
    (repo / "data").mkdir()
    (repo / "data" / "run.lock").write_text("not a pid", encoding="utf-8")
    proc = run_bash(repo / "run.sh", "--dry-run")
    assert proc.returncode == 0, proc.stderr
    assert "stale lock" in proc.stdout


def test_run_refuses_when_lock_held(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan")
    (repo / "data").mkdir()
    holder = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        (repo / "data" / "run.lock").write_text(f"{holder.pid}\n", encoding="utf-8")
        proc = run_bash(repo / "run.sh", "--dry-run")
    finally:
        holder.kill()
        holder.wait()
    assert proc.returncode == 3
    assert f"already running (pid {holder.pid})" in proc.stderr


def test_run_unknown_option_exits_64(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan")
    proc = run_bash(repo / "run.sh", "--wat")
    assert proc.returncode == 64
    assert "unknown option: --wat" in proc.stderr
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cd backend && uv run pytest tests/unit/test_run_sh.py -v`
Expected: `FileNotFoundError` from `shutil.copy` (no `run.sh`) and `bash -n` failing with "No such file or directory".

- [ ] **Step 3: Write `run.sh`**

```bash
#!/usr/bin/env bash
# Start VibeScan: Ollama (reused or started), the backend on 127.0.0.1, and your browser.
#
# Usage: ./run.sh [--dry-run] [--no-browser]
#   --dry-run     check .setup-done and the lock, then print the remaining steps without starting anything
#   --no-browser  do not open the browser (prints the URL instead)
#
# Ctrl-C stops the backend, and Ollama only if this script started it. Never calls uv.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BACKEND="$REPO_ROOT/backend"
DATA_DIR="${VIBESCAN_DATA_DIR:-$REPO_ROOT/data}"
VENV_PY="$BACKEND/.venv/bin/python"
OLLAMA_URL="http://127.0.0.1:11434"
LOCK_FILE="$DATA_DIR/run.lock"
DRY_RUN=0
NO_BROWSER=0
PORT=""
BACKEND_PID=""
OLLAMA_PID=""
STARTED_OLLAMA=0
HAVE_LOCK=0

usage() { sed -n '2,8p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'; }

for arg in "$@"; do
  case "$arg" in
    --dry-run) DRY_RUN=1 ;;
    --no-browser) NO_BROWSER=1 ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'unknown option: %s\n' "$arg" >&2; usage >&2; exit 64 ;;
  esac
done

export PATH="${HOME:-/tmp}/.local/bin:$PATH"
export OLLAMA_NO_CLOUD=1 OLLAMA_NUM_PARALLEL=1 OLLAMA_MAX_LOADED_MODELS=1
export OLLAMA_MODELS="$DATA_DIR/models" OLLAMA_HOST="127.0.0.1:11434"

log()    { printf '[run] %s\n' "$*"; }
warn()   { printf '[run] WARNING: %s\n' "$*" >&2; }
die()    { local code="$1"; shift; printf '[run] ERROR: %s\n' "$*" >&2; exit "$code"; }
detail() { printf '  -> %s\n' "$*"; }
step() {
  if [ "$DRY_RUN" -eq 1 ]; then printf '[dry-run] step %s: %s\n' "$1" "$2"; else log "step $1: $2"; fi
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then shasum -a 256 "$1" | awk '{print $1}'
  else "$VENV_PY" -I -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"
  fi
}

check_setup() {
  step 1 "check .setup-done against backend/uv.lock"
  [ -f "$REPO_ROOT/.setup-done" ] || die 2 "VibeScan is not set up yet. Run ./setup.sh first."
  [ -x "$VENV_PY" ] || die 2 "backend/.venv is missing. Run ./setup.sh again."
  local want have
  want="$(sha256_file "$BACKEND/uv.lock")"
  have="$(sed -n 's/.*"uv_lock_sha256": *"\([0-9a-f]*\)".*/\1/p' "$REPO_ROOT/.setup-done" | head -n1)"
  if [ -z "$have" ] || [ "$have" != "$want" ]; then
    die 2 "backend/uv.lock changed since setup (dependencies were updated). Run ./setup.sh again."
  fi
  detail "ok"
}

lock_status() {  # prints: free | stale <pid> | held <pid>
  if [ ! -f "$LOCK_FILE" ]; then echo free; return 0; fi
  local pid
  pid="$(tr -dc '0-9' <"$LOCK_FILE")"
  pid="${pid:0:10}"
  if [ -z "$pid" ]; then echo "stale 0"; return 0; fi
  if kill -0 "$pid" 2>/dev/null; then echo "held $pid"; else echo "stale $pid"; fi
}

take_lock() {
  step 2 "single-instance lock $LOCK_FILE"
  local status
  status="$(lock_status)"
  case "$status" in
    free)  detail "free" ;;
    stale*) detail "stale lock from dead pid ${status#stale }; reclaiming it" ;;
    held*)  die 3 "VibeScan is already running (pid ${status#held }). Use that window, or stop it first." ;;
  esac
  if [ "$DRY_RUN" -eq 1 ]; then return 0; fi
  mkdir -p "$DATA_DIR"
  echo "$$" >"$LOCK_FILE"
  HAVE_LOCK=1
}

release_lock() {
  if [ "$HAVE_LOCK" -eq 1 ] && [ -f "$LOCK_FILE" ] && [ "$(tr -dc '0-9' <"$LOCK_FILE")" = "$$" ]; then
    rm -f "$LOCK_FILE"
  fi
}

ollama_reachable() { curl -fsS --max-time 2 "$OLLAMA_URL/api/tags" >/dev/null 2>&1; }

ensure_ollama() {
  step 3 "ensure Ollama (reuse $OLLAMA_URL or start ollama serve with OLLAMA_NO_CLOUD=1 OLLAMA_NUM_PARALLEL=1 OLLAMA_MAX_LOADED_MODELS=1 OLLAMA_MODELS=$DATA_DIR/models)"
  if [ "$DRY_RUN" -eq 1 ]; then
    if ollama_reachable; then detail "Ollama already answers; would reuse it"; else detail "nothing answers; would start ollama serve and wait <= 30 s"; fi
    return 0
  fi
  if ollama_reachable; then log "reusing the running Ollama at $OLLAMA_URL"; return 0; fi
  if ! command -v ollama >/dev/null 2>&1; then
    warn "ollama is not installed; AI explanations will be unavailable (run ./setup.sh to install it)"
    return 0
  fi
  mkdir -p "$DATA_DIR/models" "$DATA_DIR/logs"
  nohup ollama serve >"$DATA_DIR/logs/ollama.log" 2>&1 &
  OLLAMA_PID=$!
  STARTED_OLLAMA=1
  local i
  for i in $(seq 1 30); do
    if ollama_reachable; then log "Ollama started (pid $OLLAMA_PID)"; return 0; fi
    sleep 1
  done
  warn "Ollama did not answer within 30 s; starting the backend anyway (AI explanations unavailable until it does)"
}

port_free() {  # true when nothing listens on 127.0.0.1:$1
  "$VENV_PY" -I -c 'import socket, sys
s = socket.socket(); s.settimeout(0.3)
rc = s.connect_ex(("127.0.0.1", int(sys.argv[1]))); s.close()
sys.exit(1 if rc == 0 else 0)' "$1"
}

pick_port() {
  step 4 "pick the first free port in 8000-8010"
  if [ "$DRY_RUN" -eq 1 ]; then detail "would probe 127.0.0.1:8000..8010 with the venv python"; return 0; fi
  local p
  for p in $(seq 8000 8010); do
    if port_free "$p"; then PORT="$p"; detail "port $PORT"; return 0; fi
  done
  die 4 "no free port between 8000 and 8010; close other local servers and try again"
}

start_backend() {
  step 5 "start $VENV_PY -m uvicorn app.main:app --host 127.0.0.1 --port ${PORT:-<port>}"
  if [ "$DRY_RUN" -eq 1 ]; then return 0; fi
  (cd "$BACKEND" && exec "$VENV_PY" -m uvicorn app.main:app --host 127.0.0.1 --port "$PORT") &
  BACKEND_PID=$!
}

wait_health_and_open() {
  step 6 "wait for /api/health (<= 60 s) and open the browser"
  if [ "$DRY_RUN" -eq 1 ]; then
    if command -v open >/dev/null 2>&1; then detail "would open the URL with: open"
    elif command -v xdg-open >/dev/null 2>&1; then detail "would open the URL with: xdg-open"
    else detail "would print the URL (no opener found)"; fi
    return 0
  fi
  local url="http://127.0.0.1:$PORT" i
  for i in $(seq 1 60); do
    if curl -fsS --max-time 2 "$url/api/health" >/dev/null 2>&1; then
      log "VibeScan is running at $url"
      if [ "$NO_BROWSER" -eq 1 ]; then log "open $url in your browser"
      elif command -v open >/dev/null 2>&1; then open "$url"
      elif command -v xdg-open >/dev/null 2>&1; then xdg-open "$url" >/dev/null 2>&1 || log "open $url in your browser"
      else log "open $url in your browser"; fi
      return 0
    fi
    if ! kill -0 "$BACKEND_PID" 2>/dev/null; then
      die 5 "the backend exited before answering /api/health; see the output above"
    fi
    sleep 1
  done
  die 5 "the backend did not answer /api/health within 60 s"
}

cleanup() {
  trap - INT TERM EXIT
  if [ -n "$BACKEND_PID" ] && kill -0 "$BACKEND_PID" 2>/dev/null; then
    kill -TERM "$BACKEND_PID" 2>/dev/null || true
    wait "$BACKEND_PID" 2>/dev/null || true
  fi
  if [ "$STARTED_OLLAMA" -eq 1 ] && [ -n "$OLLAMA_PID" ]; then
    kill -TERM "$OLLAMA_PID" 2>/dev/null || true
  fi
  release_lock
  if [ "$DRY_RUN" -eq 0 ]; then log "stopped"; fi
}

main() {
  check_setup
  take_lock
  trap cleanup INT TERM EXIT
  ensure_ollama
  pick_port
  start_backend
  wait_health_and_open
  step 7 "on exit: stop uvicorn, stop Ollama only if this script started it, remove $LOCK_FILE"
  if [ "$DRY_RUN" -eq 1 ]; then printf '[dry-run] nothing was started\n'; return 0; fi
  log "press Ctrl-C to stop"
  wait "$BACKEND_PID" || true
}

main "$@"
```

- [ ] **Step 4: Run the syntax check and the tests**

Run: `bash -n run.sh && chmod +x run.sh && cd backend && uv run pytest tests/unit/test_run_sh.py -v`
Expected: 11 PASS.

- [ ] **Step 5: Manual lifecycle check on the dev Mac (after S-06 has been run for real)**

Run: `./run.sh --no-browser` in one terminal, then in another `curl -s http://127.0.0.1:8000/api/health` and `./run.sh` → second one prints `[run] ERROR: VibeScan is already running (pid …)` and exits 3. Press Ctrl-C in the first terminal: `[run] stopped`, `data/run.lock` gone, no `uvicorn` process left (`pgrep -fl uvicorn` empty), Ollama still running only if it was running before.

- [ ] **Step 6: Commit**

```bash
git add run.sh backend/tests/unit/test_run_sh.py
git commit -m "feat: add macOS/Linux run.sh with setup-marker check, single-instance lock and clean shutdown

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---

### Task S-08: `setup.cmd` and `run.cmd` launchers

**Files:**
- Create: `setup.cmd`
- Create: `run.cmd`
- Test: `backend/tests/unit/test_cmd_launchers.py`

**Interfaces:**
- Consumes: `.gitattributes` rule `*.cmd text eol=crlf` (already committed); `setup.ps1` (S-09) and `run.ps1` (S-10) next to the launchers.
- Produces: double-clickable `setup.cmd` / `run.cmd` at the repo root. Each does `@echo off`, `cd /d "%~dp0"` (so relative paths work when launched from Explorer, a shortcut or a different drive), then `powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0<name>.ps1" %*` and returns the PowerShell exit code with `exit /b`. `setup.cmd` always ends with `pause` so the window stays open; `run.cmd` pauses only when `run.ps1` exited non-zero (so an error such as "Run setup.cmd first" stays readable, but a normal Ctrl-C/close does not leave a stray window). Both files are CRLF, ASCII only, no BOM. The Desktop shortcut created by S-09 points at `run.cmd`.

- [ ] **Step 1: Write the failing tests**

```python
# backend/tests/unit/test_cmd_launchers.py
"""setup.cmd / run.cmd are the only files a Windows user double-clicks; pin their exact shape."""
from __future__ import annotations

from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
LAUNCHERS = {"setup.cmd": "setup.ps1", "run.cmd": "run.ps1"}


def _lines(name: str) -> list[str]:
    data = (REPO_ROOT / name).read_bytes()
    assert not data.startswith(b"\xef\xbb\xbf"), f"{name} must not have a UTF-8 BOM (cmd.exe prints it as garbage)"
    text = data.decode("ascii")  # non-ASCII would be mangled by cmd.exe's OEM code page
    assert "\r\n" in text, f"{name} must use CRLF line endings"
    assert "\n" not in text.replace("\r\n", ""), f"{name} has a bare LF"
    return text.rstrip("\r\n").split("\r\n")


@pytest.mark.parametrize("name,ps1", sorted(LAUNCHERS.items()))
def test_launcher_shape(name: str, ps1: str):
    lines = _lines(name)
    assert lines[0] == "@echo off"
    assert lines[1] == 'cd /d "%~dp0"'
    assert lines[2] == f'powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0{ps1}" %*'
    assert lines[3] == 'set "RC=%ERRORLEVEL%"'
    assert lines[-1] == "exit /b %RC%"


def test_setup_cmd_always_pauses():
    lines = _lines("setup.cmd")
    assert "pause" in lines, "setup.cmd must keep the window open so the user can read the result"


def test_run_cmd_pauses_only_on_failure():
    lines = _lines("run.cmd")
    pause_lines = [line for line in lines if "pause" in line]
    assert pause_lines == ['if not "%RC%"=="0" pause'], pause_lines
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cd backend && uv run pytest tests/unit/test_cmd_launchers.py -v`
Expected: 4 FAIL with `FileNotFoundError: ... setup.cmd` / `run.cmd`.

- [ ] **Step 3: Create both launchers with CRLF endings**

`setup.cmd`:

```bat
@echo off
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup.ps1" %*
set "RC=%ERRORLEVEL%"
echo.
if "%RC%"=="0" (echo Setup finished. You can close this window and double-click run.cmd.) else (echo Setup did not finish. See setup.log in this folder.)
pause
exit /b %RC%
```

`run.cmd`:

```bat
@echo off
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0run.ps1" %*
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" pause
exit /b %RC%
```

Editors on macOS/Linux save LF by default. After saving, force CRLF with this stdlib one-liner (idempotent; run it from the repo root):

```bash
python3 -c 'import pathlib,sys
for n in sys.argv[1:]:
    p = pathlib.Path(n); b = p.read_bytes().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n"); p.write_bytes(b)' setup.cmd run.cmd
```

- [ ] **Step 4: Run the tests to verify they pass**

Run: `cd backend && uv run pytest tests/unit/test_cmd_launchers.py -v`
Expected: 4 PASS. Also confirm git will keep CRLF: `git check-attr eol setup.cmd run.cmd` prints `eol: crlf` for both.

- [ ] **Step 5: Commit**

```bash
git add setup.cmd run.cmd backend/tests/unit/test_cmd_launchers.py
git commit -m "feat: add setup.cmd and run.cmd launchers for the Windows PowerShell scripts

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---

### Task S-09: `setup.ps1` (Windows one-time setup, PowerShell 5.1, `-DryRun`)

**Files:**
- Create: `setup.ps1`
- Test: `backend/tests/unit/test_setup_ps1.py`

**Interfaces:**
- Consumes: `scripts/pull_model.py --url --tier auto` (`MODEL=<tag>` last line, exit 2/3; S-03), `scripts/calibrate.py --url --model --data-dir` (S-04), `scripts/fetch_rules.py` (exit 2 = network failure, non-fatal; Semgrep plan), `scripts/smoke_test.py` (exit 0 = `SMOKE OK`; Semgrep plan), `backend/rules/custom/smoke.yaml` + `backend/tests/fixtures/smoke/` (S-01), `run.cmd` (S-08, shortcut target), contract shapes of `data/capabilities.json` and `.setup-done`, fixed names `setup.log`, `.tools/ollama/`, `data/models/`.
- Produces: `setup.ps1 [-Force] [-SkipModel] [-DryRun] [-EnableLongPaths]` for **Windows PowerShell 5.1** (also runs under pwsh 7, but must never need it). Writes the same artefacts as `setup.sh`: `setup.log` (every `Write-Log` line, timestamped), `data\capabilities.json`, `data\logs\{semgrep-smoke.json,semgrep-smoke.err,bandit-smoke.json,ollama.log,ollama.err}`, `.setup-done` (same JSON fields as `setup.sh`, `uv_lock_sha256` lower-case), `.tools\ollama\ollama.exe` (standalone zip, only when no Ollama answers on 11434), Desktop `VibeScan.lnk` → `run.cmd`. All JSON files are written **UTF-8 without BOM** (`Set-Content -Encoding UTF8` in 5.1 adds a BOM that `json.loads` rejects). Exit codes: `0` ok / already set up / dry run, `1` any fatal step (prints `[setup] Full log: <path>`). `-DryRun` prints exactly eleven `[dry-run] step N: <name>` lines plus indented `  would …` lines, touches the network and disk not at all (no `setup.log`, no `data\`, no `Unblock-File`), and exits 0. `-EnableLongPaths` performs the optional `HKLM\SYSTEM\CurrentControlSet\Control\FileSystem\LongPathsEnabled=1` step (UAC prompt); without it a real run asks once at the end and defaults to skipping. Mirrors `setup.sh` for Ollama: an Ollama that setup started itself is stopped when setup exits (success or failure); `run.ps1` starts it again. An Ollama that was already answering is never touched.

Step names (the Windows test pins them verbatim; they mirror `setup.sh` with one extra winget step):

```
[dry-run] step 1: preflight (Windows version, CPU architecture, disk, RAM, data dir)
[dry-run] step 2: ensure winget (App Installer) is available (non-fatal)
[dry-run] step 3: install uv
[dry-run] step 4: install Python 3.13 and backend dependencies
[dry-run] step 5: capability smoke scans (Semgrep, Bandit) -> data\capabilities.json
[dry-run] step 6: fetch Semgrep rule packs (non-fatal)
[dry-run] step 7: install Ollama (standalone zip under .tools\ollama)
[dry-run] step 8: start or reuse Ollama
[dry-run] step 9: pull and calibrate the model
[dry-run] step 10: end-to-end smoke test (scripts\smoke_test.py)
[dry-run] step 11: Desktop shortcut, optional long paths, write .setup-done
```

With `-SkipModel`, line 9 reads `[dry-run] step 9: pull and calibrate the model (skipped: -SkipModel)`.

PowerShell 5.1 rules the tests enforce on the file: ASCII only (5.1 reads BOM-less UTF-8 as ANSI), CRLF, no `&&`, no `||`, no `??`, no `-Parallel`, no ternary `cond ? a : b`, and (where a PowerShell is installed) `PSParser::Tokenize` reports zero errors. Other 5.1 gotchas baked into the script: native stderr under `$ErrorActionPreference = 'Stop'` becomes a terminating `NativeCommandError` when redirected, so every native call goes through `Invoke-Native`, which flips to `Continue` for the call; `Start-Process -ArgumentList` joins arrays with spaces, so paths are pre-quoted via `ConvertTo-CommandLine`; `$pid` is a reserved automatic variable (never assigned); `Join-Path` takes two arguments only.

- [ ] **Step 1: Write the failing tests**

```python
# backend/tests/unit/test_setup_ps1.py
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
SETUP_PS1 = REPO_ROOT / "setup.ps1"

EXPECTED_STEPS = [
    "[dry-run] step 1: preflight (Windows version, CPU architecture, disk, RAM, data dir)",
    "[dry-run] step 2: ensure winget (App Installer) is available (non-fatal)",
    "[dry-run] step 3: install uv",
    "[dry-run] step 4: install Python 3.13 and backend dependencies",
    "[dry-run] step 5: capability smoke scans (Semgrep, Bandit) -> data\\capabilities.json",
    "[dry-run] step 6: fetch Semgrep rule packs (non-fatal)",
    "[dry-run] step 7: install Ollama (standalone zip under .tools\\ollama)",
    "[dry-run] step 8: start or reuse Ollama",
    "[dry-run] step 9: pull and calibrate the model",
    "[dry-run] step 10: end-to-end smoke test (scripts\\smoke_test.py)",
    "[dry-run] step 11: Desktop shortcut, optional long paths, write .setup-done",
]

# (regex, why it is PowerShell 7 only). Applied to every line of the script, comments included.
PS7_ONLY = [
    (r"\|\|", "'||' pipeline chain (7.0+)"),
    (r"&&", "'&&' pipeline chain (7.0+)"),
    (r"\?\?", "'??' null-coalescing (7.0+)"),
    (r"-Parallel\b", "ForEach-Object -Parallel (7.0+)"),
    (r"\? .* :", "ternary operator (7.0+)"),
]


def powershell_exe() -> str | None:
    return shutil.which("powershell") or shutil.which("pwsh")


def script_bytes() -> bytes:
    return SETUP_PS1.read_bytes()


def test_setup_ps1_is_ascii_crlf_without_bom():
    data = script_bytes()
    assert not data.startswith(b"\xef\xbb\xbf")
    data.decode("ascii")  # raises on any non-ASCII byte
    assert b"\r\n" in data
    assert b"\n" not in data.replace(b"\r\n", b"")


def test_setup_ps1_declares_51_safety_settings_and_switches():
    text = script_bytes().decode("ascii")
    assert "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12" in text
    assert "$ProgressPreference = 'SilentlyContinue'" in text
    for switch in ("[switch]$Force", "[switch]$SkipModel", "[switch]$DryRun", "[switch]$EnableLongPaths"):
        assert switch in text, switch
    assert "function Write-Log" in text
    assert "Unblock-File" in text
    assert "Add-AppxPackage -RegisterByFamilyName -MainPackage Microsoft.DesktopAppInstaller_8wekyb3d8bbwe" in text
    assert "https://astral.sh/uv/install.ps1" in text
    assert "https://ollama.com/download/ollama-windows-amd64.zip" in text
    assert "Get-FileHash" in text and "SHA256" in text
    assert "New-Object -ComObject WScript.Shell" in text
    assert "uv run" not in text, "setup must never call uv run"
    assert "Set-Content" not in text, "Set-Content -Encoding UTF8 writes a BOM in 5.1; use Write-Utf8NoBom"


def test_setup_ps1_avoids_powershell7_only_syntax():
    offenders = []
    for number, line in enumerate(script_bytes().decode("ascii").split("\r\n"), start=1):
        for pattern, why in PS7_ONLY:
            if re.search(pattern, line):
                offenders.append(f"line {number}: {why}: {line.strip()}")
    assert offenders == [], "\n".join(offenders)


@pytest.mark.skipif(powershell_exe() is None, reason="no powershell/pwsh on PATH")
def test_setup_ps1_tokenizes_without_errors():
    script = (
        "$errs = $null; "
        "[void][System.Management.Automation.PSParser]::Tokenize((Get-Content -Raw -LiteralPath $args[0]), [ref]$errs); "
        "if ($errs.Count -gt 0) { $errs | ForEach-Object { Write-Output ('{0}: {1}' -f $_.Token.StartLine, $_.Message) }; exit 1 }"
    )
    proc = subprocess.run([powershell_exe(), "-NoProfile", "-NonInteractive", "-Command", script, str(SETUP_PS1)],
                          capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stdout + proc.stderr


# ---- Windows only: real dry runs ------------------------------------------------------------

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="setup.ps1 dry runs need Windows PowerShell")


def copy_repo_skeleton(dest: Path) -> Path:
    """A throwaway repo containing only what the script looks at, so dry runs never touch the real checkout."""
    dest.mkdir(parents=True)
    shutil.copy(SETUP_PS1, dest / "setup.ps1")
    (dest / "backend").mkdir()
    (dest / "backend" / "uv.lock").write_text("version = 1\n", encoding="utf-8")
    (dest / "scripts").mkdir()
    return dest


def run_ps1(script: Path, *args: str, env_extra: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k != "VIBESCAN_DATA_DIR"}
    env.update(env_extra or {})
    argv = ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script), *args]
    return subprocess.run(argv, capture_output=True, text=True, timeout=300, cwd=str(script.parent), env=env)


def step_lines(stdout: str) -> list[str]:
    return [line.rstrip() for line in stdout.splitlines() if line.startswith("[dry-run] step ")]


@windows_only
def test_setup_dry_run_lists_all_steps_and_writes_nothing(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    proc = run_ps1(repo / "setup.ps1", "-DryRun")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert step_lines(proc.stdout) == EXPECTED_STEPS
    assert "[dry-run] nothing was executed or written" in proc.stdout
    assert not (repo / "setup.log").exists()
    assert not (repo / "data").exists()
    assert not (repo / ".setup-done").exists()
    assert not (repo / ".tools").exists()


@windows_only
def test_setup_dry_run_skip_model_marks_step_9(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    proc = run_ps1(repo / "setup.ps1", "-DryRun", "-SkipModel")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    lines = step_lines(proc.stdout)
    assert len(lines) == 11
    assert lines[8] == "[dry-run] step 9: pull and calibrate the model (skipped: -SkipModel)"


@windows_only
def test_setup_dry_run_shows_hardened_commands_and_env(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    out = run_ps1(repo / "setup.ps1", "-DryRun").stdout
    assert "-I -m semgrep scan --config" in out
    assert "--metrics=off --disable-version-check" in out
    assert "-I -m bandit -r" in out and "--exit-zero" in out
    assert "uv sync --frozen --no-dev --extra semgrep" in out
    assert "retry once: uv sync --frozen --no-dev" in out
    assert "OLLAMA_NO_CLOUD=1 OLLAMA_NUM_PARALLEL=1 OLLAMA_MAX_LOADED_MODELS=1 OLLAMA_MODELS=" in out
    assert "\\data\\models" in out
    assert "ollama-windows-amd64.zip" in out and ".tools\\ollama" in out
    assert "pull_model.py" in out and "calibrate.py" in out and "smoke_test.py" in out and "fetch_rules.py" in out
    assert "VibeScan.lnk" in out
    assert "uv run" not in out


@windows_only
def test_setup_dry_run_from_path_with_spaces(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibe scan" / "my repo")
    proc = run_ps1(repo / "setup.ps1", "-DryRun")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert step_lines(proc.stdout) == EXPECTED_STEPS
    assert '"' + str(repo / "backend" / ".venv" / "Scripts" / "python.exe") + '"' in proc.stdout, "paths with spaces must be quoted in printed commands"


@windows_only
def test_setup_dry_run_respects_vibescan_data_dir(tmp_path):
    repo = copy_repo_skeleton(tmp_path / "vibescan")
    elsewhere = tmp_path / "elsewhere"
    proc = run_ps1(repo / "setup.ps1", "-DryRun", env_extra={"VIBESCAN_DATA_DIR": str(elsewhere)})
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert str(elsewhere / "capabilities.json") in proc.stdout
    assert not elsewhere.exists()


@windows_only
def test_setup_already_done_short_circuits_without_force(tmp_path):
    """A real (non-dry) run with a current marker must exit 0 before step 1 and only append to setup.log."""
    import hashlib

    repo = copy_repo_skeleton(tmp_path / "vibescan")
    venv_py = repo / "backend" / ".venv" / "Scripts" / "python.exe"
    venv_py.parent.mkdir(parents=True)
    venv_py.write_bytes(b"")
    (repo / "data").mkdir()
    (repo / "data" / "capabilities.json").write_text('{"bandit": {"available": true}}', encoding="utf-8")
    digest = hashlib.sha256((repo / "backend" / "uv.lock").read_bytes()).hexdigest()
    (repo / ".setup-done").write_text(json.dumps({"uv_lock_sha256": digest}), encoding="utf-8")
    proc = run_ps1(repo / "setup.ps1")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "already set up" in proc.stdout
    assert "step 1:" not in proc.stdout
    assert (repo / "setup.log").exists()
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cd backend && uv run pytest tests/unit/test_setup_ps1.py -v`
Expected: `FileNotFoundError: ... setup.ps1` for the three cross-platform file tests; the tokenizer test is skipped on a Mac without PowerShell; the Windows-only tests are skipped on macOS/Linux and fail with the same `FileNotFoundError` on Windows.

- [ ] **Step 3: Write `setup.ps1` (part 1 of 3: header, helpers, steps 1-4)**

Create `setup.ps1` at the repo root. ASCII only, CRLF (convert with the one-liner from S-08 Step 3 if your editor saved LF). Parts 2 and 3 are appended to the same file; together they form one script ending with the `Invoke-Main` call.

```powershell
<#
.SYNOPSIS
  VibeScan one-time setup for Windows 10 (22H2+) and Windows 11, x64. Windows PowerShell 5.1 compatible.

.DESCRIPTION
  Usage (double-click setup.cmd, or from a terminal):
    powershell -NoProfile -ExecutionPolicy Bypass -File setup.ps1 [-Force] [-SkipModel] [-DryRun] [-EnableLongPaths]

  -Force            redo every step even if .setup-done matches backend\uv.lock
  -SkipModel        do not pull or calibrate the Ollama model
  -DryRun           print each step without downloading, installing or writing anything
  -EnableLongPaths  set HKLM LongPathsEnabled=1 (asks for admin approval); otherwise asked once at the end

  Everything is logged to <repo>\setup.log. Safe to re-run; every step checks before it acts.
#>
[CmdletBinding()]
param(
    [switch]$Force,
    [switch]$SkipModel,
    [switch]$DryRun,
    [switch]$EnableLongPaths
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }

$RepoRoot = $PSScriptRoot
$Backend = Join-Path $RepoRoot 'backend'
$DataDir = [Environment]::GetEnvironmentVariable('VIBESCAN_DATA_DIR')
if (-not $DataDir) { $DataDir = Join-Path $RepoRoot 'data' }
$VenvPy = Join-Path $Backend '.venv\Scripts\python.exe'
$ScriptsDir = Join-Path $RepoRoot 'scripts'
$OllamaUrl = 'http://127.0.0.1:11434'
$MinOllama = [version]'0.40.4'
$OllamaDir = Join-Path $RepoRoot '.tools\ollama'
$OllamaExe = Join-Path $OllamaDir 'ollama.exe'
$OllamaZipUrl = 'https://ollama.com/download/ollama-windows-amd64.zip'
$LogFile = Join-Path $RepoRoot 'setup.log'
$MarkerFile = Join-Path $RepoRoot '.setup-done'
$SmokeDir = Join-Path $Backend 'tests\fixtures\smoke'
$OllamaEnvText = 'OLLAMA_NO_CLOUD=1 OLLAMA_NUM_PARALLEL=1 OLLAMA_MAX_LOADED_MODELS=1 OLLAMA_MODELS=' + (Join-Path $DataDir 'models')

# Environment for every child process this script starts (Ollama server + CLI, scanners, scripts).
$env:OLLAMA_NO_CLOUD = '1'
$env:OLLAMA_NUM_PARALLEL = '1'
$env:OLLAMA_MAX_LOADED_MODELS = '1'
$env:OLLAMA_MODELS = Join-Path $DataDir 'models'
$env:OLLAMA_HOST = '127.0.0.1:11434'
$env:SEMGREP_SEND_METRICS = 'off'
$env:SEMGREP_ENABLE_VERSION_CHECK = '0'
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'

$script:StartedOllama = $false
$script:OllamaProc = $null
$script:ArmWindows = $false
$script:ModelTag = ''
$script:PythonVersion = ''
$script:BanditVersion = ''
$script:SemgrepVersion = ''
$script:OllamaVersion = ''

# ---------------------------------------------------------------- helpers

function Get-UtcStamp { return (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }

function Write-Log {
    param([string]$Message, [string]$Level = 'INFO')
    $line = "[setup] $Message"
    $color = 'Gray'
    if ($Level -eq 'WARN') { $line = "[setup] WARNING: $Message"; $color = 'Yellow' }
    if ($Level -eq 'ERROR') { $line = "[setup] ERROR: $Message"; $color = 'Red' }
    if ($Level -eq 'OK') { $color = 'Green' }
    Write-Host $line -ForegroundColor $color
    if (-not $DryRun) {
        $stamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        Add-Content -LiteralPath $LogFile -Value "$stamp $line" -Encoding UTF8
    }
}

function Write-Dry { param([string]$Message) Write-Host "  would $Message" }

function ConvertTo-CommandLine {
    # Quote arguments that contain spaces or quotes the way CreateProcess expects.
    param([string[]]$Argv)
    $parts = foreach ($a in $Argv) {
        if ($a -match '[\s"]') { '"' + ($a -replace '"', '\"') + '"' } else { $a }
    }
    return ($parts -join ' ')
}

function Write-DryCmd { param([string[]]$Argv) Write-Host ('  would run: ' + (ConvertTo-CommandLine $Argv)) }

function Write-Utf8NoBom {
    param([string]$Path, [string]$Text)
    $enc = New-Object System.Text.UTF8Encoding $false
    [System.IO.File]::WriteAllText($Path, $Text, $enc)
}

function Invoke-Cleanup {
    if ($script:StartedOllama -and $script:OllamaProc) {
        try { Stop-Process -Id $script:OllamaProc.Id -Force -ErrorAction SilentlyContinue } catch { }
        $script:StartedOllama = $false
    }
}

function Stop-Setup {
    param([string]$Message)
    Write-Log $Message 'ERROR'
    Write-Host "[setup] Full log: $LogFile" -ForegroundColor Red
    Invoke-Cleanup
    exit 1
}

function Invoke-Native {
    # Run a native program, stream its merged stdout/stderr to the console and the log, return exit code + lines.
    param([string]$Exe, [string[]]$Arguments = @(), [string]$WorkingDirectory = '')
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $collected = New-Object System.Collections.ArrayList
    $code = -1
    try {
        if ($WorkingDirectory) { Push-Location -LiteralPath $WorkingDirectory }
        try {
            & $Exe @Arguments 2>&1 | ForEach-Object {
                $text = "$_"
                [void]$collected.Add($text)
                Write-Host "    $text"
                if (-not $DryRun) { Add-Content -LiteralPath $LogFile -Value "    $text" -Encoding UTF8 }
            }
            $code = $LASTEXITCODE
        } finally {
            if ($WorkingDirectory) { Pop-Location }
        }
    } finally {
        $ErrorActionPreference = $prev
    }
    $lines = @($collected.ToArray())
    return New-Object PSObject -Property @{ ExitCode = $code; Lines = $lines; Output = ($lines -join "`n") }
}

function Invoke-NativeToFile {
    # Run a native program with stdout and stderr captured to separate files (keeps JSON output clean).
    param([string]$Exe, [string[]]$Arguments, [string]$StdoutPath, [string]$StderrPath, [string]$WorkingDirectory)
    $p = Start-Process -FilePath $Exe -ArgumentList (ConvertTo-CommandLine $Arguments) -WorkingDirectory $WorkingDirectory `
        -NoNewWindow -Wait -PassThru -RedirectStandardOutput $StdoutPath -RedirectStandardError $StderrPath
    return $p.ExitCode
}

function Get-FirstLine {
    param([string[]]$Lines)
    foreach ($l in $Lines) { if ($l.Trim()) { return $l.Trim() } }
    return ''
}

function ConvertTo-Semver {
    param([string]$Text)
    $m = [regex]::Match([string]$Text, '\d+\.\d+\.\d+')
    if ($m.Success) { return [version]$m.Value }
    return $null
}

function Get-FileSha256Lower { param([string]$Path) return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }

function Update-PathFromRegistry {
    $machine = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $user = [Environment]::GetEnvironmentVariable('Path', 'User')
    $localBin = Join-Path $env:USERPROFILE '.local\bin'
    $env:Path = (@($localBin, $machine, $user, $env:Path) | Where-Object { $_ }) -join ';'
}

function Test-OllamaReachable {
    try { $null = Invoke-RestMethod -Uri "$OllamaUrl/api/tags" -TimeoutSec 2; return $true } catch { return $false }
}

function Get-OllamaServerVersion {
    try { $v = Invoke-RestMethod -Uri "$OllamaUrl/api/version" -TimeoutSec 3; return [string]$v.version } catch { return '' }
}

function Test-MarkerCurrent {
    if (-not (Test-Path -LiteralPath $MarkerFile)) { return $false }
    if (-not (Test-Path -LiteralPath $VenvPy)) { return $false }
    if (-not (Test-Path -LiteralPath (Join-Path $DataDir 'capabilities.json'))) { return $false }
    try {
        $doc = Get-Content -LiteralPath $MarkerFile -Raw | ConvertFrom-Json
        $have = [string]$doc.uv_lock_sha256
    } catch { return $false }
    if (-not $have) { return $false }
    return ($have -eq (Get-FileSha256Lower (Join-Path $Backend 'uv.lock')))
}

function Invoke-Step {
    param([int]$Number, [string]$Name, [string]$FunctionName)
    if ($DryRun) {
        Write-Host "[dry-run] step ${Number}: $Name"
        & $FunctionName 'dry'
    } else {
        Write-Log "step ${Number}: $Name"
        & $FunctionName 'real'
    }
}

# ---------------------------------------------------------------- steps 1-4

function Step-Preflight {
    param([string]$Mode)
    $arch = $env:PROCESSOR_ARCHITECTURE
    if ($env:PROCESSOR_ARCHITEW6432) { $arch = $env:PROCESSOR_ARCHITEW6432 }
    if ($Mode -eq 'dry') {
        Write-Dry 'check Windows 10 build 19045 (22H2) or newer, or Windows 11, via Get-CimInstance Win32_OperatingSystem'
        Write-Dry "check CPU architecture (PROCESSOR_ARCHITECTURE=$arch); ARM64 means Semgrep is unavailable"
        Write-Dry "check >= 10 GB free disk on $(Split-Path -Qualifier $RepoRoot)"
        Write-Dry 'measure total RAM via Get-CimInstance Win32_ComputerSystem'
        Write-Dry "create data dir $DataDir (plus logs\ and models\)"
        Write-Dry 'Unblock-File on setup.ps1, run.ps1, setup.cmd, run.cmd'
        return
    }
    $os = Get-CimInstance Win32_OperatingSystem
    $build = [int]$os.BuildNumber
    if ($build -lt 19045) {
        Stop-Setup "Windows 10 22H2 (build 19045) or Windows 11 is required; this is $($os.Caption) build $build. Run Windows Update first."
    }
    if ($arch -eq 'ARM64') {
        $script:ArmWindows = $true
        Write-Log 'Semgrep is not available on ARM Windows; Bandit and built-in checks will be used' 'WARN'
    } elseif ($arch -ne 'AMD64') {
        Stop-Setup "unsupported CPU architecture $arch (64-bit Windows is required)"
    }
    $freeGb = -1
    try {
        $drive = New-Object System.IO.DriveInfo((Split-Path -Qualifier $RepoRoot))
        $freeGb = [math]::Floor($drive.AvailableFreeSpace / 1GB)
    } catch { Write-Log "could not measure free disk space: $($_.Exception.Message)" 'WARN' }
    if ($freeGb -ge 0 -and $freeGb -lt 10) { Stop-Setup "at least 10 GB of free disk space is needed (found $freeGb GB)" }
    $ramGib = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB, 1)
    Write-Log "$($os.Caption) build $build, $arch, RAM $ramGib GiB, free disk $freeGb GB"
    if ($RepoRoot.Length -gt 120) { Write-Log "repo path is long ($($RepoRoot.Length) chars); workspace paths are capped at 240 chars. C:\Users\<you>\vibescan is recommended." 'WARN' }
    foreach ($d in @($DataDir, (Join-Path $DataDir 'logs'), (Join-Path $DataDir 'models'))) {
        New-Item -ItemType Directory -Force -Path $d | Out-Null
    }
    foreach ($name in @('setup.ps1', 'run.ps1', 'setup.cmd', 'run.cmd')) {
        $p = Join-Path $RepoRoot $name
        if (Test-Path -LiteralPath $p) { Unblock-File -LiteralPath $p -ErrorAction SilentlyContinue }
    }
}

function Step-Winget {
    param([string]$Mode)
    if ($Mode -eq 'dry') {
        Write-Dry 'check winget on PATH'
        Write-Dry 'if missing: Add-AppxPackage -RegisterByFamilyName -MainPackage Microsoft.DesktopAppInstaller_8wekyb3d8bbwe (non-fatal; nothing below needs winget, it only enables the install hints)'
        return
    }
    if (Get-Command winget -ErrorAction SilentlyContinue) { Write-Log 'winget is available'; return }
    Write-Log 'winget (App Installer) is not available; trying to register it'
    try {
        Add-AppxPackage -RegisterByFamilyName -MainPackage Microsoft.DesktopAppInstaller_8wekyb3d8bbwe -ErrorAction Stop
    } catch {
        Write-Log "could not register App Installer: $($_.Exception.Message)" 'WARN'
    }
    Update-PathFromRegistry
    if (Get-Command winget -ErrorAction SilentlyContinue) { Write-Log 'winget is now available' }
    else { Write-Log 'winget is still unavailable; continuing with direct downloads only' 'WARN' }
}

function Step-Uv {
    param([string]$Mode)
    if ($Mode -eq 'dry') {
        Write-Dry "check uv on PATH (including $env:USERPROFILE\.local\bin)"
        Write-Dry 'run if missing: irm https://astral.sh/uv/install.ps1 | iex'
        Write-Dry 'refresh PATH from the Machine and User registry keys'
        return
    }
    Update-PathFromRegistry
    if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
        Write-Log 'installing uv'
        Invoke-RestMethod -Uri 'https://astral.sh/uv/install.ps1' | Invoke-Expression
        Update-PathFromRegistry
    }
    if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
        Stop-Setup 'uv is not on PATH after installation; close this window, open a new one and run setup.cmd again'
    }
    $r = Invoke-Native -Exe 'uv' -Arguments @('--version')
    Write-Log (Get-FirstLine $r.Lines)
}

function Step-Deps {
    param([string]$Mode)
    if ($Mode -eq 'dry') {
        Write-Dry "run in ${Backend}: uv sync --frozen --no-dev --extra semgrep"
        Write-Dry 'on failure retry once: uv sync --frozen --no-dev'
        return
    }
    $r = Invoke-Native -Exe 'uv' -Arguments @('sync', '--frozen', '--no-dev', '--extra', 'semgrep') -WorkingDirectory $Backend
    if ($r.ExitCode -ne 0) {
        Write-Log 'uv sync with the semgrep extra failed; retrying once without it' 'WARN'
        $r = Invoke-Native -Exe 'uv' -Arguments @('sync', '--frozen', '--no-dev') -WorkingDirectory $Backend
        if ($r.ExitCode -ne 0) { Stop-Setup 'uv sync failed twice; check your internet connection and the log' }
    }
    if (-not (Test-Path -LiteralPath $VenvPy)) { Stop-Setup "$VenvPy is missing after uv sync" }
    $v = Invoke-Native -Exe $VenvPy -Arguments @('--version')
    $script:PythonVersion = Get-FirstLine $v.Lines
    Write-Log $script:PythonVersion
}
```

- [ ] **Step 4: Write `setup.ps1` (part 2 of 3: steps 5-8)**

Append directly after `Step-Deps` in the same file:

```powershell
# ---------------------------------------------------------------- steps 5-8

function Write-Capabilities {
    param([bool]$SemgrepOk, [string]$SemgrepVersion, [string]$SemgrepReason, [bool]$BanditOk, [string]$BanditVersion)
    $sv = $null; if ($SemgrepVersion) { $sv = $SemgrepVersion }
    $sr = $null; if ($SemgrepReason) { $sr = $SemgrepReason }
    $bv = $null; if ($BanditVersion) { $bv = $BanditVersion }
    $doc = [ordered]@{
        semgrep = [ordered]@{ available = $SemgrepOk; version = $sv; reason = $sr }
        bandit = [ordered]@{ available = $BanditOk; version = $bv }
        written_at = Get-UtcStamp
    }
    Write-Utf8NoBom -Path (Join-Path $DataDir 'capabilities.json') -Text ((ConvertTo-Json $doc -Depth 5) + "`n")
}

function Step-Capabilities {
    param([string]$Mode)
    $semgrepArgv = @($VenvPy, '-I', '-m', 'semgrep', 'scan', '--config', (Join-Path $Backend 'rules\custom\smoke.yaml'),
        '--metrics=off', '--disable-version-check', '--json', '--quiet', $SmokeDir)
    $banditArgv = @($VenvPy, '-I', '-m', 'bandit', '-r', $SmokeDir, '-f', 'json', '--exit-zero', '-q')
    $capsPath = Join-Path $DataDir 'capabilities.json'
    if ($Mode -eq 'dry') {
        Write-DryCmd $semgrepArgv
        Write-DryCmd $banditArgv
        Write-Dry "write $capsPath"
        return
    }
    $logs = Join-Path $DataDir 'logs'
    $semgrepOk = $false
    $semgrepReason = ''
    $sv = Invoke-Native -Exe $VenvPy -Arguments @('-I', '-m', 'semgrep', '--version')
    if ($sv.ExitCode -eq 0) { $script:SemgrepVersion = Get-FirstLine $sv.Lines }
    if ($script:SemgrepVersion) {
        $outJson = Join-Path $logs 'semgrep-smoke.json'
        $errTxt = Join-Path $logs 'semgrep-smoke.err'
        $code = Invoke-NativeToFile -Exe $semgrepArgv[0] -Arguments $semgrepArgv[1..($semgrepArgv.Length - 1)] `
            -StdoutPath $outJson -StderrPath $errTxt -WorkingDirectory $Backend
        $hit = $false
        if ((Test-Path -LiteralPath $outJson) -and (Select-String -LiteralPath $outJson -Pattern 'vibescan-smoke-eval' -Quiet)) { $hit = $true }
        if ($code -eq 0 -and $hit) {
            $semgrepOk = $true
            Write-Log "Semgrep $($script:SemgrepVersion) runs"
        } else {
            $semgrepReason = "semgrep $($script:SemgrepVersion) is installed but the smoke scan failed (see data\logs\semgrep-smoke.err)"
            Write-Log 'Semgrep could not run on this PC; coverage will be reduced.' 'WARN'
        }
    } else {
        $semgrepReason = 'not installed (the optional semgrep extra did not resolve on this platform)'
        Write-Log 'Semgrep is not installed; Bandit and built-in checks will be used.' 'WARN'
    }
    $bv = Invoke-Native -Exe $VenvPy -Arguments @('-I', '-m', 'bandit', '--version')
    if ($bv.ExitCode -eq 0) {
        $first = Get-FirstLine $bv.Lines
        $parts = $first -split '\s+'
        if ($parts.Length -ge 2) { $script:BanditVersion = $parts[1] }
    }
    if (-not $script:BanditVersion) { Stop-Setup 'Bandit is missing from backend\.venv; uv sync did not complete' }
    $banditJson = Join-Path $logs 'bandit-smoke.json'
    $code = Invoke-NativeToFile -Exe $banditArgv[0] -Arguments $banditArgv[1..($banditArgv.Length - 1)] `
        -StdoutPath $banditJson -StderrPath (Join-Path $logs 'bandit-smoke.err') -WorkingDirectory $Backend
    $banditHit = $false
    if ((Test-Path -LiteralPath $banditJson) -and (Select-String -LiteralPath $banditJson -Pattern '"B307"' -Quiet)) { $banditHit = $true }
    if ($code -ne 0 -or -not $banditHit) {
        Stop-Setup "Bandit $($script:BanditVersion) is installed but could not scan backend\tests\fixtures\smoke (see data\logs\bandit-smoke.err)"
    }
    Write-Log "Bandit $($script:BanditVersion) runs"
    Write-Capabilities -SemgrepOk $semgrepOk -SemgrepVersion $script:SemgrepVersion -SemgrepReason $semgrepReason -BanditOk $true -BanditVersion $script:BanditVersion
    Write-Log "wrote $capsPath"
}

function Step-Rules {
    param([string]$Mode)
    $argv = @($VenvPy, '-I', (Join-Path $ScriptsDir 'fetch_rules.py'))
    if ($Mode -eq 'dry') {
        Write-DryCmd $argv
        Write-Dry 'treat exit code 2 (network failure) as a warning, not a failure'
        return
    }
    $r = Invoke-Native -Exe $argv[0] -Arguments $argv[1..2] -WorkingDirectory $RepoRoot
    if ($r.ExitCode -eq 0) { Write-Log 'Semgrep rule packs vendored under backend\rules\vendor' }
    elseif ($r.ExitCode -eq 2) { Write-Log 'could not download the Semgrep rule packs (network); only custom rules will run until you re-run setup.cmd' 'WARN' }
    else { Write-Log "fetch_rules.py exited $($r.ExitCode); only custom rules will run until you re-run setup.cmd" 'WARN' }
}

function Get-OllamaFallbackHint {
    return 'Fallback: download OllamaSetup.exe from https://ollama.com/download/windows, install it, start Ollama once, then run setup.cmd again (it reuses an Ollama that already answers on 127.0.0.1:11434).'
}

function Step-OllamaInstall {
    param([string]$Mode)
    $zip = Join-Path $OllamaDir 'ollama-windows-amd64.zip'
    if ($Mode -eq 'dry') {
        Write-Dry "reuse Ollama if GET $OllamaUrl/api/tags answers"
        Write-Dry "else, unless $OllamaExe is already >= $MinOllama, download $OllamaZipUrl (about 1.4 GB) to $zip"
        Write-Dry "Expand-Archive to $OllamaDir and delete the zip"
        return
    }
    if (Test-OllamaReachable) {
        $script:OllamaVersion = Get-OllamaServerVersion
        Write-Log "an Ollama server already answers at $OllamaUrl (version $($script:OllamaVersion)); it will be reused"
        $v = ConvertTo-Semver $script:OllamaVersion
        if ($v -and $v -lt $MinOllama) { Write-Log "the running Ollama $v is older than $MinOllama; structured output may fail. Update it." 'WARN' }
        return
    }
    if (Test-Path -LiteralPath $OllamaExe) {
        $have = ConvertTo-Semver (Invoke-Native -Exe $OllamaExe -Arguments @('--version')).Output
        if ($have -and $have -ge $MinOllama) {
            $script:OllamaVersion = "$have"
            Write-Log "ollama $have already unpacked under .tools\ollama"
            return
        }
        Write-Log "replacing .tools\ollama (found version $have, need >= $MinOllama)"
        Remove-Item -LiteralPath $OllamaDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    New-Item -ItemType Directory -Force -Path $OllamaDir | Out-Null
    if (Test-Path -LiteralPath $zip) { Remove-Item -LiteralPath $zip -Force }
    Write-Log "downloading $OllamaZipUrl (about 1.4 GB, this takes a while)"
    try {
        # WebClient streams to disk; Invoke-WebRequest in 5.1 buffers the whole body in memory first.
        $client = New-Object System.Net.WebClient
        try { $client.DownloadFile($OllamaZipUrl, $zip) } finally { $client.Dispose() }
    } catch {
        Write-Log "WebClient download failed ($($_.Exception.Message)); retrying with Invoke-WebRequest" 'WARN'
        Invoke-WebRequest -Uri $OllamaZipUrl -OutFile $zip -UseBasicParsing
    }
    $size = (Get-Item -LiteralPath $zip).Length
    if ($size -lt 500MB) { Stop-Setup "the Ollama download looks truncated ($([math]::Round($size / 1MB)) MB). $(Get-OllamaFallbackHint)" }
    Write-Log 'unpacking'
    Expand-Archive -LiteralPath $zip -DestinationPath $OllamaDir -Force
    Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue
    if (-not (Test-Path -LiteralPath $OllamaExe)) { Stop-Setup "ollama.exe is missing after unpacking. $(Get-OllamaFallbackHint)" }
    $have = ConvertTo-Semver (Invoke-Native -Exe $OllamaExe -Arguments @('--version')).Output
    if ($have -and $have -lt $MinOllama) { Stop-Setup "the downloaded ollama $have is older than the required $MinOllama. $(Get-OllamaFallbackHint)" }
    $script:OllamaVersion = "$have"
    Write-Log "ollama $have ready under .tools\ollama"
}

function Start-OllamaServer {
    # Same launch as run.ps1: ollama.exe serve, hidden window, OLLAMA_* env already set in $env: above.
    param([string]$Exe)
    $logs = Join-Path $DataDir 'logs'
    New-Item -ItemType Directory -Force -Path $logs, (Join-Path $DataDir 'models') | Out-Null
    return Start-Process -FilePath $Exe -ArgumentList 'serve' -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput (Join-Path $logs 'ollama.log') -RedirectStandardError (Join-Path $logs 'ollama.err')
}

function Step-OllamaStart {
    param([string]$Mode)
    if ($Mode -eq 'dry') {
        Write-Dry "reuse Ollama if GET $OllamaUrl/api/tags answers"
        Write-Dry "else run hidden: $OllamaEnvText $OllamaExe serve (log $(Join-Path $DataDir 'logs\ollama.log')), wait <= 30 s"
        Write-Dry "require version >= $MinOllama from $OllamaUrl/api/version"
        return
    }
    if (Test-OllamaReachable) {
        Write-Log "reusing the running Ollama at $OllamaUrl"
    } else {
        if (-not (Test-Path -LiteralPath $OllamaExe)) { Stop-Setup "$OllamaExe is missing. $(Get-OllamaFallbackHint)" }
        Write-Log "starting ollama serve (models stored in $(Join-Path $DataDir 'models'))"
        $script:OllamaProc = Start-OllamaServer -Exe $OllamaExe
        $script:StartedOllama = $true
        $up = $false
        for ($i = 0; $i -lt 30; $i++) {
            if (Test-OllamaReachable) { $up = $true; break }
            if ($script:OllamaProc.HasExited) { break }
            Start-Sleep -Seconds 1
        }
        if (-not $up) { Stop-Setup "Ollama did not answer within 30 s; see $(Join-Path $DataDir 'logs\ollama.err'). $(Get-OllamaFallbackHint)" }
        Write-Log "Ollama is up (pid $($script:OllamaProc.Id))"
    }
    $script:OllamaVersion = Get-OllamaServerVersion
    $v = ConvertTo-Semver $script:OllamaVersion
    if (-not $v) { Stop-Setup "could not read the Ollama version from $OllamaUrl/api/version" }
    if ($v -lt $MinOllama) { Stop-Setup "Ollama $v is older than the required $MinOllama. Delete .tools\ollama and run setup.cmd again, or update your installed Ollama." }
    Write-Log "Ollama $v"
}
```

- [ ] **Step 5: Write `setup.ps1` (part 3 of 3: steps 9-11 and main)**

Append directly after `Step-OllamaStart` in the same file:

```powershell
# ---------------------------------------------------------------- steps 9-11

function Step-Model {
    param([string]$Mode)
    $pullArgv = @($VenvPy, '-I', (Join-Path $ScriptsDir 'pull_model.py'), '--url', $OllamaUrl, '--tier', 'auto')
    if ($Mode -eq 'dry') {
        if ($SkipModel) { Write-Dry 'skip (-SkipModel)'; return }
        Write-DryCmd $pullArgv
        Write-DryCmd @($VenvPy, '-I', (Join-Path $ScriptsDir 'calibrate.py'), '--url', $OllamaUrl, '--model', '<MODEL printed by pull_model.py>', '--data-dir', $DataDir)
        Write-Dry 'run: ollama stop <MODEL>'
        return
    }
    if ($SkipModel) { Write-Log 'skipping the model pull (-SkipModel)'; return }
    $pull = Invoke-Native -Exe $pullArgv[0] -Arguments $pullArgv[1..($pullArgv.Length - 1)] -WorkingDirectory $RepoRoot
    if ($pull.ExitCode -ne 0) { Stop-Setup 'model pull failed (see above); check disk space and internet, then run setup.cmd again' }
    $tagLine = $pull.Lines | Where-Object { $_ -like 'MODEL=*' } | Select-Object -Last 1
    if (-not $tagLine) { Stop-Setup 'pull_model.py did not report MODEL=<tag>' }
    $script:ModelTag = ([string]$tagLine).Substring(6).Trim()
    $cal = Invoke-Native -Exe $VenvPy -Arguments @('-I', (Join-Path $ScriptsDir 'calibrate.py'), '--url', $OllamaUrl, '--model', $script:ModelTag, '--data-dir', $DataDir) -WorkingDirectory $RepoRoot
    if ($cal.ExitCode -ne 0) { Stop-Setup 'model calibration failed (see above)' }
    $stopExe = $OllamaExe
    if (-not (Test-Path -LiteralPath $stopExe)) {
        $cmd = Get-Command ollama -ErrorAction SilentlyContinue
        if ($cmd) { $stopExe = $cmd.Source } else { $stopExe = '' }
    }
    if ($stopExe) { $null = Invoke-Native -Exe $stopExe -Arguments @('stop', $script:ModelTag) }
    Write-Log "model $($script:ModelTag) pulled and calibrated"
}

function Step-Smoke {
    param([string]$Mode)
    $argv = @($VenvPy, '-I', (Join-Path $ScriptsDir 'smoke_test.py'))
    if ($Mode -eq 'dry') {
        Write-DryCmd $argv
        Write-Dry 'stop with an error unless it prints SMOKE OK'
        return
    }
    $r = Invoke-Native -Exe $argv[0] -Arguments $argv[1..2] -WorkingDirectory $RepoRoot
    if ($r.ExitCode -ne 0) { Stop-Setup 'the end-to-end smoke test failed; VibeScan is not ready. See the output above.' }
}

function New-DesktopShortcut {
    $desktop = [Environment]::GetFolderPath('Desktop')
    $lnk = Join-Path $desktop 'VibeScan.lnk'
    try {
        $shell = New-Object -ComObject WScript.Shell
        $sc = $shell.CreateShortcut($lnk)
        $sc.TargetPath = Join-Path $RepoRoot 'run.cmd'
        $sc.WorkingDirectory = $RepoRoot
        $sc.Description = 'Start VibeScan'
        $sc.Save()
        Write-Log "Desktop shortcut $lnk -> run.cmd"
    } catch {
        Write-Log "could not create the Desktop shortcut ($($_.Exception.Message)); double-click run.cmd in $RepoRoot instead" 'WARN'
    }
}

function Enable-LongPaths {
    $key = 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem'
    $current = 0
    try { $current = [int](Get-ItemProperty -Path $key -Name LongPathsEnabled -ErrorAction Stop).LongPathsEnabled } catch { $current = 0 }
    if ($current -eq 1) { Write-Log 'Windows long paths are already enabled'; return }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = (New-Object Security.Principal.WindowsPrincipal $identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    try {
        if ($isAdmin) {
            Set-ItemProperty -Path $key -Name LongPathsEnabled -Value 1 -Type DWord
        } else {
            $inner = "Set-ItemProperty -Path '$key' -Name LongPathsEnabled -Value 1 -Type DWord"
            Start-Process -FilePath 'powershell' -Verb RunAs -Wait -ArgumentList @('-NoProfile', '-Command', $inner)
        }
        Write-Log 'Windows long paths enabled (takes effect for new processes)'
    } catch {
        Write-Log "long paths were not enabled ($($_.Exception.Message)); this is optional" 'WARN'
    }
}

function Write-Marker {
    $vals = @{}
    foreach ($pair in @(@('python', $script:PythonVersion), @('bandit', $script:BanditVersion), @('semgrep', $script:SemgrepVersion), @('ollama', $script:OllamaVersion), @('model', $script:ModelTag))) {
        if ($pair[1]) { $vals[$pair[0]] = $pair[1] } else { $vals[$pair[0]] = $null }
    }
    $doc = [ordered]@{
        uv_lock_sha256 = Get-FileSha256Lower (Join-Path $Backend 'uv.lock')
        python = $vals['python']
        bandit = $vals['bandit']
        semgrep = $vals['semgrep']
        ollama = $vals['ollama']
        model = $vals['model']
        completed_at = Get-UtcStamp
    }
    Write-Utf8NoBom -Path $MarkerFile -Text ((ConvertTo-Json $doc -Depth 3) + "`n")
    Write-Log "wrote $MarkerFile"
}

function Step-Finish {
    param([string]$Mode)
    if ($Mode -eq 'dry') {
        Write-Dry "create Desktop shortcut VibeScan.lnk -> $(Join-Path $RepoRoot 'run.cmd')"
        if ($EnableLongPaths) { Write-Dry 'set HKLM LongPathsEnabled=1 (admin prompt)' } else { Write-Dry 'offer the optional LongPathsEnabled=1 admin step (default: skip)' }
        Write-Dry "write $MarkerFile with uv_lock_sha256, python, bandit, semgrep, ollama, model, completed_at"
        return
    }
    New-DesktopShortcut
    if ($EnableLongPaths) {
        Enable-LongPaths
    } else {
        $answer = ''
        try { $answer = Read-Host 'Optional: enable Windows long paths now (needs admin approval; helps with deeply nested projects)? Type y to enable, or press Enter to skip' } catch { $answer = '' }
        if ($answer -match '^[Yy]') { Enable-LongPaths } else { Write-Log 'long paths left unchanged (optional; re-run with -EnableLongPaths to enable later)' }
    }
    Write-Marker
}

# ---------------------------------------------------------------- main

function Invoke-Main {
    $modelStepName = 'pull and calibrate the model'
    if ($SkipModel) { $modelStepName = "$modelStepName (skipped: -SkipModel)" }
    if (-not $DryRun) {
        Write-Log "=== setup.ps1 started $(Get-UtcStamp) (force=$Force skip_model=$SkipModel) ==="
        if (-not $Force -and (Test-MarkerCurrent)) {
            Write-Log 'already set up (.setup-done matches backend\uv.lock). Double-click run.cmd, or run setup.cmd -Force to redo everything.' 'OK'
            return 0
        }
    }
    Invoke-Step 1 'preflight (Windows version, CPU architecture, disk, RAM, data dir)' 'Step-Preflight'
    Invoke-Step 2 'ensure winget (App Installer) is available (non-fatal)' 'Step-Winget'
    Invoke-Step 3 'install uv' 'Step-Uv'
    Invoke-Step 4 'install Python 3.13 and backend dependencies' 'Step-Deps'
    Invoke-Step 5 'capability smoke scans (Semgrep, Bandit) -> data\capabilities.json' 'Step-Capabilities'
    Invoke-Step 6 'fetch Semgrep rule packs (non-fatal)' 'Step-Rules'
    Invoke-Step 7 'install Ollama (standalone zip under .tools\ollama)' 'Step-OllamaInstall'
    Invoke-Step 8 'start or reuse Ollama' 'Step-OllamaStart'
    Invoke-Step 9 $modelStepName 'Step-Model'
    Invoke-Step 10 'end-to-end smoke test (scripts\smoke_test.py)' 'Step-Smoke'
    Invoke-Step 11 'Desktop shortcut, optional long paths, write .setup-done' 'Step-Finish'
    if ($DryRun) {
        Write-Host '[dry-run] nothing was executed or written'
    } else {
        Write-Log 'Setup complete. Double-click run.cmd (or the VibeScan shortcut on your Desktop) to start VibeScan.' 'OK'
    }
    return 0
}

$exitCode = 1
try {
    $exitCode = Invoke-Main
} catch {
    Write-Log "unexpected error: $($_.Exception.Message)" 'ERROR'
    Write-Log ([string]$_.ScriptStackTrace) 'ERROR'
    Write-Host "[setup] Full log: $LogFile" -ForegroundColor Red
    $exitCode = 1
} finally {
    Invoke-Cleanup
}
exit $exitCode
```

Convert to CRLF (same one-liner as S-08 Step 3, with `setup.ps1`), then confirm `git check-attr eol setup.ps1` prints `eol: crlf`.

- [ ] **Step 6: Run the tests**

Run: `cd backend && uv run pytest tests/unit/test_setup_ps1.py -v`
Expected on the dev Mac: 3 PASS (ASCII/CRLF, declarations, PS7-syntax regex), 1 SKIP (tokenizer; no PowerShell), 6 SKIP (Windows only). On a Windows machine or the `windows-latest` CI runner: 10 PASS. If `test_setup_ps1_avoids_powershell7_only_syntax` lists a line, rewrite that line; never silence the test. If `test_setup_dry_run_from_path_with_spaces` fails, a path reached `Write-Host` without `ConvertTo-CommandLine`.

- [ ] **Step 7: Run the real script once on a Windows machine (manual verification, not a unit test)**

On the target Windows PC (or a Windows VM): double-click `setup.cmd`. Expected: `setup.log` appears; the uv installer runs once; `uv sync` downloads CPython 3.13 and the packages; `data\capabilities.json` has `"bandit": {"available": true, …}` and, on x64, `"semgrep": {"available": true, …}`; `.tools\ollama\ollama.exe` is unpacked and `ollama serve` starts hidden (check `Get-Process ollama`); the model pull streams progress; `SMOKE OK` is printed; `VibeScan.lnk` is on the Desktop; the long-paths question defaults to skip on Enter; the green `Setup complete` line is printed, then the window waits on `pause`. Double-click `setup.cmd` again: `already set up (.setup-done matches backend\uv.lock)` in green and exit 0. `scripts\doctor.py` (`backend\.venv\Scripts\python.exe -I scripts\doctor.py --check-tools`) prints `tools OK`.

- [ ] **Step 8: Commit**

```bash
git add setup.ps1 backend/tests/unit/test_setup_ps1.py
git commit -m "feat: add Windows setup.ps1 (PowerShell 5.1) with dry-run, capability smoke scans and standalone Ollama

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---

### Task S-10: `run.ps1` (Windows lifecycle, PowerShell 5.1, `-DryRun -NoBrowser`)

**Files:**
- Create: `run.ps1`
- Test: `backend/tests/unit/test_run_ps1.py`

**Interfaces:**
- Consumes: `.setup-done` JSON written by S-09 (`uv_lock_sha256`, lower-case hex; compared case-insensitively), `backend\.venv\Scripts\python.exe`, `.tools\ollama\ollama.exe` (S-09; optional), backend `GET /api/health` (contract), fixed name `data\run.lock`, `run.cmd` (S-08) as the launcher.
- Produces: `run.ps1 [-DryRun] [-NoBrowser]`. Exit codes mirror `run.sh`: `0` ok, `2` not set up / `uv.lock` changed / venv missing, `3` another instance holds `data\run.lock`, `4` no free port 8000-8010, `5` backend failed to answer `/api/health` within 60 s (an unknown switch is rejected by PowerShell's own parameter binding, exit code 1). Dry run really performs steps 1 (marker) and 2 (lock status, read-only), prints steps 3-7 and `[dry-run] nothing was started`, starts nothing and writes nothing. Real run writes `$PID` into `data\run.lock`; ensures Ollama (reuse if `/api/tags` answers, else start `.tools\ollama\ollama.exe serve` hidden — or an `ollama` found on PATH — with the `OLLAMA_*` env, wait <= 30 s, else continue with a warning); picks the first port in 8000-8010 where a `TcpListener` on 127.0.0.1 can bind; starts `backend\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port <port>` from `backend\` with `Start-Process -PassThru -NoNewWindow`; waits for `/api/health` (<= 60 s); opens `http://127.0.0.1:<port>` with `Start-Process` unless `-NoBrowser`; then `Wait-Process` inside `try`, and in `finally` kills the uvicorn tree (`taskkill /PID <pid> /T /F` first so in-flight scanner children die too, then `Stop-Process -Force` for stragglers), stops Ollama only if this script started it, and removes the lock only if it still contains `$PID`. Known limitation (documented in README troubleshooting): closing the console window with the X kills uvicorn (same console) but skips `finally`, so a stale lock may remain — the next run detects the dead PID and reclaims it, and an Ollama left running is simply reused.

Step lines (the Windows test pins these prefixes):

```
[dry-run] step 1: check .setup-done against backend\uv.lock
[dry-run] step 2: single-instance lock <data>\run.lock
[dry-run] step 3: ensure Ollama (reuse http://127.0.0.1:11434 or start .tools\ollama\ollama.exe serve with OLLAMA_NO_CLOUD=1 OLLAMA_NUM_PARALLEL=1 OLLAMA_MAX_LOADED_MODELS=1 OLLAMA_MODELS=<data>\models)
[dry-run] step 4: pick the first free port in 8000-8010
[dry-run] step 5: start <repo>\backend\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port <port>
[dry-run] step 6: wait for /api/health (<= 60 s) and open the browser
[dry-run] step 7: on exit: stop uvicorn (taskkill /T), stop Ollama only if this script started it, remove <data>\run.lock
```

- [ ] **Step 1: Write the failing tests**

```python
# backend/tests/unit/test_run_ps1.py
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
RUN_PS1 = REPO_ROOT / "run.ps1"

EXPECTED_PREFIXES = [
    "[dry-run] step 1: check .setup-done against backend\\uv.lock",
    "[dry-run] step 2: single-instance lock ",
    "[dry-run] step 3: ensure Ollama (reuse http://127.0.0.1:11434 or start .tools\\ollama\\ollama.exe serve with OLLAMA_NO_CLOUD=1 OLLAMA_NUM_PARALLEL=1 OLLAMA_MAX_LOADED_MODELS=1 OLLAMA_MODELS=",
    "[dry-run] step 4: pick the first free port in 8000-8010",
    "[dry-run] step 5: start ",
    "[dry-run] step 6: wait for /api/health (<= 60 s) and open the browser",
    "[dry-run] step 7: on exit: stop uvicorn (taskkill /T), stop Ollama only if this script started it, remove ",
]

PS7_ONLY = [
    (r"\|\|", "'||' pipeline chain (7.0+)"),
    (r"&&", "'&&' pipeline chain (7.0+)"),
    (r"\?\?", "'??' null-coalescing (7.0+)"),
    (r"-Parallel\b", "ForEach-Object -Parallel (7.0+)"),
    (r"\? .* :", "ternary operator (7.0+)"),
]


def powershell_exe() -> str | None:
    return shutil.which("powershell") or shutil.which("pwsh")


def script_bytes() -> bytes:
    return RUN_PS1.read_bytes()


def test_run_ps1_is_ascii_crlf_without_bom():
    data = script_bytes()
    assert not data.startswith(b"\xef\xbb\xbf")
    data.decode("ascii")
    assert b"\r\n" in data
    assert b"\n" not in data.replace(b"\r\n", b"")


def test_run_ps1_declares_lifecycle_pieces():
    text = script_bytes().decode("ascii")
    for needle in ("[switch]$DryRun", "[switch]$NoBrowser", "Get-FileHash", "run.lock", "Get-Process -Id",
                   "System.Net.Sockets.TcpListener", "Wait-Process", "taskkill", "Stop-Process", "Invoke-RestMethod",
                   "-PassThru", "-NoNewWindow", "'-m', 'uvicorn', 'app.main:app', '--host', '127.0.0.1', '--port'"):
        assert needle in text, needle
    assert "uv run" not in text and "uv sync" not in text, "run must never call uv"
    assert "Set-Content" not in text, "write the lock with Write-Utf8NoBom (5.1 Set-Content adds a BOM)"


def test_run_ps1_avoids_powershell7_only_syntax():
    offenders = []
    for number, line in enumerate(script_bytes().decode("ascii").split("\r\n"), start=1):
        for pattern, why in PS7_ONLY:
            if re.search(pattern, line):
                offenders.append(f"line {number}: {why}: {line.strip()}")
    assert offenders == [], "\n".join(offenders)


@pytest.mark.skipif(powershell_exe() is None, reason="no powershell/pwsh on PATH")
def test_run_ps1_tokenizes_without_errors():
    script = (
        "$errs = $null; "
        "[void][System.Management.Automation.PSParser]::Tokenize((Get-Content -Raw -LiteralPath $args[0]), [ref]$errs); "
        "if ($errs.Count -gt 0) { $errs | ForEach-Object { Write-Output ('{0}: {1}' -f $_.Token.StartLine, $_.Message) }; exit 1 }"
    )
    proc = subprocess.run([powershell_exe(), "-NoProfile", "-NonInteractive", "-Command", script, str(RUN_PS1)],
                          capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stdout + proc.stderr


# ---- Windows only: real dry runs ------------------------------------------------------------

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="run.ps1 dry runs need Windows PowerShell")


def make_ready_repo(dest: Path, *, marker: bool = True, venv: bool = True, lock_hash: str | None = None) -> Path:
    dest.mkdir(parents=True)
    shutil.copy(RUN_PS1, dest / "run.ps1")
    backend = dest / "backend"
    backend.mkdir()
    (backend / "uv.lock").write_text("version = 1\nrevision = 3\n", encoding="utf-8")
    if venv:
        py = backend / ".venv" / "Scripts" / "python.exe"
        py.parent.mkdir(parents=True)
        py.write_bytes(b"")
    if marker:
        digest = lock_hash or hashlib.sha256((backend / "uv.lock").read_bytes()).hexdigest()
        (dest / ".setup-done").write_text(json.dumps({
            "uv_lock_sha256": digest, "python": "Python 3.13.9", "bandit": "1.9.4", "semgrep": None,
            "ollama": None, "model": None, "completed_at": "2026-10-16T00:00:00Z"}, indent=2) + "\n", encoding="utf-8")
    return dest


def run_ps1(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k != "VIBESCAN_DATA_DIR"}
    argv = ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(script), *args]
    return subprocess.run(argv, capture_output=True, text=True, timeout=300, cwd=str(script.parent), env=env)


def step_lines(stdout: str) -> list[str]:
    return [line.rstrip() for line in stdout.splitlines() if line.startswith("[dry-run] step ")]


@windows_only
def test_run_dry_run_lists_steps_and_starts_nothing(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan")
    proc = run_ps1(repo / "run.ps1", "-DryRun")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    lines = step_lines(proc.stdout)
    assert len(lines) == 7
    for line, prefix in zip(lines, EXPECTED_PREFIXES, strict=True):
        assert line.startswith(prefix), (line, prefix)
    assert "-m uvicorn app.main:app --host 127.0.0.1 --port" in proc.stdout
    assert "[dry-run] nothing was started" in proc.stdout
    assert not (repo / "data" / "run.lock").exists()


@windows_only
def test_run_ps1_refuses_without_setup_marker(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan", marker=False)
    proc = run_ps1(repo / "run.ps1", "-DryRun")
    assert proc.returncode == 2
    assert "Run setup.cmd first" in proc.stdout + proc.stderr


@windows_only
def test_run_ps1_refuses_when_uv_lock_changed(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan", lock_hash="0" * 64)
    proc = run_ps1(repo / "run.ps1", "-DryRun")
    assert proc.returncode == 2
    out = proc.stdout + proc.stderr
    assert "uv.lock changed since setup" in out
    assert "Run setup.cmd again" in out


@windows_only
def test_run_ps1_accepts_upper_case_hash_in_marker(tmp_path):
    digest = hashlib.sha256(b"version = 1\nrevision = 3\n").hexdigest().upper()
    repo = make_ready_repo(tmp_path / "vibescan", lock_hash=digest)
    proc = run_ps1(repo / "run.ps1", "-DryRun")
    assert proc.returncode == 0, proc.stdout + proc.stderr


@windows_only
def test_run_ps1_refuses_when_venv_missing(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan", venv=False)
    proc = run_ps1(repo / "run.ps1", "-DryRun")
    assert proc.returncode == 2
    assert "backend\\.venv is missing" in proc.stdout + proc.stderr


@windows_only
def test_run_ps1_reclaims_stale_lock(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan")
    (repo / "data").mkdir()
    (repo / "data" / "run.lock").write_text("999999\n", encoding="utf-8")
    proc = run_ps1(repo / "run.ps1", "-DryRun")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "stale lock from dead pid 999999; reclaiming it" in proc.stdout


@windows_only
def test_run_ps1_reclaims_garbage_lock(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan")
    (repo / "data").mkdir()
    (repo / "data" / "run.lock").write_text("not a pid", encoding="utf-8")
    proc = run_ps1(repo / "run.ps1", "-DryRun")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "stale lock" in proc.stdout


@windows_only
def test_run_ps1_refuses_when_lock_held(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan")
    (repo / "data").mkdir()
    holder = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        (repo / "data" / "run.lock").write_text(f"{holder.pid}\n", encoding="utf-8")
        proc = run_ps1(repo / "run.ps1", "-DryRun")
    finally:
        holder.kill()
        holder.wait()
    assert proc.returncode == 3
    assert f"already running (pid {holder.pid})" in proc.stdout + proc.stderr
```

- [ ] **Step 2: Run the tests to verify they fail**

Run: `cd backend && uv run pytest tests/unit/test_run_ps1.py -v`
Expected: `FileNotFoundError: ... run.ps1` for the three file tests; tokenizer skipped without PowerShell; Windows-only tests skipped on macOS/Linux (and failing with `FileNotFoundError` from `shutil.copy` on Windows).

- [ ] **Step 3: Write `run.ps1`**

ASCII only, CRLF (convert with the S-08 one-liner).

```powershell
<#
.SYNOPSIS
  Start VibeScan: Ollama (reused or started), the backend on 127.0.0.1, and your browser. Windows PowerShell 5.1 compatible.

.DESCRIPTION
  Usage (double-click run.cmd, or from a terminal):
    powershell -NoProfile -ExecutionPolicy Bypass -File run.ps1 [-DryRun] [-NoBrowser]

  -DryRun     check .setup-done and the lock, then print the remaining steps without starting anything
  -NoBrowser  do not open the browser (prints the URL instead)

  Ctrl-C stops the backend, and Ollama only if this script started it. Never calls uv.
#>
[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$NoBrowser
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }

$RepoRoot = $PSScriptRoot
$Backend = Join-Path $RepoRoot 'backend'
$DataDir = [Environment]::GetEnvironmentVariable('VIBESCAN_DATA_DIR')
if (-not $DataDir) { $DataDir = Join-Path $RepoRoot 'data' }
$VenvPy = Join-Path $Backend '.venv\Scripts\python.exe'
$OllamaUrl = 'http://127.0.0.1:11434'
$OllamaExe = Join-Path $RepoRoot '.tools\ollama\ollama.exe'
$LockFile = Join-Path $DataDir 'run.lock'
$MarkerFile = Join-Path $RepoRoot '.setup-done'
$OllamaEnvText = 'OLLAMA_NO_CLOUD=1 OLLAMA_NUM_PARALLEL=1 OLLAMA_MAX_LOADED_MODELS=1 OLLAMA_MODELS=' + (Join-Path $DataDir 'models')

$env:OLLAMA_NO_CLOUD = '1'
$env:OLLAMA_NUM_PARALLEL = '1'
$env:OLLAMA_MAX_LOADED_MODELS = '1'
$env:OLLAMA_MODELS = Join-Path $DataDir 'models'
$env:OLLAMA_HOST = '127.0.0.1:11434'
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'

$script:Port = 0
$script:BackendProc = $null
$script:OllamaProc = $null
$script:StartedOllama = $false
$script:HaveLock = $false

# ---------------------------------------------------------------- helpers

function Write-Run { param([string]$Message) Write-Host "[run] $Message" }
function Write-RunWarn { param([string]$Message) Write-Host "[run] WARNING: $Message" -ForegroundColor Yellow }
function Write-Detail { param([string]$Message) Write-Host "  -> $Message" }
function Write-Step {
    param([int]$Number, [string]$Name)
    if ($DryRun) { Write-Host "[dry-run] step ${Number}: $Name" } else { Write-Run "step ${Number}: $Name" }
}
function Stop-Run {
    param([int]$Code, [string]$Message)
    Write-Host "[run] ERROR: $Message" -ForegroundColor Red
    exit $Code
}
function Write-Utf8NoBom {
    param([string]$Path, [string]$Text)
    $enc = New-Object System.Text.UTF8Encoding $false
    [System.IO.File]::WriteAllText($Path, $Text, $enc)
}
function Invoke-Quiet {
    # Run a native command ignoring its output and exit code (5.1 turns redirected stderr into errors under Stop).
    param([string]$Exe, [string[]]$Arguments)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { & $Exe @Arguments 2>&1 | Out-Null } catch { } finally { $ErrorActionPreference = $prev }
}
function Get-FileSha256Lower { param([string]$Path) return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
function Test-OllamaReachable {
    try { $null = Invoke-RestMethod -Uri "$OllamaUrl/api/tags" -TimeoutSec 2; return $true } catch { return $false }
}

# ---------------------------------------------------------------- steps

function Test-Setup {
    Write-Step 1 'check .setup-done against backend\uv.lock'
    if (-not (Test-Path -LiteralPath $MarkerFile)) { Stop-Run 2 'VibeScan is not set up yet. Run setup.cmd first.' }
    if (-not (Test-Path -LiteralPath $VenvPy)) { Stop-Run 2 'backend\.venv is missing. Run setup.cmd again.' }
    $have = ''
    try {
        $doc = Get-Content -LiteralPath $MarkerFile -Raw | ConvertFrom-Json
        $have = [string]$doc.uv_lock_sha256
    } catch { $have = '' }
    $want = Get-FileSha256Lower (Join-Path $Backend 'uv.lock')
    if (-not $have -or $have.ToLowerInvariant() -ne $want) {
        Stop-Run 2 'backend\uv.lock changed since setup (dependencies were updated). Run setup.cmd again.'
    }
    Write-Detail 'ok'
}

function Get-LockStatus {
    # Returns 'free', 'stale <pid>' or 'held <pid>'. Never assigns $pid (automatic variable).
    if (-not (Test-Path -LiteralPath $LockFile)) { return 'free' }
    $raw = ''
    try { $raw = [string](Get-Content -LiteralPath $LockFile -Raw -ErrorAction Stop) } catch { $raw = '' }
    $digits = $raw -replace '[^0-9]', ''
    if (-not $digits) { return 'stale 0' }
    if ($digits.Length -gt 10) { $digits = $digits.Substring(0, 10) }
    $lockPid = [int64]$digits
    if ($lockPid -gt 2147483647) { return "stale $lockPid" }  # Get-Process -Id takes Int32; a bigger number is garbage
    $proc = Get-Process -Id $lockPid -ErrorAction SilentlyContinue
    if ($proc) { return "held $lockPid" }
    return "stale $lockPid"
}

function Lock-Instance {
    Write-Step 2 "single-instance lock $LockFile"
    $status = Get-LockStatus
    if ($status -eq 'free') {
        Write-Detail 'free'
    } elseif ($status -like 'stale *') {
        Write-Detail "stale lock from dead pid $($status.Substring(6)); reclaiming it"
    } else {
        Stop-Run 3 "VibeScan is already running (pid $($status.Substring(5))). Use that window, or stop it first."
    }
    if ($DryRun) { return }
    New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
    Write-Utf8NoBom -Path $LockFile -Text "$PID`n"
    $script:HaveLock = $true
}

function Unlock-Instance {
    if (-not $script:HaveLock) { return }
    if (-not (Test-Path -LiteralPath $LockFile)) { return }
    $raw = ''
    try { $raw = [string](Get-Content -LiteralPath $LockFile -Raw -ErrorAction Stop) } catch { $raw = '' }
    if (($raw -replace '[^0-9]', '') -eq "$PID") { Remove-Item -LiteralPath $LockFile -Force -ErrorAction SilentlyContinue }
    $script:HaveLock = $false
}

function Confirm-Ollama {
    Write-Step 3 "ensure Ollama (reuse $OllamaUrl or start .tools\ollama\ollama.exe serve with $OllamaEnvText)"
    if ($DryRun) {
        if (Test-OllamaReachable) { Write-Detail 'Ollama already answers; would reuse it' }
        else { Write-Detail 'nothing answers; would start ollama serve hidden and wait <= 30 s' }
        return
    }
    if (Test-OllamaReachable) { Write-Run "reusing the running Ollama at $OllamaUrl"; return }
    $exe = ''
    if (Test-Path -LiteralPath $OllamaExe) {
        $exe = $OllamaExe
    } else {
        $cmd = Get-Command ollama -ErrorAction SilentlyContinue
        if ($cmd) { $exe = $cmd.Source }
    }
    if (-not $exe) {
        Write-RunWarn 'Ollama is not installed; AI explanations will be unavailable (run setup.cmd to install it)'
        return
    }
    $logs = Join-Path $DataDir 'logs'
    New-Item -ItemType Directory -Force -Path $logs, (Join-Path $DataDir 'models') | Out-Null
    $script:OllamaProc = Start-Process -FilePath $exe -ArgumentList 'serve' -WindowStyle Hidden -PassThru `
        -RedirectStandardOutput (Join-Path $logs 'ollama.log') -RedirectStandardError (Join-Path $logs 'ollama.err')
    $script:StartedOllama = $true
    for ($i = 0; $i -lt 30; $i++) {
        if (Test-OllamaReachable) { Write-Run "Ollama started (pid $($script:OllamaProc.Id))"; return }
        if ($script:OllamaProc.HasExited) { break }
        Start-Sleep -Seconds 1
    }
    Write-RunWarn 'Ollama did not answer within 30 s; starting the backend anyway (AI explanations unavailable until it does)'
}

function Test-PortFree {
    param([int]$Port)
    $listener = New-Object System.Net.Sockets.TcpListener -ArgumentList ([System.Net.IPAddress]::Loopback), $Port
    try {
        $listener.ExclusiveAddressUse = $true
        $listener.Start()
        $listener.Stop()
        return $true
    } catch {
        return $false
    }
}

function Select-Port {
    Write-Step 4 'pick the first free port in 8000-8010'
    if ($DryRun) { Write-Detail 'would bind 127.0.0.1:8000..8010 with a TcpListener and keep the first that succeeds'; return }
    for ($p = 8000; $p -le 8010; $p++) {
        if (Test-PortFree -Port $p) { $script:Port = $p; Write-Detail "port $p"; return }
    }
    Stop-Run 4 'no free port between 8000 and 8010; close other local servers and try again'
}

function Start-Backend {
    $portText = '<port>'
    if ($script:Port -gt 0) { $portText = "$($script:Port)" }
    Write-Step 5 "start $VenvPy -m uvicorn app.main:app --host 127.0.0.1 --port $portText"
    if ($DryRun) { return }
    $script:BackendProc = Start-Process -FilePath $VenvPy -WorkingDirectory $Backend -PassThru -NoNewWindow `
        -ArgumentList @('-m', 'uvicorn', 'app.main:app', '--host', '127.0.0.1', '--port', "$($script:Port)")
}

function Wait-HealthAndOpen {
    Write-Step 6 'wait for /api/health (<= 60 s) and open the browser'
    if ($DryRun) {
        if ($NoBrowser) { Write-Detail 'would print the URL (-NoBrowser)' } else { Write-Detail 'would open the URL with Start-Process (default browser)' }
        return
    }
    $url = "http://127.0.0.1:$($script:Port)"
    for ($i = 0; $i -lt 60; $i++) {
        $ok = $false
        try { $null = Invoke-RestMethod -Uri "$url/api/health" -TimeoutSec 2; $ok = $true } catch { $ok = $false }
        if ($ok) {
            Write-Host "[run] VibeScan is running at $url" -ForegroundColor Green
            if ($NoBrowser) { Write-Run "open $url in your browser" }
            else { try { Start-Process $url } catch { Write-Run "open $url in your browser" } }
            return
        }
        if ($script:BackendProc.HasExited) { Stop-Run 5 'the backend exited before answering /api/health; see the output above' }
        Start-Sleep -Seconds 1
    }
    Stop-Run 5 'the backend did not answer /api/health within 60 s'
}

function Stop-Everything {
    if ($script:BackendProc -and -not $script:BackendProc.HasExited) {
        Invoke-Quiet -Exe 'taskkill' -Arguments @('/PID', "$($script:BackendProc.Id)", '/T', '/F')
        try { Stop-Process -Id $script:BackendProc.Id -Force -ErrorAction SilentlyContinue } catch { }
    }
    if ($script:StartedOllama -and $script:OllamaProc -and -not $script:OllamaProc.HasExited) {
        try { Stop-Process -Id $script:OllamaProc.Id -Force -ErrorAction SilentlyContinue } catch { }
    }
    Unlock-Instance
}

# ---------------------------------------------------------------- main

$exitCode = 0
try {
    Test-Setup
    Lock-Instance
    Confirm-Ollama
    Select-Port
    Start-Backend
    Wait-HealthAndOpen
    Write-Step 7 "on exit: stop uvicorn (taskkill /T), stop Ollama only if this script started it, remove $LockFile"
    if ($DryRun) {
        Write-Host '[dry-run] nothing was started'
    } else {
        Write-Run 'press Ctrl-C to stop (closing this window also stops the backend)'
        Wait-Process -Id $script:BackendProc.Id -ErrorAction SilentlyContinue
    }
} catch {
    Write-Host "[run] ERROR: $($_.Exception.Message)" -ForegroundColor Red
    $exitCode = 1
} finally {
    Stop-Everything
    if (-not $DryRun) { Write-Run 'stopped' }
}
exit $exitCode
```

- [ ] **Step 4: Run the tests**

Run: `cd backend && uv run pytest tests/unit/test_run_ps1.py -v`
Expected on the dev Mac: 3 PASS, 1 SKIP (tokenizer), 8 SKIP (Windows only). On Windows / `windows-latest`: 12 PASS. Note `Stop-Run` calls `exit`, which runs the `finally` block before the process ends; because `$script:HaveLock` is still `$false` at that point, the lock of another instance is never removed (`test_run_ps1_refuses_when_lock_held` would fail otherwise).

- [ ] **Step 5: Manual lifecycle check on Windows (after S-09 has been run for real)**

Double-click `run.cmd`: the console shows the seven `[run] step N` lines, the browser opens `http://127.0.0.1:8000`, `data\run.lock` contains the PowerShell PID. Double-click `run.cmd` again: `[run] ERROR: VibeScan is already running (pid …)` and the second window waits on `pause` (exit 3). Press Ctrl-C in the first window: `[run] stopped`, `data\run.lock` gone, `Get-Process python` shows no uvicorn, `Get-Process ollama` still lists Ollama only if it was running before `run.cmd` started it. Close-with-X variant: uvicorn dies with the console; the next `run.cmd` prints `stale lock from dead pid …; reclaiming it`.

- [ ] **Step 6: Commit**

```bash
git add run.ps1 backend/tests/unit/test_run_ps1.py
git commit -m "feat: add Windows run.ps1 with setup-marker check, single-instance lock and tree-kill shutdown

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

---

### Task S-11: `.github/workflows/ci.yml` (backend matrix, frontend, script checks)

**Files:**
- Create: `.github/workflows/ci.yml`
- Test: `backend/tests/unit/test_ci_workflow.py`

**Interfaces:**
- Consumes: `backend/uv.lock` + `pyproject.toml` (`uv sync --frozen --extra semgrep`, dev group included by default), `scripts/check_build_stamp.py` (frontend plan; fails when `backend/static/web/.build-stamp` is stale), `setup.sh`/`run.sh` (`--dry-run`, S-06/S-07), `setup.ps1`/`run.ps1` (`-DryRun`, S-09/S-10). The `run.*` dry runs need a current `.setup-done` and a fake venv interpreter, which the job creates the same way the unit tests do.
- Produces: workflow `CI` with jobs `backend` (matrix `ubuntu-latest`, `windows-latest`), `frontend` (ubuntu), `scripts` (matrix `ubuntu-latest`, `windows-latest`). Exactly the contract commands; `shell: powershell` (Windows PowerShell 5.1, not `pwsh`) for every PowerShell step so the 5.1 claim is proven by CI. PyYAML is not a backend dependency, so the test checks the file with plain string assertions.

- [ ] **Step 1: Write the failing test**

```python
# backend/tests/unit/test_ci_workflow.py
"""Pin the CI workflow to the contract without a YAML parser (PyYAML is not a dependency)."""
from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
CI_YML = REPO_ROOT / ".github" / "workflows" / "ci.yml"

REQUIRED_SNIPPETS = [
    "name: CI",
    "runs-on: ${{ matrix.os }}",
    "os: [ubuntu-latest, windows-latest]",
    "uses: actions/checkout@v4",
    "uses: astral-sh/setup-uv@v6",
    "run: uv sync --frozen --extra semgrep",
    "run: uv run ruff check .",
    "run: uv run pytest -q",
    "uses: subosito/flutter-action@v2",
    "flutter-version: 3.47.7",
    "run: flutter pub get",
    "run: flutter analyze",
    "run: flutter test",
    "run: python3 scripts/check_build_stamp.py",
    "bash -n setup.sh run.sh",
    "bash setup.sh --dry-run",
    "bash run.sh --dry-run",
    "shell: powershell",
    "powershell -NoProfile -ExecutionPolicy Bypass -File setup.ps1 -DryRun",
    "powershell -NoProfile -ExecutionPolicy Bypass -File run.ps1 -DryRun",
    "[System.Management.Automation.PSParser]::Tokenize",
]


def text() -> str:
    data = CI_YML.read_bytes()
    assert b"\t" not in data, "YAML must not contain tabs"
    assert b"\r\n" not in data, "workflow files are LF"
    return data.decode("utf-8")


def test_ci_workflow_contains_contract_commands():
    body = text()
    missing = [s for s in REQUIRED_SNIPPETS if s not in body]
    assert missing == [], missing


def test_ci_workflow_declares_three_jobs():
    body = text()
    jobs = re.findall(r"^  ([a-z_]+):\n    (?:name|runs-on|strategy)", body, re.M)
    assert jobs == ["backend", "frontend", "scripts"], jobs


def test_ci_workflow_never_uses_pwsh_for_the_51_checks():
    body = text()
    assert "shell: pwsh" not in body, "PowerShell steps must run under Windows PowerShell 5.1 (shell: powershell)"


def test_ci_workflow_runs_backend_from_backend_dir():
    body = text()
    assert "working-directory: backend" in body
    assert "cache-dependency-glob: backend/uv.lock" in body
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `cd backend && uv run pytest tests/unit/test_ci_workflow.py -v`
Expected: 4 FAIL with `FileNotFoundError: ... .github/workflows/ci.yml`.

- [ ] **Step 3: Write the workflow**

```yaml
# .github/workflows/ci.yml
name: CI

on:
  push:
    branches: [main]
  pull_request:

concurrency:
  group: ci-${{ github.ref }}
  cancel-in-progress: true

permissions:
  contents: read

env:
  SEMGREP_SEND_METRICS: "off"
  SEMGREP_ENABLE_VERSION_CHECK: "0"
  PYTHONUTF8: "1"

jobs:
  backend:
    name: backend (${{ matrix.os }})
    runs-on: ${{ matrix.os }}
    strategy:
      fail-fast: false
      matrix:
        os: [ubuntu-latest, windows-latest]
    defaults:
      run:
        working-directory: backend
    steps:
      - uses: actions/checkout@v4
      - uses: astral-sh/setup-uv@v6
        with:
          enable-cache: true
          cache-dependency-glob: backend/uv.lock
      - run: uv sync --frozen --extra semgrep
      - run: uv run ruff check .
      - run: uv run pytest -q

  frontend:
    name: frontend
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: subosito/flutter-action@v2
        with:
          flutter-version: 3.47.7
          channel: stable
          cache: true
      - run: flutter pub get
        working-directory: frontend
      - run: flutter analyze
        working-directory: frontend
      - run: flutter test
        working-directory: frontend
      - run: python3 scripts/check_build_stamp.py

  scripts:
    name: scripts (${{ matrix.os }})
    runs-on: ${{ matrix.os }}
    strategy:
      fail-fast: false
      matrix:
        os: [ubuntu-latest, windows-latest]
    steps:
      - uses: actions/checkout@v4

      - name: bash syntax check and setup dry run
        if: runner.os == 'Linux'
        run: |
          bash -n setup.sh run.sh
          bash setup.sh --dry-run

      - name: run.sh dry run against a fake completed setup
        if: runner.os == 'Linux'
        run: |
          mkdir -p backend/.venv/bin
          printf '#!/bin/sh\nexit 0\n' > backend/.venv/bin/python
          chmod +x backend/.venv/bin/python
          printf '{"uv_lock_sha256": "%s"}\n' "$(sha256sum backend/uv.lock | cut -d' ' -f1)" > .setup-done
          bash run.sh --dry-run

      - name: tokenize the PowerShell scripts with Windows PowerShell 5.1
        if: runner.os == 'Windows'
        shell: powershell
        run: |
          $PSVersionTable.PSVersion
          foreach ($f in @('setup.ps1', 'run.ps1')) {
            $errs = $null
            [void][System.Management.Automation.PSParser]::Tokenize((Get-Content -Raw -LiteralPath $f), [ref]$errs)
            if ($errs.Count -gt 0) { $errs | ForEach-Object { Write-Host ("{0}:{1}: {2}" -f $f, $_.Token.StartLine, $_.Message) }; exit 1 }
          }

      - name: setup.ps1 dry run
        if: runner.os == 'Windows'
        shell: powershell
        run: |
          powershell -NoProfile -ExecutionPolicy Bypass -File setup.ps1 -DryRun
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

      - name: run.ps1 dry run against a fake completed setup
        if: runner.os == 'Windows'
        shell: powershell
        run: |
          New-Item -ItemType Directory -Force -Path backend\.venv\Scripts | Out-Null
          New-Item -ItemType File -Force -Path backend\.venv\Scripts\python.exe | Out-Null
          $hash = (Get-FileHash -LiteralPath backend\uv.lock -Algorithm SHA256).Hash.ToLowerInvariant()
          [System.IO.File]::WriteAllText((Join-Path $PWD '.setup-done'), ('{"uv_lock_sha256": "' + $hash + '"}'), (New-Object System.Text.UTF8Encoding $false))
          powershell -NoProfile -ExecutionPolicy Bypass -File run.ps1 -DryRun
          if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
```

- [ ] **Step 4: Run the test to verify it passes**

Run: `cd backend && uv run pytest tests/unit/test_ci_workflow.py -v`
Expected: 4 PASS. Optionally validate the YAML structure locally with the Bandit-provided PyYAML: `cd backend && uv run python -c "import yaml, pathlib; d = yaml.safe_load(pathlib.Path('../.github/workflows/ci.yml').read_text()); print(sorted(d['jobs']))"` → `['backend', 'frontend', 'scripts']`.

- [ ] **Step 5: Commit and watch the first run**

```bash
git add .github/workflows/ci.yml backend/tests/unit/test_ci_workflow.py
git commit -m "ci: add backend matrix, frontend and setup/run script checks on ubuntu and windows

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```

After pushing, `gh run watch` (personal account; see memory notes) must show all three jobs green on both runners. The `windows-latest` `backend` job is the first place Bandit and the Windows-only `test_setup_ps1.py` / `test_run_ps1.py` dry-run tests execute for real — if they fail there, fix the script, not the test.

---

### Task S-12: README quick start (Windows and macOS/Linux)

**Files:**
- Modify: `README.md` (replace the whole `## Quick start (coming with the first release)` section, i.e. from that heading up to but not including `## Safety`)
- Test: `backend/tests/unit/test_readme.py`

**Interfaces:**
- Consumes: launcher names `setup.cmd`/`run.cmd` (S-08), `setup.sh`/`run.sh` flags (S-06/S-07), `setup.log`, `data\run.lock`, `.setup-done`, `.tools\ollama\`, `data/` (contract), `scripts/doctor.py` (S-05), the exact error strings printed by `run.sh`/`run.ps1` (S-07/S-10).
- Produces: a README a non-expert can follow without reading anything else. No other README section changes.

- [ ] **Step 1: Write the failing test**

```python
# backend/tests/unit/test_readme.py
"""The README quick start is the only documentation the target user reads; pin the load-bearing strings."""
from __future__ import annotations

from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[3]
README = REPO_ROOT / "README.md"


def test_readme_quick_start_is_final_and_names_the_launchers():
    text = README.read_text(encoding="utf-8")
    assert "## Quick start" in text
    assert "coming with the first release" not in text
    for needle in ("setup.cmd", "run.cmd", "./setup.sh", "./run.sh", "Unblock", "C:\\Users\\<you>\\vibescan",
                   "Homebrew", "setup.log", "Run setup.cmd again", "8000", "11434", "VibeScan.lnk",
                   "scripts/doctor.py", "--skip-model", "-SkipModel", "data/"):
        assert needle in text, needle


def test_readme_quick_start_has_troubleshooting_table():
    text = README.read_text(encoding="utf-8")
    assert "## Troubleshooting" in text
    assert "| Symptom |" in text
    assert text.index("## Quick start") < text.index("## Troubleshooting") < text.index("## Safety")
```

- [ ] **Step 2: Run the test to verify it fails**

Run: `cd backend && uv run pytest tests/unit/test_readme.py -v`
Expected: 2 FAIL (`"coming with the first release" not in text` and `"## Troubleshooting" in text`).

- [ ] **Step 3: Replace the Quick start section**

In `README.md`, delete these four lines:

```markdown
## Quick start (coming with the first release)

- **Windows:** download the repo as ZIP, right-click the ZIP → Properties → Unblock → extract to `C:\Users\<you>\vibescan`, double-click `setup.cmd`, then `run.cmd`.
- **macOS / Linux:** `./setup.sh` then `./run.sh`.
```

and put this in their place (everything between here and `## Safety`):

````markdown
## Quick start

You need an internet connection **once**, for setup. After that VibeScan runs fully offline; the only network traffic it ever creates is a network scan or live DNS check you start yourself.

### Windows 10 (22H2 or newer) / Windows 11, 64-bit

1. Get the code, either way:
   - **Download ZIP:** on the GitHub page click **Code → Download ZIP**. Before extracting, right-click the ZIP → **Properties** → tick **Unblock** → **OK** (this stops Windows from flagging every extracted file). Extract so that the folder is `C:\Users\<you>\vibescan` (short path, no spaces, no OneDrive folder).
   - **or `git clone`:** `git clone https://github.com/<owner>/vibescan.git C:\Users\<you>\vibescan` (install Git with `winget install Git.Git` if needed).
2. Double-click **`setup.cmd`**. A console window opens and walks through the steps; it takes 10-30 minutes depending on your connection. It ends with a green **Setup complete** line and puts a **VibeScan.lnk** shortcut on your Desktop. If Windows SmartScreen asks, choose **More info → Run anyway** (the scripts are plain text you can read).
3. Double-click **`run.cmd`** (or the Desktop shortcut). Your browser opens `http://127.0.0.1:8000`. Keep the console window open while you use VibeScan; press **Ctrl-C** or close it to stop.

No admin rights are needed. Setup never touches an Ollama you already have installed; if one is running on port 11434 it is reused. Re-running `setup.cmd` is safe (it skips what is already done; `setup.cmd -Force` redoes everything, `setup.cmd -SkipModel` skips the model download).

### macOS / Linux

1. macOS needs [Homebrew](https://brew.sh); Linux needs `curl` (both are used to install Ollama).
2. `git clone https://github.com/<owner>/vibescan.git ~/vibescan && cd ~/vibescan`
3. `./setup.sh` (flags: `--force`, `--skip-model`, `--dry-run`)
4. `./run.sh` opens your browser at `http://127.0.0.1:8000`; Ctrl-C stops everything it started.

### What setup downloads (and where it goes)

| What | Size | Where |
|---|---|---|
| `uv` and a private CPython 3.13 | ~60 MB | `~/.local/bin`, `backend/.venv/` |
| Python packages, including Semgrep and Bandit | ~300 MB | `backend/.venv/` |
| Semgrep rule packs (`p/default`, `p/nodejsscan`) | ~3 MB | `backend/rules/vendor/` |
| Ollama (Windows: standalone zip, no installer, no tray app) | ~1.4 GB | `.tools/ollama/` (Windows) or Homebrew / `/usr/local` |
| The code model (`qwen2.5-coder:7b` with 15 GiB RAM or more, otherwise `qwen2.5-coder:1.5b`) | 1-5 GB | `data/models/` |

Everything VibeScan writes at run time (database, uploads, workspaces, logs) lives in `data/` inside the repo folder; delete that folder to wipe all scan data. Uninstall = delete the repo folder (and `~/.local/bin/uv` if you do not use uv otherwise).

Semgrep has no native build for Windows on ARM; those PCs run with Bandit and the built-in checks (the UI says so). Advanced users can run the whole thing inside WSL2 with the macOS/Linux instructions instead.

## Troubleshooting

| Symptom | What to do |
|---|---|
| `setup.cmd` stopped with a red line | Open `setup.log` in the repo folder; the last lines name the failing step. Fix the cause (usually internet or disk space), then double-click `setup.cmd` again; finished steps are skipped. |
| `Run setup.cmd first` / `Run setup.cmd again` (or the `./setup.sh` equivalents) | Setup never finished, or `backend/uv.lock` changed after a `git pull`. Run setup again. |
| `VibeScan is already running (pid …)` | Another VibeScan window is open; use it. If none is, the lock is stale: delete `data/run.lock` (on Windows this happens by itself when the recorded process is gone). |
| `no free port between 8000 and 8010` | Something else is listening on all of those ports. Close other local dev servers and run again. |
| UI says *AI explanations unavailable* / `Ollama did not answer` | Ollama is not reachable on `127.0.0.1:11434`. Windows: check `data/logs/ollama.err`; if `.tools\ollama\ollama.exe` is missing, run `setup.cmd` again or install Ollama from https://ollama.com/download/windows and start it once. macOS: `brew services start ollama` or just `./run.sh` again. |
| Semgrep shows *not available* on an x64 PC | `data/logs/semgrep-smoke.err` has the reason. Run `setup.cmd` again after fixing it; Bandit results are still complete meanwhile. |
| Browser did not open | Open `http://127.0.0.1:8000` (or the port printed in the console) yourself. |
| Anything else | Run `backend\.venv\Scripts\python.exe -I scripts\doctor.py --check-tools` (Windows) or `backend/.venv/bin/python -I scripts/doctor.py --check-tools` and attach its output to your bug report. |

````

- [ ] **Step 4: Run the test to verify it passes**

Run: `cd backend && uv run pytest tests/unit/test_readme.py -v`
Expected: 2 PASS. Also eyeball the rendered Markdown in your editor preview: both tables render, the `## Safety` and `## License` sections are unchanged, and the four-backtick fence lines above (plan-only delimiters) did not end up in the README.

- [ ] **Step 5: Commit**

```bash
git add README.md backend/tests/unit/test_readme.py
git commit -m "docs: write the Windows and macOS/Linux quick start with downloads table and troubleshooting

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>"
```
