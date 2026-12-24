# backend/tests/unit/test_run_sh.py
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

from tests.script_helpers import (
    FakeOllama,
    closed_port,
    lock_line,
    start_bash_holder,
    start_epoch,
    stop_holder,
)

REPO_ROOT = Path(__file__).resolve().parents[3]
RUN_SH = REPO_ROOT / "run.sh"

pytestmark = pytest.mark.skipif(
    sys.platform == "win32" or shutil.which("bash") is None, reason="bash scripts run on POSIX only"
)

EXPECTED_PREFIXES = [
    "[dry-run] step 1: check .setup-done against backend/uv.lock",
    "[dry-run] step 2: single-instance lock ",
    "[dry-run] step 3: ensure Ollama (reuse http://127.0.0.1:11434 or start ollama serve with OLLAMA_NO_CLOUD=1 OLLAMA_NUM_PARALLEL=1 OLLAMA_MAX_LOADED_MODELS=1",
    "[dry-run] step 4: pick the first free port in 8000-8010",
    "[dry-run] step 5: start ",
    "[dry-run] step 6: wait for /api/health (<= 60 s) and open the browser",
    "[dry-run] step 7: on exit: stop uvicorn, stop Ollama only if this script started it, remove ",
]


def make_ready_repo(
    dest: Path, *, marker: bool = True, venv: bool = True, lock_hash: str | None = None
) -> Path:
    dest.mkdir(parents=True)
    shutil.copy(REPO_ROOT / "run.sh", dest / "run.sh")
    backend = dest / "backend"
    backend.mkdir()
    (backend / "uv.lock").write_text("version = 1\nrevision = 3\n", encoding="utf-8")
    (dest / "data").mkdir()
    (dest / "data" / "capabilities.json").write_text('{"bandit": {"available": true}}', "utf-8")
    if venv:
        py = backend / ".venv" / "bin" / "python"
        py.parent.mkdir(parents=True)
        py.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        py.chmod(0o755)
    if marker:
        digest = lock_hash or hashlib.sha256((backend / "uv.lock").read_bytes()).hexdigest()
        (dest / ".setup-done").write_text(
            json.dumps(
                {
                    "uv_lock_sha256": digest,
                    "python": "Python 3.13.9",
                    "bandit": "1.9.4",
                    "semgrep": None,
                    "ollama": None,
                    "model": None,
                    "completed_at": "2026-10-16T00:00:00Z",
                },
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
    return dest


def run_bash(script: Path, *args: str) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if k != "VIBESCAN_DATA_DIR"}
    return subprocess.run(
        ["bash", str(script), *args],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=str(script.parent),
        env=env,
    )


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


def test_run_refuses_when_capabilities_json_is_missing(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan")
    (repo / "data" / "capabilities.json").unlink()
    proc = run_bash(repo / "run.sh", "--dry-run")
    assert proc.returncode == 2
    assert "capabilities.json is missing" in proc.stderr
    assert "Run ./setup.sh again" in proc.stderr


def test_run_refuses_when_venv_missing(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan", venv=False)
    proc = run_bash(repo / "run.sh", "--dry-run")
    assert proc.returncode == 2
    assert "backend/.venv is missing" in proc.stderr


@pytest.mark.parametrize(
    "lock_text",
    ["pid=999999 start=1700000000 kind=run\n", "999999\n"],
    ids=["new-format", "old-format"],
)
def test_run_reclaims_stale_lock(tmp_path, lock_text):
    repo = make_ready_repo(tmp_path / "vibescan")
    (repo / "data" / "run.lock").write_text(lock_text, encoding="utf-8")
    proc = run_bash(repo / "run.sh", "--dry-run")
    assert proc.returncode == 0, proc.stderr
    assert "stale lock (pid 999999 is not running); reclaiming it" in proc.stdout


def test_run_reclaims_garbage_lock(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan")
    (repo / "data" / "run.lock").write_text("not a pid", encoding="utf-8")
    proc = run_bash(repo / "run.sh", "--dry-run")
    assert proc.returncode == 0, proc.stderr
    assert "stale lock (the lock file is empty or unreadable)" in proc.stdout


def test_run_refuses_when_lock_held(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan")
    holder = start_bash_holder()
    try:
        (repo / "data" / "run.lock").write_text(lock_line(holder.pid), encoding="utf-8")
        proc = run_bash(repo / "run.sh", "--dry-run")
    finally:
        stop_holder(holder)
    assert proc.returncode == 3
    assert f"already running (pid {holder.pid})" in proc.stderr


def test_run_tells_apart_a_running_setup(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan")
    holder = start_bash_holder()
    try:
        (repo / "data" / "run.lock").write_text(
            lock_line(holder.pid, kind="setup"), encoding="utf-8"
        )
        proc = run_bash(repo / "run.sh", "--dry-run")
    finally:
        stop_holder(holder)
    assert proc.returncode == 3
    assert f"setup is still running (pid {holder.pid})" in proc.stderr


def test_run_reclaims_a_lock_whose_pid_is_now_another_program(tmp_path):
    """The terminal was closed and the pid went to an unrelated process (here a python)."""
    repo = make_ready_repo(tmp_path / "vibescan")
    other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        (repo / "data" / "run.lock").write_text(lock_line(other.pid), encoding="utf-8")
        proc = run_bash(repo / "run.sh", "--dry-run")
    finally:
        stop_holder(other)
    assert proc.returncode == 0, proc.stderr
    assert f"stale lock (pid {other.pid} now belongs to another program" in proc.stdout


def test_run_reclaims_a_lock_whose_pid_was_reused_by_another_shell(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan")
    holder = start_bash_holder()
    try:
        text = lock_line(holder.pid, start=start_epoch(holder.pid) - 3600)
        (repo / "data" / "run.lock").write_text(text, encoding="utf-8")
        proc = run_bash(repo / "run.sh", "--dry-run")
    finally:
        stop_holder(holder)
    assert proc.returncode == 0, proc.stderr
    assert f"stale lock (pid {holder.pid} was reused by a different shell)" in proc.stdout


def test_run_treats_a_live_shell_working_in_the_repo_as_the_owner_despite_a_clock_step(tmp_path):
    """A wall-clock step makes the recorded start time look hours off; the owner's cwd settles it."""
    repo = make_ready_repo(tmp_path / "vibescan")
    holder = start_bash_holder(cwd=repo)
    try:
        text = lock_line(holder.pid, start=start_epoch(holder.pid) - 3600)
        (repo / "data" / "run.lock").write_text(text, encoding="utf-8")
        proc = run_bash(repo / "run.sh", "--dry-run")
    finally:
        stop_holder(holder)
    assert proc.returncode == 3, proc.stdout + proc.stderr
    assert f"already running (pid {holder.pid})" in proc.stderr


# Start times are "now minus ps elapsed seconds" on both sides, so each reading can be off by a
# second; keep the cases well clear of the 5 s boundary.
@pytest.mark.parametrize(("offset", "held"), [(3, True), (8, False)])
def test_run_start_time_tolerance_is_five_seconds(tmp_path, offset, held):
    repo = make_ready_repo(tmp_path / "vibescan")
    holder = start_bash_holder()
    try:
        text = lock_line(holder.pid, start=start_epoch(holder.pid) + offset)
        (repo / "data" / "run.lock").write_text(text, encoding="utf-8")
        proc = run_bash(repo / "run.sh", "--dry-run")
    finally:
        stop_holder(holder)
    assert (proc.returncode == 3) is held, proc.stdout + proc.stderr


def test_run_accepts_a_start_time_within_two_seconds(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan")
    holder = start_bash_holder()
    try:
        text = lock_line(holder.pid, start=start_epoch(holder.pid) + 1)
        (repo / "data" / "run.lock").write_text(text, encoding="utf-8")
        proc = run_bash(repo / "run.sh", "--dry-run")
    finally:
        stop_holder(holder)
    assert proc.returncode == 3, proc.stdout + proc.stderr


def test_run_old_format_lock_is_held_only_by_a_shell_that_predates_it(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan")
    lock = repo / "data" / "run.lock"
    holder = start_bash_holder()
    try:
        lock.write_text(f"{holder.pid}\n", encoding="utf-8")  # mtime: now, after the holder started
        held = run_bash(repo / "run.sh", "--dry-run")
        long_ago = start_epoch(holder.pid) - 3600
        os.utime(lock, (long_ago, long_ago))  # older than the process: the pid was reused
        reused = run_bash(repo / "run.sh", "--dry-run")
    finally:
        stop_holder(holder)
    assert held.returncode == 3, held.stdout + held.stderr
    assert reused.returncode == 0, reused.stdout + reused.stderr
    assert "started after this old-format lock was written" in reused.stdout


def test_run_unknown_option_exits_64(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan")
    proc = run_bash(repo / "run.sh", "--wat")
    assert proc.returncode == 64
    assert "unknown option: --wat" in proc.stderr


TOOLS = (
    "bash cat curl awk sed head tr seq sleep kill mkdir rm dirname nohup sha256sum shasum "
    "cut grep env ps date stat"
).split()

HEALTH_SERVER = """\
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args):
        pass


HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
"""


def make_stub_path(root: Path, *, uname: str, openers: tuple[str, ...]) -> Path:
    """A PATH holding only symlinks to the tools run.sh needs plus stubs (no ollama)."""
    bin_dir = root / "stub-bin"
    bin_dir.mkdir()
    for tool in TOOLS:
        found = shutil.which(tool)
        if found:
            (bin_dir / tool).symlink_to(found)
    (bin_dir / "uname").write_text(f"#!/bin/sh\necho {uname}\n", encoding="utf-8")
    (bin_dir / "uname").chmod(0o755)
    for name in openers:
        stub = bin_dir / name
        stub.write_text(f'#!/bin/sh\necho "{name} $*" >> "{root}/opener.log"\nexit 1\n')
        stub.chmod(0o755)
    return bin_dir


def run_with_path(
    script: Path, bin_dir: Path, *args: str, extra_env: dict[str, str] | None = None
) -> subprocess.Popen[str]:
    env = {
        "PATH": str(bin_dir),
        "HOME": str(script.parent / "home"),
        "LC_ALL": "C",
        **(extra_env or {}),
    }
    return subprocess.Popen(
        [str(bin_dir / "bash"), str(script), *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        cwd=str(script.parent),
        env=env,
    )


def test_run_dry_run_uses_open_only_on_darwin(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan")
    for uname, expected in (("Darwin", "open"), ("Linux", "xdg-open")):
        root = tmp_path / uname
        root.mkdir()
        bin_dir = make_stub_path(root, uname=uname, openers=("open", "xdg-open"))
        proc = run_with_path(repo / "run.sh", bin_dir, "--dry-run")
        out, _ = proc.communicate(timeout=60)
        assert proc.returncode == 0, out
        assert f"would open the URL with: {expected}\n" in out, out


@pytest.mark.parametrize(("uname", "opener"), [("Darwin", "open"), ("Linux", "xdg-open")])
def test_run_survives_a_failing_browser_opener(tmp_path, uname, opener):
    repo = make_ready_repo(tmp_path / "vibescan")
    py = repo / "backend" / ".venv" / "bin" / "python"
    (tmp_path / "health_server.py").write_text(HEALTH_SERVER, encoding="utf-8")
    py.write_text(
        "#!/bin/sh\n"
        'case "$*" in\n'
        f'  *uvicorn*) for last; do :; done; exec "{sys.executable}" -I '
        f'"{tmp_path / "health_server.py"}" "$last" ;;\n'
        f'  *) exec "{sys.executable}" "$@" ;;\n'
        "esac\n",
        encoding="utf-8",
    )
    bin_dir = make_stub_path(tmp_path, uname=uname, openers=("open", "xdg-open"))
    proc = run_with_path(repo / "run.sh", bin_dir)
    lines: list[str] = []
    try:
        assert proc.stdout is not None
        for line in proc.stdout:
            lines.append(line)
            if "press Ctrl-C to stop" in line:
                break
        # The stack is still up after the opener failed.
        assert proc.poll() is None, "".join(lines)
        out = "".join(lines)
        assert "VibeScan is running at http://127.0.0.1:" in out
        url = out.split("VibeScan is running at ")[1].split()[0]
        assert f"open {url} in your browser" in out
        assert (tmp_path / "opener.log").read_text().startswith(f"{opener} {url}")
        lock_text = (repo / "data" / "run.lock").read_text(encoding="utf-8")
        assert re.fullmatch(rf"pid={proc.pid} start=\d+ kind=run\n", lock_text), lock_text
        # a second run.sh sees the live lock written by the first
        second = run_with_path(repo / "run.sh", bin_dir, "--dry-run")
        second_out, _ = second.communicate(timeout=60)
        assert second.returncode == 3, second_out
        assert f"already running (pid {proc.pid})" in second_out
    finally:
        proc.terminate()
        rest, _ = proc.communicate(timeout=30)
    assert "stopped" in rest
    assert not (repo / "data" / "run.lock").exists()


# ---- Ollama models dir, model check, backend exit code ----------------------------------------

HEALTH_THEN_DIE = """\
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"{}")

    def log_message(self, *args):
        pass


server = HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler)
threading.Thread(target=server.serve_forever, daemon=True).start()
time.sleep(float(sys.argv[2]))
sys.exit(3)
"""


def write_venv_stub(repo: Path, tmp_path: Path, backend_script: Path, *backend_args: str) -> None:
    """venv python that runs `backend_script <port> <args>` for uvicorn and real python otherwise."""
    py = repo / "backend" / ".venv" / "bin" / "python"
    extra = " ".join(backend_args)
    py.write_text(
        "#!/bin/sh\n"
        'case "$*" in\n'
        f'  *uvicorn*) for last; do :; done; exec "{sys.executable}" -I '
        f'"{backend_script}" "$last" {extra} ;;\n'
        f'  *) exec "{sys.executable}" "$@" ;;\n'
        "esac\n",
        encoding="utf-8",
    )


def write_marker(repo: Path, **fields: object) -> None:
    marker = repo / ".setup-done"
    doc = json.loads(marker.read_text(encoding="utf-8"))
    doc.update(fields)
    marker.write_text(json.dumps(doc), encoding="utf-8")


def read_until(proc: subprocess.Popen[str], needle: str) -> str:
    lines: list[str] = []
    assert proc.stdout is not None
    for line in proc.stdout:
        lines.append(line)
        if needle in line:
            break
    return "".join(lines)


def stop(proc: subprocess.Popen[str]) -> str:
    proc.terminate()
    rest, _ = proc.communicate(timeout=30)
    return rest


def start_run(tmp_path: Path, repo: Path, *, extra_env: dict[str, str], ollama_stub: str | None):
    (tmp_path / "health_server.py").write_text(HEALTH_SERVER, encoding="utf-8")
    write_venv_stub(repo, tmp_path, tmp_path / "health_server.py")
    bin_dir = make_stub_path(tmp_path, uname="Linux", openers=())
    if ollama_stub is not None:
        stub = bin_dir / "ollama"
        stub.write_text(ollama_stub, encoding="utf-8")
        stub.chmod(0o755)
    return run_with_path(repo / "run.sh", bin_dir, "--no-browser", extra_env=extra_env)


def ollama_stub_recording_env(tmp_path: Path, port: int) -> str:
    """A fake `ollama serve` that records OLLAMA_MODELS, then answers /api/tags on <port>."""
    (tmp_path / "ollama_server.py").write_text(HEALTH_SERVER, encoding="utf-8")
    return (
        "#!/bin/sh\n"
        f'echo "OLLAMA_MODELS=${{OLLAMA_MODELS-unset}}" > "{tmp_path}/ollama.env"\n'
        f'exec "{sys.executable}" -I "{tmp_path}/ollama_server.py" {port}\n'
    )


@pytest.mark.parametrize(
    ("marker_fields", "expected"),
    [
        ({"ollama_models_in_data": True}, "OLLAMA_MODELS={data}/models"),
        ({"ollama_models_in_data": False}, "OLLAMA_MODELS=unset"),
        ({}, "OLLAMA_MODELS={data}/models"),
        # markers written before the flag existed stored an absolute path that may be gone by now
        ({"ollama_models_dir": "{tmp}/ghost/models"}, "OLLAMA_MODELS={data}/models"),
        ({"ollama_models_dir": None}, "OLLAMA_MODELS=unset"),
    ],
    ids=["in-data", "reused-ollama", "oldest-marker", "old-absolute-dir", "old-null-dir"],
)
def test_run_sets_ollama_models_only_when_it_starts_ollama(tmp_path, marker_fields, expected):
    repo = make_ready_repo(tmp_path / "vibescan")
    fields = {
        k: (v.format(tmp=tmp_path) if isinstance(v, str) else v) for k, v in marker_fields.items()
    }
    write_marker(repo, **fields)
    port = closed_port()
    proc = start_run(
        tmp_path,
        repo,
        extra_env={"VIBESCAN_OLLAMA_URL": f"http://127.0.0.1:{port}"},
        ollama_stub=ollama_stub_recording_env(tmp_path, port),
    )
    try:
        out = read_until(proc, "press Ctrl-C to stop")
        assert "Ollama started" in out, out
    finally:
        stop(proc)
    recorded = (tmp_path / "ollama.env").read_text(encoding="utf-8").strip()
    assert recorded == expected.format(tmp=tmp_path, data=repo / "data")
    assert not (tmp_path / "ghost").exists(), "a stale absolute path must not be recreated"


def test_run_resolves_the_models_dir_from_the_folder_it_runs_in(tmp_path):
    """Moving the folder after setup must not send OLLAMA_MODELS back to the old location."""
    first = make_ready_repo(tmp_path / "old-place")
    write_marker(first, ollama_models_in_data=True)
    moved = tmp_path / "new-place"
    shutil.move(str(first), str(moved))
    port = closed_port()
    proc = start_run(
        tmp_path,
        moved,
        extra_env={"VIBESCAN_OLLAMA_URL": f"http://127.0.0.1:{port}"},
        ollama_stub=ollama_stub_recording_env(tmp_path, port),
    )
    try:
        read_until(proc, "press Ctrl-C to stop")
    finally:
        stop(proc)
    recorded = (tmp_path / "ollama.env").read_text(encoding="utf-8").strip()
    assert recorded == f"OLLAMA_MODELS={moved / 'data' / 'models'}"
    assert not (tmp_path / "old-place").exists()


@pytest.mark.parametrize(
    ("flag", "mentions_models"), [(True, True), (False, False)], ids=["in-data", "reused"]
)
def test_run_step_3_text_only_mentions_ollama_models_when_it_would_set_it(
    tmp_path, flag, mentions_models
):
    repo = make_ready_repo(tmp_path / "vibescan")
    write_marker(repo, ollama_models_in_data=flag)
    (tmp_path / "health_server.py").write_text(HEALTH_SERVER, encoding="utf-8")
    write_venv_stub(repo, tmp_path, tmp_path / "health_server.py")
    proc = run_bash(repo / "run.sh", "--dry-run")
    assert proc.returncode == 0, proc.stderr
    step3 = next(line for line in step_lines(proc.stdout) if line.startswith("[dry-run] step 3"))
    if mentions_models:
        assert f"OLLAMA_MODELS={repo / 'data' / 'models'}" in step3, step3
    else:
        assert "OLLAMA_MODELS=" not in step3 and "OLLAMA_MODELS stays unset" in step3, step3


@pytest.mark.parametrize(
    "url",
    [
        "http://evil.example:11434",
        "http://127.0.0.1:80@evil.example",
        "http://127.0.0.1.evil.example:11434",
        "https://127.0.0.1:11434",
        "http://127.0.0.1:11434/api",
        "http://[::2]:11434",
        "http://0.0.0.0:11434",
    ],
)
def test_run_ignores_a_non_loopback_ollama_url(tmp_path, url):
    repo = make_ready_repo(tmp_path / "vibescan")
    env = {**os.environ, "VIBESCAN_OLLAMA_URL": url}
    env.pop("VIBESCAN_DATA_DIR", None)
    proc = subprocess.run(
        ["bash", str(repo / "run.sh"), "--dry-run"],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=str(repo),
        env=env,
    )
    assert proc.returncode == 0, proc.stderr
    assert "ignoring VIBESCAN_OLLAMA_URL" in proc.stderr
    assert "reuse http://127.0.0.1:11434 " in proc.stdout


@pytest.mark.parametrize(
    "url", ["http://127.0.0.1:1", "http://localhost:1/", "http://[::1]:1", "http://127.0.0.1"]
)
def test_run_accepts_a_loopback_ollama_url(tmp_path, url):
    repo = make_ready_repo(tmp_path / "vibescan")
    env = {**os.environ, "VIBESCAN_OLLAMA_URL": url}
    env.pop("VIBESCAN_DATA_DIR", None)
    proc = subprocess.run(
        ["bash", str(repo / "run.sh"), "--dry-run"],
        capture_output=True,
        text=True,
        timeout=120,
        cwd=str(repo),
        env=env,
    )
    assert proc.returncode == 0, proc.stderr
    assert "ignoring VIBESCAN_OLLAMA_URL" not in proc.stderr
    assert f"reuse {url.rstrip('/')} " in proc.stdout


def test_run_never_sets_ollama_models_for_a_reused_ollama(tmp_path):
    """A running Ollama is reused untouched; run.sh must not export OLLAMA_MODELS at all."""
    repo = make_ready_repo(tmp_path / "vibescan")
    text = (REPO_ROOT / "run.sh").read_text(encoding="utf-8")
    assert 'export OLLAMA_MODELS="$DATA_DIR/models"' not in text
    with FakeOllama(tags=[]) as fake:
        write_marker(repo, model=None)
        proc = start_run(
            tmp_path, repo, extra_env={"VIBESCAN_OLLAMA_URL": fake.url}, ollama_stub=None
        )
        try:
            out = read_until(proc, "press Ctrl-C to stop")
        finally:
            stop(proc)
    assert "reusing the running Ollama" in out
    assert "is not available" not in out


@pytest.mark.parametrize(("tags", "warns"), [([], True), (["qwen2.5-coder:1.5b"], False)])
def test_run_warns_when_the_marker_model_is_missing_from_the_running_ollama(tmp_path, tags, warns):
    repo = make_ready_repo(tmp_path / "vibescan")
    write_marker(repo, model="qwen2.5-coder:1.5b")
    with FakeOllama(tags=tags) as fake:
        proc = start_run(
            tmp_path, repo, extra_env={"VIBESCAN_OLLAMA_URL": fake.url}, ollama_stub=None
        )
        try:
            out = read_until(proc, "press Ctrl-C to stop")
        finally:
            stop(proc)
    message = "Model qwen2.5-coder:1.5b is not available in this Ollama - run ./setup.sh again"
    assert (message in out) is warns, out
    assert "VibeScan is running at" in out, "the stack keeps going without AI"


def test_run_exits_nonzero_when_the_backend_dies_after_startup(tmp_path):
    repo = make_ready_repo(tmp_path / "vibescan")
    (tmp_path / "health_then_die.py").write_text(HEALTH_THEN_DIE, encoding="utf-8")
    write_venv_stub(repo, tmp_path, tmp_path / "health_then_die.py", "3")
    bin_dir = make_stub_path(tmp_path, uname="Linux", openers=())
    proc = run_with_path(repo / "run.sh", bin_dir, "--no-browser")
    out, _ = proc.communicate(timeout=60)
    assert proc.returncode == 6, out
    assert "the backend stopped unexpectedly (exit code 3)" in out
    assert not (repo / "data" / "run.lock").exists()
