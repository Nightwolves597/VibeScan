"""Helpers for testing the stdlib-only scripts in <repo>/scripts."""

from __future__ import annotations

import importlib.util
import socket
import subprocess
import sys
import time
from collections.abc import Iterable
from pathlib import Path
from types import ModuleType

from tests.fakes.ollama import FakeOllamaServer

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


def run_script(
    name: str,
    *args: str,
    env: dict[str, str] | None = None,
    timeout: float = 120,
) -> subprocess.CompletedProcess[str]:
    """Run scripts/<name>.py in an isolated stdlib-only interpreter (``-I``)."""
    argv = [sys.executable, "-X", "utf8", "-I", str(SCRIPTS_DIR / f"{name}.py"), *args]
    return subprocess.run(
        argv,
        capture_output=True,
        text=True,
        timeout=timeout,
        env=env,
        cwd=str(REPO_ROOT),
    )


class FakeOllama:
    """Thin wrapper over ``tests.fakes.ollama.FakeOllamaServer`` for the stdlib-script tests.

    Non-streaming chat (``chat_response``), tags as bare names, requests recorded as
    ``(method, path, json_body)`` in ``.requests``.
    """

    def __init__(
        self,
        *,
        pull_lines: list[dict | bytes] | None = None,
        pull_stall_s: float = 0.0,
        chat_response: dict | None = None,
        chat_status: int = 200,
        tags: Iterable[str] = (),
        version: str = "0.40.5",
    ) -> None:
        self._server = FakeOllamaServer(
            version=version,
            tags=[{"name": t, "model": t} for t in tags],
            pull_lines=pull_lines,
            pull_stall_s=pull_stall_s,
            chat_response=chat_response or {},
            chat_status=chat_status,
        )

    @property
    def url(self) -> str:
        return self._server.url

    @property
    def requests(self) -> list[tuple[str, str, dict | None]]:
        return [(s.method, s.path, s.body) for s in list(self._server.seen)]

    def __enter__(self) -> FakeOllama:
        self._server.start()
        return self

    def __exit__(self, *exc: object) -> bool:
        self._server.stop()
        return False


# ---- run.lock helpers --------------------------------------------------------------------------


def start_epoch(pid: int) -> int:
    """Unix seconds a live process started, the way the launch scripts measure it."""
    if sys.platform == "win32":
        import psutil

        return int(psutil.Process(pid).create_time())
    # POSIX: now - elapsed time from `ps -o etime=` ([[dd-]hh:]mm:ss), same as run.sh / setup.sh.
    etime = subprocess.run(
        ["ps", "-o", "etime=", "-p", str(pid)], capture_output=True, text=True, check=True
    ).stdout.strip()
    days = 0
    if "-" in etime:
        day_text, etime = etime.split("-", 1)
        days = int(day_text)
    fields = [int(part) for part in etime.split(":")]
    while len(fields) < 3:
        fields.insert(0, 0)
    hours, minutes, seconds = fields
    return int(time.time()) - (((days * 24 + hours) * 60 + minutes) * 60 + seconds)


def lock_line(pid: int, *, kind: str = "run", start: int | None = None) -> str:
    """Contents of a run.lock owned by `pid` (start defaults to its real start time)."""
    return f"pid={pid} start={start_epoch(pid) if start is None else start} kind={kind}\n"


def wait_for_file(path: Path, seconds: float = 60.0) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if path.exists() and path.stat().st_size > 0:
            return
        time.sleep(0.2)
    raise AssertionError(f"{path} did not appear within {seconds} s")


def start_shell_holder(lock: Path, *, kind: str = "run") -> subprocess.Popen[str]:
    """A live PowerShell that wrote its own run.lock with the shared library's writer, then sleeps."""
    lib = REPO_ROOT / "scripts" / "windows" / "vibescan-common.ps1"
    script = f'. "{lib}"; Write-OwnLock -LockFile "{lock}" -Kind {kind}; Start-Sleep -Seconds 120'
    holder = subprocess.Popen(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", script],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        wait_for_file(lock)
    except AssertionError:
        holder.kill()
        raise
    return holder


def stop_holder(holder: subprocess.Popen) -> None:
    holder.kill()
    holder.wait()


def start_bash_holder(cwd: Path | None = None) -> subprocess.Popen[str]:
    """A live bash (not exec-optimised away) standing in for a running run.sh / setup.sh."""
    return subprocess.Popen(["bash", "-c", "sleep 60; true"], cwd=cwd)
