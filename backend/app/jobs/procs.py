"""Hardened child processes: scrubbed env, timeout, memory watchdog, cancel, tree kill."""

import logging
import os
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from pathlib import Path

import psutil

from app.jobs import winjob
from app.jobs.cancel import CancelToken

log = logging.getLogger(__name__)

FORBIDDEN_ENV_PREFIXES = ("GIT_", "AWS_", "SSH_")
FORBIDDEN_ENV_SUFFIXES = ("_PROXY", "_TOKEN")
PROXY_ENV_KEYS = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
)
_CHUNK = 64 * 1024


@dataclass
class ProcResult:
    returncode: int | None
    stdout: bytes
    stderr: bytes
    duration_s: float
    timed_out: bool = False
    killed_for_memory: bool = False
    cancelled: bool = False
    output_truncated: bool = False


def venv_python() -> str:
    """The backend always runs from its venv, so its interpreter is the scanner interpreter."""
    return sys.executable


def default_memory_cap() -> int:
    return min(2 * 1024**3, psutil.virtual_memory().total // 4)


def _scanner_path() -> str:
    """PATH for scanners: interpreter dir plus system dirs. Never '.' or an empty component."""
    exe_dir = str(Path(sys.executable).parent)
    if sys.platform == "win32":
        root = os.environ.get("SYSTEMROOT") or r"C:\Windows"
        system32 = os.path.join(root, "System32")
        parts = [exe_dir, system32, root, os.path.join(system32, "Wbem")]
    else:
        parts = [exe_dir, *os.defpath.split(os.pathsep)]
    for part in parts:
        if part in ("", "."):
            raise ValueError(f"unsafe PATH component {part!r} for scanner environment")
    return os.pathsep.join(parts)


def scanner_env(scratch: Path, proxy: str | None = None) -> dict[str, str]:
    """Explicit allow-list env. Nothing from os.environ except the Windows system roots.

    `proxy` is the test-only egress proxy: added after the scrub, never from the environment."""
    scratch_s = str(scratch)
    env: dict[str, str] = {
        "PATH": _scanner_path(),
        "LANG": "C.UTF-8",
        "PYTHONDONTWRITEBYTECODE": "1",
        "PYTHONSAFEPATH": "1",
        "PYTHONIOENCODING": "utf-8",
        "SEMGREP_SEND_METRICS": "off",
        "SEMGREP_ENABLE_VERSION_CHECK": "0",
        "TEMP": scratch_s,
        "TMP": scratch_s,
        "TMPDIR": scratch_s,
        "HOME": scratch_s,
    }
    if sys.platform == "win32":
        for key in ("SYSTEMROOT", "SYSTEMDRIVE"):
            value = os.environ.get(key)
            if value:
                env[key] = value
        drive = scratch.drive
        env["USERPROFILE"] = scratch_s
        env["HOMEDRIVE"] = drive
        env["HOMEPATH"] = scratch_s[len(drive) :]
        env["APPDATA"] = scratch_s
        env["LOCALAPPDATA"] = scratch_s
    for key in list(env):
        upper = key.upper()
        if upper.startswith(FORBIDDEN_ENV_PREFIXES) or upper.endswith(FORBIDDEN_ENV_SUFFIXES):
            del env[key]  # defensive: the allow-list above never contains these
    if proxy:
        env.update(dict.fromkeys(PROXY_ENV_KEYS, proxy))
    return env


def _tree_procs(pid: int) -> list[psutil.Process]:
    try:
        root = psutil.Process(pid)
        return [root, *root.children(recursive=True)]
    except psutil.Error:
        return []


def _rss(procs: list[psutil.Process]) -> tuple[int, int]:
    largest = total = 0
    for p in procs:
        try:
            rss = p.memory_info().rss
        except psutil.Error:
            continue
        largest = max(largest, rss)
        total += rss
    return (largest, total)


def tree_rss(pid: int) -> tuple[int, int]:
    """(largest RSS, summed RSS) over pid and all descendants; (0, 0) when the tree is gone."""
    return _rss(_tree_procs(pid))


def kill_tree(
    proc: subprocess.Popen, known: Iterable[psutil.Process] = (), job: int | None = None
) -> None:
    """Kill the whole tree: session/process-group first, then any survivor psutil can see.

    `known` is an earlier psutil snapshot of descendants, swept too (orphans of an exited leader
    are no longer reachable from it). The group/tree kill by pid is only done while the leader is
    unreaped (proc.returncode is None): a reaped pid may have been recycled. Never kills this
    process. On Windows a Job Object handle, when given, is terminated first.
    """
    if job is not None:
        winjob.terminate(job)
    live = proc.returncode is None
    victims = {p.pid: p for p in known}
    if live:
        try:
            for child in psutil.Process(proc.pid).children(recursive=True):
                victims[child.pid] = child
        except psutil.Error:
            pass
    if live and sys.platform == "win32":
        taskkill = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32" / "taskkill.exe"
        try:
            subprocess.run(
                [str(taskkill), "/PID", str(proc.pid), "/T", "/F"],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=15,
                check=False,
                creationflags=subprocess.CREATE_NO_WINDOW,
            )
        except (OSError, subprocess.TimeoutExpired):
            pass
    elif live:
        try:
            # run_hardened uses start_new_session, so the child leads its own group (pgid == pid).
            # While the leader is unreaped its pid cannot be recycled, and a group with that id
            # can only be the child's own; for a Popen without a new session this is ESRCH.
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    for victim in victims.values():
        if victim.pid == os.getpid():
            continue
        try:
            victim.kill()
        except psutil.Error:
            pass
    if live:
        try:
            proc.kill()
        except OSError:
            pass


class _Sink:
    """Captured stream, bounded: keeps the first `cap` bytes, counts the rest as truncated."""

    def __init__(self, cap: int) -> None:
        self.cap = cap
        self.chunks: list[bytes] = []
        self.size = 0
        self.truncated = False

    def add(self, chunk: bytes) -> None:
        room = self.cap - self.size
        if room > 0:
            part = chunk[:room]
            self.chunks.append(part)
            self.size += len(part)
            if len(chunk) > room:
                self.truncated = True
        else:
            self.truncated = True

    def value(self) -> bytes:
        return b"".join(self.chunks)


def _drain(stream, sink: _Sink) -> None:
    """Always read to EOF (so the child never blocks on a full pipe), keeping at most the cap.

    Uses read1: BufferedReader.read(n) blocks until n bytes or EOF, so output already written by
    an exited leader stayed stranded while an orphan still held the pipe open (Windows)."""
    try:
        for chunk in iter(lambda: stream.read1(_CHUNK), b""):
            sink.add(chunk)
    except (OSError, ValueError):
        pass
    finally:
        try:
            stream.close()
        except OSError:
            pass


def _leader_exited(proc: subprocess.Popen) -> bool:
    """True once the leader has exited. On POSIX it is detected WITHOUT reaping, so the group
    sweep that follows can still use the leader's pid safely (a zombie's pid is not recyclable)."""
    if proc.returncode is not None:
        return True
    if sys.platform != "win32":
        try:
            return psutil.Process(proc.pid).status() == psutil.STATUS_ZOMBIE
        except psutil.Error:
            pass
    return proc.poll() is not None


def run_hardened(
    argv: list[str],
    *,
    cwd: Path,
    timeout_s: int,
    env: dict[str, str],
    memory_cap_bytes: int,
    cancel: CancelToken | None = None,
    poll_s: float = 0.25,
    max_output_bytes: int = 16 * 1024 * 1024,
    tree_memory_cap_bytes: int | None = None,
    on_tick: Callable[[float], None] | None = None,
) -> ProcResult:
    started = time.monotonic()
    if cancel is not None and cancel.is_set():
        return ProcResult(returncode=None, stdout=b"", stderr=b"", duration_s=0.0, cancelled=True)
    if tree_memory_cap_bytes is None:
        tree_memory_cap_bytes = psutil.virtual_memory().total // 2
    popen_kwargs: dict = {
        "cwd": str(cwd),
        "env": env,
        "stdin": subprocess.DEVNULL,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "shell": False,
        "close_fds": True,
    }
    if sys.platform == "win32":
        popen_kwargs["creationflags"] = (
            subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP
        )
    else:
        popen_kwargs["start_new_session"] = True
    job = winjob.create_job() if sys.platform == "win32" else None
    try:
        proc = subprocess.Popen(argv, **popen_kwargs)
    except OSError as exc:
        if job is not None:
            winjob.close(job)
        return ProcResult(
            returncode=127,
            stdout=b"",
            stderr=f"could not start {argv[0]}: {exc}".encode(),
            duration_s=time.monotonic() - started,
        )

    if job is not None:
        winjob.assign(job, proc.pid)
    known: dict[int, psutil.Process] = {}
    tick_failed = False
    try:
        out = _Sink(max_output_bytes)
        err = _Sink(max_output_bytes)
        readers = [
            threading.Thread(target=_drain, args=(proc.stdout, out), daemon=True),
            threading.Thread(target=_drain, args=(proc.stderr, err), daemon=True),
        ]
        for t in readers:
            t.start()

        timed_out = killed_for_memory = cancelled = False
        while not _leader_exited(proc):
            elapsed = time.monotonic() - started
            procs = _tree_procs(proc.pid)
            known.update({p.pid: p for p in procs})
            if cancel is not None and cancel.is_set():
                cancelled = True
            elif elapsed > timeout_s:
                timed_out = True
            else:
                largest, total = _rss(procs)
                if largest > memory_cap_bytes or total > tree_memory_cap_bytes:
                    killed_for_memory = True
            if cancelled or timed_out or killed_for_memory:
                break
            if on_tick is not None and not tick_failed:
                try:
                    on_tick(elapsed)
                except Exception:
                    tick_failed = True
                    log.exception("run_hardened: on_tick failed")
            time.sleep(poll_s)
        # Always sweep: after a breach it ends the tree; after a normal exit it kills orphans
        # that still hold the pipes, so the readers below reach EOF. Windows limitation: there is
        # no process group to sweep, so only descendants snapshotted while the leader was alive
        # are killed; an orphan of a leader that exits before its first poll holds the pipes until
        # the reader-join deadline below (the call still returns, bounded).
        kill_tree(proc, known.values(), job=job)
        try:
            proc.wait(timeout=30)
        except subprocess.TimeoutExpired:
            kill_tree(proc, known.values(), job=job)
            proc.wait(timeout=30)
        deadline = time.monotonic() + 30
        for t in readers:
            t.join(timeout=max(0.0, deadline - time.monotonic()))
        return ProcResult(
            returncode=proc.returncode,
            stdout=out.value(),
            stderr=err.value(),
            duration_s=time.monotonic() - started,
            timed_out=timed_out,
            killed_for_memory=killed_for_memory,
            cancelled=cancelled,
            output_truncated=out.truncated or err.truncated,
        )
    except BaseException:
        # Never leave a live scanner tree behind, whatever went wrong (incl. KeyboardInterrupt).
        kill_tree(proc, known.values(), job=job)
        try:
            proc.wait(timeout=5)
        except Exception:
            pass
        raise
    finally:
        if job is not None:
            winjob.close(job)
