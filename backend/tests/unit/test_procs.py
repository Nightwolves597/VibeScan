import os
import subprocess
import sys
import threading
import time
import uuid
from contextlib import suppress
from pathlib import Path

import psutil
import pytest

from app.jobs.cancel import CancelToken
from app.jobs.procs import (
    PROXY_ENV_KEYS,
    ProcResult,
    _drain,
    _Sink,
    default_memory_cap,
    kill_tree,
    run_hardened,
    scanner_env,
    tree_rss,
    venv_python,
)

MIB = 1024 * 1024


def _run(
    code: str, *, scratch: Path, timeout_s: int = 30, cap: int = 2 * 1024**3, **kw
) -> ProcResult:
    return run_hardened(
        [venv_python(), "-I", "-c", code],
        cwd=scratch,
        timeout_s=timeout_s,
        env=scanner_env(scratch),
        memory_cap_bytes=cap,
        **kw,
    )


def _marked(code: str) -> tuple[str, str]:
    mark = f"vs-{uuid.uuid4()}"
    return f"import time; MARK='{mark}'; {code}", mark


def _snapshot(mark: str) -> list[psutil.Process]:
    found: list[psutil.Process] = []
    for child in psutil.Process().children(recursive=True):
        with suppress(psutil.Error):
            if any(mark in part for part in child.cmdline()):
                found.append(child)
    return found


def _wait_dead(procs: list[psutil.Process], within: float = 15.0) -> bool:
    _gone, alive = psutil.wait_procs(procs, timeout=within)
    return not alive


@pytest.fixture
def scratch(tmp_path: Path) -> Path:
    d = tmp_path / "scratch"
    d.mkdir()
    return d


def test_venv_python_is_current_interpreter():
    assert venv_python() == sys.executable


def test_default_memory_cap_is_min_of_2gib_and_quarter_ram():
    cap = default_memory_cap()
    assert cap == min(2 * 1024**3, psutil.virtual_memory().total // 4)
    assert cap > 64 * MIB


def test_scanner_env_is_scrubbed_and_offline(scratch, monkeypatch):
    monkeypatch.setenv("HTTP_PROXY", "http://proxy:3128")
    monkeypatch.setenv("https_proxy", "http://proxy:3128")
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_x")
    monkeypatch.setenv("GIT_DIR", "/x")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "y")
    monkeypatch.setenv("SSH_AUTH_SOCK", "/tmp/s")
    env = scanner_env(scratch)
    upper = {k.upper() for k in env}
    assert not any(k.endswith("_PROXY") or k.endswith("_TOKEN") for k in upper)
    assert not any(k.startswith(("GIT_", "AWS_", "SSH_")) for k in upper)
    assert env["SEMGREP_SEND_METRICS"] == "off"
    assert env["SEMGREP_ENABLE_VERSION_CHECK"] == "0"
    assert env["PYTHONDONTWRITEBYTECODE"] == "1"
    assert env["PYTHONSAFEPATH"] == "1"
    assert env["PYTHONIOENCODING"] == "utf-8"
    assert env["LANG"] == "C.UTF-8"
    assert env["HOME"] == env["TEMP"] == env["TMP"] == env["TMPDIR"] == str(scratch)
    assert env["PATH"].split(os.pathsep)[0] == str(Path(sys.executable).parent)


@pytest.mark.skipif(sys.platform != "win32", reason="Windows-only env keys")
def test_scanner_env_windows_keys(scratch):
    env = scanner_env(scratch)
    for key in (
        "USERPROFILE",
        "HOMEDRIVE",
        "HOMEPATH",
        "SYSTEMROOT",
        "SYSTEMDRIVE",
        "APPDATA",
        "LOCALAPPDATA",
    ):
        assert key in env, key
    assert env["USERPROFILE"] == str(scratch)
    assert env["HOMEDRIVE"] == scratch.drive
    assert env["HOMEDRIVE"] + env["HOMEPATH"] == str(scratch)


def test_child_runs_in_cwd_with_given_env_and_captures_output(scratch):
    code = (
        "import os, sys; print(os.getcwd()); print(os.environ.get('HOME')); "
        "sys.stderr.write('err\\n')"
    )
    res = _run(code, scratch=scratch)
    assert res.returncode == 0
    assert not (res.timed_out or res.killed_for_memory or res.cancelled)
    lines = res.stdout.decode().splitlines()
    assert Path(lines[0]).resolve() == scratch.resolve()
    assert lines[1] == str(scratch)
    assert res.stderr.strip() == b"err"
    assert 0 < res.duration_s < 30


def test_child_environment_is_exactly_the_given_dict(scratch, monkeypatch):
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_leak")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy:3128")
    monkeypatch.setenv("VIBESCAN_CANARY", "leak")
    code = (
        "import os; print(sorted(k for k in os.environ if k.startswith(('GITHUB', 'HTTPS', "
        "'VIBESCAN'))));print(os.environ.get('GIVEN'))"
    )
    env = scanner_env(scratch)
    env["GIVEN"] = "yes"
    res = run_hardened(
        [venv_python(), "-I", "-c", code],
        cwd=scratch,
        timeout_s=30,
        env=env,
        memory_cap_bytes=2 * 1024**3,
    )
    assert res.returncode == 0
    assert res.stdout.decode().splitlines() == ["[]", "yes"]


def test_large_output_does_not_deadlock(scratch):
    res = _run("import sys; sys.stdout.write('x' * (3 * 1024 * 1024))", scratch=scratch)
    assert res.returncode == 0
    assert len(res.stdout) == 3 * 1024 * 1024


def test_large_stderr_and_stdout_together_do_not_deadlock(scratch):
    code = (
        "import sys\n"
        "for _ in range(48):\n"
        "    sys.stdout.write('o' * 65536); sys.stderr.write('e' * 65536)\n"
    )
    res = _run(code, scratch=scratch)
    assert res.returncode == 0
    assert len(res.stdout) == len(res.stderr) == 48 * 65536


def test_timeout_kills_child_and_grandchild(scratch):
    code, mark = _marked(
        "import subprocess, sys; "
        "p = subprocess.Popen([sys.executable, '-I', '-c', f'import time; time.sleep(60) # {MARK}']); "
        "print(p.pid, flush=True); time.sleep(60)"
    )
    seen: dict[int, psutil.Process] = {}

    def watch(_elapsed: float) -> None:
        seen.update({p.pid: p for p in _snapshot(mark)})

    started = time.monotonic()
    res = _run(code, scratch=scratch, timeout_s=5, on_tick=watch)
    assert res.timed_out is True
    assert time.monotonic() - started < 15
    grandchild = int(res.stdout.decode().split()[0])
    assert grandchild in seen, "the grandchild should have been running while the watchdog polled"
    assert _wait_dead(list(seen.values())), f"grandchild {grandchild} survived the tree kill"
    assert psutil.Process(os.getpid()).is_running()  # the parent is never killed


def test_memory_cap_kills_allocating_child(scratch):
    # bytearray(n) is calloc-backed and untouched; writing every 4 KiB page makes RSS really grow.
    code = (
        "import time\n"
        "b = bytearray(600 * 1024 * 1024)\n"
        "for i in range(0, len(b), 4096):\n"
        "    b[i] = 1\n"
        "time.sleep(30)\n"
    )
    started = time.monotonic()
    res = _run(code, scratch=scratch, timeout_s=60, cap=200 * MIB, poll_s=0.1)
    assert res.killed_for_memory is True
    assert res.timed_out is False
    assert res.cancelled is False
    assert res.duration_s < 30
    assert time.monotonic() - started < 15


def test_memory_cap_counts_the_tree_sum(scratch):
    alloc = (
        "b = bytearray(300 * 1024 * 1024)\n"
        "for i in range(0, len(b), 4096):\n"
        "    b[i] = 1\n"
        "import time; time.sleep(30)\n"
    )
    code = (
        "import subprocess, sys\n"
        f"alloc = {alloc!r}\n"
        "subprocess.Popen([sys.executable, '-I', '-c', alloc])\n"
        "exec(alloc)\n"
    )
    started = time.monotonic()
    res = _run(
        code,
        scratch=scratch,
        timeout_s=60,
        cap=400 * MIB,
        tree_memory_cap_bytes=500 * MIB,
        poll_s=0.1,
    )
    assert res.killed_for_memory is True
    assert res.timed_out is False
    assert time.monotonic() - started < 15


def test_run_hardened_cancel_token(scratch):
    token = CancelToken()
    threading.Timer(0.5, token.set).start()
    started = time.monotonic()
    res = _run("import time; time.sleep(30)", scratch=scratch, timeout_s=60, cancel=token)
    assert res.cancelled is True
    assert res.timed_out is False
    assert time.monotonic() - started < 15  # spawns an interpreter: slow CI runners need slack


def test_cancel_already_set_returns_immediately(scratch):
    token = CancelToken()
    token.set()
    started = time.monotonic()
    res = _run("import time; time.sleep(30)", scratch=scratch, timeout_s=60, cancel=token)
    assert res.cancelled is True
    assert res.returncode is None
    assert time.monotonic() - started < 2


def test_kill_tree_on_finished_process_is_safe(scratch):
    proc = subprocess.Popen([sys.executable, "-I", "-c", "pass"], cwd=scratch)
    proc.wait()
    kill_tree(proc)  # must not raise


def test_tree_rss_for_dead_pid_is_zero():
    proc = subprocess.Popen([sys.executable, "-I", "-c", "pass"])
    proc.wait()
    assert tree_rss(proc.pid) == (0, 0)


def test_tree_rss_for_live_process_is_positive():
    largest, total = tree_rss(os.getpid())
    assert 0 < largest <= total


def test_nonexistent_executable_returns_failed_result(scratch):
    res = run_hardened(
        [str(scratch / "no-such-binary"), "--x"],
        cwd=scratch,
        timeout_s=5,
        env=scanner_env(scratch),
        memory_cap_bytes=256 * MIB,
    )
    assert res.returncode not in (0, None)
    assert b"no-such-binary" in res.stderr


def test_output_is_capped_and_child_still_exits_normally(scratch):
    cap = 16 * MIB
    res = _run(
        "import sys; sys.stdout.write('x' * (40 * 1024 * 1024))",
        scratch=scratch,
        max_output_bytes=cap,
    )
    assert res.returncode == 0
    assert len(res.stdout) <= cap
    assert res.output_truncated is True
    assert not (res.timed_out or res.killed_for_memory or res.cancelled)


def test_output_under_cap_is_not_truncated(scratch):
    res = _run("print('hi')", scratch=scratch)
    assert res.stdout.strip() == b"hi"
    assert res.output_truncated is False


def test_orphan_holding_the_pipes_is_swept_after_leader_exits(scratch):
    code = (
        "import subprocess, sys\n"
        "p = subprocess.Popen([sys.executable, '-I', '-c', 'import time; time.sleep(60)'])\n"
        "print(p.pid, flush=True)\n"
    )
    started = time.monotonic()
    res = _run(code, scratch=scratch, timeout_s=30)
    elapsed = time.monotonic() - started
    assert res.returncode == 0
    assert not (res.timed_out or res.killed_for_memory or res.cancelled)
    orphan_pid = int(res.stdout.decode().split()[0])
    orphans: list[psutil.Process] = []
    with suppress(psutil.Error):  # already gone is the expected outcome on POSIX
        orphans.append(psutil.Process(orphan_pid))
    if sys.platform == "win32":
        # Windows has no process group to sweep: only descendants the monitor loop snapshotted
        # while the leader was alive are killed, and this leader exits before its first poll. The
        # orphan then keeps the pipes open until the 30 s reader-join deadline. Known limitation;
        # the contract is a bounded return, so clean the orphan up here and assert only that.
        try:
            assert elapsed < 45
        finally:
            for left in orphans:
                with suppress(psutil.Error):
                    left.kill()
        return
    assert elapsed < 15  # spawns two interpreters: slow CI runners need slack
    assert _wait_dead(orphans), f"orphan {orphan_pid} survived the post-exit sweep"


def test_drain_delivers_data_while_the_writer_still_holds_the_pipe_open():
    # An orphan that keeps the pipe open must not strand what the leader already wrote: a blocking
    # read(n) waits for n bytes or EOF, so the output was lost when the reader-join deadline hit.
    read_fd, write_fd = os.pipe()
    sink = _Sink(1024)
    reader = threading.Thread(target=_drain, args=(os.fdopen(read_fd, "rb"), sink), daemon=True)
    reader.start()
    try:
        os.write(write_fd, b"1234\n")
        deadline = time.monotonic() + 5
        while sink.size == 0 and time.monotonic() < deadline:
            time.sleep(0.05)
        assert sink.value() == b"1234\n"
    finally:
        os.close(write_fd)
        reader.join(timeout=5)
    assert not reader.is_alive()


def test_scanner_env_windows_path_never_contains_dot(scratch, monkeypatch):
    monkeypatch.setenv("SYSTEMROOT", r"C:\Windows")
    monkeypatch.setattr(sys, "platform", "win32")
    env = scanner_env(scratch)
    monkeypatch.undo()
    exe_dir = str(Path(sys.executable).parent)
    system32 = os.path.join(r"C:\Windows", "System32")
    assert env["PATH"] == os.pathsep.join(
        [exe_dir, system32, r"C:\Windows", os.path.join(system32, "Wbem")]
    )
    assert os.defpath not in env["PATH"]


def test_posix_path_has_no_dot_or_empty_component(scratch):
    parts = scanner_env(scratch)["PATH"].split(os.pathsep)
    assert parts[0] == str(Path(sys.executable).parent)
    assert all(part not in ("", ".") for part in parts)


def test_scanner_env_rejects_unsafe_path_component(scratch, monkeypatch):
    monkeypatch.setenv("SYSTEMROOT", ".")
    monkeypatch.setattr(sys, "platform", "win32")
    with pytest.raises(ValueError, match="unsafe PATH component"):
        scanner_env(scratch)


def test_unexpected_exception_kills_the_child_and_propagates(scratch):
    code, mark = _marked("time.sleep(30)")
    token, seen, calls = CancelToken(), [], 0

    def exploding_is_set() -> bool:
        nonlocal calls
        calls += 1
        if calls == 1:  # the pre-start check
            return False
        seen.extend(_snapshot(mark))
        raise RuntimeError("boom")

    token.is_set = exploding_is_set  # type: ignore[method-assign]
    with pytest.raises(RuntimeError, match="boom"):
        _run(code, scratch=scratch, timeout_s=60, cancel=token)
    assert seen, "the child should have been running when the exception hit"
    assert _wait_dead(seen), [p.pid for p in seen]


@pytest.mark.skipif(sys.platform != "win32", reason="the race was Windows-only")
def test_the_exception_kill_path_holds_50_times_in_a_row(scratch):
    for _ in range(50):
        test_unexpected_exception_kills_the_child_and_propagates(scratch)


def test_on_tick_reports_growing_elapsed_seconds(scratch):
    ticks: list[float] = []
    result = _run("import time; time.sleep(1.2)", scratch=scratch, on_tick=ticks.append)
    assert result.returncode == 0
    assert len(ticks) >= 3 and ticks == sorted(ticks) and ticks[0] >= 0.0


def test_a_raising_on_tick_is_logged_once_and_never_breaks_the_watchdog(scratch, caplog):
    def bad(_elapsed: float) -> None:
        raise ValueError("tick")

    result = _run("import time; time.sleep(0.8)", scratch=scratch, on_tick=bad)
    assert result.returncode == 0 and not result.timed_out
    assert sum("on_tick" in r.getMessage() for r in caplog.records) == 1


def test_scanner_env_adds_the_test_proxy_after_the_scrub(scratch):
    env = scanner_env(scratch, proxy="http://127.0.0.1:9")
    assert {k: env[k] for k in PROXY_ENV_KEYS} == dict.fromkeys(
        PROXY_ENV_KEYS, "http://127.0.0.1:9"
    )
    assert not [k for k in scanner_env(scratch) if k.upper().endswith("_PROXY")]


def test_kill_tree_on_reaped_popen_never_signals_the_process_group(scratch, monkeypatch):
    proc = subprocess.Popen([sys.executable, "-I", "-c", "pass"], cwd=scratch)
    proc.wait()
    calls: list[tuple] = []
    monkeypatch.setattr(os, "killpg", lambda *a: calls.append(a), raising=False)
    kill_tree(proc)
    assert calls == []
