import subprocess
import sys
from pathlib import Path

import psutil
import pytest

from app.jobs import procs, winjob

BACKEND = Path(__file__).resolve().parents[2]
windows = pytest.mark.skipif(sys.platform != "win32", reason="Job Objects are Windows-only")
SLEEPER = "import time; time.sleep(60)"
# waits for a line on stdin, so the test can assign it to the job before the grandchild exists
PARENT = (
    "import subprocess, sys, time; sys.stdin.readline(); "
    f"c = subprocess.Popen([sys.executable, '-c', {SLEEPER!r}]); print(c.pid, flush=True); "
    "time.sleep(60)"
)
HELPER = (
    "import subprocess, sys, time; sys.path.insert(0, sys.argv[1]); from app.jobs import winjob; "
    f"j = winjob.create_job(); c = subprocess.Popen([sys.executable, '-c', {SLEEPER!r}]); "
    "winjob.assign(j, c.pid); print(c.pid, flush=True); time.sleep(60)"
)


def test_constants():
    assert (
        winjob.JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        winjob.JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION,
        winjob.JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
        winjob.PROCESS_SET_QUOTA,
        winjob.PROCESS_TERMINATE,
    ) == (0x2000, 0x400, 9, 0x0100, 0x0001)


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX behaviour")
def test_job_functions_are_inert_off_windows():
    assert winjob.create_job() is None
    assert winjob.assign(1, 1) is False
    winjob.terminate(1)
    winjob.close(1)


def test_kill_tree_terminates_the_job_first(tmp_path, monkeypatch):
    calls: list[int] = []
    monkeypatch.setattr(winjob, "terminate", calls.append)
    proc = subprocess.Popen(
        [sys.executable, "-I", "-c", SLEEPER],
        cwd=tmp_path,
        start_new_session=sys.platform != "win32",
    )
    procs.kill_tree(proc, job=7)
    proc.wait(timeout=15)
    assert calls == [7]


@windows
def test_closing_the_job_handle_kills_child_and_grandchild():
    job = winjob.create_job()
    assert job is not None
    p = subprocess.Popen(
        [sys.executable, "-I", "-c", PARENT],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )
    try:
        assert winjob.assign(job, p.pid)
        p.stdin.write("\n")
        p.stdin.flush()
        tree = [psutil.Process(p.pid), psutil.Process(int(p.stdout.readline()))]
        winjob.close(job)
        assert not psutil.wait_procs(tree, timeout=5)[1]
    finally:
        p.kill()


@windows
def test_a_hard_killed_owner_takes_its_job_children_down():
    helper = subprocess.Popen(
        [sys.executable, "-c", HELPER, str(BACKEND)], stdout=subprocess.PIPE, text=True
    )
    child = psutil.Process(int(helper.stdout.readline()))
    helper.kill()  # TerminateProcess: like taskkill /F on the backend, no cleanup runs
    assert not psutil.wait_procs([child], timeout=5)[1]


@windows
def test_run_hardened_still_kills_the_tree_when_create_job_fails(tmp_path, monkeypatch):
    monkeypatch.setattr(winjob, "create_job", lambda: None)
    code = (
        "import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', "
        f"{SLEEPER!r}]); time.sleep(60)"
    )
    result = procs.run_hardened(
        [sys.executable, "-I", "-c", code],
        cwd=tmp_path,
        timeout_s=2,
        env=procs.scanner_env(tmp_path),
        memory_cap_bytes=2 * 1024**3,
    )
    assert result.timed_out
    leftovers = [
        c for c in psutil.Process().children(recursive=True) if SLEEPER in " ".join(c.cmdline())
    ]
    assert not psutil.wait_procs(leftovers, timeout=5)[1]
