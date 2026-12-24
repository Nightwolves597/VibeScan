import json
import sys
from pathlib import Path

import pytest

from app.intake.workspace import create_workspace
from app.jobs.cancel import CancelToken
from app.jobs.procs import ProcResult
from app.scanners import bandit_runner
from app.scanners import semgrep_runner as sr
from app.scanners.semgrep_rules import RuleSet

TESTS = Path(__file__).resolve().parents[1]
FAKE = TESTS / "fakes" / "fake_semgrep.py"
SCEN = TESTS / "fixtures" / "semgrep" / "scenarios"
GIB = 1024**3


@pytest.fixture
def ws(tmp_path):
    w = create_workspace(tmp_path / "ws")
    (w.src / "app.py").write_text("eval(x)\n", encoding="utf-8")
    return w


@pytest.fixture
def rules(tmp_path):
    v = tmp_path / "rules" / "vendor"
    v.mkdir(parents=True)
    for name in ("default", "nodejsscan"):
        (v / f"{name}.yaml").write_text("rules: []\n", encoding="utf-8")
    return RuleSet(
        (v / "default.yaml", v / "nodejsscan.yaml"),
        frozenset(),
        {},
        {"default": 1, "nodejsscan": 1, "custom": 0},
        True,
    )


def fake(monkeypatch, scenario: str) -> None:
    monkeypatch.setattr(
        sr,
        "SEMGREP_ENTRY",
        ["-I", str(FAKE), "--fake-scenario", str(SCEN / f"{scenario}.json")],
    )


def seen(ws) -> dict:
    return json.loads((ws.scratch / "fake_semgrep_argv.json").read_text(encoding="utf-8"))


def test_argv_is_exact(ws, rules):
    argv = sr.semgrep_argv(rules, ws, 3, 1536)
    assert argv == [
        sys.executable,
        "-I",
        "-c",
        "from semgrep.console_scripts.entrypoint import main; main()",
        "scan",
        "--config",
        str(rules.configs[0]),
        "--config",
        str(rules.configs[1]),
        "--metrics=off",
        "--disable-version-check",
        "--oss-only",
        "--no-secrets-validation",
        "--no-git-ignore",
        "--disable-nosem",
        "--project-root",
        str(ws.root),
        "--json",
        "--output",
        str(ws.scratch / "semgrep.json"),
        "--quiet",
        "-j",
        "3",
        "--max-memory",
        "1536",
        "--timeout",
        "5",
        "--timeout-threshold",
        "3",
        "--max-target-bytes",
        "1048576",
        str(ws.src),
    ]


@pytest.mark.parametrize(
    "setting,phys,cores,ram,expected",
    [
        (3, 16, 32, 64, 3),
        (0, 16, 32, 64, 4),
        (0, None, 4, 64, 2),
        (9, 16, 32, 64, 4),
        (0, 8, 16, 8, 2),
    ],
)
def test_semgrep_jobs(settings, monkeypatch, setting, phys, cores, ram, expected):
    monkeypatch.setattr(settings, "semgrep_jobs", setting)
    monkeypatch.setattr(sr.psutil, "cpu_count", lambda logical=True: cores if logical else phys)
    monkeypatch.setattr(sr.os, "cpu_count", lambda: cores)
    monkeypatch.setattr(sr.psutil, "virtual_memory", lambda: type("V", (), {"total": ram * GIB})())
    assert sr.semgrep_jobs(settings) == expected


@pytest.mark.parametrize(
    "setting,cap,expected", [(0, 2 * GIB, 1536), (0, GIB // 2, 512), (1000, 2 * GIB, 1000)]
)
def test_semgrep_max_memory(settings, monkeypatch, setting, cap, expected):
    monkeypatch.setattr(settings, "semgrep_max_memory_mib", setting)
    monkeypatch.setattr(sr, "default_memory_cap", lambda: cap)
    assert sr.semgrep_max_memory_mib(settings) == expected


def test_our_ignore_file_replaces_the_builtin_list(ws):
    path = sr.write_semgrepignore(ws, ["big.min.bin", "a [x]#!.py", "trail ", "dir/*?.py"])
    text = path.read_bytes().decode("utf-8")
    assert path == ws.root / ".semgrepignore" and "\r" not in text
    lines = text.splitlines()
    assert lines[0].startswith("# VibeScan") and "*.vibescan-quarantined" in lines
    assert lines[-4:] == [
        "/src/big.min.bin",
        "/src/a \\[x\\]\\#\\!.py",
        "/src/trail\\ ",
        "/src/dir/\\*\\?.py",
    ]


def test_the_ignore_list_is_capped(ws):
    text = sr.write_semgrepignore(ws, [f"f{n}.bin" for n in range(2500)]).read_text(
        encoding="utf-8"
    )
    assert sum(line.startswith("/src/") for line in text.splitlines()) == 2000


def run(ws, settings, rules, **kw):
    retries: list[int] = []
    out = sr.run_semgrep(
        ws, settings, CancelToken(), rules, on_retry=lambda: retries.append(1), **kw
    )
    return out, retries


def test_a_clean_run_writes_json_and_never_retries(ws, settings, rules, monkeypatch):
    fake(monkeypatch, "ok_small")
    monkeypatch.setattr(settings, "child_proxy_for_tests", "http://127.0.0.1:9")
    out, retries = run(ws, settings, rules)
    assert (out.result.returncode, out.retried_single_job, retries) == (0, False, [])
    assert out.output == ws.scratch / "semgrep.json" and out.output.is_file()
    assert seen(ws)["https_proxy"] == "http://127.0.0.1:9"


def test_parallel_failure_retries_once_with_one_job(ws, settings, rules, monkeypatch):
    fake(monkeypatch, "fails_unless_j1")
    monkeypatch.setattr(sr, "_retry_platforms", frozenset({sys.platform}))
    monkeypatch.setattr(settings, "semgrep_jobs", 4)
    out, retries = run(ws, settings, rules)
    assert (out.result.returncode, out.retried_single_job, out.jobs, retries) == (0, True, 1, [1])
    assert seen(ws)["argv"][seen(ws)["argv"].index("-j") + 1] == "1"


def test_parallel_crash_retries_once_with_one_job_then_reports_no_output(
    ws, settings, rules, monkeypatch
):  # RF 2
    fake(monkeypatch, "crash_parallel")
    monkeypatch.setattr(sr, "_retry_platforms", frozenset({sys.platform}))
    monkeypatch.setattr(settings, "semgrep_jobs", 4)
    out, retries = run(ws, settings, rules)
    # Windows keeps all 32 bits of the access-violation code; POSIX exit statuses are 8 bits.
    code = 3221225477 if sys.platform == "win32" else 3221225477 & 0xFF
    assert (out.result.returncode, out.retried_single_job, retries) == (code, True, [1])
    assert sr.load_output(out.output).problem == "missing"


def test_no_retry_off_the_retry_platforms_or_with_one_job(ws, settings, rules, monkeypatch):
    fake(monkeypatch, "fails_unless_j1")
    monkeypatch.setattr(sr, "_retry_platforms", frozenset())
    monkeypatch.setattr(settings, "semgrep_jobs", 4)
    assert run(ws, settings, rules)[1] == []
    monkeypatch.setattr(sr, "_retry_platforms", frozenset({sys.platform}))
    monkeypatch.setattr(settings, "semgrep_jobs", 1)
    assert run(ws, settings, rules)[1] == []
    assert sr._SHIPPED_RETRY_PLATFORMS == frozenset({"win32"})


def test_an_error_entry_without_results_is_retried(ws, settings, rules, monkeypatch):
    fake(monkeypatch, "fatal_config")  # exit 7, one level=error entry, no results
    monkeypatch.setattr(sr, "_retry_platforms", frozenset({sys.platform}))
    monkeypatch.setattr(settings, "semgrep_jobs", 4)
    assert run(ws, settings, rules)[1] == [1]


def test_a_timeout_is_final(ws, settings, rules, monkeypatch):
    fake(monkeypatch, "sleep")
    monkeypatch.setattr(sr, "_retry_platforms", frozenset({sys.platform}))
    monkeypatch.setattr(settings, "scanner_timeout_s", 1)
    out, retries = run(ws, settings, rules)
    assert out.result.timed_out and retries == []


def test_a_memory_kill_is_retried_with_one_job(ws, settings, rules, monkeypatch):
    fake(monkeypatch, "hog")
    monkeypatch.setattr(sr, "_retry_platforms", frozenset({sys.platform}))
    monkeypatch.setattr(sr, "default_memory_cap", lambda: 64 * 1024**2)
    out, retries = run(ws, settings, rules)
    assert out.result.killed_for_memory and retries == [1]


@pytest.mark.parametrize(
    "scenario,problem",
    [("ok_small", None), ("crash_no_json", "missing"), ("invalid_json", "invalid")],
)
def test_load_output(ws, settings, rules, monkeypatch, scenario, problem):
    fake(monkeypatch, scenario)
    assert sr.load_output(run(ws, settings, rules)[0].output).problem == problem


def test_an_oversized_output_is_not_read(tmp_path, monkeypatch):
    monkeypatch.setattr(sr, "MAX_SEMGREP_JSON_BYTES", 10)
    big = tmp_path / "semgrep.json"
    big.write_text(json.dumps({"results": []}) + " " * 20, encoding="utf-8")
    loaded = sr.load_output(big)
    assert (loaded.output, loaded.problem, loaded.size) == (None, "oversize", big.stat().st_size)


def test_run_bandit_passes_on_tick_and_the_test_proxy(ws, settings, monkeypatch):
    seen_kw = {}
    monkeypatch.setattr(
        bandit_runner,
        "run_hardened",
        lambda argv, **kw: seen_kw.update(kw) or ProcResult(0, b"", b"", 0.1),
    )
    monkeypatch.setattr(settings, "child_proxy_for_tests", "http://127.0.0.1:9")

    def tick(t):
        return None

    bandit_runner.run_bandit(ws, settings, CancelToken(), on_tick=tick)
    assert seen_kw["on_tick"] is tick and seen_kw["env"]["HTTP_PROXY"] == "http://127.0.0.1:9"


def test_semgrep_env_keeps_a_short_system_tmp_on_windows(ws, settings, monkeypatch):
    # semgrep-core fails rule validation when TMP is a long path (seen on Windows CI)
    if sys.platform != "win32":
        assert sr.semgrep_env(ws, settings)["TMP"] == str(ws.scratch)
    monkeypatch.setattr(sr.sys, "platform", "win32")
    monkeypatch.setattr(sr, "_short_temp_dir", lambda: r"C:\Users\RUNNER~1\AppData\Local\Temp")
    env = sr.semgrep_env(ws, settings)
    assert env["TMP"] == r"C:\Users\RUNNER~1\AppData\Local\Temp"
    assert env["TEMP"] == env["HOME"] == str(ws.scratch)  # everything else stays in scratch


def test_short_temp_dir_falls_back_to_the_temp_dir():
    assert sr._short_temp_dir()  # never raises, on any platform
