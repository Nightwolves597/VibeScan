from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from tests.script_helpers import REPO_ROOT, FakeOllama, closed_port, load_script, run_script

doctor = load_script("doctor")

CAPS_OK = {
    "semgrep": {"available": False, "version": None, "reason": "not installed"},
    "bandit": {"available": True, "version": "1.9.4"},
    "written_at": "2026-10-16T12:00:00Z",
}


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
    # No server answers: either no CLI is installed (None) or the CLI version is reported as
    # installed-but-not-running.
    assert offline is None or offline.endswith("(installed, not running)"), offline


def test_check_tools_rules():
    base = {"bandit": "bandit 1.9.4", "capabilities": CAPS_OK}
    assert doctor.check_tools(base) == []
    assert doctor.check_tools({**base, "bandit": None}) == [
        "bandit does not run from backend/.venv (run setup again)"
    ]
    assert doctor.check_tools({**base, "capabilities": None}) == [
        "data/capabilities.json is missing (setup did not finish its smoke scans)"
    ]
    bad = {**CAPS_OK, "bandit": {"available": False, "version": None}}
    assert doctor.check_tools({**base, "capabilities": bad}) == [
        "capabilities.json says Bandit is unavailable (run setup again)"
    ]


def test_semgrep_probe_uses_entrypoint_not_dash_m(monkeypatch, tmp_path):
    calls: list[list[str]] = []

    def fake_run_version(argv, timeout=60.0):
        calls.append(list(argv))
        return "x"

    monkeypatch.setattr(doctor, "run_version", fake_run_version)
    monkeypatch.setattr(doctor, "ollama_version", lambda url, repo_root: None)
    doctor.collect(tmp_path, "http://127.0.0.1:1", tmp_path)
    semgrep_calls = [c for c in calls if "semgrep" in " ".join(c)]
    assert len(semgrep_calls) == 1
    argv = semgrep_calls[0]
    assert argv[1:5] == ["-X", "utf8", "-I", "-c"]
    assert "semgrep.console_scripts.entrypoint" in argv[5]
    assert argv[6:] == ["--version", "--disable-version-check", "--metrics=off"]
    assert "-m" not in argv


def test_long_paths_enabled_is_none_off_windows_and_rendered_on_windows():
    if sys.platform != "win32":
        assert doctor.long_paths_enabled() is None
    base = {
        "python": "Python 3.13.0",
        "python_path": "p",
        "uv": None,
        "bandit": None,
        "semgrep": None,
        "ollama": None,
        "ollama_url": "u",
        "data_dir": "d",
        "capabilities": None,
        "setup_done": None,
        "settings_seed": None,
    }
    assert "LongPathsEnabled" not in doctor.render({**base, "long_paths": None})
    assert "LongPathsEnabled: yes" in doctor.render({**base, "long_paths": True})
    out = doctor.render({**base, "long_paths": False})
    assert "LongPathsEnabled: NO" in out
    assert "260" in out


def test_doctor_prints_report_sections(tmp_path):
    data_dir = tmp_path / "data"
    data_dir.mkdir(exist_ok=True)
    (data_dir / "capabilities.json").write_text(json.dumps(CAPS_OK), encoding="utf-8")
    proc = run_script(
        "doctor", "--data-dir", str(data_dir), "--url", f"http://127.0.0.1:{closed_port()}"
    )
    assert proc.returncode == 0, proc.stderr
    out = proc.stdout
    assert out.startswith("VibeScan doctor")
    for key in (
        "python",
        "uv",
        "bandit",
        "semgrep",
        "ollama",
        "data_dir",
        "capabilities.json",
        ".setup-done",
        "settings.seed.json",
    ):
        assert key in out, key
    assert str(data_dir) in out
    assert '"written_at": "2026-10-16T12:00:00Z"' in out
    assert "settings.seed.json: (missing)" in out
    # Depends on whether an Ollama CLI is installed on the machine running the tests.
    assert "ollama   : not reachable" in out or "(installed, not running)" in out


def test_check_tools_exit_1_when_capabilities_missing(tmp_path):
    proc = run_script(
        "doctor",
        "--check-tools",
        "--data-dir",
        str(tmp_path),
        "--url",
        f"http://127.0.0.1:{closed_port()}",
    )
    assert proc.returncode == 1
    assert "capabilities.json is missing" in proc.stdout + proc.stderr


def test_check_tools_exit_0_when_bandit_ok(tmp_path):
    (tmp_path / "capabilities.json").write_text(json.dumps(CAPS_OK), encoding="utf-8")
    proc = run_script(
        "doctor",
        "--check-tools",
        "--data-dir",
        str(tmp_path),
        "--url",
        f"http://127.0.0.1:{closed_port()}",
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "WARNING: Semgrep is not available" in proc.stdout


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX-only: no LongPathsEnabled line")
def test_report_has_no_long_paths_line_off_windows(tmp_path):
    proc = run_script("doctor", "--data-dir", str(tmp_path), "--url", "http://127.0.0.1:1")
    assert "LongPathsEnabled" not in proc.stdout


@pytest.mark.skipif(sys.platform == "win32", reason="uses a POSIX shell stub")
def test_ollama_version_skips_cli_warning_line(tmp_path):
    exe = tmp_path / ".tools" / "ollama" / "ollama"
    exe.parent.mkdir(parents=True)
    exe.write_text(
        "#!/bin/sh\necho 'Warning: could not connect to a running Ollama instance' >&2\n"
        "echo 'Warning: client version is 0.41.2' >&2\n",
        encoding="utf-8",
    )
    exe.chmod(0o755)
    offline = doctor.ollama_version(f"http://127.0.0.1:{closed_port()}", tmp_path)
    assert offline == "0.41.2 (installed, not running)"


def test_check_egress_delegates_to_the_smoke_script(monkeypatch):
    calls = []
    monkeypatch.setattr(
        doctor.subprocess,
        "run",
        lambda argv, **kw: calls.append(argv) or doctor.subprocess.CompletedProcess(argv, 0),
    )
    assert doctor.main(["--check-egress"]) == 0
    assert calls[0][1:] == ["-I", str(REPO_ROOT / "scripts" / "smoke_test.py"), "--check-egress"]
