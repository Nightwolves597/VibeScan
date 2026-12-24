"""setup.cmd / run.cmd are the only files a Windows user double-clicks; pin their exact shape."""

from __future__ import annotations

from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
LAUNCHERS = {"setup.cmd": "setup.ps1", "run.cmd": "run.ps1"}


def _lines(name: str) -> list[str]:
    data = (REPO_ROOT / name).read_bytes()
    assert not data.startswith(b"\xef\xbb\xbf"), (
        f"{name} must not have a UTF-8 BOM (cmd.exe prints it as garbage)"
    )
    text = data.decode("ascii")  # non-ASCII would be mangled by cmd.exe's OEM code page
    assert "\r\n" in text, f"{name} must use CRLF line endings"
    assert "\n" not in text.replace("\r\n", ""), f"{name} has a bare LF"
    return text.rstrip("\r\n").split("\r\n")


POWERSHELL = r'"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"'


@pytest.mark.parametrize("name,ps1", sorted(LAUNCHERS.items()))
def test_launcher_shape(name: str, ps1: str):
    lines = _lines(name)
    assert lines[0] == "@echo off"
    assert lines[1] == 'cd /d "%~dp0"'
    assert lines[2] == f'if not exist "%~dp0{ps1}" goto :noscript'
    assert lines[3] == (f'{POWERSHELL} -NoProfile -ExecutionPolicy Bypass -File "%~dp0{ps1}" %*')
    assert lines[4] == 'set "RC=%ERRORLEVEL%"'
    assert "exit /b %RC%" in lines


@pytest.mark.parametrize("name,ps1", sorted(LAUNCHERS.items()))
def test_launcher_calls_powershell_by_full_path_only(name: str, ps1: str):
    lines = _lines(name)
    calls = [line for line in lines if "powershell" in line.lower()]
    assert len(calls) == 1, calls
    assert calls[0].startswith(POWERSHELL), "never resolve powershell through PATH"


@pytest.mark.parametrize("name,ps1", sorted(LAUNCHERS.items()))
def test_launcher_explains_a_missing_script(name: str, ps1: str):
    lines = _lines(name)
    at = lines.index(":noscript")
    tail = lines[at + 1 :]
    assert tail[0].startswith("echo Extract the ZIP first (right-click"), tail
    assert f"run {name} from the extracted folder" in tail[0]
    assert tail[-1] == "exit /b 1"


@pytest.mark.parametrize("name", sorted(LAUNCHERS))
def test_launcher_pause_honours_vibescan_no_pause(name: str):
    lines = _lines(name)
    pauses = [line for line in lines if "pause" in line]
    assert pauses, name
    for line in pauses:
        assert "if not defined VIBESCAN_NO_PAUSE pause" in line, line


def test_setup_cmd_always_pauses():
    lines = _lines("setup.cmd")
    assert "if not defined VIBESCAN_NO_PAUSE pause" in lines, (
        "setup.cmd must keep the window open so the user can read the result"
    )


def test_run_cmd_pauses_only_on_failure():
    lines = _lines("run.cmd")
    pause_lines = [line for line in lines if "pause" in line and not line.startswith(":")]
    assert pause_lines[0] == 'if not "%RC%"=="0" if not defined VIBESCAN_NO_PAUSE pause'
    # the only other pause is the missing-script path, which also exits 1
    assert pause_lines[1:] == ["if not defined VIBESCAN_NO_PAUSE pause"]
    at_noscript = lines.index(":noscript")
    assert lines.index(pause_lines[0]) < at_noscript
