"""scripts/windows/vibescan-common.ps1: the helpers setup.ps1 and run.ps1 dot-source."""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[3]
COMMON_LIB = REPO_ROOT / "scripts" / "windows" / "vibescan-common.ps1"

PS7_ONLY = [
    (r"\|\|", "'||' pipeline chain (7.0+)"),
    (r"&&", "'&&' pipeline chain (7.0+)"),
    (r"\?\?", "'??' null-coalescing (7.0+)"),
    (r"-Parallel\b", "ForEach-Object -Parallel (7.0+)"),
    (r"\? .* :", "ternary operator (7.0+)"),
]

windows_only = pytest.mark.skipif(sys.platform != "win32", reason="needs Windows PowerShell")


def test_common_lib_is_ascii_crlf_without_bom():
    data = COMMON_LIB.read_bytes()
    assert not data.startswith(b"\xef\xbb\xbf")
    data.decode("ascii")
    assert b"\r\n" in data
    assert b"\n" not in data.replace(b"\r\n", b"")


def test_common_lib_avoids_powershell7_only_syntax():
    offenders = []
    for number, line in enumerate(COMMON_LIB.read_bytes().decode("ascii").split("\r\n"), start=1):
        for pattern, why in PS7_ONLY:
            if re.search(pattern, line):
                offenders.append(f"line {number}: {why}: {line.strip()}")
    assert offenders == [], "\n".join(offenders)


@pytest.mark.skipif(
    shutil.which("powershell") is None and shutil.which("pwsh") is None, reason="no PowerShell"
)
def test_common_lib_tokenizes_without_errors():
    exe = shutil.which("powershell") or shutil.which("pwsh")
    script = (
        "$errs = $null; "
        "[void][System.Management.Automation.PSParser]::Tokenize("
        "(Get-Content -Raw -LiteralPath $env:VIBESCAN_TOKENIZE_PATH), [ref]$errs); "
        "if ($errs.Count -gt 0) { $errs | ForEach-Object { "
        "Write-Output ('{0}: {1}' -f $_.Token.StartLine, $_.Message) }; exit 1 }"
    )
    proc = subprocess.run(
        [exe, "-NoProfile", "-NonInteractive", "-Command", script],
        capture_output=True,
        text=True,
        timeout=120,
        env={**os.environ, "VIBESCAN_TOKENIZE_PATH": str(COMMON_LIB)},
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr


def run_powershell(tmp_path: Path, body: str) -> subprocess.CompletedProcess[str]:
    """Run a PowerShell snippet after dot-sourcing the shared library."""
    script = tmp_path / "check.ps1"
    script.write_text(f'. "{COMMON_LIB}"\r\n{body}\r\n', encoding="ascii")
    return subprocess.run(
        [
            "powershell",
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            str(script),
        ],
        capture_output=True,
        text=True,
        timeout=120,
    )


@windows_only
def test_job_child_filter_rejects_stale_parent_pids_and_unknown_executables(tmp_path):
    """Synthetic process records: only newer-than-parent, allow-listed children are enrolled."""
    proc = run_powershell(
        tmp_path,
        r"""
$parent = [datetime]'2026-10-23T10:00:00'
function Rec($id, $name, $when) { New-Object PSObject -Property @{ ProcessId = $id; Name = $name; CreationDate = $when } }
$rows = @(
    (Rec 1 'python.exe' $parent.AddSeconds(1)),
    (Rec 2 'pythonw.exe' $parent.AddMinutes(5)),
    (Rec 3 'Python.EXE' $parent.AddSeconds(2)),
    (Rec 4 'explorer.exe' $parent.AddDays(-30)),
    (Rec 5 'explorer.exe' $parent.AddSeconds(3)),
    (Rec 6 'python.exe' $parent.AddSeconds(-1)),
    (Rec 7 'python.exe' $parent),
    (Rec 8 'ollama.exe' $parent.AddSeconds(4)),
    (Rec 9 'ollama_llama_server.exe' $parent.AddSeconds(4)),
    (Rec 10 'python.exe' $null),
    (Rec 11 'cmd.exe' $parent.AddSeconds(4)),
    (Rec 12 'ollama.exe' $parent.AddDays(-400))
)
$accepted = @(Select-JobChildren -Candidates $rows -ParentStart $parent | ForEach-Object { $_.ProcessId })
Write-Output ('ACCEPTED=' + ($accepted -join ','))
$none = @(Select-JobChildren -Candidates @() -ParentStart $parent)
Write-Output ('EMPTY=' + $none.Count)
$one = @(Select-JobChildren -Candidates @((Rec 99 'python.exe' $parent.AddSeconds(9))) -ParentStart $parent)
Write-Output ('ONE=' + $one.Count)
""",
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "ACCEPTED=1,2,3,7,8,9" in proc.stdout, proc.stdout
    assert "EMPTY=0" in proc.stdout and "ONE=1" in proc.stdout


@windows_only
def test_start_epoch_falls_back_to_cim_when_start_time_throws(tmp_path):
    """A process whose StartTime cannot be read (higher integrity level) still gets a start time from CIM."""
    proc = run_powershell(
        tmp_path,
        r"""
$me = [System.Diagnostics.Process]::GetCurrentProcess()
$direct = Get-ProcessStartEpoch $me
$fake = New-Object PSObject -Property @{ Id = $me.Id }
$fake | Add-Member -MemberType ScriptProperty -Name StartTime -Value { throw 'Access is denied' }
$viaCim = Get-ProcessStartEpoch $fake
$none = Get-ProcessStartEpoch (New-Object PSObject -Property @{ Id = 2147483000 })
Write-Output ('DIRECT=' + $direct)
Write-Output ('CIM=' + $viaCim)
Write-Output ('NONE=' + $none)
Write-Output ('NOTE=' + (Get-LockNote -Parts @('held', '400', 'run', 'unverified')).Length)
Write-Output ('NOTE0=' + (Get-LockNote -Parts @('held', '400', 'run')).Length)
""",
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    got = dict(line.split("=", 1) for line in proc.stdout.splitlines() if "=" in line)
    assert int(got["DIRECT"]) > 0
    assert abs(int(got["CIM"]) - int(got["DIRECT"])) <= 2
    assert got["NONE"] == "0"
    assert int(got["NOTE"]) > 0 and got["NOTE0"] == "0"


@windows_only
def test_manifest_path_and_marker_flag_tables(tmp_path):
    proc = run_powershell(
        tmp_path,
        r"""
function Show($m) { Write-Output ((Get-OllamaManifestPath -ModelsDir 'M' -Model $m).Replace('\', '/')) }
Show 'qwen2.5-coder:7b'
Show 'llama3'
Show 'someone/model:q4'
Show 'hf.co/user/model:Q4_K_M'
function Flag($json) { Write-Output ([string](Test-MarkerModelsInData -Marker ($json | ConvertFrom-Json))) }
Flag '{"ollama_models_in_data": true}'
Flag '{"ollama_models_in_data": false}'
Flag '{"model": "x"}'
Flag '{"ollama_models_dir": "C:/old"}'
Flag '{"ollama_models_dir": null}'
""",
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert proc.stdout.split() == [
        "M/manifests/registry.ollama.ai/library/qwen2.5-coder/7b",
        "M/manifests/registry.ollama.ai/library/llama3/latest",
        "M/manifests/registry.ollama.ai/someone/model/q4",
        "M/manifests/hf.co/user/model/Q4_K_M",
        "True",
        "False",
        "True",
        "True",
        "False",
    ]


@windows_only
def test_lock_status_over_a_synthetic_process_table(tmp_path):
    """Live, stale and reused-pid verdicts without starting any process."""
    proc = run_powershell(
        tmp_path,
        r"""
function Get-LockProcessInfo {
    param([int]$ProcessId)
    if ($ProcessId -eq 100) { return (New-Object PSObject -Property @{ Name = 'powershell'; StartEpoch = [long]1000 }) }
    if ($ProcessId -eq 101) { return (New-Object PSObject -Property @{ Name = 'pwsh'; StartEpoch = [long]1000 }) }
    if ($ProcessId -eq 200) { return (New-Object PSObject -Property @{ Name = 'python'; StartEpoch = [long]1000 }) }
    if ($ProcessId -eq 400) { return (New-Object PSObject -Property @{ Name = 'powershell'; StartEpoch = [long]0 }) }
    return $null
}
$epoch = [datetime]::SpecifyKind([datetime]'1970-01-01', [DateTimeKind]::Utc)
$lock = Join-Path $env:TEMP ('vs-lock-test-' + [guid]::NewGuid().ToString('N') + '.lock')
function Verdict($text, $mtime) {
    [System.IO.File]::WriteAllText($lock, $text)
    if ($mtime) { [System.IO.File]::SetLastWriteTimeUtc($lock, $epoch.AddSeconds($mtime)) }
    Write-Output ((Get-LockStatus -LockFile $lock))
}
Write-Output ('free=' + (Get-LockStatus -LockFile $lock))
Write-Output ('A=' + (Verdict "pid=100 start=1001 kind=run`n" 0))
Write-Output ('B=' + (Verdict "pid=100 start=998 kind=run`n" 0))
Write-Output ('C=' + (Verdict "pid=100 start=1003 kind=run`n" 0))
Write-Output ('D=' + (Verdict "pid=200 start=1000 kind=run`n" 0))
Write-Output ('E=' + (Verdict "pid=300 start=1000 kind=run`n" 0))
Write-Output ('F=' + (Verdict "pid=100 start=1000 kind=setup`n" 0))
Write-Output ('G=' + (Verdict "100`n" 1005))
Write-Output ('H=' + (Verdict "100`n" 990))
Write-Output ('I=' + (Verdict "200`n" 1005))
Write-Output ('J=' + (Verdict "banana`n" 0))
Write-Output ('K=' + (Verdict "pid=101 start=1000`n" 0))
Write-Output ('L=' + (Verdict "pid=400 start=1000 kind=run`n" 0))
Remove-Item -LiteralPath $lock -Force
""",
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    got = dict(line.split("=", 1) for line in proc.stdout.splitlines() if "=" in line)
    assert got["free"] == "free"
    assert got["A"] == "held 100 run"  # start time 1 s off: inside the 2 s tolerance
    assert got["B"] == "held 100 run"
    assert got["C"].startswith("stale pid 100 was reused")
    assert got["D"].startswith("stale pid 200 now belongs to another program (python)")
    assert got["E"] == "stale pid 300 is not running"
    assert got["F"] == "held 100 setup"
    assert got["G"] == "held 100 run"  # old format: the shell started before the file was written
    assert got["H"].startswith("stale pid 100 started after this old-format lock")
    assert got["I"].startswith("stale pid 200 now belongs to another program")
    assert got["J"].startswith("stale the lock file is empty or unreadable")
    assert got["K"] == "held 101 run"  # pwsh counts, and a missing kind means run
    # a start time nobody can read (StartTime and CIM both failed) cannot be checked: assume held, say so
    assert got["L"] == "held 400 run unverified"


# ---------------------------------------------------------------- command-line quoting


def argv_parse(command_line: str) -> list[str]:
    """CommandLineToArgvW for arguments after argv[0] (what the C runtime of the child sees)."""
    args: list[str] = []
    cur: list[str] = []
    in_quote = False
    have = False
    i, n = 0, len(command_line)
    while i < n:
        c = command_line[i]
        if c == "\\":
            j = i
            while j < n and command_line[j] == "\\":
                j += 1
            count = j - i
            have = True
            if j < n and command_line[j] == '"':
                cur.append("\\" * (count // 2))
                if count % 2:
                    cur.append('"')
                    j += 1
            else:
                cur.append("\\" * count)
            i = j
            continue
        if c == '"':
            in_quote = not in_quote
            have = True
        elif c in " \t" and not in_quote:
            if have:
                args.append("".join(cur))
                cur, have = [], False
        else:
            cur.append(c)
            have = True
        i += 1
    if have:
        args.append("".join(cur))
    return args


QUOTING_TABLE = [
    "plain",
    "C:\\a b\\",
    'a"b',
    "",
    'say "hi there"\\',
    "two\\\\",
    "D:\\VibeScan data\\",
    'a\\\\"b',
    'tail "\\\\"',
    "tab\there",
    "C:\\no\\space\\",
]


def quote_like_the_library(arg: str) -> str:
    """The two -replace steps of ConvertTo-CommandLine, with the patterns read out of the library source."""
    text = COMMON_LIB.read_text(encoding="ascii")
    body = text[text.index("function ConvertTo-CommandLine") :]
    body = body[: body.index("\n}\n")]
    steps = re.findall(r"\$quoted = \$(?:a|quoted) -replace '([^']*)', '([^']*)'", body)
    assert len(steps) == 2, steps
    quoted = arg
    for pattern, replacement in steps:
        # .NET to Python: $1 is group 1 in the replacement text, \z is \Z; everything else is the same
        template = re.sub(r"\$(\d)", r"\\\1", replacement)
        quoted = re.sub(pattern.replace("\\z", "\\Z"), template, quoted)
    needs_quotes = arg == "" or re.search(r'[\s"]', arg) is not None
    return '"' + quoted + '"' if needs_quotes else arg


def test_command_line_quoting_round_trips_through_commandlinetoargvw_rules():
    """The patterns in ConvertTo-CommandLine, applied here, must survive CommandLineToArgvW parsing."""
    line = " ".join(quote_like_the_library(a) for a in QUOTING_TABLE)
    assert argv_parse(line) == QUOTING_TABLE, line
    # the case that used to merge the next argument into the quoted one
    assert quote_like_the_library("D:\\VibeScan data\\") == '"D:\\VibeScan data\\\\"'
    assert quote_like_the_library('a"b') == '"a\\"b"'


@windows_only
def test_convert_to_command_line_table(tmp_path):
    proc = run_powershell(
        tmp_path,
        r"""
Write-Output (ConvertTo-CommandLine @('plain', 'C:\a b\', 'a"b', '', 'say "hi there"\', 'two\\', 'a\\"b'))
""",
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    line = proc.stdout.strip()
    assert argv_parse(line) == [
        "plain",
        "C:\\a b\\",
        'a"b',
        "",
        'say "hi there"\\',
        "two\\\\",
        'a\\\\"b',
    ]
    assert line.startswith('plain "C:\\a b\\\\" "a\\"b" ""')


def test_job_warnings_carry_the_win32_error_code():
    lib = COMMON_LIB.read_text(encoding="ascii")
    assert "$script:StartedInJobError = $err" in lib
    assert "function Get-StartedInJobDetail" in lib
    assert "Win32Exception" in lib
    for name, marker in (
        ("run.ps1", "could not add pid $($Proc.Id) to the job object$(Get-StartedInJobDetail)"),
        ("setup.ps1", "to the job object$(Get-StartedInJobDetail)"),
    ):
        assert marker in (REPO_ROOT / name).read_text(encoding="ascii"), name
