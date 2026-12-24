<#
.SYNOPSIS
  CI unit check for Start-ProcessInJob (scripts\windows\vibescan-common.ps1) on a real Windows runner: the code path
  that starts the bundled Ollama (log files, working directory and environment reaching the child, kill-on-close job).

  Everything runs under paths that contain spaces. Asserts: the child is in the job (StartedInJob, the lib's
  IsProcessInJob wrapper, and an independent OpenJobObject query by name), the exit code, stdout and stderr land in
  their log files, VIBESCAN_PROBE set in this process reaches the child, a second run truncates both logs, the
  command-line quoting survives backslashes and quotes (CommandLineToArgvW rules), and a log in a missing folder
  fails with the Win32 error code in the message.
#>
param(
    [Parameter(Mandatory = $true)][string]$Root
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

. (Join-Path $Root 'scripts\windows\vibescan-common.ps1')

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

namespace VibeCI {
    public static class JobQuery {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr OpenJobObjectW(uint access, bool inherit, string name);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool IsProcessInJob(IntPtr process, IntPtr job, out bool result);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        public static int LastError = 0;

        public static IntPtr Open(string name) {
            IntPtr h = OpenJobObjectW(0x4u, false, name);  // JOB_OBJECT_QUERY
            if (h == IntPtr.Zero) { LastError = Marshal.GetLastWin32Error(); }
            return h;
        }
        public static bool InJob(IntPtr process, IntPtr job) {
            bool result;
            if (!IsProcessInJob(process, job, out result)) { return false; }
            return result;
        }
        public static void Close(IntPtr h) { CloseHandle(h); }
    }
}
'@

function Stop-Check {
    param([string]$Message)
    Write-Host "FAILED: $Message"
    exit 1
}

$py = (Get-Command python -ErrorAction Stop).Source
$base = Join-Path $env:RUNNER_TEMP 'start in job probe'
if (Test-Path -LiteralPath $base) { Remove-Item -LiteralPath $base -Recurse -Force }
$work = Join-Path $base 'work dir'
$logs = Join-Path $base 'log dir'
New-Item -ItemType Directory -Force -Path $work, $logs | Out-Null
$outLog = Join-Path $logs 'std out.log'
$errLog = Join-Path $logs 'std err.log'
Write-Host "[unit] python: $py"
Write-Host "[unit] working directory: $work"
Write-Host "[unit] stdout log: $outLog"
Write-Host "[unit] stderr log: $errLog"

if (-not (Initialize-JobObject)) { Stop-Check 'Initialize-JobObject returned $false' }
Write-Host "[unit] job object ready (VibeScan-job-$PID)"

function Wait-Child {
    param($Proc, [string]$What)
    if (-not $Proc.WaitForExit(30000)) {
        Stop-Process -Id $Proc.Id -Force -ErrorAction SilentlyContinue
        Stop-Check "$What did not exit within 30 s"
    }
}
function Read-Lines {
    param([string]$Path)
    return @((Get-Content -LiteralPath $Path) | ForEach-Object { [string]$_ })
}

# -------- 1. stdout and stderr logs, working directory, environment, job membership
$code = "import os,sys; print(os.environ.get('VIBESCAN_PROBE')); print(os.getcwd()); print('err-line', file=sys.stderr)"
function Invoke-Probe {
    param([string]$Value)
    $env:VIBESCAN_PROBE = $Value
    try {
        $proc = Start-ProcessInJob -Exe $py -Arguments @('-X', 'utf8', '-I', '-c', $code) -WorkingDirectory $work `
            -StdoutFile $outLog -StderrFile $errLog
    } finally {
        Remove-Item -LiteralPath 'Env:\VIBESCAN_PROBE' -ErrorAction SilentlyContinue
    }
    if (-not $script:StartedInJob) { Stop-Check 'Start-ProcessInJob did not put the child into the job (StartedInJob is false)' }
    Wait-Child -Proc $proc -What 'the probe'
    return $proc
}

$first = Invoke-Probe -Value 'hello'
Write-Host "[unit] StartedInJob = $script:StartedInJob (pid $($first.Id))"
if ($first.ExitCode -ne 0) { Stop-Check "the probe exited with $($first.ExitCode)" }
Write-Host "[unit] exit code = $($first.ExitCode)"
$outLines = @(Read-Lines $outLog)
$errLines = @(Read-Lines $errLog)
Write-Host ("[unit] stdout log lines: " + ($outLines -join ' | '))
Write-Host ("[unit] stderr log lines: " + ($errLines -join ' | '))
if ($outLines.Count -ne 2 -or $outLines[0] -ne 'hello') { Stop-Check "the stdout log should start with 'hello' (VIBESCAN_PROBE reaching the child) and hold 2 lines" }
if ($outLines[1] -notlike '*\work dir') { Stop-Check "the child did not run in the working directory with a space: $($outLines[1])" }
if ($errLines.Count -ne 1 -or $errLines[0] -ne 'err-line') { Stop-Check 'the stderr log should hold exactly err-line' }
Write-Host '[unit] OK: stdout log has hello, stderr log has err-line, the child ran in the working directory'

$second = Invoke-Probe -Value 'second'
if ($second.ExitCode -ne 0) { Stop-Check "the second probe exited with $($second.ExitCode)" }
$outLines = @(Read-Lines $outLog)
$errLines = @(Read-Lines $errLog)
Write-Host ("[unit] second run stdout log lines: " + ($outLines -join ' | '))
Write-Host ("[unit] second run stderr log lines: " + ($errLines -join ' | '))
if ($outLines.Count -ne 2 -or $outLines[0] -ne 'second') { Stop-Check 'the second run must truncate the stdout log (expected exactly: second, <cwd>)' }
if ($errLines.Count -ne 1 -or $errLines[0] -ne 'err-line') { Stop-Check 'the second run must truncate the stderr log (expected exactly one err-line)' }
Write-Host '[unit] OK: the second run truncated both logs'

# -------- 2. a live child is in the job (the lib's IsProcessInJob wrapper and an independent query by job name)
$sleeper = Start-ProcessInJob -Exe $py -Arguments @('-X', 'utf8', '-I', '-c', 'import time; time.sleep(120)') -WorkingDirectory $work
try {
    if (-not $script:StartedInJob) { Stop-Check 'the sleeper was not started inside the job' }
    $viaLib = [VibeScan.JobObject]::Contains($sleeper.Handle)
    $job = [VibeCI.JobQuery]::Open("VibeScan-job-$PID")
    if ($job -eq [IntPtr]::Zero) { Stop-Check "could not open the job VibeScan-job-$PID (Windows error $([VibeCI.JobQuery]::LastError))" }
    try { $viaName = [VibeCI.JobQuery]::InJob($sleeper.Handle, $job) } finally { [VibeCI.JobQuery]::Close($job) }
    Write-Host "[unit] sleeper pid $($sleeper.Id): StartedInJob = $script:StartedInJob; JobObject.Contains = $viaLib; in VibeScan-job-$PID = $viaName"
    if (-not $viaLib) { Stop-Check 'JobObject.Contains says the sleeper is outside the job' }
    if (-not $viaName) { Stop-Check 'the sleeper is not in the named job' }
} finally {
    Stop-Process -Id $sleeper.Id -Force -ErrorAction SilentlyContinue
}
Write-Host '[unit] OK: a live child is inside the kill-on-close job'

# -------- 3. command-line quoting (CommandLineToArgvW): trailing backslash, embedded quotes, empty, spaces
$argvCode = 'import json,sys; print(json.dumps(sys.argv[1:]))'
$want = @('C:\a b\', 'a"b', '', 'plain', 'say "hi there"\', 'two\\', 'D:\VibeScan data\')
$argvLog = Join-Path $logs 'argv.log'
$q = Start-ProcessInJob -Exe $py -Arguments (@('-X', 'utf8', '-I', '-c', $argvCode) + $want) -WorkingDirectory $work -StdoutFile $argvLog
Wait-Child -Proc $q -What 'the argv probe'
if ($q.ExitCode -ne 0) { Stop-Check "the argv probe exited with $($q.ExitCode)" }
$gotJson = (Get-Content -LiteralPath $argvLog -Raw).Trim()
Write-Host "[unit] command line given: $(ConvertTo-CommandLine $want)"
Write-Host "[unit] argv seen by the child: $gotJson"
$got = ConvertFrom-Json -InputObject $gotJson  # 5.1 emits the whole array as one object, 7 unrolls it
$got = @($got)
if ($got.Count -ne $want.Count) { Stop-Check "the child saw $($got.Count) arguments, expected $($want.Count)" }
for ($i = 0; $i -lt $want.Count; $i++) {
    if ([string]$got[$i] -cne $want[$i]) { Stop-Check "argument $i arrived as [$($got[$i])], expected [$($want[$i])]" }
}
Write-Host '[unit] OK: arguments ending in a backslash, with quotes, empty and with spaces arrive unchanged'

# -------- 4. a log in a missing folder fails with the Win32 error code in the message
$message = ''
try {
    $null = Start-ProcessInJob -Exe $py -Arguments @('-c', 'pass') -WorkingDirectory $work -StdoutFile (Join-Path $base 'no such dir\x.log')
} catch {
    $message = $_.Exception.Message
}
Write-Host "[unit] start failure message: $message"
if ($message -notlike '*Windows error 3*') { Stop-Check 'a log in a missing folder should fail with Windows error 3 in the message' }
Write-Host '[unit] OK: the Win32 error code is in the failure message'
Write-Host '[unit] all Start-ProcessInJob checks passed'
exit 0
