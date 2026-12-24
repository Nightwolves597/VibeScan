<#
.SYNOPSIS
  CI check for run.ps1 on a real Windows runner: start it, wait for /api/health, stop it, and verify
  that nothing is left behind (lock file, uvicorn processes).

  -Mode ctrl-c  a real Ctrl+C reaches run.ps1; its finally block must clean up (lock removed).
  -Mode kill    run.ps1 is killed hard, like closing the console window; the kill-on-close job object
                must still take uvicorn down (the stale lock is allowed to stay).

                With -Grandchild a sleeper is started below the real interpreter (what a scanner is), and it must be
                inside the job and gone too.

  Every start also asserts: the "closing this window may leave scanner processes running" warning is absent,
  and every uvicorn process (the venv launcher and the real interpreter) is inside run.ps1's named job
  (VibeScan-job-<pid>), checked with IsProcessInJob against that job.

  -PreLockText  text (one line, no newline) written to data\run.lock before run.ps1 starts; run.ps1 must
                treat it as stale (pass -ExpectInLog 'stale lock (...') and start anyway.
  -ExpectExit   exit code run.ps1 must return after the Ctrl+C (ctrl-c mode only).

  -Ollama       the stand-in .tools\ollama\ollama.exe (build-fake-ollama-exe.ps1) is installed and nothing answers on
                11434, so run.ps1 has to start the bundled Ollama itself. Asserts: the log says so (not "reusing"), the
                stand-in is the only ollama.exe, runs from .tools\ollama and is inside run.ps1's job, the health poll
                passed (it answers /api/tags with the marker's model), it saw OLLAMA_MODELS = <root>\data\models and the
                other OLLAMA_* values, its stdout and stderr went into data\logs\ollama.log and ollama.err, and it is
                gone after Ctrl+C (or after run.ps1 is killed).
#>
param(
    [Parameter(Mandatory = $true)][string]$Root,
    [Parameter(Mandatory = $true)][ValidateSet('ctrl-c', 'kill')][string]$Mode,
    [string]$ExpectInLog = '',
    [string]$PreLockText = '',
    [string]$ExpectExit = '',
    [switch]$Grandchild,
    [switch]$Ollama
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'

$logFile = Join-Path $env:RUNNER_TEMP "run-$Mode.log"
$lockFile = Join-Path $Root 'data\run.lock'
$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'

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
        // job = IntPtr.Zero asks "is the process in any job at all".
        public static bool InJob(IntPtr process, IntPtr job) {
            bool result;
            if (!IsProcessInJob(process, job, out result)) { return false; }
            return result;
        }
        public static void Close(IntPtr h) { CloseHandle(h); }
    }
}
'@

function Get-Uvicorn {
    return @(Get-CimInstance Win32_Process -Filter "Name = 'python.exe'" | Where-Object { $_.CommandLine -like '*uvicorn*app.main:app*' })
}
function Get-Sleepers {
    return @(Get-CimInstance Win32_Process -Filter "Name = 'python.exe'" | Where-Object { $_.CommandLine -like '*vibescan-ci-grandchild*' })
}
function Get-StandIn {
    return @(Get-CimInstance Win32_Process -Filter "Name = 'ollama.exe'")
}
function Test-OllamaAnswers {
    try { $null = Invoke-RestMethod -Uri 'http://127.0.0.1:11434/api/tags' -TimeoutSec 2; return $true } catch { return $false }
}
function Assert-InVibeScanJob {
    param([int]$OwnerPid, $Procs, [string]$What)
    $job = [VibeCI.JobQuery]::Open("VibeScan-job-$OwnerPid")
    if ($job -eq [IntPtr]::Zero) { throw "could not open the job VibeScan-job-$OwnerPid (Windows error $([VibeCI.JobQuery]::LastError))" }
    try {
        foreach ($p in @($Procs)) {
            $h = [System.Diagnostics.Process]::GetProcessById([int]$p.ProcessId).Handle
            $mine = [VibeCI.JobQuery]::InJob($h, $job)
            $any = [VibeCI.JobQuery]::InJob($h, [IntPtr]::Zero)
            Write-Host "[$Mode] $What pid $($p.ProcessId) (parent $($p.ParentProcessId)): in the VibeScan job VibeScan-job-$OwnerPid = $mine; in any job = $any"
            if (-not $any) { throw "$What pid $($p.ProcessId) is not in any job" }
            if (-not $mine) { throw "$What pid $($p.ProcessId) is outside run.ps1's kill-on-close job" }
        }
    } finally {
        [VibeCI.JobQuery]::Close($job)
    }
}
function Wait-Until {
    param([scriptblock]$Condition, [int]$Seconds, [string]$What)
    $deadline = (Get-Date).AddSeconds($Seconds)
    while ((Get-Date) -lt $deadline) {
        if (& $Condition) { return }
        Start-Sleep -Milliseconds 500
    }
    throw "timed out after $Seconds s waiting for $What"
}

if (Test-Path -LiteralPath $logFile) { Remove-Item -LiteralPath $logFile -Force }
$siteDir = Join-Path $env:RUNNER_TEMP 'vs-ci-site'
if ($Grandchild) {
    # Standard Python mechanism, nothing in the product: the first interpreter that starts with
    # VS_CI_GRANDCHILD=1 (the backend's real interpreter) spawns a sleeper the way run_hardened() spawns a scanner,
    # through the venv python.exe launcher and with CREATE_NEW_PROCESS_GROUP, and drops the variable so nothing else does.
    New-Item -ItemType Directory -Force -Path $siteDir | Out-Null
    $siteCode = @(
        'import os, subprocess, sys',
        'if os.environ.pop("VS_CI_GRANDCHILD", "") == "1":',
        '    subprocess.Popen([sys.executable, "-c", "import time; time.sleep(600)  # vibescan-ci-grandchild"],',
        '                     stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True,',
        '                     creationflags=subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP)'
    ) -join "`n"
    [System.IO.File]::WriteAllText((Join-Path $siteDir 'sitecustomize.py'), $siteCode + "`n", (New-Object System.Text.UTF8Encoding $false))
    $env:PYTHONPATH = $siteDir
    $env:VS_CI_GRANDCHILD = '1'
}
if (Test-Path -LiteralPath $lockFile) { Remove-Item -LiteralPath $lockFile -Force }
if ((Get-Uvicorn).Count -gt 0) { throw 'a uvicorn process is already running before the check started' }
if ((Get-Sleepers).Count -gt 0) { throw 'a grandchild sleeper is already running before the check started' }
if ($Ollama) {
    if ((Get-StandIn).Count -gt 0) { throw 'an ollama.exe is already running before the check started' }
    if (Test-OllamaAnswers) { throw 'something already answers on 127.0.0.1:11434, run.ps1 would reuse it instead of starting the stand-in' }
    if (-not (Test-Path -LiteralPath (Join-Path $Root '.tools\ollama\ollama.exe'))) { throw 'the stand-in .tools\ollama\ollama.exe is missing' }
    $seenFile = Join-Path $Root '.tools\ollama\seen.txt'
    if (Test-Path -LiteralPath $seenFile) { Remove-Item -LiteralPath $seenFile -Force }
    foreach ($name in @('ollama.log', 'ollama.err')) {
        $stale = Join-Path $Root "data\logs\$name"
        if (Test-Path -LiteralPath $stale) { Remove-Item -LiteralPath $stale -Force }
    }
}
if ($PreLockText) {
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $lockFile) | Out-Null
    [System.IO.File]::WriteAllText($lockFile, $PreLockText + "`n", (New-Object System.Text.UTF8Encoding $false))
    Write-Host "[$Mode] pre-written lock: $PreLockText"
}

# cmd.exe only redirects the output; powershell.exe, run.ps1 and uvicorn share its (hidden) console.
# After run.ps1 ends cmd appends RUNEXIT=<exit code of powershell.exe> to the log.
$inner = '"' + $psExe + '" -NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $Root 'run.ps1') + '" -NoBrowser > "' + $logFile + '" 2>&1 & echo RUNEXIT=!errorlevel! >> "' + $logFile + '"'
$wrapper = Start-Process -FilePath "$env:SystemRoot\System32\cmd.exe" -ArgumentList ('/d /v:on /s /c "' + $inner + '"') `
    -WorkingDirectory $Root -WindowStyle Hidden -PassThru
Remove-Item -LiteralPath 'Env:\PYTHONPATH', 'Env:\VS_CI_GRANDCHILD' -ErrorAction SilentlyContinue
$failed = $null
try {
    Write-Host "[$Mode] started cmd wrapper pid $($wrapper.Id); waiting for VibeScan to answer"
    $url = ''
    Wait-Until -Seconds 120 -What 'the "VibeScan is running at" line' -Condition {
        if ($wrapper.HasExited) { throw "run.ps1 exited early with code $($wrapper.ExitCode)" }
        if (Test-Path -LiteralPath $logFile) {
            $raw = Get-Content -LiteralPath $logFile -Raw
            if ($raw) {
                $m = [regex]::Match($raw, 'VibeScan is running at (http://127\.0\.0\.1:\d+)')
                if ($m.Success) { $script:url = $m.Groups[1].Value; return $true }
            }
        }
        return $false
    }
    # run.ps1 prints its final "press Ctrl-C" line after the job check, so wait for it before judging the log.
    Wait-Until -Seconds 30 -What 'the "press Ctrl-C to stop" line' -Condition {
        (Test-Path -LiteralPath $logFile) -and ((Get-Content -LiteralPath $logFile -Raw) -like '*press Ctrl-C to stop*')
    }
    $startLog = Get-Content -LiteralPath $logFile -Raw
    foreach ($bad in @('closing this window may leave scanner processes running', 'could not add pid', 'could not create a job object')) {
        if ($startLog -like "*$bad*") { throw "the run log has an unexpected job warning: $bad" }
    }
    Write-Host "[$Mode] the job warnings are absent from the run log"
    $code = (Invoke-WebRequest -Uri "$url/api/health" -UseBasicParsing -TimeoutSec 10).StatusCode
    Write-Host "[$Mode] GET $url/api/health -> $code"
    if ($code -ne 200) { throw "/api/health answered $code" }
    if ((Get-Uvicorn).Count -lt 1) { throw 'no uvicorn process found while VibeScan is running' }
    if (-not (Test-Path -LiteralPath $lockFile)) { throw 'data\run.lock is missing while VibeScan is running' }
    $lockText = (Get-Content -LiteralPath $lockFile -Raw)
    $lockMatch = [regex]::Match($lockText, '^pid=(\d+) start=\d+ kind=run\s*$')
    if (-not $lockMatch.Success) { throw "data\run.lock is not in the pid/start/kind format: $lockText" }
    $lockPid = [int]$lockMatch.Groups[1].Value
    Write-Host "[$Mode] data\run.lock: $($lockText.Trim())"
    Assert-InVibeScanJob -OwnerPid $lockPid -Procs (Get-Uvicorn) -What 'uvicorn'
    if ($Grandchild) {
        Wait-Until -Seconds 30 -What 'the grandchild sleeper to appear' -Condition { (Get-Sleepers).Count -ge 1 }
        Assert-InVibeScanJob -OwnerPid $lockPid -Procs (Get-Sleepers) -What 'grandchild sleeper'
    }
    if ($Ollama) {
        $standIn = @(Get-StandIn)
        if ($standIn.Count -ne 1) { throw "expected exactly one ollama.exe (the stand-in), found $($standIn.Count)" }
        $standInPath = Join-Path $Root '.tools\ollama\ollama.exe'
        Write-Host "[$Mode] ollama.exe pid $($standIn[0].ProcessId) runs $($standIn[0].ExecutablePath)"
        if ($standIn[0].ExecutablePath -ine $standInPath) { throw "the running ollama.exe is not the stand-in under .tools\ollama: $($standIn[0].ExecutablePath)" }
        $startLog = Get-Content -LiteralPath $logFile -Raw
        if ($startLog -like '*reusing the running Ollama*') { throw 'run.ps1 reused an Ollama instead of starting the bundled one' }
        if ($startLog -notlike "*Ollama started (pid $($standIn[0].ProcessId))*") { throw "the run log lacks: Ollama started (pid $($standIn[0].ProcessId))" }
        foreach ($bad in @('Ollama did not answer within 30 s', 'is not available in this Ollama', 'Ollama is not installed', 'is incomplete')) {
            if ($startLog -like "*$bad*") { throw "the run log has an unexpected Ollama warning: $bad" }
        }
        Write-Host "[$Mode] run.log: Ollama started (pid $($standIn[0].ProcessId)); the health poll passed; no Ollama warning"
        Assert-InVibeScanJob -OwnerPid $lockPid -Procs $standIn -What 'bundled ollama stand-in'
        $tags = Invoke-RestMethod -Uri 'http://127.0.0.1:11434/api/tags' -TimeoutSec 5
        $tagNames = @($tags.models | ForEach-Object { [string]$_.name })
        Write-Host "[$Mode] GET /api/tags -> $($tagNames -join ', ')"
        if ($tagNames -notcontains 'qwen-ci:1b') { throw 'the stand-in does not list the marker model' }
        if (-not (Test-Path -LiteralPath $seenFile)) { throw 'the stand-in did not write seen.txt' }
        $seen = @{}
        foreach ($line in (Get-Content -LiteralPath $seenFile)) {
            $eq = $line.IndexOf('=')
            if ($eq -gt 0) { $seen[$line.Substring(0, $eq)] = $line.Substring($eq + 1) }
        }
        $seenText = ($seen.Keys | Sort-Object | ForEach-Object { $_ + '=' + $seen[$_] }) -join ' ; '
        Write-Host "[$Mode] stand-in saw: $seenText"
        $wantModels = Join-Path $Root 'data\models'
        if ($seen['OLLAMA_MODELS'] -ine $wantModels) { throw "OLLAMA_MODELS reached the stand-in as [$($seen['OLLAMA_MODELS'])], expected [$wantModels]" }
        if ($seen['OLLAMA_HOST'] -ne '127.0.0.1:11434') { throw "OLLAMA_HOST reached the stand-in as [$($seen['OLLAMA_HOST'])]" }
        if ($seen['OLLAMA_NO_CLOUD'] -ne '1') { throw "OLLAMA_NO_CLOUD reached the stand-in as [$($seen['OLLAMA_NO_CLOUD'])]" }
        if ($seen['args'] -ne 'serve') { throw "the stand-in was started with [$($seen['args'])], expected serve" }
        if (([string]$seen['cwd']).TrimEnd('\') -ine $Root.TrimEnd('\')) { throw "the stand-in ran in [$($seen['cwd'])], expected the repo root [$Root]" }
        Write-Host "[$Mode] OK: OLLAMA_MODELS = $wantModels reached the stand-in, started with 'serve' in the repo root"
        $ollamaOut = Join-Path $Root 'data\logs\ollama.log'
        $ollamaErr = Join-Path $Root 'data\logs\ollama.err'
        foreach ($f in @($ollamaOut, $ollamaErr)) { if (-not (Test-Path -LiteralPath $f)) { throw "$f was not created" } }
        $outText = Get-Content -LiteralPath $ollamaOut -Raw
        $errText = Get-Content -LiteralPath $ollamaErr -Raw
        Write-Host "[$Mode] data\logs\ollama.log: $($outText.Trim())"
        Write-Host "[$Mode] data\logs\ollama.err: $($errText.Trim())"
        if ($outText -notlike '*fake ollama listening on 127.0.0.1:11434*') { throw 'data\logs\ollama.log lacks the stand-in stdout line' }
        if ($errText -notlike '*fake ollama stderr line*') { throw 'data\logs\ollama.err lacks the stand-in stderr line' }
        Write-Host "[$Mode] OK: the stand-in's stdout and stderr reached data\logs\ollama.log and ollama.err"
    }
    if ($PreLockText -and $lockText.Trim() -eq $PreLockText) { throw 'the pre-written lock was not replaced by run.ps1' }
    if ($ExpectInLog) {
        $text = Get-Content -LiteralPath $logFile -Raw
        if ($text -notlike "*$ExpectInLog*") { throw "the run log does not contain: $ExpectInLog" }
        Write-Host "[$Mode] run log contains: $ExpectInLog"
    }

    if ($Mode -eq 'ctrl-c') {
        Write-Host "[$Mode] sending Ctrl+C to the console of pid $($wrapper.Id)"
        $helper = Start-Process -FilePath $psExe -NoNewWindow -Wait -PassThru `
            -ArgumentList ('-NoProfile -ExecutionPolicy Bypass -File "' + (Join-Path $here 'send-ctrl-c.ps1') + '" -TargetPid ' + $wrapper.Id)
        if ($helper.ExitCode -ne 0) { throw 'could not deliver Ctrl+C' }
        Wait-Until -Seconds 60 -What 'run.ps1 to stop after Ctrl+C' -Condition { $wrapper.HasExited }
        if (Test-Path -LiteralPath $lockFile) { throw 'data\run.lock is still there after Ctrl+C' }
        $logText = Get-Content -LiteralPath $logFile -Raw
        $exitMatch = [regex]::Match($logText, 'RUNEXIT=(-?\d+)')
        $seen = 'unknown (cmd.exe did not get to report it)'
        if ($exitMatch.Success) { $seen = $exitMatch.Groups[1].Value }
        Write-Host "[$Mode] run.ps1 exit code after Ctrl+C: $seen (cmd wrapper exit code $($wrapper.ExitCode))"
        if ($ExpectExit) {
            $actual = if ($exitMatch.Success) { $exitMatch.Groups[1].Value } else { [string]$wrapper.ExitCode }
            if ($actual -ne $ExpectExit) { throw "run.ps1 exited with $actual after Ctrl+C, expected $ExpectExit" }
        }
    } else {
        Write-Host "[$Mode] killing run.ps1 (pid $lockPid) without touching its children"
        Stop-Process -Id $lockPid -Force
    }
    $grace = 20
    if ($Mode -eq 'kill') { $grace = 5 }  # the job is torn down by the system at once; nothing should linger
    Wait-Until -Seconds $grace -What 'every uvicorn process to be gone' -Condition { (Get-Uvicorn).Count -eq 0 }
    Write-Host "[$Mode] OK: no uvicorn left within $grace s"
    if ($Grandchild) {
        Wait-Until -Seconds $grace -What 'the grandchild sleeper to be gone' -Condition { (Get-Sleepers).Count -eq 0 }
        Write-Host "[$Mode] OK: the grandchild sleeper is gone within $grace s"
    }
    if ($Ollama) {
        Wait-Until -Seconds $grace -What 'the stand-in ollama.exe to be gone' -Condition { (Get-StandIn).Count -eq 0 }
        Write-Host "[$Mode] OK: the bundled Ollama stand-in is gone within $grace s"
        if (Test-OllamaAnswers) { throw 'something still answers on 11434 after run.ps1 stopped' }
    }
} catch {
    $failed = $_
} finally {
    Write-Host "----- [$Mode] run.ps1 output -----"
    if (Test-Path -LiteralPath $logFile) { Get-Content -LiteralPath $logFile | ForEach-Object { Write-Host $_ } }
    Write-Host '----- end -----'
    foreach ($p in ((Get-Uvicorn) + (Get-Sleepers))) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue }
    if ($Ollama) { foreach ($p in (Get-StandIn)) { Stop-Process -Id $p.ProcessId -Force -ErrorAction SilentlyContinue } }
    if (-not $wrapper.HasExited) { Stop-Process -Id $wrapper.Id -Force -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath $lockFile) { Remove-Item -LiteralPath $lockFile -Force -ErrorAction SilentlyContinue }
}
if ($failed) { Write-Host "FAILED: $($failed.Exception.Message)"; exit 1 }
