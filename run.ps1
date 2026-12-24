<#
.SYNOPSIS
  Start VibeScan: Ollama (reused or started), the backend on 127.0.0.1, and your browser. Windows PowerShell 5.1 compatible.

.DESCRIPTION
  Usage (double-click run.cmd, or from a terminal):
    powershell -NoProfile -ExecutionPolicy Bypass -File run.ps1 [-DryRun] [-NoBrowser]

  -DryRun     check .setup-done and the lock, then print the remaining steps without starting anything
  -NoBrowser  do not open the browser (prints the URL instead)

  Ctrl-C stops the backend, and Ollama only if this script started it. Closing the window does the
  same: the backend and an Ollama started here run inside a Windows job object that the system
  tears down when this script's process ends. Never calls uv.
#>
[CmdletBinding()]
param(
    [switch]$DryRun,
    [switch]$NoBrowser
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
# A PowerShell 7 parent (pwsh, some CI shells) leaves its PSModulePath in the environment; Windows
# PowerShell 5.1 then cannot autoload Microsoft.PowerShell.Utility and Get-FileHash vanishes.
# Rebuild the stock 5.1 module path. Skipped when this runs under PowerShell 6+.
if ($PSVersionTable.PSVersion.Major -lt 6) {
    $env:PSModulePath = (Join-Path $HOME 'Documents\WindowsPowerShell\Modules') + ';' + (Join-Path $env:ProgramFiles 'WindowsPowerShell\Modules') + ';' + (Join-Path $PSHOME 'Modules')
}
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }

$RepoRoot = $PSScriptRoot
$CommonLib = Join-Path $RepoRoot 'scripts\windows\vibescan-common.ps1'
if (-not (Test-Path -LiteralPath $CommonLib)) {
    Write-Host '[run] ERROR: scripts\windows\vibescan-common.ps1 is missing. Extract the whole ZIP (all folders) and run run.cmd from the extracted folder.' -ForegroundColor Red
    exit 2
}
. $CommonLib
$Backend = Join-Path $RepoRoot 'backend'
$DataDir = [Environment]::GetEnvironmentVariable('VIBESCAN_DATA_DIR')
if (-not $DataDir) { $DataDir = Join-Path $RepoRoot 'data' }
$VenvPy = Join-Path $Backend '.venv\Scripts\python.exe'
$OllamaUrl = 'http://127.0.0.1:11434'
$OllamaExe = Join-Path $RepoRoot '.tools\ollama\ollama.exe'
$OllamaComplete = Join-Path $RepoRoot '.tools\ollama\.complete'
$LockFile = Join-Path $DataDir 'run.lock'
$MarkerFile = Join-Path $RepoRoot '.setup-done'

# OLLAMA_MODELS is deliberately NOT set here: it is applied only to an Ollama this script starts
# (see Start-OllamaProcess), never to one that is already running or that setup reused.
$env:OLLAMA_NO_CLOUD = '1'
$env:OLLAMA_NUM_PARALLEL = '1'
$env:OLLAMA_MAX_LOADED_MODELS = '1'
$env:OLLAMA_HOST = '127.0.0.1:11434'
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'

$script:Port = 0
$script:BackendProc = $null
$script:OllamaProc = $null
$script:StartedOllama = $false
$script:HaveLock = $false
$script:Marker = $null

# ---------------------------------------------------------------- helpers

function Write-Run { param([string]$Message) Write-Host "[run] $Message" }
function Write-RunWarn { param([string]$Message) Write-Host "[run] WARNING: $Message" -ForegroundColor Yellow }
function Write-Detail { param([string]$Message) Write-Host "  -> $Message" }
function Write-Step {
    param([int]$Number, [string]$Name)
    if ($DryRun) { Write-Host "[dry-run] step ${Number}: $Name" } else { Write-Run "step ${Number}: $Name" }
}
function Stop-Run {
    param([int]$Code, [string]$Message)
    Write-Host "[run] ERROR: $Message" -ForegroundColor Red
    exit $Code
}
function Start-JobSupport {
    # Best effort: without it Ctrl-C still cleans up, only closing the window can leave processes behind.
    if (-not (Initialize-JobObject)) {
        Write-RunWarn 'could not create a job object; if you close this window instead of pressing Ctrl-C, stop VibeScan from Task Manager (python.exe, ollama.exe)'
    }
}
function Confirm-StartedInJob {
    # Start-ProcessInJob starts the child suspended and assigns it before it runs; $script:StartedInJob says how that went.
    param($Proc)
    if ($script:JobReady -and -not $script:StartedInJob) {
        Write-RunWarn "could not add pid $($Proc.Id) to the job object$(Get-StartedInJobDetail); closing this window may leave it running"
    }
}
function Test-BackendInJob {
    # The backend is started suspended inside the job, so the interpreter its python.exe launcher starts nests under
    # our job and should never be outside it. If one still is, say so; do nothing heavier.
    if (-not $script:JobReady) { return }
    $outside = @(Get-ProcessesOutsideJob -Proc $script:BackendProc)
    if ($outside.Count -gt 0) {
        Write-RunWarn 'closing this window may leave scanner processes running; use Ctrl+C to stop VibeScan'
    }
}
function Get-FileSha256Lower { param([string]$Path) return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
function Test-OllamaReachable {
    try { $null = Invoke-RestMethod -Uri "$OllamaUrl/api/tags" -TimeoutSec 2; return $true } catch { return $false }
}

# ---------------------------------------------------------------- steps

function Test-Setup {
    Write-Step 1 'check .setup-done against backend\uv.lock'
    if (-not (Test-Path -LiteralPath $MarkerFile)) { Stop-Run 2 'VibeScan is not set up yet. Run setup.cmd first.' }
    if (-not (Test-Path -LiteralPath $VenvPy)) { Stop-Run 2 'backend\.venv is missing. Run setup.cmd again.' }
    if (-not (Test-Path -LiteralPath (Join-Path $DataDir 'capabilities.json'))) {
        Stop-Run 2 'data\capabilities.json is missing (setup did not finish its scanner checks). Run setup.cmd again.'
    }
    $have = ''
    try {
        $doc = Get-Content -LiteralPath $MarkerFile -Raw | ConvertFrom-Json
        $have = [string]$doc.uv_lock_sha256
        $script:Marker = $doc
    } catch { $have = '' }
    $want = Get-FileSha256Lower (Join-Path $Backend 'uv.lock')
    if (-not $have -or $have.ToLowerInvariant() -ne $want) {
        Stop-Run 2 'backend\uv.lock changed since setup (dependencies were updated). Run setup.cmd again.'
    }
    Write-Detail 'ok'
}

function Lock-Instance {
    Write-Step 2 "single-instance lock $LockFile"
    $status = Get-LockStatus -LockFile $LockFile
    if ($status -eq 'free') {
        Write-Detail 'free'
    } elseif ($status -like 'stale *') {
        Write-Detail "stale lock ($($status.Substring(6))); reclaiming it"
    } else {
        $parts = $status.Split(' ')
        $note = Get-LockNote -Parts $parts
        if ($parts[2] -eq 'setup') { Stop-Run 3 "setup is still running (pid $($parts[1]))$note. Wait for it to finish, then start VibeScan again." }
        Stop-Run 3 "VibeScan is already running (pid $($parts[1]))$note. Use that window, or stop it first. If no VibeScan window is open, delete $LockFile."
    }
    if ($DryRun) { return }
    Write-OwnLock -LockFile $LockFile -Kind 'run'
    $script:HaveLock = $true
}

function Unlock-Instance {
    if (-not $script:HaveLock) { return }
    Remove-OwnLock -LockFile $LockFile
    $script:HaveLock = $false
}

function Get-MarkerModelsDir {
    # The models dir to give an Ollama this script starts, or '' when setup reused someone else's Ollama (its own
    # store, so OLLAMA_MODELS must stay unset). The marker stores only a flag, never an absolute path: the folder
    # may have been moved since setup, and the models always live in <data>\models.
    # Markers from older setups are understood too (see Test-MarkerModelsInData).
    if (Test-MarkerModelsInData -Marker $script:Marker) { return (Join-Path $DataDir 'models') }
    return ''
}

function Get-OllamaEnvText {
    $text = 'OLLAMA_NO_CLOUD=1 OLLAMA_NUM_PARALLEL=1 OLLAMA_MAX_LOADED_MODELS=1'
    $models = Get-MarkerModelsDir
    if ($models) { $text += ' OLLAMA_MODELS=' + $models } else { $text += ' (OLLAMA_MODELS stays unset: setup reused an Ollama with its own models store)' }
    return $text
}

function Start-OllamaProcess {
    param([string]$Exe)
    $logs = Join-Path $DataDir 'logs'
    New-Item -ItemType Directory -Force -Path $logs | Out-Null
    $modelsDir = Get-MarkerModelsDir
    $prev = $env:OLLAMA_MODELS
    if ($modelsDir) { $env:OLLAMA_MODELS = $modelsDir }
    try {
        # Same console as this window (no window of its own), started suspended inside the kill-on-close job.
        return Start-ProcessInJob -Exe $Exe -Arguments @('serve') -WorkingDirectory $RepoRoot `
            -StdoutFile (Join-Path $logs 'ollama.log') -StderrFile (Join-Path $logs 'ollama.err')
    } finally {
        if ($null -eq $prev) { Remove-Item -LiteralPath 'Env:\OLLAMA_MODELS' -ErrorAction SilentlyContinue } else { $env:OLLAMA_MODELS = $prev }
    }
}

function Test-ModelAvailable {
    $model = ''
    if ($script:Marker -and $script:Marker.model) { $model = [string]$script:Marker.model }
    if (-not $model) { return }
    $names = @()
    try {
        $tags = Invoke-RestMethod -Uri "$OllamaUrl/api/tags" -TimeoutSec 5
        foreach ($m in @($tags.models)) { $names += [string]$m.name }
    } catch { return }
    if ($names -notcontains $model) {
        Write-RunWarn "Model $model is not available in this Ollama - run setup.cmd again. Continuing without AI explanations."
    }
}

function Confirm-Ollama {
    Write-Step 3 "ensure Ollama (reuse $OllamaUrl or start .tools\ollama\ollama.exe serve with $(Get-OllamaEnvText))"
    if ($DryRun) {
        if (Test-OllamaReachable) { Write-Detail 'Ollama already answers; would reuse it' }
        else { Write-Detail 'nothing answers; would start ollama serve (no new window, inside the job object) and wait <= 30 s' }
        return
    }
    if (Test-OllamaReachable) { Write-Run "reusing the running Ollama at $OllamaUrl"; Test-ModelAvailable; return }
    $exe = ''
    if ((Test-Path -LiteralPath $OllamaExe) -and (Test-Path -LiteralPath $OllamaComplete)) {
        $exe = $OllamaExe
    } else {
        # setup writes .complete last; ollama.exe without it is a half-unpacked install, never trusted.
        if (Test-Path -LiteralPath $OllamaExe) { Write-RunWarn '.tools\ollama is incomplete (no .complete marker); ignoring it. Run setup.cmd again to install Ollama.' }
        $cmd = Get-Command ollama -ErrorAction SilentlyContinue
        if ($cmd) { $exe = $cmd.Source }
    }
    if (-not $exe) {
        Write-RunWarn 'Ollama is not installed; AI explanations will be unavailable (run setup.cmd to install it)'
        return
    }
    $script:OllamaProc = Start-OllamaProcess -Exe $exe
    $script:StartedOllama = $true
    Confirm-StartedInJob $script:OllamaProc
    for ($i = 0; $i -lt 30; $i++) {
        if (Test-OllamaReachable) { Write-Run "Ollama started (pid $($script:OllamaProc.Id))"; Test-ModelAvailable; return }
        if ($script:OllamaProc.HasExited) { break }
        Start-Sleep -Seconds 1
    }
    Write-RunWarn 'Ollama did not answer within 30 s; starting the backend anyway (AI explanations unavailable until it does)'
}

function Test-PortFree {
    param([int]$Port)
    $listener = New-Object System.Net.Sockets.TcpListener -ArgumentList ([System.Net.IPAddress]::Loopback), $Port
    try {
        $listener.ExclusiveAddressUse = $true
        $listener.Start()
        $listener.Stop()
        return $true
    } catch {
        return $false
    }
}

function Select-Port {
    Write-Step 4 'pick the first free port in 8000-8010'
    if ($DryRun) { Write-Detail 'would bind 127.0.0.1:8000..8010 with a TcpListener and keep the first that succeeds'; return }
    for ($p = 8000; $p -le 8010; $p++) {
        if (Test-PortFree -Port $p) { $script:Port = $p; Write-Detail "port $p"; return }
    }
    Stop-Run 4 'no free port between 8000 and 8010; close other local servers and try again'
}

function Start-Backend {
    $portText = '<port>'
    if ($script:Port -gt 0) { $portText = "$($script:Port)" }
    Write-Step 5 "start $VenvPy -m uvicorn app.main:app --host 127.0.0.1 --port $portText"
    if ($DryRun) { return }
    # Suspended, into the job, then resumed: the venv launcher's own job nests under ours (see vibescan-common.ps1).
    $script:BackendProc = Start-ProcessInJob -Exe $VenvPy -WorkingDirectory $Backend `
        -Arguments @('-m', 'uvicorn', 'app.main:app', '--host', '127.0.0.1', '--port', "$($script:Port)")
    Confirm-StartedInJob $script:BackendProc
}

function Wait-HealthAndOpen {
    Write-Step 6 'wait for /api/health (<= 60 s) and open the browser'
    if ($DryRun) {
        if ($NoBrowser) { Write-Detail 'would print the URL (-NoBrowser)' } else { Write-Detail 'would open the URL with Start-Process (default browser)' }
        return
    }
    $url = "http://127.0.0.1:$($script:Port)"
    for ($i = 0; $i -lt 60; $i++) {
        $ok = $false
        try { $null = Invoke-RestMethod -Uri "$url/api/health" -TimeoutSec 2; $ok = $true } catch { $ok = $false }
        if ($ok) {
            Write-Host "[run] VibeScan is running at $url" -ForegroundColor Green
            Test-BackendInJob
            if ($NoBrowser) { Write-Run "open $url in your browser" }
            else { try { Start-Process $url } catch { Write-Run "open $url in your browser" } }
            return
        }
        if ($script:BackendProc.HasExited) { Stop-Run 5 'the backend exited before answering /api/health; see the output above' }
        Start-Sleep -Seconds 1
    }
    Stop-Run 5 'the backend did not answer /api/health within 60 s'
}

function Stop-Everything {
    # Ctrl-C reaches uvicorn too (shared console); give it 5 s to shut down cleanly, then kill the tree.
    Stop-ProcessTree -Proc $script:BackendProc -GraceSeconds 5
    if ($script:StartedOllama) { Stop-ProcessTree -Proc $script:OllamaProc }
    Unlock-Instance
}

# ---------------------------------------------------------------- main

$exitCode = 0
try {
    Test-Setup
    Lock-Instance
    if (-not $DryRun) { Start-JobSupport }
    Confirm-Ollama
    Select-Port
    Start-Backend
    Wait-HealthAndOpen
    Write-Step 7 "on exit: stop uvicorn (taskkill /T), stop Ollama only if this script started it, remove $LockFile"
    if ($DryRun) {
        Write-Host '[dry-run] nothing was started'
    } else {
        Write-Run 'press Ctrl-C to stop (closing this window also stops VibeScan and anything it started)'
        Wait-Process -Id $script:BackendProc.Id -ErrorAction SilentlyContinue
        # Getting here without Ctrl-C means the backend died after it had started: say so and fail.
        # 0 and 0xC000013A (STATUS_CONTROL_C_EXIT) are the clean exits after Ctrl-C reached it.
        if ($script:BackendProc.HasExited) {
            $backendCode = [int]$script:BackendProc.ExitCode
            if (@(0, -1073741510, 130) -notcontains $backendCode) {
                Write-Host "[run] ERROR: the backend stopped unexpectedly (exit code $backendCode); see the output above" -ForegroundColor Red
                $exitCode = 6
            }
        }
    }
} catch {
    Write-Host "[run] ERROR: $($_.Exception.Message)" -ForegroundColor Red
    $exitCode = 1
} finally {
    Stop-Everything
    if (-not $DryRun) { Write-Run 'stopped' }
}
exit $exitCode
