<#
.SYNOPSIS
  VibeScan one-time setup for Windows 10 (22H2+) and Windows 11, x64. Windows PowerShell 5.1 compatible.

.DESCRIPTION
  Usage (double-click setup.cmd, or from a terminal):
    powershell -NoProfile -ExecutionPolicy Bypass -File setup.ps1 [-Force] [-SkipModel] [-DryRun] [-EnableLongPaths]

  -Force            redo every step even if .setup-done matches backend\uv.lock
  -SkipModel        do not pull or calibrate the Ollama model
  -DryRun           print each step without downloading, installing or writing anything
  -EnableLongPaths  set HKLM LongPathsEnabled=1 (asks for admin approval); otherwise asked once at the end

  Everything is logged to <repo>\setup.log. Safe to re-run; every step checks before it acts.
  Refuses to run while VibeScan (or another setup) is running (data\run.lock held by a live PowerShell), and holds that
  lock itself while it works so run.cmd waits.
  VIBESCAN_NO_PAUSE=1 (set by CI) skips the optional long-paths question.
#>
[CmdletBinding()]
param(
    [switch]$Force,
    [switch]$SkipModel,
    [switch]$DryRun,
    [switch]$EnableLongPaths
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
# A PowerShell 7 parent (pwsh, some CI shells) leaves its PSModulePath in the environment; Windows
# PowerShell 5.1 then cannot autoload Microsoft.PowerShell.Utility and Get-FileHash vanishes.
# Rebuild the stock 5.1 module path. Skipped when this runs under PowerShell 6+.
if ($PSVersionTable.PSVersion.Major -lt 6) {
    $env:PSModulePath = (Join-Path $HOME 'Documents\WindowsPowerShell\Modules') + ';' + (Join-Path $env:ProgramFiles 'WindowsPowerShell\Modules') + ';' + (Join-Path $PSHOME 'Modules')
}
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
try { [Console]::OutputEncoding = [System.Text.Encoding]::UTF8 } catch { }

$RepoRoot = $PSScriptRoot
$CommonLib = Join-Path $RepoRoot 'scripts\windows\vibescan-common.ps1'
if (-not (Test-Path -LiteralPath $CommonLib)) {
    Write-Host '[setup] ERROR: scripts\windows\vibescan-common.ps1 is missing. Extract the whole ZIP (all folders) and run setup.cmd from the extracted folder.' -ForegroundColor Red
    exit 1
}
. $CommonLib
$Backend = Join-Path $RepoRoot 'backend'
$DataDir = [Environment]::GetEnvironmentVariable('VIBESCAN_DATA_DIR')
if (-not $DataDir) { $DataDir = Join-Path $RepoRoot 'data' }
$VenvPy = Join-Path $Backend '.venv\Scripts\python.exe'
$ScriptsDir = Join-Path $RepoRoot 'scripts'
$OllamaUrl = 'http://127.0.0.1:11434'
$MinOllama = [version]'0.40.4'
$script:OllamaTooOld = $false
$OllamaDir = Join-Path $RepoRoot '.tools\ollama'
$OllamaExe = Join-Path $OllamaDir 'ollama.exe'
$OllamaZipUrl = 'https://ollama.com/download/ollama-windows-amd64.zip'
$OllamaZipUrlArm = 'https://ollama.com/download/ollama-windows-arm64.zip'
$UvVersion = '0.11.14'
$UvInstallUrl = "https://astral.sh/uv/$UvVersion/install.ps1"
$MinUv = [version]'0.11.0'
$MinFreeGb = 15
if ($env:VIBESCAN_MIN_FREE_GB -match '^\d+$') { $MinFreeGb = [int]$env:VIBESCAN_MIN_FREE_GB }  # advanced / test override
$LockFile = Join-Path $DataDir 'run.lock'
$LogFile = Join-Path $RepoRoot 'setup.log'
$MarkerFile = Join-Path $RepoRoot '.setup-done'
$SmokeDir = Join-Path $Backend 'tests\fixtures\smoke'
$OllamaEnvText = 'OLLAMA_NO_CLOUD=1 OLLAMA_NUM_PARALLEL=1 OLLAMA_MAX_LOADED_MODELS=1 OLLAMA_MODELS=' + (Join-Path $DataDir 'models')
# The module form of the Semgrep launcher is deprecated in Semgrep 1.181; this is the sanctioned entrypoint.
$SemgrepEntry = 'from semgrep.console_scripts.entrypoint import main; main()'

# Environment for every child process this script starts (Ollama server + CLI, scanners, scripts).
$env:OLLAMA_NO_CLOUD = '1'
$env:OLLAMA_NUM_PARALLEL = '1'
$env:OLLAMA_MAX_LOADED_MODELS = '1'
# OLLAMA_MODELS only matters for an Ollama this script starts (and the CLI client); a reused Ollama keeps its own store.
$env:OLLAMA_MODELS = Join-Path $DataDir 'models'
$env:OLLAMA_HOST = '127.0.0.1:11434'
$env:SEMGREP_SEND_METRICS = 'off'
$env:SEMGREP_ENABLE_VERSION_CHECK = '0'
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'

$script:HaveLock = $false
$script:StartedOllama = $false
$script:OllamaProc = $null
$script:OllamaReused = $false
$script:OllamaModelsDir = ''
$script:ArmWindows = $false
$script:ModelTag = ''
$script:PythonVersion = ''
$script:BanditVersion = ''
$script:SemgrepVersion = ''
$script:OllamaVersion = ''

# ---------------------------------------------------------------- helpers

function Get-UtcStamp { return (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }

function Write-Log {
    param([string]$Message, [string]$Level = 'INFO')
    $line = "[setup] $Message"
    $color = 'Gray'
    if ($Level -eq 'WARN') { $line = "[setup] WARNING: $Message"; $color = 'Yellow' }
    if ($Level -eq 'ERROR') { $line = "[setup] ERROR: $Message"; $color = 'Red' }
    if ($Level -eq 'OK') { $color = 'Green' }
    Write-Host $line -ForegroundColor $color
    if (-not $DryRun) {
        $stamp = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        Add-Content -LiteralPath $LogFile -Value "$stamp $line" -Encoding UTF8
    }
}

function Write-Dry { param([string]$Message) Write-Host "  would $Message" }

function Write-DryCmd { param([string[]]$Argv) Write-Host ('  would run: ' + (ConvertTo-CommandLine $Argv)) }

function Invoke-Cleanup {
    # Stop setup's own Ollama first, then release the lock: a run.cmd that starts in between would otherwise
    # reuse an Ollama that is about to be killed.
    if ($script:StartedOllama -and $script:OllamaProc) {
        Stop-ProcessTree -Proc $script:OllamaProc
        $script:StartedOllama = $false
    }
    if ($script:HaveLock) {
        Remove-OwnLock -LockFile $LockFile
        $script:HaveLock = $false
    }
}

function Stop-Setup {
    param([string]$Message)
    Write-Log $Message 'ERROR'
    Write-Host "[setup] Full log: $LogFile" -ForegroundColor Red
    Invoke-Cleanup
    exit 1
}

function Invoke-Native {
    # Run a native program, stream its merged stdout/stderr to the console and the log, return exit code + lines.
    param([string]$Exe, [string[]]$Arguments = @(), [string]$WorkingDirectory = '')
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $collected = New-Object System.Collections.ArrayList
    $code = -1
    try {
        if ($WorkingDirectory) { Push-Location -LiteralPath $WorkingDirectory }
        try {
            $global:LASTEXITCODE = 0  # a native that never starts must not inherit the previous call's code
            & $Exe @Arguments 2>&1 | ForEach-Object {
                $text = "$_"
                [void]$collected.Add($text)
                Write-Host "    $text"
                if (-not $DryRun) { Add-Content -LiteralPath $LogFile -Value "    $text" -Encoding UTF8 }
            }
            $code = $LASTEXITCODE
        } finally {
            if ($WorkingDirectory) { Pop-Location }
        }
    } finally {
        $ErrorActionPreference = $prev
    }
    $lines = @($collected.ToArray())
    return New-Object PSObject -Property @{ ExitCode = $code; Lines = $lines; Output = ($lines -join "`n") }
}

function Invoke-NativeToFile {
    # Run a native program with stdout and stderr captured to separate files (keeps JSON output clean).
    param([string]$Exe, [string[]]$Arguments, [string]$StdoutPath, [string]$StderrPath, [string]$WorkingDirectory)
    $p = Start-Process -FilePath $Exe -ArgumentList (ConvertTo-CommandLine $Arguments) -WorkingDirectory $WorkingDirectory `
        -NoNewWindow -Wait -PassThru -RedirectStandardOutput $StdoutPath -RedirectStandardError $StderrPath
    return $p.ExitCode
}

function Get-FirstLine {
    param([string[]]$Lines)
    foreach ($l in $Lines) { if ($l.Trim()) { return $l.Trim() } }
    return ''
}

function ConvertTo-Semver {
    param([string]$Text)
    $m = [regex]::Match([string]$Text, '\d+\.\d+\.\d+')
    if ($m.Success) { return [version]$m.Value }
    return $null
}

function Get-FileSha256Lower { param([string]$Path) return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }

function Update-PathFromRegistry {
    $machine = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $user = [Environment]::GetEnvironmentVariable('Path', 'User')
    $localBin = Join-Path $env:USERPROFILE '.local\bin'
    $env:Path = (@($localBin, $machine, $user, $env:Path) | Where-Object { $_ }) -join ';'
}

function Test-OllamaReachable {
    try { $null = Invoke-RestMethod -Uri "$OllamaUrl/api/tags" -TimeoutSec 2; return $true } catch { return $false }
}

function Get-OllamaServerVersion {
    try { $v = Invoke-RestMethod -Uri "$OllamaUrl/api/version" -TimeoutSec 3; return [string]$v.version } catch { return '' }
}

function Test-MarkerCurrent {
    if (-not (Test-Path -LiteralPath $MarkerFile)) { return $false }
    if (-not (Test-Path -LiteralPath $VenvPy)) { return $false }
    if (-not (Test-Path -LiteralPath (Join-Path $DataDir 'capabilities.json'))) { return $false }
    try {
        $doc = Get-Content -LiteralPath $MarkerFile -Raw | ConvertFrom-Json
        $have = [string]$doc.uv_lock_sha256
    } catch { return $false }
    if (-not $have) { return $false }
    # On x64 Semgrep should have installed; a marker without it means the last run fell back (for example
    # after a network problem), so probe again instead of calling that good enough.
    $arch = $env:PROCESSOR_ARCHITECTURE
    if ($env:PROCESSOR_ARCHITEW6432) { $arch = $env:PROCESSOR_ARCHITEW6432 }
    if ($arch -eq 'AMD64' -and -not $doc.semgrep) { return $false }
    if ($have -ne (Get-FileSha256Lower (Join-Path $Backend 'uv.lock'))) { return $false }
    # The model the marker names must still be there, otherwise "run setup again" (what run.cmd tells the user)
    # would just print "already set up". No model (-SkipModel before or now) counts as current.
    #  - An Ollama answers: its /api/tags must list the model.
    #  - Nothing answers (the bundled .tools\ollama only runs under run.cmd, and setup refuses while run.cmd holds the
    #    lock, so this is the normal case) and the models are in data\models: the model's manifest must be on disk.
    #  - Nothing answers and setup had reused someone else's Ollama: its store cannot be checked, counts as current.
    if (-not $SkipModel -and $doc.model) {
        if (Test-OllamaReachable) {
            $names = $null
            try {
                $tags = Invoke-RestMethod -Uri "$OllamaUrl/api/tags" -TimeoutSec 5
                $names = @()
                foreach ($m in @($tags.models)) { $names += [string]$m.name }
            } catch { $names = $null }
            if ($null -ne $names -and $names -notcontains [string]$doc.model) {
                Write-Log "the model $($doc.model) is not in the Ollama that is running; running setup again to pull it"
                return $false
            }
        } elseif (Test-MarkerModelsInData -Marker $doc) {
            $manifest = Get-OllamaManifestPath -ModelsDir (Join-Path $DataDir 'models') -Model ([string]$doc.model)
            if (-not (Test-Path -LiteralPath $manifest -PathType Leaf)) {
                Write-Log "the model $($doc.model) is missing from $(Join-Path $DataDir 'models') (no manifest at $manifest); running setup again to pull it"
                return $false
            }
        }
    }
    return $true
}

function Invoke-Step {
    param([int]$Number, [string]$Name, [string]$FunctionName)
    # Test-only guard: a test that expects setup to stop early must never fall into real installs.
    if (-not $DryRun -and $Number -ge 2 -and $env:VIBESCAN_TEST_FORBID_INSTALL) {
        Stop-Setup "VIBESCAN_TEST_FORBID_INSTALL is set; refusing to run step $Number ($Name)"
    }
    if ($DryRun) {
        Write-Host "[dry-run] step ${Number}: $Name"
        & $FunctionName 'dry'
    } else {
        Write-Log "step ${Number}: $Name"
        & $FunctionName 'real'
    }
}

# ---------------------------------------------------------------- steps 1-4

function Get-FreeGb {
    param([string]$Path)
    try {
        $drive = New-Object System.IO.DriveInfo((Split-Path -Qualifier $Path))
        return [int][math]::Floor($drive.AvailableFreeSpace / 1GB)
    } catch { return -1 }
}

function Get-WorkspaceSrcPath {
    # Same shape as the backend's <data>\ws\<8 hex>\src prefix (see backend/app/intake/limits.py).
    return (Join-Path (Join-Path (Join-Path $DataDir 'ws') '12345678') 'src')
}

function Get-ScanPathBudget { return (259 - (Get-WorkspaceSrcPath).Length - 1) }

function Step-Preflight {
    param([string]$Mode)
    $arch = $env:PROCESSOR_ARCHITECTURE
    if ($env:PROCESSOR_ARCHITEW6432) { $arch = $env:PROCESSOR_ARCHITEW6432 }
    if ($Mode -eq 'dry') {
        Write-Dry 'check Windows 10 build 19045 (22H2) or newer, or Windows 11, via Get-CimInstance Win32_OperatingSystem'
        Write-Dry "check CPU architecture (PROCESSOR_ARCHITECTURE=$arch); ARM64 means Semgrep is unavailable"
        Write-Dry "check >= $MinFreeGb GB free disk on the repo drive $(Split-Path -Qualifier $RepoRoot) and on the data-dir drive"
        Write-Dry 'measure total RAM via Get-CimInstance Win32_ComputerSystem'
        Write-Dry "warn when the data folder path leaves a short scan path budget, or the repo is under OneDrive"
        Write-Dry "create data dir $DataDir (plus logs\ and models\)"
        Write-Dry 'Unblock-File on setup.ps1, run.ps1, setup.cmd, run.cmd'
        return
    }
    $os = Get-CimInstance Win32_OperatingSystem
    $build = [int]$os.BuildNumber
    if ($build -lt 19045) {
        Stop-Setup "Windows 10 22H2 (build 19045) or Windows 11 is required; this is $($os.Caption) build $build. Run Windows Update first."
    }
    if ($arch -eq 'ARM64') {
        $script:ArmWindows = $true
        Write-Log 'Semgrep is not available on ARM Windows; Bandit and built-in checks will be used' 'WARN'
    } elseif ($arch -ne 'AMD64') {
        Stop-Setup "unsupported CPU architecture $arch (64-bit Windows is required)"
    }
    $freeGb = Get-FreeGb $RepoRoot
    if ($freeGb -lt 0) { Write-Log 'could not measure free disk space on the repo drive' 'WARN' }
    $checkedDrives = @{}
    foreach ($pair in @(@('repo folder', $RepoRoot), @('data folder', $DataDir))) {
        $qualifier = ''
        try { $qualifier = Split-Path -Qualifier $pair[1] } catch { $qualifier = '' }
        if (-not $qualifier) { Write-Log "could not tell which drive the $($pair[0]) is on; skipping its disk check" 'WARN'; continue }
        if ($checkedDrives.ContainsKey($qualifier.ToUpperInvariant())) { continue }
        $checkedDrives[$qualifier.ToUpperInvariant()] = $true
        $free = Get-FreeGb $pair[1]
        if ($free -ge 0 -and $free -lt $MinFreeGb) {
            Stop-Setup "at least $MinFreeGb GB of free disk space is needed on $qualifier (the $($pair[0]) is there); found $free GB"
        }
    }
    $ramGib = [math]::Round((Get-CimInstance Win32_ComputerSystem).TotalPhysicalMemory / 1GB, 1)
    $scanBudget = Get-ScanPathBudget
    Write-Log "$($os.Caption) build $build, $arch, RAM $ramGib GiB, free disk $freeGb GB, scan path budget $scanBudget chars"
    if ($scanBudget -lt 120) {
        Write-Log "the data folder path is long, so files nested deeper than $scanBudget characters inside an uploaded project are rejected (259 - length of $(Get-WorkspaceSrcPath) - 1). Move VibeScan to a short folder such as C:\Users\<you>\vibescan." 'WARN'
    }
    foreach ($od in @($env:OneDrive, $env:OneDriveConsumer, $env:OneDriveCommercial)) {
        if ($od -and $RepoRoot.StartsWith($od, [System.StringComparison]::OrdinalIgnoreCase)) {
            Write-Log 'this folder is inside OneDrive; syncing slows setup and can lock files. Move VibeScan to C:\Users\<you>\vibescan.' 'WARN'
            break
        }
    }
    foreach ($d in @($DataDir, (Join-Path $DataDir 'logs'), (Join-Path $DataDir 'models'))) {
        New-Item -ItemType Directory -Force -Path $d | Out-Null
    }
    foreach ($name in @('setup.ps1', 'run.ps1', 'setup.cmd', 'run.cmd')) {
        $p = Join-Path $RepoRoot $name
        if (Test-Path -LiteralPath $p) { Unblock-File -LiteralPath $p -ErrorAction SilentlyContinue }
    }
}

function Step-Winget {
    param([string]$Mode)
    if ($Mode -eq 'dry') {
        Write-Dry 'check winget on PATH'
        Write-Dry 'if missing: Add-AppxPackage -RegisterByFamilyName -MainPackage Microsoft.DesktopAppInstaller_8wekyb3d8bbwe (non-fatal; nothing below needs winget, it only enables the install hints)'
        return
    }
    if (Get-Command winget -ErrorAction SilentlyContinue) { Write-Log 'winget is available'; return }
    Write-Log 'winget (App Installer) is not available; trying to register it'
    try {
        Add-AppxPackage -RegisterByFamilyName -MainPackage Microsoft.DesktopAppInstaller_8wekyb3d8bbwe -ErrorAction Stop
    } catch {
        Write-Log "could not register App Installer: $($_.Exception.Message)" 'WARN'
    }
    Update-PathFromRegistry
    if (Get-Command winget -ErrorAction SilentlyContinue) { Write-Log 'winget is now available' }
    else { Write-Log 'winget is still unavailable; continuing with direct downloads only' 'WARN' }
}

function Get-UvVersion {
    if (-not (Get-Command uv -ErrorAction SilentlyContinue)) { return $null }
    $r = Invoke-Native -Exe 'uv' -Arguments @('--version')
    if ($r.ExitCode -ne 0) { return $null }
    return (ConvertTo-Semver $r.Output)
}

function Step-Uv {
    param([string]$Mode)
    if ($Mode -eq 'dry') {
        Write-Dry "check uv >= $MinUv on PATH (including $env:USERPROFILE\.local\bin)"
        Write-Dry "run if missing or older: irm $UvInstallUrl | iex (pinned version $UvVersion)"
        Write-Dry 'refresh PATH from the Machine and User registry keys'
        return
    }
    Update-PathFromRegistry
    $have = Get-UvVersion
    if ($have -and $have -ge $MinUv) {
        Write-Log "uv $have found"
        return
    }
    if ($have) { Write-Log "uv $have is older than $MinUv; installing uv $UvVersion" 'WARN' } else { Write-Log "installing uv $UvVersion" }
    $installer = ''
    try {
        $client = New-Object System.Net.WebClient
        try {
            $client.Encoding = [System.Text.Encoding]::UTF8
            $installer = $client.DownloadString($UvInstallUrl)
        } finally { $client.Dispose() }
    } catch {
        Stop-Setup "could not download uv; check your internet connection and run setup.cmd again ($($_.Exception.Message))"
    }
    try {
        # Out-Host keeps the installer's output out of the function's return value.
        Invoke-Expression $installer | Out-Host
    } catch {
        Stop-Setup "the uv installer failed: $($_.Exception.Message)"
    }
    Update-PathFromRegistry
    if (-not (Get-Command uv -ErrorAction SilentlyContinue)) {
        Stop-Setup 'uv is not on PATH after installation; close this window, open a new one and run setup.cmd again'
    }
    $have = Get-UvVersion
    if (-not $have -or $have -lt $MinUv) { Stop-Setup "uv $have is older than the required $MinUv after installation; run setup.cmd again from a new window" }
    Write-Log "uv $have ready"
}

function Step-Deps {
    param([string]$Mode)
    $syncArgs = @('sync', '--frozen', '--no-dev', '--extra', 'semgrep')
    if ($Mode -eq 'dry') {
        Write-Dry "run in ${Backend}: uv sync --frozen --no-dev --extra semgrep"
        Write-Dry 'on failure retry the same command once (never without the semgrep extra: that would uninstall Semgrep)'
        return
    }
    $r = Invoke-Native -Exe 'uv' -Arguments $syncArgs -WorkingDirectory $Backend
    if ($r.ExitCode -ne 0) {
        Write-Log "uv sync failed (exit code $($r.ExitCode)); retrying the same command once" 'WARN'
        $r = Invoke-Native -Exe 'uv' -Arguments $syncArgs -WorkingDirectory $Backend
        if ($r.ExitCode -ne 0) {
            Stop-Setup "uv sync failed twice (exit code $($r.ExitCode)). The reason is in setup.log in this folder, just above this line. Check your internet connection and disk space, then run setup.cmd again."
        }
    }
    if (-not (Test-Path -LiteralPath $VenvPy)) { Stop-Setup "$VenvPy is missing after uv sync" }
    $v = Invoke-Native -Exe $VenvPy -Arguments @('--version')
    $script:PythonVersion = Get-FirstLine $v.Lines
    Write-Log $script:PythonVersion
}

# ---------------------------------------------------------------- steps 5-8

function Write-Capabilities {
    param([bool]$SemgrepOk, [string]$SemgrepVersion, [string]$SemgrepReason, [bool]$BanditOk, [string]$BanditVersion)
    $sv = $null; if ($SemgrepVersion) { $sv = $SemgrepVersion }
    $sr = $null; if ($SemgrepReason) { $sr = $SemgrepReason }
    $bv = $null; if ($BanditVersion) { $bv = $BanditVersion }
    $doc = [ordered]@{
        semgrep = [ordered]@{ available = $SemgrepOk; version = $sv; reason = $sr }
        bandit = [ordered]@{ available = $BanditOk; version = $bv }
        written_at = Get-UtcStamp
    }
    Write-Utf8NoBom -Path (Join-Path $DataDir 'capabilities.json') -Text ((ConvertTo-Json $doc -Depth 5) + "`n")
}

function Step-Capabilities {
    param([string]$Mode)
    # --project-root: the fixture lives under tests/, which Semgrep skips by default relative to the git root.
    $semgrepArgv = @($VenvPy, '-X', 'utf8', '-I', '-c', $SemgrepEntry, 'scan', '--config', (Join-Path $Backend 'rules\custom\smoke.yaml'),
        '--metrics=off', '--disable-version-check', '--no-git-ignore', '--json', '--quiet', '--project-root', $SmokeDir, $SmokeDir)
    $banditArgv = @($VenvPy, '-X', 'utf8', '-I', '-m', 'bandit', '-r', $SmokeDir, '-f', 'json', '--exit-zero', '-q')
    $capsPath = Join-Path $DataDir 'capabilities.json'
    if ($Mode -eq 'dry') {
        Write-DryCmd $semgrepArgv
        Write-DryCmd $banditArgv
        Write-Dry "write $capsPath"
        return
    }
    $logs = Join-Path $DataDir 'logs'
    $semgrepOk = $false
    $semgrepReason = ''
    $sv = Invoke-Native -Exe $VenvPy -Arguments @('-X', 'utf8', '-I', '-c', $SemgrepEntry, '--version')
    if ($sv.ExitCode -eq 0) { $script:SemgrepVersion = Get-FirstLine $sv.Lines }
    if ($script:SemgrepVersion) {
        $outJson = Join-Path $logs 'semgrep-smoke.json'
        $errTxt = Join-Path $logs 'semgrep-smoke.err'
        $code = Invoke-NativeToFile -Exe $semgrepArgv[0] -Arguments $semgrepArgv[1..($semgrepArgv.Length - 1)] `
            -StdoutPath $outJson -StderrPath $errTxt -WorkingDirectory $Backend
        $hit = $false
        if ((Test-Path -LiteralPath $outJson) -and (Select-String -LiteralPath $outJson -Pattern 'vibescan-smoke-eval' -Quiet)) { $hit = $true }
        if ($code -eq 0 -and $hit) {
            $semgrepOk = $true
            Write-Log "Semgrep $($script:SemgrepVersion) runs"
        } else {
            $semgrepReason = "semgrep $($script:SemgrepVersion) is installed but the smoke scan failed (see data\logs\semgrep-smoke.err)"
            Write-Log 'Semgrep could not run on this PC; coverage will be reduced.' 'WARN'
        }
    } else {
        $semgrepReason = 'not installed (the optional semgrep extra did not resolve on this platform)'
        Write-Log 'Semgrep is not installed; Bandit and built-in checks will be used.' 'WARN'
    }
    $bv = Invoke-Native -Exe $VenvPy -Arguments @('-X', 'utf8', '-I', '-m', 'bandit', '--version')
    if ($bv.ExitCode -eq 0) {
        $first = Get-FirstLine $bv.Lines
        $parts = $first -split '\s+'
        if ($parts.Length -ge 2) { $script:BanditVersion = $parts[1] }
    }
    if (-not $script:BanditVersion) { Stop-Setup 'Bandit is missing from backend\.venv; uv sync did not complete' }
    $banditJson = Join-Path $logs 'bandit-smoke.json'
    $code = Invoke-NativeToFile -Exe $banditArgv[0] -Arguments $banditArgv[1..($banditArgv.Length - 1)] `
        -StdoutPath $banditJson -StderrPath (Join-Path $logs 'bandit-smoke.err') -WorkingDirectory $Backend
    $banditHit = $false
    if ((Test-Path -LiteralPath $banditJson) -and (Select-String -LiteralPath $banditJson -Pattern '"B307"' -Quiet)) { $banditHit = $true }
    if ($code -ne 0 -or -not $banditHit) {
        Stop-Setup "Bandit $($script:BanditVersion) is installed but could not scan backend\tests\fixtures\smoke (see data\logs\bandit-smoke.err)"
    }
    Write-Log "Bandit $($script:BanditVersion) runs"
    Write-Capabilities -SemgrepOk $semgrepOk -SemgrepVersion $script:SemgrepVersion -SemgrepReason $semgrepReason -BanditOk $true -BanditVersion $script:BanditVersion
    Write-Log "wrote $capsPath"
}

function Step-Rules {
    param([string]$Mode)
    $argv = @($VenvPy, '-X', 'utf8', '-I', (Join-Path $ScriptsDir 'fetch_rules.py'))
    if ($Mode -eq 'dry') {
        Write-DryCmd $argv
        Write-Dry 'treat exit code 2 (network failure) as a warning, not a failure'
        return
    }
    $r = Invoke-Native -Exe $argv[0] -Arguments $argv[1..($argv.Length - 1)] -WorkingDirectory $RepoRoot
    if ($r.ExitCode -eq 0) { Write-Log 'Semgrep rule packs vendored under backend\rules\vendor' }
    elseif ($r.ExitCode -eq 2) { Write-Log 'could not download the Semgrep rule packs (network); only custom rules will run until you re-run setup.cmd' 'WARN' }
    else { Write-Log "fetch_rules.py exited $($r.ExitCode); only custom rules will run until you re-run setup.cmd" 'WARN' }
}

function Get-OllamaFallbackHint {
    return 'Fallback: download OllamaSetup.exe from https://ollama.com/download/windows, install it, start Ollama once, then run setup.cmd again (it reuses an Ollama that already answers on 127.0.0.1:11434).'
}

function Get-OllamaRelease {
    # Best effort, never throws: follow the ollama.com redirects by hand to the pinned GitHub release URL,
    # read the Content-Length of the real file and, when the release has a sha256sum.txt, its checksum.
    param([string]$StartUrl, [string]$ZipName)
    $info = New-Object PSObject -Property @{ Url = $StartUrl; Length = [int64]-1; Sha256 = '' }
    try {
        $url = $StartUrl
        for ($hop = 0; $hop -lt 6; $hop++) {
            if ($url -match '^https://github\.com/[^/]+/[^/]+/releases/download/[^/]+/') { break }
            $req = [System.Net.HttpWebRequest]::Create($url)
            $req.Method = 'HEAD'
            $req.AllowAutoRedirect = $false
            $req.Timeout = 30000
            $req.UserAgent = 'VibeScan-setup'
            $resp = $req.GetResponse()
            $status = [int]$resp.StatusCode
            $location = [string]$resp.Headers['Location']
            $resp.Close()
            if ($status -ge 300 -and $status -lt 400 -and $location) {
                $baseUri = New-Object System.Uri $url
                $url = (New-Object System.Uri $baseUri, $location).AbsoluteUri
            } else {
                break
            }
        }
        $info.Url = $url
        $req = [System.Net.HttpWebRequest]::Create($url)
        $req.Method = 'HEAD'
        $req.Timeout = 30000
        $req.UserAgent = 'VibeScan-setup'
        $resp = $req.GetResponse()
        $info.Length = [int64]$resp.ContentLength
        $resp.Close()
        if ($url -match '^(https://github\.com/[^/]+/[^/]+/releases/download/[^/]+)/') {
            $sumsUrl = $Matches[1] + '/sha256sum.txt'
            $client = New-Object System.Net.WebClient
            try { $sums = $client.DownloadString($sumsUrl) } finally { $client.Dispose() }
            $pattern = '^([0-9a-fA-F]{64})\s+\*?(\./)?' + [regex]::Escape($ZipName) + '\s*$'
            foreach ($line in ($sums -split "`n")) {
                if ($line.Trim() -match $pattern) { $info.Sha256 = $Matches[1].ToLowerInvariant(); break }
            }
        }
    } catch {
        Write-Log "could not read the Ollama release details ($($_.Exception.Message)); continuing without the size and checksum check" 'WARN'
    }
    return $info
}

function Save-DownloadBits {
    # Asynchronous BITS job so a stalled transfer can be given up on: no progress for 10 minutes, or a
    # TransientError lasting more than 2 minutes, throws (the caller falls back to WebClient). The job is removed
    # on every path (Complete-BitsTransfer on success, Remove-BitsTransfer otherwise).
    param([string]$Url, [string]$Dest)
    Import-Module BitsTransfer -ErrorAction Stop
    $noProgressLimit = 600
    $transientLimit = 120
    $job = Start-BitsTransfer -Source $Url -Destination $Dest -DisplayName 'VibeScan Ollama' -Priority Foreground -Asynchronous -ErrorAction Stop
    $completed = $false
    try {
        $lastBytes = [int64]-1
        $lastProgress = Get-Date
        $lastPrint = (Get-Date).AddSeconds(-30)
        $transientSince = $null
        $stoppedSince = $null
        while ($true) {
            try { $fresh = Get-BitsTransfer -JobId $job.JobId -ErrorAction Stop; if ($fresh) { $job = $fresh } } catch { }
            $state = [string]$job.JobState
            $bytes = [int64]$job.BytesTransferred
            $now = Get-Date
            if ($bytes -ne $lastBytes) { $lastBytes = $bytes; $lastProgress = $now }
            if ($state -eq 'Transferred') {
                Complete-BitsTransfer -BitsJob $job -ErrorAction Stop
                $completed = $true
                return
            }
            if ($state -eq 'Suspended') {
                # A job can start suspended; resume it, and give up when it stays that way.
                if ($null -eq $stoppedSince) { $stoppedSince = $now }
                if (($now - $stoppedSince).TotalSeconds -gt $transientLimit) { throw "BITS job stayed suspended for more than $transientLimit seconds" }
                try { Resume-BitsTransfer -BitsJob $job -Asynchronous -ErrorAction Stop | Out-Null } catch { }
            } else {
                $stoppedSince = $null
            }
            if ($state -eq 'Error' -or $state -eq 'Cancelled') {
                $why = ''
                try { $why = [string]$job.ErrorDescription } catch { $why = '' }
                throw "BITS job ended in state $state $why"
            }
            if ($state -eq 'TransientError') {
                if ($null -eq $transientSince) { $transientSince = $now }
                if (($now - $transientSince).TotalSeconds -gt $transientLimit) { throw "BITS has been retrying a transient error for more than $transientLimit seconds" }
            } else {
                $transientSince = $null
            }
            if (($now - $lastProgress).TotalSeconds -gt $noProgressLimit) { throw "BITS made no progress for $([int]($noProgressLimit / 60)) minutes" }
            if (($now - $lastPrint).TotalSeconds -ge 15) {
                $total = [double]$job.BytesTotal
                if ($total -gt 0 -and $total -lt 1e15) { $totalText = "$([math]::Round($total / 1MB)) MB" } else { $totalText = 'unknown size' }
                Write-Log "downloading: $([math]::Round($bytes / 1MB)) MB of $totalText ($state)"
                $lastPrint = $now
            }
            Start-Sleep -Seconds 2
        }
    } finally {
        if (-not $completed) { try { Remove-BitsTransfer -BitsJob $job -ErrorAction SilentlyContinue } catch { } }
    }
}

function Save-Download {
    # BITS streams to disk and resumes after a dropped connection; WebClient is the fallback.
    param([string]$Url, [string]$Dest)
    if (Test-Path -LiteralPath $Dest) { Remove-Item -LiteralPath $Dest -Force }
    Write-Log "download started: $Url"
    $done = $false
    try {
        Save-DownloadBits -Url $Url -Dest $Dest
        $done = $true
    } catch {
        Write-Log "the BITS download failed ($($_.Exception.Message)); trying System.Net.WebClient (no progress bar, please wait)" 'WARN'
        if (Test-Path -LiteralPath $Dest) { Remove-Item -LiteralPath $Dest -Force -ErrorAction SilentlyContinue }
    }
    if (-not $done) {
        $client = New-Object System.Net.WebClient
        try { $client.DownloadFile($Url, $Dest) } finally { $client.Dispose() }
    }
    Write-Log "download finished ($([math]::Round((Get-Item -LiteralPath $Dest).Length / 1MB)) MB)"
}

function Move-WithRetry {
    # Antivirus scanners briefly lock freshly written files and folders; retry a rename a few times.
    param([string]$From, [string]$To)
    for ($i = 1; $i -le 5; $i++) {
        try { Move-Item -LiteralPath $From -Destination $To -ErrorAction Stop; return } catch {
            if ($i -eq 5) { throw }
            Start-Sleep -Seconds 2
        }
    }
}

function Start-InstalledOllama {
    # An Ollama installed from ollama.com that just isn't running: start it instead of downloading
    # another 1.7 GB copy. It keeps its own model store, so a model it already has is reused too.
    $candidates = @()
    if ($env:LOCALAPPDATA) { $candidates += (Join-Path $env:LOCALAPPDATA 'Programs\Ollama\ollama.exe') }
    if ($env:ProgramFiles) { $candidates += (Join-Path $env:ProgramFiles 'Ollama\ollama.exe') }
    $onPath = Get-Command ollama -ErrorAction SilentlyContinue
    if ($onPath -and $onPath.Source -notlike "$RepoRoot*") { $candidates += $onPath.Source }
    foreach ($exe in ($candidates | Select-Object -Unique)) {
        if (-not (Test-Path -LiteralPath $exe)) { continue }
        $have = ConvertTo-Semver (Invoke-Native -Exe $exe -Arguments @('--version')).Output
        if (-not $have -or $have -lt $MinOllama) {
            Write-Log "found Ollama $have at $exe, but VibeScan needs $MinOllama or newer; not using it"
            continue
        }
        Write-Log "found Ollama $have installed at $exe; starting it instead of downloading another copy"
        try {
            # No window, and without VibeScan's OLLAMA_MODELS so it keeps using its own model store.
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = $exe
            $psi.Arguments = 'serve'
            $psi.UseShellExecute = $false
            $psi.CreateNoWindow = $true
            [void]$psi.EnvironmentVariables.Remove('OLLAMA_MODELS')
            [void][System.Diagnostics.Process]::Start($psi)
        } catch {
            Write-Log "could not start it: $($_.Exception.Message)" 'WARN'
            continue
        }
        for ($i = 0; $i -lt 30; $i++) {
            if (Test-OllamaReachable) { return $true }
            Start-Sleep -Seconds 1
        }
        Write-Log "the installed Ollama did not answer within 30 s" 'WARN'
    }
    return $false
}

function Step-OllamaInstall {
    param([string]$Mode)
    $zipName = 'ollama-windows-amd64.zip'
    $zipUrl = $OllamaZipUrl
    if ($script:ArmWindows) { $zipName = 'ollama-windows-arm64.zip'; $zipUrl = $OllamaZipUrlArm }
    $toolsDir = Split-Path -Parent $OllamaDir
    $zip = Join-Path $toolsDir $zipName
    $zipPartial = "$zip.partial"
    $dirPartial = "$OllamaDir.partial"
    $complete = Join-Path $OllamaDir '.complete'
    if ($Mode -eq 'dry') {
        Write-Dry "reuse Ollama if GET $OllamaUrl/api/tags answers"
        Write-Dry "else, unless $OllamaExe is complete (.complete marker) and >= $MinOllama, download $OllamaZipUrl (ollama-windows-arm64.zip on ARM64; about 1.4 GB) with BITS (WebClient fallback) to $zipPartial"
        Write-Dry 'compare its size with the Content-Length (and its sha256 with the release sha256sum.txt when available), then rename it to the .zip'
        Write-Dry "Expand-Archive to $dirPartial, rename that to $OllamaDir and write .complete last; delete the zip"
        return
    }
    if (Test-OllamaReachable) {
        $script:OllamaReused = $true
        $script:OllamaVersion = Get-OllamaServerVersion
        Write-Log "an Ollama server already answers at $OllamaUrl (version $($script:OllamaVersion)); it will be reused"
        $v = ConvertTo-Semver $script:OllamaVersion
        if ($v -and $v -lt $MinOllama) { Write-Log "the running Ollama $v is older than $MinOllama; structured output may fail. Update it." 'WARN' }
        return
    }
    if (Start-InstalledOllama) {
        $script:OllamaReused = $true
        $script:OllamaVersion = Get-OllamaServerVersion
        Write-Log "using the Ollama installed on this PC (version $($script:OllamaVersion)); no download needed"
        return
    }
    if ((Test-Path -LiteralPath $OllamaExe) -and (Test-Path -LiteralPath $complete)) {
        $have = ConvertTo-Semver (Invoke-Native -Exe $OllamaExe -Arguments @('--version')).Output
        if ($have -and $have -ge $MinOllama) {
            $script:OllamaVersion = "$have"
            Write-Log "ollama $have already unpacked under .tools\ollama"
            return
        }
        Write-Log "replacing .tools\ollama (found version $have, need >= $MinOllama)"
    } elseif (Test-Path -LiteralPath $OllamaDir) {
        Write-Log 'found an incomplete .tools\ollama (no .complete marker); installing it again' 'WARN'
    }
    foreach ($leftover in @($OllamaDir, $dirPartial, $zipPartial, $zip)) {
        if (-not (Test-Path -LiteralPath $leftover)) { continue }
        # A failed removal (ollama.exe still running, antivirus lock) must stop here: Move-Item onto a surviving
        # .tools\ollama would nest the new folder inside it and a false .complete would follow.
        try { Remove-Item -LiteralPath $leftover -Recurse -Force -ErrorAction Stop } catch {
            Stop-Setup "could not remove the old $leftover ($($_.Exception.Message)). Close anything that uses it (is ollama.exe running? check Task Manager), then run setup.cmd again. $(Get-OllamaFallbackHint)"
        }
        if (Test-Path -LiteralPath $leftover) {
            Stop-Setup "the old $leftover is still there after deleting it. Close anything that uses it (is ollama.exe running?), then run setup.cmd again. $(Get-OllamaFallbackHint)"
        }
    }
    New-Item -ItemType Directory -Force -Path $toolsDir | Out-Null
    try {
        $release = Get-OllamaRelease -StartUrl $zipUrl -ZipName $zipName
        Write-Log "downloading $zipName (about 1.4 GB for x64, this takes a while)"
        Save-Download -Url $release.Url -Dest $zipPartial
        $size = (Get-Item -LiteralPath $zipPartial).Length
        if ($release.Length -gt 0 -and $size -ne $release.Length) {
            throw "the download is $size bytes but the server announced $($release.Length) bytes"
        }
        if ($size -lt 100MB) { throw "the download looks truncated ($([math]::Round($size / 1MB)) MB)" }
        if ($release.Sha256) {
            if ((Get-FileSha256Lower $zipPartial) -ne $release.Sha256) { throw 'the download does not match the release sha256 checksum' }
            Write-Log 'download size and sha256 match the release'
        } else {
            Write-Log 'no release checksum was available; only the size was checked' 'WARN'
        }
        Move-WithRetry -From $zipPartial -To $zip
        Write-Log 'unpacking (this takes a few minutes)'
        Expand-Archive -LiteralPath $zip -DestinationPath $dirPartial -Force
        if (-not (Test-Path -LiteralPath (Join-Path $dirPartial 'ollama.exe'))) { throw 'ollama.exe is missing from the unpacked archive' }
        Move-WithRetry -From $dirPartial -To $OllamaDir
        Write-Utf8NoBom -Path $complete -Text ('complete ' + (Get-UtcStamp) + "`n")
        Remove-Item -LiteralPath $zip -Force -ErrorAction SilentlyContinue
    } catch {
        Stop-Setup "could not download or unpack Ollama: $($_.Exception.Message). $(Get-OllamaFallbackHint)"
    }
    $have = ConvertTo-Semver (Invoke-Native -Exe $OllamaExe -Arguments @('--version')).Output
    if ($have -and $have -lt $MinOllama) { Stop-Setup "the downloaded ollama $have is older than the required $MinOllama. $(Get-OllamaFallbackHint)" }
    $script:OllamaVersion = "$have"
    Write-Log "ollama $have ready under .tools\ollama"
}

function Start-OllamaServer {
    # Same launch as run.ps1: ollama.exe serve without a window of its own, OLLAMA_* env already set in $env: above.
    param([string]$Exe)
    $logs = Join-Path $DataDir 'logs'
    New-Item -ItemType Directory -Force -Path $logs, (Join-Path $DataDir 'models') | Out-Null
    # The job object (kill on close) takes the server down if this window is closed instead of Ctrl+C.
    if (-not (Initialize-JobObject)) {
        Write-Log 'could not create a job object; closing this window during setup may leave ollama.exe running (stop it from Task Manager)' 'WARN'
    }
    $proc = Start-ProcessInJob -Exe $Exe -Arguments @('serve') -WorkingDirectory $RepoRoot `
        -StdoutFile (Join-Path $logs 'ollama.log') -StderrFile (Join-Path $logs 'ollama.err')
    if ($script:JobReady -and -not $script:StartedInJob) {
        Write-Log "could not add Ollama (pid $($proc.Id)) to the job object$(Get-StartedInJobDetail); closing this window may leave it running" 'WARN'
    }
    return $proc
}

function Step-OllamaStart {
    param([string]$Mode)
    if ($Mode -eq 'dry') {
        Write-Dry "reuse Ollama if GET $OllamaUrl/api/tags answers"
        Write-Dry "else run (no new window): $OllamaEnvText $OllamaExe serve (log $(Join-Path $DataDir 'logs\ollama.log')), wait <= 30 s"
        Write-Dry "require version >= $MinOllama from $OllamaUrl/api/version"
        return
    }
    if (Test-OllamaReachable) {
        $script:OllamaReused = $true
        Write-Log "reusing the running Ollama at $OllamaUrl"
    } else {
        if (-not (Test-Path -LiteralPath $OllamaExe)) { Stop-Setup "$OllamaExe is missing. $(Get-OllamaFallbackHint)" }
        Write-Log "starting ollama serve (models stored in $(Join-Path $DataDir 'models'))"
        $script:OllamaProc = Start-OllamaServer -Exe $OllamaExe
        $script:StartedOllama = $true
        $script:OllamaReused = $false
        $script:OllamaModelsDir = Join-Path $DataDir 'models'
        $up = $false
        for ($i = 0; $i -lt 30; $i++) {
            if (Test-OllamaReachable) { $up = $true; break }
            if ($script:OllamaProc.HasExited) { break }
            Start-Sleep -Seconds 1
        }
        if (-not $up) { Stop-Setup "Ollama did not answer within 30 s; see $(Join-Path $DataDir 'logs\ollama.err'). $(Get-OllamaFallbackHint)" }
        Write-Log "Ollama is up (pid $($script:OllamaProc.Id))"
    }
    $script:OllamaVersion = Get-OllamaServerVersion
    $v = ConvertTo-Semver $script:OllamaVersion
    if (-not $v) { Stop-Setup "could not read the Ollama version from $OllamaUrl/api/version" }
    if ($v -lt $MinOllama) {
        $script:OllamaTooOld = $true
        Write-Log "Ollama $v is older than $MinOllama, so AI explanations stay off. Update Ollama (https://ollama.com/download) and run setup again to turn them on. The scanners work without it." 'WARN'
    }
    Write-Log "Ollama $v"
}

# ---------------------------------------------------------------- steps 9-11

function Step-Model {
    param([string]$Mode)
    $pullArgv = @($VenvPy, '-X', 'utf8', '-I', (Join-Path $ScriptsDir 'pull_model.py'), '--url', $OllamaUrl, '--tier', 'auto')
    if ($Mode -eq 'dry') {
        if ($SkipModel) { Write-Dry 'skip (-SkipModel)'; return }
        Write-DryCmd $pullArgv
        Write-DryCmd @($VenvPy, '-X', 'utf8', '-I', (Join-Path $ScriptsDir 'calibrate.py'), '--url', $OllamaUrl, '--model', '<MODEL printed by pull_model.py>', '--data-dir', $DataDir)
        Write-Dry 'run: ollama stop <MODEL>'
        return
    }
    if ($SkipModel) { Write-Log 'skipping the model pull (-SkipModel)'; return }
    if ($script:OllamaTooOld) { Write-Log 'skipping the model pull: the running Ollama is too old' 'WARN'; return }
    $pull = Invoke-Native -Exe $pullArgv[0] -Arguments $pullArgv[1..($pullArgv.Length - 1)] -WorkingDirectory $RepoRoot
    if ($pull.ExitCode -ne 0) { Stop-Setup 'model pull failed (see above); check disk space and internet, then run setup.cmd again' }
    $tagLine = $pull.Lines | Where-Object { $_ -like 'MODEL=*' } | Select-Object -Last 1
    if (-not $tagLine) { Stop-Setup 'pull_model.py did not report MODEL=<tag>' }
    $script:ModelTag = ([string]$tagLine).Substring(6).Trim()
    $cal = Invoke-Native -Exe $VenvPy -Arguments @('-X', 'utf8', '-I', (Join-Path $ScriptsDir 'calibrate.py'), '--url', $OllamaUrl, '--model', $script:ModelTag, '--data-dir', $DataDir) -WorkingDirectory $RepoRoot
    if ($cal.ExitCode -ne 0) { Write-Log 'model calibration failed (see above); VibeScan keeps its default AI speed settings' 'WARN' }
    $stopExe = $OllamaExe
    if (-not (Test-Path -LiteralPath $stopExe)) {
        $cmd = Get-Command ollama -ErrorAction SilentlyContinue
        if ($cmd) { $stopExe = $cmd.Source } else { $stopExe = '' }
    }
    if ($stopExe) { $null = Invoke-Native -Exe $stopExe -Arguments @('stop', $script:ModelTag) }
    Write-Log "model $($script:ModelTag) pulled and calibrated"
}

function Step-Smoke {
    param([string]$Mode)
    $argv = @($VenvPy, '-X', 'utf8', '-I', (Join-Path $ScriptsDir 'smoke_test.py'))
    if ($Mode -eq 'dry') {
        Write-DryCmd $argv
        Write-Dry 'stop with an error unless it prints SMOKE OK'
        return
    }
    $r = Invoke-Native -Exe $argv[0] -Arguments $argv[1..($argv.Length - 1)] -WorkingDirectory $RepoRoot
    if ($r.ExitCode -ne 0) { Stop-Setup 'the end-to-end smoke test failed; VibeScan is not ready. See the output above.' }
}

function New-DesktopShortcut {
    $desktop = [Environment]::GetFolderPath('Desktop')
    $lnk = Join-Path $desktop 'VibeScan.lnk'
    try {
        $shell = New-Object -ComObject WScript.Shell
        $sc = $shell.CreateShortcut($lnk)
        $appExe = Join-Path $RepoRoot 'VibeScan.exe'
        $appPy = Join-Path $RepoRoot 'desktop\vibescan_app.pyw'
        $appPyw = Join-Path $Backend '.venv\Scripts\pythonw.exe'
        if (Test-Path -LiteralPath $appExe) {
            $sc.TargetPath = $appExe
            $sc.IconLocation = $appExe + ',0'
        } elseif ((Test-Path -LiteralPath $appPy) -and (Test-Path -LiteralPath $appPyw)) {
            $sc.TargetPath = $appPyw
            $sc.Arguments = '"' + $appPy + '"'
            $sc.IconLocation = (Join-Path $RepoRoot 'desktop\vibescan.ico') + ',0'
        } else {
            $sc.TargetPath = Join-Path $RepoRoot 'run.cmd'
        }
        $sc.WorkingDirectory = $RepoRoot
        $sc.Description = 'Start VibeScan'
        $sc.Save()
        Write-Log "Desktop shortcut $lnk -> $($sc.TargetPath)"
    } catch {
        Write-Log "could not create the Desktop shortcut ($($_.Exception.Message)); double-click run.cmd in $RepoRoot instead" 'WARN'
    }
}

function Enable-LongPaths {
    $key = 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem'
    $current = 0
    try { $current = [int](Get-ItemProperty -Path $key -Name LongPathsEnabled -ErrorAction Stop).LongPathsEnabled } catch { $current = 0 }
    if ($current -eq 1) { Write-Log 'Windows long paths are already enabled'; return }
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $isAdmin = (New-Object Security.Principal.WindowsPrincipal $identity).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    try {
        if ($isAdmin) {
            Set-ItemProperty -Path $key -Name LongPathsEnabled -Value 1 -Type DWord
        } else {
            $inner = "Set-ItemProperty -Path '$key' -Name LongPathsEnabled -Value 1 -Type DWord"
            Start-Process -FilePath 'powershell' -Verb RunAs -Wait -ArgumentList @('-NoProfile', '-Command', $inner)
        }
        Write-Log 'Windows long paths enabled (takes effect for new processes)'
    } catch {
        Write-Log "long paths were not enabled ($($_.Exception.Message)); this is optional" 'WARN'
    }
}

function Write-Marker {
    $vals = @{}
    foreach ($pair in @(@('python', $script:PythonVersion), @('bandit', $script:BanditVersion), @('semgrep', $script:SemgrepVersion), @('ollama', $script:OllamaVersion), @('model', $script:ModelTag))) {
        if ($pair[1]) { $vals[$pair[0]] = $pair[1] } else { $vals[$pair[0]] = $null }
    }
    # run.ps1 sets OLLAMA_MODELS (to <data>\models, resolved at run time so the folder can move) only for an Ollama
    # it starts itself; false = setup reused someone else's Ollama, which keeps its own models store.
    $modelsInData = [bool]$script:OllamaModelsDir
    $doc = [ordered]@{
        uv_lock_sha256 = Get-FileSha256Lower (Join-Path $Backend 'uv.lock')
        python = $vals['python']
        bandit = $vals['bandit']
        semgrep = $vals['semgrep']
        ollama = $vals['ollama']
        ollama_reused = [bool]$script:OllamaReused
        ollama_models_in_data = $modelsInData
        model = $vals['model']
        completed_at = Get-UtcStamp
    }
    Write-Utf8NoBom -Path $MarkerFile -Text ((ConvertTo-Json $doc -Depth 3) + "`n")
    Write-Log "wrote $MarkerFile"
}

function Step-Finish {
    param([string]$Mode)
    if ($Mode -eq 'dry') {
        Write-Dry "create Desktop shortcut VibeScan.lnk -> $(Join-Path $RepoRoot 'run.cmd')"
        if ($EnableLongPaths) { Write-Dry 'set HKLM LongPathsEnabled=1 (admin prompt)' } else { Write-Dry 'offer the optional LongPathsEnabled=1 admin step (default: skip)' }
        Write-Dry "write $MarkerFile (before the optional long-paths question) with uv_lock_sha256, python, bandit, semgrep, ollama, ollama_reused, ollama_models_in_data, model, completed_at"
        return
    }
    New-DesktopShortcut
    # The marker comes first: Ctrl+C or closing the window at the optional question must not undo a finished setup.
    Write-Marker
    if ($EnableLongPaths) {
        Enable-LongPaths
    } elseif ($env:VIBESCAN_NO_PAUSE) {
        Write-Log 'long paths left unchanged (non-interactive run)'
    } else {
        $answer = ''
        try { $answer = Read-Host 'Optional: enable Windows long paths now (needs admin approval; helps with deeply nested projects)? Type y to enable, or press Enter to skip' } catch { $answer = '' }
        if ($answer -match '^[Yy]') { Enable-LongPaths } else { Write-Log 'long paths left unchanged (optional; re-run with -EnableLongPaths to enable later)' }
    }
}

# ---------------------------------------------------------------- main

function Invoke-Main {
    $modelStepName = 'pull and calibrate the model'
    if ($SkipModel) { $modelStepName = "$modelStepName (skipped: -SkipModel)" }
    if (-not $DryRun) {
        Write-Log "=== setup.ps1 started $(Get-UtcStamp) (force=$Force skip_model=$SkipModel) ==="
        if (-not $Force -and (Test-MarkerCurrent)) {
            Write-Log 'already set up (.setup-done matches backend\uv.lock). Double-click run.cmd, or run setup.cmd -Force to redo everything.' 'OK'
            return 0
        }
        $lockStatus = Get-LockStatus -LockFile $LockFile
        if ($lockStatus -like 'held *') {
            $parts = $lockStatus.Split(' ')
            $note = Get-LockNote -Parts $parts
            if ($parts[2] -eq 'setup') {
                Stop-Setup "another setup is already running (pid $($parts[1]))$note. Wait for it to finish, or close its window, then run setup.cmd again. If no setup is running, delete $LockFile."
            }
            Stop-Setup "VibeScan is running (pid $($parts[1]))$note. Close VibeScan first (the run.cmd window), then run setup.cmd again. If VibeScan is not running, delete $LockFile."
        }
        if ($lockStatus -like 'stale *') { Write-Log "stale run.lock ($($lockStatus.Substring(6))); reclaiming it" }
        # Hold the lock while setup runs so run.cmd refuses to start half-way through an install.
        Write-OwnLock -LockFile $LockFile -Kind 'setup'
        $script:HaveLock = $true
        $staleBits = Remove-StaleBitsJobs -DisplayName 'VibeScan Ollama'
        if ($staleBits -gt 0) { Write-Log "removed $staleBits BITS download job(s) that an earlier setup left running" }
    }
    Invoke-Step 1 'preflight (Windows version, CPU architecture, disk, RAM, data dir)' 'Step-Preflight'
    Invoke-Step 2 'ensure winget (App Installer) is available (non-fatal)' 'Step-Winget'
    Invoke-Step 3 'install uv' 'Step-Uv'
    Invoke-Step 4 'install Python 3.13 and backend dependencies' 'Step-Deps'
    Invoke-Step 5 'capability smoke scans (Semgrep, Bandit) -> data\capabilities.json' 'Step-Capabilities'
    Invoke-Step 6 'fetch Semgrep rule packs (non-fatal)' 'Step-Rules'
    Invoke-Step 7 'install Ollama (standalone zip under .tools\ollama)' 'Step-OllamaInstall'
    Invoke-Step 8 'start or reuse Ollama' 'Step-OllamaStart'
    Invoke-Step 9 $modelStepName 'Step-Model'
    Invoke-Step 10 'end-to-end smoke test (scripts\smoke_test.py)' 'Step-Smoke'
    Invoke-Step 11 'Desktop shortcut, optional long paths, write .setup-done' 'Step-Finish'
    if ($DryRun) {
        Write-Host '[dry-run] nothing was executed or written'
    } else {
        Write-Log 'Setup complete. Double-click run.cmd (or the VibeScan shortcut on your Desktop) to start VibeScan.' 'OK'
    }
    return 0
}

$exitCode = 1
try {
    # Anything a step leaks into the pipeline is ignored; Invoke-Main's last output is the exit code.
    $result = @(Invoke-Main)
    $exitCode = [int]$result[$result.Count - 1]
} catch {
    Write-Log "unexpected error: $($_.Exception.Message)" 'ERROR'
    Write-Log ([string]$_.ScriptStackTrace) 'ERROR'
    Write-Host "[setup] Full log: $LogFile" -ForegroundColor Red
    $exitCode = 1
} finally {
    Invoke-Cleanup
}
exit $exitCode
