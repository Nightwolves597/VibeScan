# Shared helpers for setup.ps1 and run.ps1 (dot-sourced; never run on its own).
# Windows PowerShell 5.1 compatible, ASCII only, CRLF line endings.

function Write-Utf8NoBom {
    param([string]$Path, [string]$Text)
    $enc = New-Object System.Text.UTF8Encoding $false
    [System.IO.File]::WriteAllText($Path, $Text, $enc)
}

function Invoke-Quiet {
    # Run a native command ignoring its output and exit code (5.1 turns redirected stderr into errors under Stop).
    param([string]$Exe, [string[]]$Arguments)
    $prev = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try { & $Exe @Arguments 2>&1 | Out-Null } catch { } finally { $ErrorActionPreference = $prev }
}

function Stop-ProcessTree {
    # Wait up to $GraceSeconds for the process to leave on its own, then kill it and its children.
    param($Proc, [int]$GraceSeconds = 0)
    if (-not $Proc) { return }
    try {
        if ($Proc.HasExited) { return }
        if ($GraceSeconds -gt 0) {
            $null = $Proc.WaitForExit($GraceSeconds * 1000)
            if ($Proc.HasExited) { return }
        }
    } catch { return }
    Invoke-Quiet -Exe 'taskkill' -Arguments @('/PID', "$($Proc.Id)", '/T', '/F')
    try { Stop-Process -Id $Proc.Id -Force -ErrorAction SilentlyContinue } catch { }
}

# ---------------------------------------------------------------- job object

# Win32 job object with KILL_ON_JOB_CLOSE. The handle lives in the calling process, so when the console
# window is closed (Windows PowerShell 5.1 does not reliably run `finally` then) the system kills
# every process in the job: uvicorn, its scanner children and an Ollama this script started.
#
# The backend and Ollama are started with CREATE_SUSPENDED, assigned to the job and only then resumed
# (StartSuspended below). Assigning after the fact does not work for the backend: the venv's python.exe is a
# launcher that puts the real interpreter into a job of its own immediately, and a process that is already in
# a job cannot be moved into ours. A launcher job created after ours nests under it (Windows 8 and later),
# so the interpreter, the scanners it starts and everything below are covered. The job is named
# VibeScan-job-<pid of this PowerShell> so a CI check can open it and ask which processes it holds.
$script:JobObjectSource = @'
using System;
using System.Runtime.InteropServices;

namespace VibeScan {
    public static class JobObject {
        [StructLayout(LayoutKind.Sequential)]
        public struct BasicLimit {
            public long PerProcessUserTimeLimit;
            public long PerJobUserTimeLimit;
            public uint LimitFlags;
            public UIntPtr MinimumWorkingSetSize;
            public UIntPtr MaximumWorkingSetSize;
            public uint ActiveProcessLimit;
            public UIntPtr Affinity;
            public uint PriorityClass;
            public uint SchedulingClass;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct IoCounters {
            public ulong ReadOperationCount;
            public ulong WriteOperationCount;
            public ulong OtherOperationCount;
            public ulong ReadTransferCount;
            public ulong WriteTransferCount;
            public ulong OtherTransferCount;
        }

        [StructLayout(LayoutKind.Sequential)]
        public struct ExtendedLimit {
            public BasicLimit BasicLimitInformation;
            public IoCounters IoInfo;
            public UIntPtr ProcessMemoryLimit;
            public UIntPtr JobMemoryLimit;
            public UIntPtr PeakProcessMemoryUsed;
            public UIntPtr PeakJobMemoryUsed;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateJobObject(IntPtr attributes, string name);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetInformationJobObject(IntPtr job, int infoClass, IntPtr info, uint size);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool IsProcessInJob(IntPtr process, IntPtr job, out bool result);

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct StartupInfo {
            public int cb;
            public string lpReserved;
            public string lpDesktop;
            public string lpTitle;
            public int dwX;
            public int dwY;
            public int dwXSize;
            public int dwYSize;
            public int dwXCountChars;
            public int dwYCountChars;
            public int dwFillAttribute;
            public int dwFlags;
            public short wShowWindow;
            public short cbReserved2;
            public IntPtr lpReserved2;
            public IntPtr hStdInput;
            public IntPtr hStdOutput;
            public IntPtr hStdError;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct ProcessInformation {
            public IntPtr hProcess;
            public IntPtr hThread;
            public int dwProcessId;
            public int dwThreadId;
        }

        [StructLayout(LayoutKind.Sequential)]
        private struct SecurityAttributes {
            public int nLength;
            public IntPtr lpSecurityDescriptor;
            public int bInheritHandle;
        }

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CreateProcessW(string applicationName, System.Text.StringBuilder commandLine,
            IntPtr processAttributes, IntPtr threadAttributes, bool inheritHandles, uint creationFlags,
            IntPtr environment, string currentDirectory, ref StartupInfo startupInfo, out ProcessInformation processInformation);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern uint ResumeThread(IntPtr thread);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool TerminateProcess(IntPtr process, uint exitCode);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool CloseHandle(IntPtr handle);

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr GetStdHandle(int which);

        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern IntPtr CreateFileW(string fileName, uint access, uint share, ref SecurityAttributes attributes,
            uint disposition, uint flags, IntPtr template);

        private static IntPtr jobHandle = IntPtr.Zero;

        public static bool Create() {
            if (jobHandle != IntPtr.Zero) { return true; }
            IntPtr h = CreateJobObject(IntPtr.Zero, "VibeScan-job-" + System.Diagnostics.Process.GetCurrentProcess().Id);
            if (h == IntPtr.Zero) { return false; }
            ExtendedLimit info = new ExtendedLimit();
            info.BasicLimitInformation.LimitFlags = 0x2000;  // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            int size = Marshal.SizeOf(typeof(ExtendedLimit));
            IntPtr buffer = Marshal.AllocHGlobal(size);
            try {
                Marshal.StructureToPtr(info, buffer, false);
                if (!SetInformationJobObject(h, 9, buffer, (uint)size)) { return false; }  // JobObjectExtendedLimitInformation
            } finally {
                Marshal.FreeHGlobal(buffer);
            }
            jobHandle = h;
            return true;
        }

        public static bool Add(IntPtr processHandle) {
            if (jobHandle == IntPtr.Zero) { return false; }
            return AssignProcessToJobObject(jobHandle, processHandle);
        }

        public static void Close(IntPtr handle) {
            if (handle != IntPtr.Zero) { CloseHandle(handle); }
        }

        private static IntPtr OpenLog(string path) {
            SecurityAttributes sa = new SecurityAttributes();
            sa.nLength = Marshal.SizeOf(typeof(SecurityAttributes));
            sa.bInheritHandle = 1;
            // GENERIC_WRITE, share read+write, CREATE_ALWAYS (truncate, like Start-Process -RedirectStandardOutput), FILE_ATTRIBUTE_NORMAL
            return CreateFileW(path, 0x40000000u, 3u, ref sa, 2u, 0x80u, IntPtr.Zero);
        }

        // Starts a process suspended, puts it into the job, then lets it run. Returns the new pid, or 0 with
        // `error` set to the Win32 error when it could not be started. processHandle (close it with Close) stays
        // valid so the pid cannot be reused until the caller has opened its own handle. inJob says whether the
        // assignment worked (error then holds its Win32 error when it did not; the process runs anyway).
        // Standard handles are the caller's own (what Start-Process -NoNewWindow gives a child), except the two
        // log files when given. The child shares our console, so Ctrl+C and closing the window reach it.
        public static int StartSuspended(string exe, string commandLine, string workDir, string stdoutFile, string stderrFile,
                out IntPtr processHandle, out bool inJob, out int error) {
            processHandle = IntPtr.Zero;
            inJob = false;
            error = 0;
            IntPtr invalid = new IntPtr(-1);
            IntPtr outFile = IntPtr.Zero;
            IntPtr errFile = IntPtr.Zero;
            StartupInfo si = new StartupInfo();
            si.cb = Marshal.SizeOf(typeof(StartupInfo));
            si.dwFlags = 0x100;  // STARTF_USESTDHANDLES
            si.hStdInput = GetStdHandle(-10);
            si.hStdOutput = GetStdHandle(-11);
            si.hStdError = GetStdHandle(-12);
            ProcessInformation pi;
            bool created;
            try {
                if (!String.IsNullOrEmpty(stdoutFile)) {
                    outFile = OpenLog(stdoutFile);
                    if (outFile == invalid) { error = Marshal.GetLastWin32Error(); outFile = IntPtr.Zero; return 0; }
                    si.hStdOutput = outFile;
                }
                if (!String.IsNullOrEmpty(stderrFile)) {
                    errFile = OpenLog(stderrFile);
                    if (errFile == invalid) { error = Marshal.GetLastWin32Error(); errFile = IntPtr.Zero; return 0; }
                    si.hStdError = errFile;
                }
                string dir = null;
                if (!String.IsNullOrEmpty(workDir)) { dir = workDir; }
                created = CreateProcessW(exe, new System.Text.StringBuilder(commandLine), IntPtr.Zero, IntPtr.Zero, true,
                    0x4u, IntPtr.Zero, dir, ref si, out pi);  // CREATE_SUSPENDED
                if (!created) { error = Marshal.GetLastWin32Error(); return 0; }
            } finally {
                if (outFile != IntPtr.Zero) { CloseHandle(outFile); }
                if (errFile != IntPtr.Zero) { CloseHandle(errFile); }
            }
            if (jobHandle != IntPtr.Zero) {
                inJob = AssignProcessToJobObject(jobHandle, pi.hProcess);
                if (!inJob) { error = Marshal.GetLastWin32Error(); }
            }
            if (ResumeThread(pi.hThread) == 0xFFFFFFFFu) {
                error = Marshal.GetLastWin32Error();
                TerminateProcess(pi.hProcess, 1u);
                CloseHandle(pi.hThread);
                CloseHandle(pi.hProcess);
                inJob = false;
                return 0;
            }
            CloseHandle(pi.hThread);
            processHandle = pi.hProcess;
            return pi.dwProcessId;
        }

        public static bool Contains(IntPtr processHandle) {
            if (jobHandle == IntPtr.Zero) { return false; }
            bool result;
            if (!IsProcessInJob(processHandle, jobHandle, out result)) { return false; }
            return result;
        }
    }
}
'@

$script:JobReady = $false
$script:StartedInJob = $false
$script:StartedInJobError = 0

# Executables an already-running child of uvicorn or ollama may legitimately be: the venv's python.exe
# launcher and the real interpreter it starts, ollama.exe (also "ollama.exe runner ..."), and the older
# ollama_llama_server.exe model runner. Anything else with a matching parent pid is a stale-PPID impostor.
$script:JobChildAllowList = @('python.exe', 'pythonw.exe', 'ollama.exe', 'ollama_llama_server.exe')

function Initialize-JobObject {
    # Best effort: returns $false when no job could be created (Ctrl-C still cleans up; only closing the window can leak).
    try {
        if (-not ('VibeScan.JobObject' -as [type])) { Add-Type -TypeDefinition $script:JobObjectSource -ErrorAction Stop }
        $script:JobReady = [VibeScan.JobObject]::Create()
    } catch {
        $script:JobReady = $false
    }
    return $script:JobReady
}

function ConvertTo-CommandLine {
    # Quote arguments the way CommandLineToArgvW (and so the C runtime of the child) reads them back. An empty
    # argument, or one with white space or a double quote, goes in double quotes. Backslashes are literal except in
    # front of a double quote: each of those is doubled and the quote gets one more, and a run of backslashes at
    # the end is doubled so it cannot swallow the closing quote. "D:\my data\" becomes "D:\my data\\".
    param([string[]]$Argv)
    $parts = foreach ($a in $Argv) {
        if ($a -eq '' -or $a -match '[\s"]') {
            $quoted = $a -replace '(\\*)"', '$1$1\"'
            $quoted = $quoted -replace '(\\+)\z', '$1$1'
            '"' + $quoted + '"'
        } else {
            $a
        }
    }
    return ($parts -join ' ')
}

function Start-ProcessInJob {
    # Start a console program that shares this window (the same as Start-Process -NoNewWindow), already inside
    # the kill-on-close job: suspended, assigned, then resumed. Returns the Process object. The caller reads
    # $script:StartedInJob afterwards: $true when the process is in the job. Without a job (it could not be
    # created) this is a plain Start-Process. Optional log files receive stdout and stderr.
    param([string]$Exe, [string[]]$Arguments = @(), [string]$WorkingDirectory = '', [string]$StdoutFile = '', [string]$StderrFile = '')
    $script:StartedInJob = $false
    $script:StartedInJobError = 0
    if (-not $script:JobReady) {
        $splat = @{ FilePath = $Exe; NoNewWindow = $true; PassThru = $true }
        if ($Arguments.Count -gt 0) { $splat['ArgumentList'] = (ConvertTo-CommandLine $Arguments) }
        if ($WorkingDirectory) { $splat['WorkingDirectory'] = $WorkingDirectory }
        if ($StdoutFile) { $splat['RedirectStandardOutput'] = $StdoutFile }
        if ($StderrFile) { $splat['RedirectStandardError'] = $StderrFile }
        $plain = Start-Process @splat
        $null = $plain.Handle
        return $plain
    }
    [IntPtr]$handle = [IntPtr]::Zero
    [bool]$inJob = $false
    [int]$err = 0
    $newPid = [VibeScan.JobObject]::StartSuspended($Exe, (ConvertTo-CommandLine (@($Exe) + $Arguments)), $WorkingDirectory, $StdoutFile, $StderrFile, [ref]$handle, [ref]$inJob, [ref]$err)
    if ($newPid -eq 0) {
        $why = (New-Object System.ComponentModel.Win32Exception $err).Message
        throw "could not start $Exe (Windows error ${err}: $why)"
    }
    try {
        $proc = [System.Diagnostics.Process]::GetProcessById($newPid)
        $null = $proc.Handle  # caches a handle so HasExited/ExitCode keep working on 5.1
    } finally {
        [VibeScan.JobObject]::Close($handle)
    }
    $script:StartedInJob = $inJob
    if (-not $inJob) { $script:StartedInJobError = $err }  # why AssignProcessToJobObject failed; the child runs anyway
    if ($inJob) {
        # Fallback only: the process started inside the job, so nothing below it should be outside.
        Add-DescendantsToJob -ParentId $newPid
    }
    return $proc
}

function Get-StartedInJobDetail {
    # " (Windows error 5: Access is denied)" for the last Start-ProcessInJob that could not join the job, else ''.
    if ([int]$script:StartedInJobError -le 0) { return '' }
    $why = (New-Object System.ComponentModel.Win32Exception ([int]$script:StartedInJobError)).Message
    return " (Windows error $($script:StartedInJobError): $why)"
}

function Select-JobChildren {
    # Pure filter over process records (ProcessId, Name, CreationDate). Windows never rewrites the
    # ParentProcessId of a child whose parent died, and pids get reused, so a matching parent pid alone proves
    # nothing: explorer.exe can carry the stale pid of a long-gone userinit.exe. Accept a record only when it
    # was created at or after the parent started AND its executable name is on the allow-list.
    param($Candidates, [datetime]$ParentStart, [string[]]$AllowList = $script:JobChildAllowList)
    $accepted = @()
    foreach ($c in @($Candidates)) {
        if ($null -eq $c) { continue }
        if ($null -eq $c.CreationDate) { continue }
        if ([datetime]$c.CreationDate -lt $ParentStart) { continue }
        $name = ([string]$c.Name).ToLowerInvariant()
        if (@($AllowList | ForEach-Object { ([string]$_).ToLowerInvariant() }) -notcontains $name) { continue }
        $accepted += $c
    }
    return $accepted
}

function Get-JobChildren {
    # Direct children of $ParentId that pass Select-JobChildren (nothing when WMI or the parent is unavailable).
    # Callers wrap the call in @() so zero or one result still behaves as an array.
    param([int]$ParentId)
    try {
        $parent = Get-CimInstance Win32_Process -Filter "ProcessId = $ParentId" -ErrorAction Stop
        if (-not $parent -or $null -eq $parent.CreationDate) { return }
        $kids = @(Get-CimInstance Win32_Process -Filter "ParentProcessId = $ParentId" -ErrorAction Stop)
        return (Select-JobChildren -Candidates $kids -ParentStart ([datetime]$parent.CreationDate))
    } catch {
        return
    }
}

function Add-DescendantsToJob {
    # The venv's python.exe is a launcher that starts the real interpreter. A child that already exists when
    # its parent joins the job is not in the job yet; one created later inherits the membership by itself.
    param([int]$ParentId, [int]$Depth = 0)
    if ($Depth -gt 4) { return }
    foreach ($kid in @(Get-JobChildren -ParentId $ParentId)) {
        try { [void][VibeScan.JobObject]::Add([System.Diagnostics.Process]::GetProcessById([int]$kid.ProcessId).Handle) } catch { }
        Add-DescendantsToJob -ParentId ([int]$kid.ProcessId) -Depth ($Depth + 1)
    }
}

function Get-ProcessesOutsideJob {
    # Pids that should be in the job but are not. Checks the interpreter the venv launcher started (the real
    # long-lived process) or, when there is no such child, the process itself. A child that raced the
    # assignment (created and put into another job before we joined ours) shows up here.
    param($Proc)
    $outside = @()
    if (-not $script:JobReady) { return }
    $targets = @()
    foreach ($kid in @(Get-JobChildren -ParentId $Proc.Id)) { $targets += [int]$kid.ProcessId }
    if ($targets.Count -eq 0) { $targets = @([int]$Proc.Id) }
    foreach ($id in $targets) {
        $inJob = $true
        try { $inJob = [VibeScan.JobObject]::Contains([System.Diagnostics.Process]::GetProcessById($id).Handle) } catch { $inJob = $true }  # already gone: nothing to leak
        if (-not $inJob) { $outside += $id }
    }
    return $outside
}

# ---------------------------------------------------------------- run.lock

# data\run.lock is one line: "pid=<pid> start=<unix seconds the owner process started> kind=<run|setup>".
# Closing the console window leaves the file behind, and Windows reuses pids, so a lock only counts as held
# while a PowerShell process with that pid exists AND it started when the lock says (within 2 s). Anything
# else is stale. An old lock that holds just a pid is held only by a PowerShell that started before the
# file was last written.
$script:LockShellNames = @('powershell', 'pwsh')
$script:LockStartToleranceSeconds = 2

function Get-ProcessStartEpoch {
    # Unix seconds the process started, or 0 when it cannot be read. Process.StartTime throws for a process
    # of a higher integrity level (a run.cmd or setup.cmd started with "Run as administrator" seen from a normal
    # window, or the reverse), so fall back to CIM Win32_Process.CreationDate, which any user can read.
    param($Proc)
    $epoch = [datetime]::SpecifyKind([datetime]'1970-01-01', [DateTimeKind]::Utc)
    try {
        return [long][math]::Floor(($Proc.StartTime.ToUniversalTime() - $epoch).TotalSeconds)
    } catch { }
    try {
        $cim = Get-CimInstance Win32_Process -Filter "ProcessId = $([int]$Proc.Id)" -ErrorAction Stop
        if ($cim -and $null -ne $cim.CreationDate) {
            return [long][math]::Floor((([datetime]$cim.CreationDate).ToUniversalTime() - $epoch).TotalSeconds)
        }
    } catch { }
    return [long]0
}

function Get-LockNote {
    # Extra sentence for a "held" verdict that could not be verified (see Get-LockStatus), otherwise nothing.
    param([string[]]$Parts)
    if ($Parts.Count -gt 3 -and $Parts[3] -eq 'unverified') {
        return " (Windows would not say when that process started, for example because it runs as administrator, so it is assumed to be the VibeScan that wrote the lock)"
    }
    return ''
}

function Get-LockProcessInfo {
    # Name and start time of a live process, $null when there is none. Tests replace this to fake a process table.
    param([int]$ProcessId)
    $p = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
    if (-not $p) { return $null }
    return (New-Object PSObject -Property @{ Name = [string]$p.ProcessName; StartEpoch = (Get-ProcessStartEpoch $p) })
}

function ConvertFrom-LockText {
    param([string]$Raw)
    $info = New-Object PSObject -Property @{ Valid = $false; Legacy = $false; OwnerPid = [int64]0; Start = [int64]0; Kind = 'run' }
    $text = ([string]$Raw).Trim()
    $m = [regex]::Match($text, '^pid=([0-9]{1,10})\s+start=([0-9]{1,12})(?:\s+kind=([a-z]+))?$')
    if ($m.Success) {
        $info.Valid = $true
        $info.OwnerPid = [int64]$m.Groups[1].Value
        $info.Start = [int64]$m.Groups[2].Value
        if ($m.Groups[3].Success) { $info.Kind = $m.Groups[3].Value }
        return $info
    }
    $m = [regex]::Match($text, '^[0-9]{1,10}$')
    if ($m.Success) {
        $info.Valid = $true
        $info.Legacy = $true
        $info.OwnerPid = [int64]$text
    }
    return $info
}

function Get-LockStatus {
    # 'free', 'held <pid> <kind>' or 'stale <reason>'. Never assigns $pid (automatic variable).
    param([string]$LockFile)
    if (-not (Test-Path -LiteralPath $LockFile)) { return 'free' }
    $raw = ''
    try { $raw = [string](Get-Content -LiteralPath $LockFile -Raw -ErrorAction Stop) } catch { $raw = '' }
    $info = ConvertFrom-LockText $raw
    if (-not $info.Valid) { return 'stale the lock file is empty or unreadable' }
    $owner = $info.OwnerPid
    if ($owner -le 0 -or $owner -gt 2147483647) { return "stale pid $owner is not a valid process id" }
    $live = Get-LockProcessInfo -ProcessId ([int]$owner)
    if (-not $live) { return "stale pid $owner is not running" }
    if ($script:LockShellNames -notcontains ([string]$live.Name).ToLowerInvariant()) {
        return "stale pid $owner now belongs to another program ($($live.Name))"
    }
    if ($info.Legacy) {
        $epoch = [datetime]::SpecifyKind([datetime]'1970-01-01', [DateTimeKind]::Utc)
        $written = [long][math]::Floor(((Get-Item -LiteralPath $LockFile).LastWriteTimeUtc - $epoch).TotalSeconds)
        # Both StartTime and CIM failed: the safe side is "held" (a false "held" only asks the user to delete the file).
        if ($live.StartEpoch -le 0) { return "held $owner run unverified" }
        if ($live.StartEpoch -gt ($written + $script:LockStartToleranceSeconds)) {
            return "stale pid $owner started after this old-format lock was written"
        }
        return "held $owner run"
    }
    if ($live.StartEpoch -le 0) { return "held $owner $($info.Kind) unverified" }
    if ([math]::Abs([long]$live.StartEpoch - [long]$info.Start) -gt $script:LockStartToleranceSeconds) {
        return "stale pid $owner was reused by a different PowerShell"
    }
    return "held $owner $($info.Kind)"
}

function Write-OwnLock {
    # Take the lock for the current process: pid plus its own start time, so a reused pid cannot impersonate it.
    param([string]$LockFile, [string]$Kind = 'run')
    $dir = Split-Path -Parent $LockFile
    if ($dir) { New-Item -ItemType Directory -Force -Path $dir | Out-Null }
    $start = Get-ProcessStartEpoch ([System.Diagnostics.Process]::GetCurrentProcess())
    if ($start -gt 0) { $text = "pid=$PID start=$start kind=$Kind`n" } else { $text = "$PID`n" }
    Write-Utf8NoBom -Path $LockFile -Text $text
}

function Remove-OwnLock {
    # Delete the lock only when it still names this process.
    param([string]$LockFile)
    if (-not (Test-Path -LiteralPath $LockFile)) { return }
    $raw = ''
    try { $raw = [string](Get-Content -LiteralPath $LockFile -Raw -ErrorAction Stop) } catch { $raw = '' }
    $info = ConvertFrom-LockText $raw
    if ($info.Valid -and $info.OwnerPid -eq $PID) { Remove-Item -LiteralPath $LockFile -Force -ErrorAction SilentlyContinue }
}

# ---------------------------------------------------------------- setup marker and the model store on disk

function Test-MarkerModelsInData {
    # $true when the Ollama that run.cmd starts keeps its models in <data>\models (setup pulled into it), $false
    # when setup reused someone else's Ollama with its own store. Markers from older setups: no field at all means
    # data\models; the old absolute ollama_models_dir counts as "in data" when non-null and as "reused" when null.
    param($Marker)
    if (-not $Marker) { return $true }
    $flag = $Marker.PSObject.Properties['ollama_models_in_data']
    if ($flag) { return [bool]$flag.Value }
    $legacy = $Marker.PSObject.Properties['ollama_models_dir']
    if (-not $legacy) { return $true }
    return [bool]$legacy.Value
}

function Get-OllamaManifestPath {
    # Where Ollama keeps the manifest of a pulled model: <models>\manifests\<host>\<namespace>\<name>\<tag>.
    # "qwen2.5-coder:7b" -> registry.ollama.ai\library\qwen2.5-coder\7b (library when there is no namespace,
    # tag latest when there is none). Pure string work, so the unit tests can run it on any table of names.
    param([string]$ModelsDir, [string]$Model)
    $name = ([string]$Model).Trim()
    $tag = 'latest'
    $colon = $name.LastIndexOf(':')
    if ($colon -gt $name.LastIndexOf('/')) {
        if ($colon + 1 -lt $name.Length) { $tag = $name.Substring($colon + 1) }
        $name = $name.Substring(0, $colon)
    }
    $parts = @($name.Split('/') | Where-Object { $_ })
    if ($parts.Count -eq 1) { $parts = @('registry.ollama.ai', 'library', $parts[0]) }
    elseif ($parts.Count -eq 2) { $parts = @('registry.ollama.ai', $parts[0], $parts[1]) }
    $path = Join-Path $ModelsDir 'manifests'
    foreach ($segment in (@($parts) + @($tag))) { $path = Join-Path $path $segment }
    return $path
}

# ---------------------------------------------------------------- BITS

function Remove-StaleBitsJobs {
    # Closing the setup window during the Ollama download skips the script's finally block, so its BITS job
    # ("VibeScan Ollama") stays queued and keeps downloading into .tools. Remove this user's jobs whose display
    # name is exactly that (nothing that merely starts with "VibeScan"). Returns how many were removed; never throws.
    param([string]$DisplayName = 'VibeScan Ollama')
    $removed = 0
    try {
        Import-Module BitsTransfer -ErrorAction Stop
        foreach ($job in @(Get-BitsTransfer -ErrorAction Stop | Where-Object { $_.DisplayName -eq $DisplayName })) {
            try { Remove-BitsTransfer -BitsJob $job -ErrorAction Stop; $removed++ } catch { }
        }
    } catch { }
    return $removed
}
