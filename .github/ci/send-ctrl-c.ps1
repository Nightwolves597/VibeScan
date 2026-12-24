<#
.SYNOPSIS
  CI helper: send a real Ctrl+C (CTRL_C_EVENT) to every process attached to the console of -TargetPid.
  Run it in its own powershell.exe: it detaches from its console and attaches to the target's.
#>
param(
    [Parameter(Mandatory = $true)][int]$TargetPid
)
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Threading;

namespace VibeCI {
    public static class CtrlC {
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool FreeConsole();
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool AttachConsole(uint processId);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool SetConsoleCtrlHandler(IntPtr handler, bool add);
        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern bool GenerateConsoleCtrlEvent(uint ctrlEvent, uint processGroupId);

        public static string Send(uint targetPid) {
            FreeConsole();
            if (!AttachConsole(targetPid)) { return "AttachConsole failed, error " + Marshal.GetLastWin32Error(); }
            SetConsoleCtrlHandler(IntPtr.Zero, true);  // this helper must not die of its own Ctrl+C
            bool ok = GenerateConsoleCtrlEvent(0, 0);
            int error = Marshal.GetLastWin32Error();
            Thread.Sleep(500);
            FreeConsole();
            if (!ok) { return "GenerateConsoleCtrlEvent failed, error " + error; }
            return "ok";
        }
    }
}
'@
$result = [VibeCI.CtrlC]::Send([uint32]$TargetPid)
Write-Host "send-ctrl-c: $result"
if ($result -ne 'ok') { exit 1 }
