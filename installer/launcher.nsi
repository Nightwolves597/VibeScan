; VibeScan.exe - the app launcher that sits in the install folder.
; Opens the desktop app; if first-time setup never finished, runs it (visible console) and then opens the app.
Unicode true
Target amd64-unicode
!include LogicLib.nsh

!define VERSION "1.0.0"
Name "VibeScan"
OutFile "stage\VibeScan.exe"
Icon "vibescan.ico"
RequestExecutionLevel user
SilentInstall silent
SetCompressor /SOLID lzma

VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "VibeScan"
VIAddVersionKey "FileDescription" "VibeScan"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "MIT License"
VIAddVersionKey "OriginalFilename" "VibeScan.exe"

Var Pyw
Var Ps

Function OpenApp
  SetOutPath "$EXEDIR"
  Exec '"$Pyw" "$EXEDIR\desktop\vibescan_app.pyw"'
FunctionEnd

Section
  StrCpy $Pyw "$EXEDIR\backend\.venv\Scripts\pythonw.exe"
  StrCpy $Ps "$WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"

  ${If} ${FileExists} "$Pyw"
  ${AndIf} ${FileExists} "$EXEDIR\.setup-done"
    Call OpenApp
    Return
  ${EndIf}

  MessageBox MB_YESNO|MB_ICONINFORMATION "VibeScan still needs to finish setting up on this PC.$\n$\nSetup downloads the scanners and the local AI model (about 2-4 GB) and takes 10-30 minutes. It needs an internet connection this one time.$\n$\nRun setup now?" IDYES run
  Return
  run:
  SetOutPath "$EXEDIR"
  ExecWait '"$Ps" -NoProfile -ExecutionPolicy Bypass -File "$EXEDIR\setup.ps1"' $0
  ${If} $0 == 0
  ${AndIf} ${FileExists} "$Pyw"
    Call OpenApp
  ${Else}
    MessageBox MB_OK|MB_ICONEXCLAMATION "Setup did not finish (code $0).$\n$\nCheck your internet connection and free disk space (15 GB), then open VibeScan again. Details are in:$\n$EXEDIR\setup.log"
  ${EndIf}
SectionEnd
