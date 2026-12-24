; VibeScan-Setup.exe - per-user installer (no admin rights needed).
Unicode true
Target amd64-unicode
!include MUI2.nsh
!include LogicLib.nsh

!define VERSION "1.0.0"
!define UNINST_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\VibeScan"

Name "VibeScan"
OutFile "out\VibeScan-Setup.exe"
InstallDir "$LOCALAPPDATA\Programs\VibeScan"
InstallDirRegKey HKCU "Software\VibeScan" "InstallDir"
RequestExecutionLevel user
SetCompressor /SOLID lzma
ShowInstDetails show
ShowUninstDetails show
BrandingText "VibeScan ${VERSION}"

VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "VibeScan"
VIAddVersionKey "FileDescription" "VibeScan Setup"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "MIT License"
VIAddVersionKey "OriginalFilename" "VibeScan-Setup.exe"

!define MUI_ICON "vibescan.ico"
!define MUI_UNICON "vibescan.ico"
!define MUI_WELCOMEFINISHPAGE_BITMAP "welcome.bmp"
!define MUI_UNWELCOMEFINISHPAGE_BITMAP "welcome.bmp"
!define MUI_HEADERIMAGE
!define MUI_HEADERIMAGE_RIGHT
!define MUI_HEADERIMAGE_BITMAP "header.bmp"
!define MUI_ABORTWARNING

!define MUI_WELCOMEPAGE_TITLE "Welcome to VibeScan"
!define MUI_WELCOMEPAGE_TEXT "VibeScan finds security problems in your code, right on your PC. Nothing you scan leaves this computer.$\r$\n$\r$\nDuring install, setup downloads the scanners and a local AI model (about 2-4 GB). Keep this PC online; it takes 10-30 minutes. After that VibeScan works offline.$\r$\n$\r$\nYou need about 15 GB of free disk space. No admin rights needed."
!insertmacro MUI_PAGE_WELCOME
!insertmacro MUI_PAGE_LICENSE "stage\LICENSE"
!insertmacro MUI_PAGE_DIRECTORY
!insertmacro MUI_PAGE_INSTFILES
!define MUI_FINISHPAGE_RUN "$INSTDIR\VibeScan.exe"
!define MUI_FINISHPAGE_RUN_TEXT "Open VibeScan"
!insertmacro MUI_PAGE_FINISH

!define MUI_UNCONFIRMPAGE_TEXT_TOP "This removes VibeScan, its local AI model and all saved scans from this PC."
!insertmacro MUI_UNPAGE_CONFIRM
!insertmacro MUI_UNPAGE_INSTFILES

!insertmacro MUI_LANGUAGE "English"

Var Ps

!macro StopRunning
  ; Close VibeScan (app window, backend, a private Ollama) if it runs from the install folder.
  nsExec::Exec '"$WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -Command "$$d = [IO.Path]::GetFullPath(\"$INSTDIR\") + [char]92; Get-Process -ErrorAction SilentlyContinue | Where-Object { $$_.Path -and $$_.Path.StartsWith($$d, [StringComparison]::OrdinalIgnoreCase) } | Stop-Process -Force -ErrorAction SilentlyContinue"'
  Pop $0
  Sleep 1500
!macroend

Function .onVerifyInstDir
  ; Deep folders break scans of nested projects (Windows 260-character path limit).
  StrLen $0 $INSTDIR
  IntCmp $0 80 ok ok
  Abort
  ok:
FunctionEnd

Section "VibeScan" SecMain
  SectionIn RO
  SetShellVarContext current
  StrCpy $Ps "$WINDIR\System32\WindowsPowerShell\v1.0\powershell.exe"

  DetailPrint "Closing VibeScan if it is running..."
  !insertmacro StopRunning

  SetOutPath "$INSTDIR"
  File /r "stage\*.*"
  WriteUninstaller "$INSTDIR\Uninstall.exe"

  CreateShortcut "$DESKTOP\VibeScan.lnk" "$INSTDIR\VibeScan.exe" "" "$INSTDIR\VibeScan.exe" 0
  CreateShortcut "$SMPROGRAMS\VibeScan.lnk" "$INSTDIR\VibeScan.exe" "" "$INSTDIR\VibeScan.exe" 0

  WriteRegStr HKCU "Software\VibeScan" "InstallDir" "$INSTDIR"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayName" "VibeScan"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayVersion" "${VERSION}"
  WriteRegStr HKCU "${UNINST_KEY}" "Publisher" "VibeScan"
  WriteRegStr HKCU "${UNINST_KEY}" "DisplayIcon" "$INSTDIR\VibeScan.exe,0"
  WriteRegStr HKCU "${UNINST_KEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${UNINST_KEY}" "UninstallString" '"$INSTDIR\Uninstall.exe"'
  WriteRegDWORD HKCU "${UNINST_KEY}" "NoModify" 1
  WriteRegDWORD HKCU "${UNINST_KEY}" "NoRepair" 1

  DetailPrint ""
  DetailPrint "Setting up VibeScan: Python, the scanners and the local AI model."
  DetailPrint "This takes 10-30 minutes. Keep the PC online and this window open."
  DetailPrint ""
  nsExec::ExecToLog '"$Ps" -NoProfile -ExecutionPolicy Bypass -File "$INSTDIR\setup.ps1"'
  Pop $0
  ${If} $0 != 0
    DetailPrint "Setup stopped with code $0. See $INSTDIR\setup.log"
    MessageBox MB_OK|MB_ICONEXCLAMATION "VibeScan is installed, but setup did not finish (code $0).$\n$\nMost often this is the internet connection or disk space. Open VibeScan from the Desktop and it will offer to run setup again.$\n$\nDetails: $INSTDIR\setup.log"
  ${Else}
    DetailPrint "Setup complete."
  ${EndIf}

  ; setup.ps1 also writes a Desktop shortcut; make sure ours (VibeScan.exe) is the one left.
  CreateShortcut "$DESKTOP\VibeScan.lnk" "$INSTDIR\VibeScan.exe" "" "$INSTDIR\VibeScan.exe" 0
SectionEnd

Section "Uninstall"
  SetShellVarContext current
  DetailPrint "Closing VibeScan..."
  !insertmacro StopRunning
  Delete "$DESKTOP\VibeScan.lnk"
  Delete "$SMPROGRAMS\VibeScan.lnk"
  RMDir /r "$INSTDIR"
  DeleteRegKey HKCU "${UNINST_KEY}"
  DeleteRegKey HKCU "Software\VibeScan"
SectionEnd
