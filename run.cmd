@echo off
cd /d "%~dp0"
if not exist "%~dp0run.ps1" goto :noscript
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0run.ps1" %*
set "RC=%ERRORLEVEL%"
if not "%RC%"=="0" if not defined VIBESCAN_NO_PAUSE pause
exit /b %RC%
:noscript
echo Extract the ZIP first (right-click the ZIP, choose Extract All), then run run.cmd from the extracted folder.
if not defined VIBESCAN_NO_PAUSE pause
exit /b 1
