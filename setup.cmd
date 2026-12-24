@echo off
cd /d "%~dp0"
if not exist "%~dp0setup.ps1" goto :noscript
"%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup.ps1" %*
set "RC=%ERRORLEVEL%"
echo.
if "%RC%"=="0" (echo Setup finished. You can close this window and double-click run.cmd.) else (echo Setup did not finish. See setup.log in this folder.)
if not defined VIBESCAN_NO_PAUSE pause
exit /b %RC%
:noscript
echo Extract the ZIP first (right-click the ZIP, choose Extract All), then run setup.cmd from the extracted folder.
if not defined VIBESCAN_NO_PAUSE pause
exit /b 1
