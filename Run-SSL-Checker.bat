@echo off
setlocal
title SSL Monitor
cd /d "%~dp0"
echo Running SSL certificate checks...
powershell.exe -NoLogo -NoProfile -File "%~dp0Check-SSL-Expiry.ps1"
set "RESULT=%ERRORLEVEL%"
echo.
if not "%RESULT%"=="0" echo Checker exited with code %RESULT%. Review the message above.
pause
exit /b %RESULT%
