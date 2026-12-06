@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
  echo FileShield setup is incomplete. The local Python environment was not found.
  echo Ask Codex to finish setup, then try again.
  pause
  exit /b 1
)

echo Starting FileShield on this computer...
echo Keep this window open while using FileShield.
".venv\Scripts\python.exe" start_fileshield.py

echo.
echo FileShield has stopped. Press any key to close this window.
pause >nul
