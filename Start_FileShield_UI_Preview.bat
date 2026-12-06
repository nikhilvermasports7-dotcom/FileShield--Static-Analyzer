@echo off
setlocal
cd /d "%~dp0"
set PORT=5002
echo Starting the updated FileShield interface on this computer...
echo Keep this window open while using FileShield.
".venv\Scripts\python.exe" start_fileshield.py
pause
