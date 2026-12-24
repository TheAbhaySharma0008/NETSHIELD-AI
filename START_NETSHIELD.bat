@echo off
REM Double-click to set up (first time) and start NetShield AI, then open the dashboard.
cd /d "%~dp0"
powershell -NoProfile -ExecutionPolicy Bypass -File "scripts\run_demo.ps1"
pause
