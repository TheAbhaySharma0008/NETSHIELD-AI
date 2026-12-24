@echo off
REM Start NetShield AI with live Scapy packet capture (needs Npcap: https://npcap.com).
REM 1. Run:  venv\Scripts\python.exe scripts\list_interfaces.py
REM 2. Paste your Wi-Fi/Ethernet "name" below after CAPTURE_INTERFACE=
REM 3. Right-click this file > Run as administrator.
cd /d "%~dp0"

set CAPTURE_INTERFACE=
set CAPTURE_ENABLED=true
REM Only new TCP connection attempts (SYN without ACK), so normal browsing does not flood the demo
set CAPTURE_FILTER=tcp[tcpflags] ^& (tcp-syn^|tcp-ack) == tcp-syn
REM Live demo: a source must touch 10 different ports within 30 s to count as a port scan
set PORT_SCAN_THRESHOLD=10

if "%CAPTURE_INTERFACE%"=="" (
  echo CAPTURE_INTERFACE is empty. Edit START_LIVE_CAPTURE.bat first - see the steps at the top.
  pause
  exit /b 1
)
powershell -NoProfile -ExecutionPolicy Bypass -File "scripts\run_demo.ps1"
pause
