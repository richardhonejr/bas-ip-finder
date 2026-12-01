@echo off
REM Run without building an exe (needs Python + "pip install scapy"). Right-click > Run as administrator.
cd /d "%~dp0"
python -m basfinder
pause
