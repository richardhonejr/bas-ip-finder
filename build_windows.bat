@echo off
REM Builds dist\bas-ip-finder.exe (single file, asks for Administrator when launched).
REM Needs Python 3.10+ from python.org on the build PC. Field laptops only need Npcap.
cd /d "%~dp0"
python -m pip install --upgrade pip
python -m pip install -r requirements.txt pyinstaller
python -m PyInstaller --noconfirm --onefile --uac-admin --name bas-ip-finder ^
  --add-data "basfinder\static;basfinder\static" ^
  --collect-submodules scapy ^
  run_bas_ip_finder.py
echo.
echo Built: %~dp0dist\bas-ip-finder.exe
pause
