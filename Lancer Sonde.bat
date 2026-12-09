@echo off
title Sonde Reseau
cd /d "%~dp0"
python -c "import scapy, psutil" 2>nul || python -m pip install --user scapy psutil
python sonde.py
pause
