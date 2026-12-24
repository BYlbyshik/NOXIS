@echo off
setlocal
cd /d "%~dp0"
python noxis_webview_entry.py
if errorlevel 1 pause
