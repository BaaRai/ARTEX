@echo off
cd /d "%~dp0"
py -3.13 review.py --open
if errorlevel 1 start http://127.0.0.1:8898/
