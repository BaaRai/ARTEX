@echo off
setlocal
if "%ARTEX_PORT%"=="" set "ARTEX_PORT=8799"
if "%ARTEX_ROOT%"=="" set "ARTEX_ROOT=%~dp0.."
set "HERE=%~dp0"
title Artex Security Console
echo Starting Artex Security Console at http://127.0.0.1:%ARTEX_PORT%
echo Close this window to stop the console.
start "ArtexBrowser" /min cmd /c "timeout /t 4 >nul & start "" http://127.0.0.1:%ARTEX_PORT%"
set "PY=%ARTEX_ROOT%\_toolchain\venvs\ui\Scripts\python.exe"
if exist "%PY%" goto run
echo UI environment not found at %PY%; trying python on PATH...
set "PY=python"
:run
"%PY%" "%HERE%app.py"
endlocal