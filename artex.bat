@echo off
setlocal EnableExtensions
title ARTEX
cd /d "%~dp0"

rem Usage: artex.bat [start|stop|restart|status|logs|open]
rem No argument shows a menu.

set "ACTION=%~1"
if not "%ACTION%"=="" goto run

:menu
echo ==============================
echo    ARTEX
echo ==============================
echo    1) Start
echo    2) Stop
echo    3) Status
echo    4) Logs  (Ctrl+C to stop watching)
echo    5) Open console in browser
echo.
set "CHOICE="
set /p "CHOICE=Choose [1]: "
if "%CHOICE%"=="" set "CHOICE=1"
if "%CHOICE%"=="1" set "ACTION=start"
if "%CHOICE%"=="2" set "ACTION=stop"
if "%CHOICE%"=="3" set "ACTION=status"
if "%CHOICE%"=="4" set "ACTION=logs"
if "%CHOICE%"=="5" set "ACTION=open"
if "%ACTION%"=="" (
  echo Invalid choice.
  pause
  exit /b 1
)

:run
if /i "%ACTION%"=="start" goto do_start
if /i "%ACTION%"=="up" goto do_start
if /i "%ACTION%"=="stop" goto do_stop
if /i "%ACTION%"=="down" goto do_stop
if /i "%ACTION%"=="restart" goto do_restart
if /i "%ACTION%"=="status" goto do_status
if /i "%ACTION%"=="logs" goto do_logs
if /i "%ACTION%"=="open" goto do_open
echo Unknown command: %ACTION%
echo Usage: artex.bat [start^|stop^|restart^|status^|logs^|open]
pause
exit /b 1

:do_start
call :ensure_docker || exit /b 1
echo Starting ARTEX...
docker compose up -d
if errorlevel 1 (
  echo.
  echo Start failed - see the messages above.
  echo Try: docker compose logs --tail=60 artex
  pause
  exit /b 1
)
echo.
echo ARTEX is up: http://localhost:8787
call :health
goto done

:do_stop
call :ensure_docker || exit /b 1
echo Stopping ARTEX...
docker compose down
if errorlevel 1 (
  echo Stop failed - see the messages above.
  pause
  exit /b 1
)
echo ARTEX stopped. Data is kept and will be there next start.
goto done

:do_restart
call :ensure_docker || exit /b 1
echo Restarting ARTEX...
docker compose down
docker compose up -d
if errorlevel 1 (
  echo Restart failed - see the messages above.
  pause
  exit /b 1
)
echo.
echo ARTEX is up: http://localhost:8787
call :health
goto done

:do_status
call :ensure_docker || exit /b 1
docker compose ps
call :health
goto done

:do_logs
call :ensure_docker || exit /b 1
echo Following logs - press Ctrl+C to stop watching. The stack keeps running.
docker compose logs -f artex
goto done

:do_open
echo Opening http://localhost:8787
start "" "http://localhost:8787"
goto done

:done
if "%~1"=="" pause
exit /b 0

rem ---- helpers ---------------------------------------------------------

:ensure_docker
docker info >nul 2>&1
if not errorlevel 1 exit /b 0
echo Docker Desktop is not running.
if exist "%ProgramFiles%\Docker\Docker\Docker Desktop.exe" (
  echo Starting Docker Desktop - this can take up to 2 minutes...
  start "" "%ProgramFiles%\Docker\Docker\Docker Desktop.exe"
) else (
  echo Open Docker Desktop manually and run this again.
  exit /b 1
)
set /a TRIES=0
:wait_loop
timeout /t 3 /nobreak >nul
docker info >nul 2>&1
if not errorlevel 1 exit /b 0
set /a TRIES+=1
if %TRIES% lss 40 goto wait_loop
echo Docker did not come up in 2 minutes. Open Docker Desktop, wait for the whale to stop animating, then retry.
exit /b 1

:health
timeout /t 4 /nobreak >nul 2>&1
curl -s -m 8 http://127.0.0.1:8787/api/health 2>nul
echo.
exit /b 0
