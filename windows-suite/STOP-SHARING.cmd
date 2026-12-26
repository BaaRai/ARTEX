@echo off
for /f "tokens=2" %%p in ('tasklist /fi "imagename eq ssh.exe" /fo list ^| findstr /i "PID:"') do taskkill /PID %%p /F >nul 2>&1
echo Sharing tunnel stopped.
pause
