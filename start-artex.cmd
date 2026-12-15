@echo off
rem Start ARTEX with the Docker Desktop overlay, the Ghidra sidecar and the
rem optional bbot recon sidecar. Keep this file next to docker-compose.yml.
rem Equivalent to:
rem   docker compose -f docker-compose.yml -f docker-compose.desktop.yml -f docker-compose.ghidra.yml -f docker-compose.bbot.yml up -d
cd /d "%~dp0"
docker compose -f docker-compose.yml -f docker-compose.desktop.yml -f docker-compose.ghidra.yml -f docker-compose.bbot.yml up -d %*
