@echo off
cd /d "%~dp0"
echo ===STOP %TIME%=== > stop_nodegoat_log.txt
docker compose -f "%~dp0..\Targets\NodeGoat\docker-compose.yml" stop >> stop_nodegoat_log.txt 2>&1
docker ps --format "{{.Names}}  {{.Status}}" >> stop_nodegoat_log.txt 2>&1
