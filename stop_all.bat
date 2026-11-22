@echo off
cd /d "%~dp0"
echo [1/3] Stopping VulnCompass API, worker and web...
powershell -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { ($_.Name -match '^python' -and $_.CommandLine -match 'uvicorn main:app|worker\.py') -or ($_.Name -match '^node' -and $_.CommandLine -match 'Endproject' -and $_.CommandLine -match 'vite') } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
echo [2/3] Stopping database and Redis containers (data is kept)...
docker compose --profile app stop
docker stop vc-juice vc-web-lh >nul 2>&1
docker compose -f "%~dp0..\Targets\NodeGoat\docker-compose.yml" stop >nul 2>&1
echo [3/3] Containers still running:
docker ps --format "{{.Names}}  {{.Status}}"
docker ps --format "{{.Names}}" > "%~dp0stop_all_result.txt" 2>&1
echo done >> "%~dp0stop_all_result.txt"
echo.
echo Finished. You can close this window and the old black windows.
timeout /t 8 >nul
