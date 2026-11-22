@echo off
rem Test the three board apps: build images, start them, scan all 4 types with run_pipeline.py
rem Output goes to board_test_log.txt in this folder
setlocal EnableDelayedExpansion
chcp 65001 >nul
set PYTHONUTF8=1
cd /d "%~dp0"
set "PATH=%~dp0venv\Scripts;%PATH%"
set "SSL_CERT_FILE=%~dp0ca-bundle.pem"
set "REQUESTS_CA_BUNDLE=%~dp0ca-bundle.pem"
for %%I in ("%~dp0..\Targets") do set "T=%%~fI"
set "LOG=%~dp0board_test_log.txt"

echo ===START %DATE% %TIME%=== > "%LOG%"
echo [1/4] Starting PostgreSQL and Redis...
docker compose up -d >> "%LOG%" 2>&1
if errorlevel 1 (echo Docker failed - open Docker Desktop first & echo DOCKER_FAILED >> "%LOG%" & pause & exit /b 1)

echo [2/4] Building images (this can take a few minutes)...
for %%L in (year1 year4 expert) do (
  echo ===BUILD board-%%L=== >> "%LOG%"
  docker build -t board-%%L:test --build-context certs="%T%\certs" "%T%\board-%%L" >> "%LOG%" 2>&1
  echo build_exit=!errorlevel! >> "%LOG%"
)

echo [3/4] Starting the three websites on ports 3001-3003...
docker rm -f board-year1 board-year4 board-expert >nul 2>&1
for /f %%S in ('venv\Scripts\python.exe -c "import secrets;print(secrets.token_hex(32))"') do set "SECRET=%%S"
docker run -d --name board-year1 -p 3001:3000 board-year1:test >> "%LOG%" 2>&1
docker run -d --name board-year4 -p 3002:3000 board-year4:test >> "%LOG%" 2>&1
docker run -d --name board-expert -p 3003:3000 -e SESSION_SECRET=%SECRET% board-expert:test >> "%LOG%" 2>&1
timeout /t 8 >nul
docker ps --filter "name=board-" --format "{{.Names}} {{.Status}}" >> "%LOG%" 2>&1

echo [4/4] Scanning (SAST, Dependency, Container, DAST) - about 5 minutes...
echo ===SCAN BoardYear1=== >> "%LOG%"
venv\Scripts\python.exe run_pipeline.py --project BoardYear1 --repo "%T%\board-year1" --image board-year1:test --url http://host.docker.internal:3001 >> "%LOG%" 2>&1
echo scan_exit=%ERRORLEVEL% >> "%LOG%"
echo ===SCAN BoardYear4=== >> "%LOG%"
venv\Scripts\python.exe run_pipeline.py --project BoardYear4 --repo "%T%\board-year4" --image board-year4:test --url http://host.docker.internal:3002 >> "%LOG%" 2>&1
echo scan_exit=%ERRORLEVEL% >> "%LOG%"
echo ===SCAN BoardExpert=== >> "%LOG%"
venv\Scripts\python.exe run_pipeline.py --project BoardExpert --repo "%T%\board-expert" --image board-expert:test --url http://host.docker.internal:3003 >> "%LOG%" 2>&1
echo scan_exit=%ERRORLEVEL% >> "%LOG%"

echo ===DONE %DATE% %TIME%=== >> "%LOG%"
echo.
echo Finished. The websites are still running on ports 3001-3003.
echo To stop them: docker rm -f board-year1 board-year4 board-expert
timeout /t 15 >nul
