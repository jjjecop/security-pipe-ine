@echo off
chcp 65001 >nul
set PYTHONUTF8=1
cd /d "%~dp0"
set "PATH=%~dp0venv\Scripts;%PATH%"
set "SSL_CERT_FILE=%~dp0ca-bundle.pem"
set "REQUESTS_CA_BUNDLE=%~dp0ca-bundle.pem"
for %%I in ("%~dp0..\Targets") do set "SCAN_ALLOWED_REPO_ROOTS=%%~fI"
echo Allowed scan root: %SCAN_ALLOWED_REPO_ROOTS%
echo [1/4] Starting PostgreSQL and Redis...
docker compose up -d
if errorlevel 1 (echo Docker failed - open Docker Desktop first & pause & exit /b 1)
timeout /t 5 >nul
echo [2/4] Starting API on http://127.0.0.1:8000
start "VulnCompass API" cmd /k venv\Scripts\python.exe -m uvicorn main:app --port 8000
echo [3/4] Starting worker
start "VulnCompass Worker" cmd /k venv\Scripts\python.exe worker.py
echo [4/4] Starting web on http://localhost:5173
start "VulnCompass Web" cmd /k "cd /d %~dp0frontend && npm run dev"
timeout /t 8 >nul
start "" http://localhost:5173
echo.
echo Three windows are open (API, Worker, Web). Close them to stop.
pause
