@echo off
cd /d "%~dp0"
echo [1/3] Stopping old VulnCompass processes...
powershell -NoProfile -Command "Get-CimInstance Win32_Process | Where-Object { ($_.Name -match '^python' -and $_.CommandLine -match 'uvicorn main:app|worker\.py') -or ($_.Name -match '^node' -and $_.CommandLine -match 'Endproject' -and $_.CommandLine -match 'vite') } | ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }"
timeout /t 3 >nul
echo [2/3] Starting VulnCompass...
start "" cmd /c "%~dp0start_demo.bat"
timeout /t 25 >nul
echo [3/3] Checking...
curl -s -o nul -w "API  (should be 200): %%{http_code}\n" http://127.0.0.1:8000/health
curl -s -o nul -w "Web  (should be 200): %%{http_code}\n" http://localhost:5173/
echo.
echo If both show 200, open http://localhost:5173 in Chrome.
pause
