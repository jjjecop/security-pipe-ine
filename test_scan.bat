@echo off
chcp 65001 >nul
set PYTHONUTF8=1
cd /d "%~dp0"
set "PATH=%~dp0venv\Scripts;%PATH%"
set "SSL_CERT_FILE=%~dp0ca-bundle.pem"
set "REQUESTS_CA_BUNDLE=%~dp0ca-bundle.pem"
echo ===START %TIME%=== > test_scan_log.txt
venv\Scripts\python.exe run_pipeline.py --project NodeGoat --repo "%~dp0..\Targets\NodeGoat" --scans sast,dependency >> test_scan_log.txt 2>&1
echo exit=%ERRORLEVEL% >> test_scan_log.txt
echo ===DONE %TIME%=== >> test_scan_log.txt
