@echo off
powershell -NoProfile -Command "Get-CimInstance Win32_Process -Filter \"Name='jd_helper.exe'\" | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }"
echo Helper stopped.
timeout /t 2 >nul
