@echo off
powershell -NoProfile -Command "Get-CimInstance Win32_Process -Filter \"Name='jd_helper.exe'\" | ForEach-Object { Stop-Process -Id $_.ProcessId -Force }"
echo Íâ¹ÒÒÑÍ£Ö¹¡£
%SystemRoot%\System32\timeout.exe /t 3 >nul
