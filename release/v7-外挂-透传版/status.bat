@echo off
cd /d "%~dp0"
tasklist /FI "IMAGENAME eq jd_helper.exe" /NH 2>nul | "%SystemRoot%\System32\find.exe" /I "jd_helper.exe" >nul
if errorlevel 1 (
    echo [X] 外挂没有在运行。启动：双击 run.bat
) else (
    echo [OK] 外挂正在运行。停止：双击 stop.bat
)
echo.
pause
