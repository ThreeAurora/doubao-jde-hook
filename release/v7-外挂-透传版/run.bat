@echo off
cd /d "%~dp0"

if not exist "jd_helper.exe" (
    echo [X] jd_helper.exe not found next to this file.
    echo     Please keep all files in the same folder.
    pause
    exit /b 1
)

start "" "%~dp0jd_helper.exe"

echo Helper started in the background.
echo Closing this window will NOT stop it. To stop, run stop.bat.
timeout /t 3 >nul
