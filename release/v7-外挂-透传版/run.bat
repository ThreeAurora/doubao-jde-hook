@echo off
cd /d "%~dp0"

if not exist "jd_helper.exe" (
    echo [X] 找不到 jd_helper.exe，请把所有文件放在同一个文件夹里。
    pause
    exit /b 1
)

start "" "%~dp0jd_helper.exe"

echo 外挂已启动（它在后台跑，没有窗口，这是正常的）。
echo 关闭这个窗口不会停掉它；要停请双击 stop.bat。
%SystemRoot%\System32\timeout.exe /t 4 >nul
