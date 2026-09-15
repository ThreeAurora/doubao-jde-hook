@echo off
cd /d "%~dp0"

echo 正在退出简单鹤外挂……
echo.

rem 老版本叫「豆包输入法挂接简单鹤」，后来改名「豆包简单鹤」，最早叫 jd_helper
rem 三个名字都杀一遍，确保清干净
taskkill /F /IM "豆包输入法挂接简单鹤.exe" >nul 2>&1
taskkill /F /IM "豆包简单鹤.exe" >nul 2>&1
taskkill /F /IM "jd_helper.exe" >nul 2>&1

echo 已完成。如果任务管理器里还看到这些进程，说明它们被保护了，请重启电脑。
%SystemRoot%\System32\timeout.exe /t 3 >nul