@echo off
chcp 65001 >nul
cd /d "%~dp0"
set "PY="
py -3 -c "import sys" >nul 2>&1 && set "PY=py -3"
if not defined PY python -c "import sys" >nul 2>&1 && set "PY=python"
if not defined PY goto nopy
%PY% internet_monitor.py --launch
if errorlevel 1 pause
exit /b
:nopy
echo Python לא נמצא במחשב. צלם את החלון הזה ושלח לקלוד.
pause
