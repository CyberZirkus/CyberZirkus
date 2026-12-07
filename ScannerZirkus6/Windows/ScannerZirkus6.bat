@echo off
setlocal
title SCANNERZIRKUS 6 - WINDOWS
cd /d "%~dp0"
chcp 65001 >nul
set PYTHONUTF8=1
set PYTHONUNBUFFERED=1

if /I "%~1"=="/elevated" goto start
fltmc >nul 2>&1
if not errorlevel 1 goto start

echo Administrator-Rechte werden angefordert ...
powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '/elevated' -Verb RunAs" >nul 2>&1
if %errorlevel%==0 exit /b

echo.
echo Administrator-Abfrage abgelehnt - Start ohne Administrator-Rechte.
echo Scan-Erkennung kann dann eingeschraenkt sein.
echo.

:start
py -3 --version >nul 2>&1
if not errorlevel 1 goto run_py
where python >nul 2>&1
if not errorlevel 1 goto run_python

echo Python 3 wurde nicht gefunden.
goto end

:run_py
py -3 "%~dp0ScannerZirkus6.py"
goto end

:run_python
python "%~dp0ScannerZirkus6.py"

:end
echo.
echo ScannerZirkus 6 wurde beendet.
pause
