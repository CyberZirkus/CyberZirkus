@echo off
title SCAN-ZIRKUS
cd /d "%~dp0"

rem ------------------------------------------------------------
rem  Startet ScannerZirkus.py per Doppelklick. Das Fenster bleibt
rem  offen. Fuer die SYN-/UDP-Scan-Erkennung werden
rem  Administrator-Rechte angefordert (Windows-Abfrage bestaetigen).
rem ------------------------------------------------------------

rem Der Marker verhindert eine UAC-Endlosschleife, falls die Windows-
rem Rechtepruefung auf diesem Rechner unzuverlaessig antwortet.
if /I "%~1"=="/elevated" goto start
fltmc >nul 2>&1
if not errorlevel 1 goto start

echo Administrator-Rechte werden angefordert (noetig fuer die SYN-/UDP-Scan-Erkennung) ...
powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList '/elevated' -Verb RunAs" >nul 2>&1
if %errorlevel%==0 exit /b

echo.
echo Administrator-Abfrage abgelehnt - Start ohne Administrator-Rechte.
echo (SYN-/UDP-Scans werden dann nur eingeschraenkt erkannt.)
echo.

:start
py -3 --version >nul 2>&1
if %errorlevel%==0 goto run_py
where python >nul 2>&1
if %errorlevel%==0 goto run_python

echo Python wurde nicht gefunden. Bitte Python 3 installieren:
echo https://www.python.org/downloads/
goto end

:run_py
py -3 "%~dp0ScannerZirkus.py"
goto end

:run_python
python "%~dp0ScannerZirkus.py"

:end
echo.
echo SCAN-ZIRKUS wurde beendet.
pause
