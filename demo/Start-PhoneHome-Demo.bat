@echo off
rem PhoneHome: Theft Signal Network live demo for Windows.
rem Double-click this file. The first run sets up the Python packages (needs internet, about a minute).
setlocal
cd /d "%~dp0.."
set PYTHONUTF8=1
title PhoneHome demo

if exist ".venv\Scripts\python.exe" goto run

echo Setting up PhoneHome (first run only)...
where py >nul 2>nul
if %errorlevel%==0 (
  py -3 -m venv .venv
) else (
  python -m venv .venv
)
if not exist ".venv\Scripts\python.exe" (
  echo Could not create a Python environment. Install Python 3.10 or newer from python.org, then run this again.
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -c "import sys; sys.exit(0 if sys.version_info >= (3, 10) else 1)"
if errorlevel 1 (
  echo PhoneHome needs Python 3.10 or newer. Install it from python.org, then run this again.
  rmdir /s /q .venv
  pause
  exit /b 1
)
".venv\Scripts\python.exe" -m pip install --disable-pip-version-check -r server\requirements.txt
if errorlevel 1 (
  echo Installing the packages failed. Check the internet connection, then run this again.
  rmdir /s /q .venv
  pause
  exit /b 1
)

:run
".venv\Scripts\python.exe" demo\theft_signals_demo.py --phonehome-port 8000 --bank-port 8100 --pause 2.5 --open
pause
