@echo off
setlocal

set "ROOT=%~dp0"
set "BACKEND=%ROOT%backend"
set "FRONTEND=%ROOT%frontend"

echo Starting AppShield AI development services...
echo.

echo Checking local MongoDB status...
powershell -NoProfile -Command "if (((Get-Service -Name '*mongo*' -ErrorAction SilentlyContinue).Status -contains 'Running') -or (Test-NetConnection -ComputerName 127.0.0.1 -Port 27017 -WarningAction SilentlyContinue).TcpTestSucceeded) { exit 0 } else { exit 1 }" >nul 2>nul
if %errorlevel% equ 0 (
  echo [OK] MongoDB is running locally on port 27017.
) else (
  echo [Notice] MongoDB was not detected on localhost:27017.
  echo (Make sure your local MongoDB service is running, e.g. 'net start MongoDB')
)

if not exist "%BACKEND%\venv\Scripts\python.exe" (
  echo.
  echo Backend virtual environment was not found:
  echo %BACKEND%\venv
  echo Create it first using the README setup steps.
  pause
  exit /b 1
)

if not exist "%FRONTEND%\node_modules" (
  echo.
  echo Frontend dependencies were not found:
  echo %FRONTEND%\node_modules
  echo Run npm.cmd install in the frontend folder first.
  pause
  exit /b 1
)

echo Starting AppShield AI backend (port 8000) and frontend (port 3000) inside this terminal...
echo Press Ctrl+C at any time to stop both services.
echo.

npm.cmd run dev
