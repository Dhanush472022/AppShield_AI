@echo off
setlocal

set "ROOT=%~dp0"
set "BACKEND=%ROOT%backend"
set "FRONTEND=%ROOT%frontend"

echo ===================================================================
echo               AppShield AI - Local Development Boot
echo ===================================================================
echo.

rem 1. Auto-initialize environment configuration files if missing
if not exist "%BACKEND%\.env" (
  if exist "%BACKEND%\.env.example" (
    copy "%BACKEND%\.env.example" "%BACKEND%\.env" >nul
    echo [Setup] Initialized backend\.env from .env.example (Local MongoDB: mongodb://localhost:27017).
  )
)

if not exist "%FRONTEND%\.env.local" (
  if exist "%FRONTEND%\.env.local.example" (
    copy "%FRONTEND%\.env.local.example" "%FRONTEND%\.env.local" >nul
    echo [Setup] Initialized frontend\.env.local from .env.local.example.
  )
)

rem 2. Check local MongoDB status
echo Checking local MongoDB status...
powershell -NoProfile -Command "$c = New-Object System.Net.Sockets.TcpClient; try { $ar = $c.BeginConnect('127.0.0.1', 27017, $null, $null); if ($ar.AsyncWaitHandle.WaitOne(400, $false) -and $c.Connected) { exit 0 } else { exit 1 } } catch { exit 1 } finally { $c.Close() }" >nul 2>nul
if %errorlevel% equ 0 (
  echo [OK] MongoDB is running locally on port 27017.
) else (
  echo [Notice] MongoDB service is not currently active on localhost:27017.
  echo Attempting to start MongoDB service if installed...
  net start MongoDB >nul 2>nul
  if %errorlevel% equ 0 (
    echo [OK] Started local MongoDB service successfully!
  ) else (
    echo [Notice] Continuing with built-in embedded local file database fallback (zero setup needed).
  )
)
echo.

rem 3. Ensure backend Python virtual environment exists
if not exist "%BACKEND%\venv\Scripts\python.exe" (
  echo [Setup] Backend Python virtual environment was not found.
  echo [Setup] Creating virtual environment at backend\venv...
  python -m venv "%BACKEND%\venv"
  if %errorlevel% neq 0 (
    echo [Error] Python 3 was not found in system PATH.
    echo Please install Python 3.10+ and re-run.
    pause
    exit /b 1
  )
  echo [Setup] Installing backend dependencies from requirements.txt...
  "%BACKEND%\venv\Scripts\pip.exe" install -r "%BACKEND%\requirements.txt"
  echo [OK] Backend environment setup completed.
  echo.
)

rem 4. Ensure root dependencies exist (concurrently)
if not exist "%ROOT%node_modules" (
  echo [Setup] Installing root build tools...
  call npm.cmd install
  echo.
)

rem 5. Ensure frontend dependencies exist
if not exist "%FRONTEND%\node_modules" (
  echo [Setup] Installing frontend dependencies...
  cd /d "%FRONTEND%" && call npm.cmd install && cd /d "%ROOT%"
  echo.
)

echo Starting AppShield AI backend (port 8000) and frontend (port 3000)...
echo Press Ctrl+C at any time to stop both services.
echo.

npm.cmd run dev
