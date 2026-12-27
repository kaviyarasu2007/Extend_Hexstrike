@echo off
setlocal
title HexStrike AI Control Center v7.0
echo ======================================================================
echo        HexStrike AI Control Center v7.0 (Native Windows Ready)
echo ======================================================================
echo.

cd /d "%~dp0"
set PYTHONUTF8=1
set PYTHONIOENCODING=utf-8

if exist ".venv\Scripts\activate.bat" (
    echo [INFO] Activating .venv...
    call ".venv\Scripts\activate.bat"
)

where python >nul 2>&1
if %ERRORLEVEL%==0 (
    set PY_BIN=python
) else (
    where py >nul 2>&1
    if %ERRORLEVEL%==0 (
        set PY_BIN=py
    ) else (
        echo [ERROR] Python 3.10+ not found in PATH. Install Python from https://www.python.org/
        pause
        exit /b 1
    )
)

echo [INFO] Launching Streamlit dashboard at http://localhost:8501 ...
"%PY_BIN%" -m streamlit run app.py --server.port 8501
pause
