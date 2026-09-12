@echo off
title HexStrike AI - Live Control Center
echo ======================================================================
echo           HexStrike AI - Radiant Offensive Control Center
echo ======================================================================
echo.
echo [INFO] Activating virtual environment...
call .\.venv\Scripts\activate.bat
echo [INFO] Launching Streamlit Control Center...
streamlit run app.py
pause
