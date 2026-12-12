@echo off
title CyberShield AI Launcher
set "PATH=C:\Program Files\nodejs;%PATH%"

echo ====================================================
echo   Starting CyberShield AI (Backend + Frontend)
echo ====================================================

start "CyberShield AI - Backend (FastAPI)" /D "%~dp0backend" cmd /k python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload
ping -n 4 127.0.0.1 >nul
start "CyberShield AI - Frontend (Vite)" /D "%~dp0frontend" cmd /k npm.cmd run dev
ping -n 5 127.0.0.1 >nul

echo Opening http://localhost:5173 in your default browser...
start "" "http://localhost:5173"

echo.
echo Frontend UI  : http://localhost:5173
echo Backend Docs : http://127.0.0.1:8000/docs
echo.
echo Close the two server terminal windows to stop CyberShield AI.
ping -n 2 127.0.0.1 >nul
