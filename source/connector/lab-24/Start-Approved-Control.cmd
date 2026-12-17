@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"
title L4 Unify - Dynamic Lab 2.4.0 - Approval required - Alteon
where py >nul 2>nul
if errorlevel 1 (
  python -I -B -X utf8 "%~dp0unify_lab.py" --approved-control
) else (
  py -3 -I -B -X utf8 "%~dp0unify_lab.py" --approved-control
)
set "rc=%errorlevel%"
if not "%rc%"=="0" pause
exit /b %rc%
