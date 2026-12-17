@echo off
setlocal
chcp 65001 >nul
cd /d "%~dp0"
title L4 Unify - Dynamic Lab 2.6.1 - F5 BIG-IP - Member approval
where py >nul 2>nul
if errorlevel 1 (
  python -I -B -X utf8 "%~dp0f5_read.py" --approved-member
) else (
  py -3 -I -B -X utf8 "%~dp0f5_read.py" --approved-member
)
set "rc=%errorlevel%"
if not "%rc%"=="0" pause
exit /b %rc%
