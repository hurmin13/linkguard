@echo off
if not exist "%~dp0UCS_Backups" mkdir "%~dp0UCS_Backups"
call "%~dp0Start.cmd" --ucs-dir UCS_Backups
