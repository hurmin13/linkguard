@echo off
setlocal
set "store=%~dp0L4_Backups"
if exist "%~dp0UCS_Backups\" set "store=%~dp0UCS_Backups"
if not exist "%store%\" mkdir "%store%"
call "%~dp0Start.cmd" --backup-dir "%store%"
endlocal
