@echo off
if not exist "%~dp0images" mkdir "%~dp0images"
call "%~dp0Start.cmd" --image-dir images
