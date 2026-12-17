@echo off
cd /d "%~dp0"
title QQMusic musicex decrypt
if "%~1"=="" echo Tip: drag files/folders onto this .cmd; quote paths with ^& when typing.
py "%~dp0decrypt_musicex.py" %*
echo.
pause
