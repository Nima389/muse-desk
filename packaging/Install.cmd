@echo off
rem Install Muse Desk from this Live (portable) folder.
rem Per-user install to %%LOCALAPPDATA%%\MuseDesk, no admin rights.
title Install Muse Desk
cd /d "%~dp0"
powershell -ExecutionPolicy Bypass -File "%~dp0install.ps1"
echo.
pause
