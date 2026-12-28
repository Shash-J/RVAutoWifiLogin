@echo off
setlocal
title RVCE LinkGuard Auto-Start Toggle
set "LINK=%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\RVCE LinkGuard.lnk"
set "OLDLINK=%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup\RVCE_AlwaysOn_AutoStart.lnk"
set "TARGET=%LOCALAPPDATA%\RVCEAlwaysOn\RVCE_AlwaysOn.bat"
set "ICO=%LOCALAPPDATA%\RVCEAlwaysOn\rvce_linkguard.ico"

if /I "%~1"=="--status" (
    if exist "%LINK%" (echo AUTOSTART=ENABLED) else if exist "%OLDLINK%" (echo AUTOSTART=ENABLED) else (echo AUTOSTART=DISABLED)
    exit /b 0
)

if exist "%OLDLINK%" del /f /q "%OLDLINK%" >nul 2>&1

if exist "%LINK%" (
    del /f /q "%LINK%"
    echo [OFF] RVCE LinkGuard auto-start DISABLED.
    echo       After restarts, Windows will boot normally without opening RVCE LinkGuard.
) else (
    if not exist "%TARGET%" (
        echo [ERROR] Missing %TARGET%. Copy RVCE_AlwaysOn.bat there first.
        pause
        exit /b 1
    )
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command "$ws=New-Object -ComObject WScript.Shell; $s=$ws.CreateShortcut($env:LINK); $s.TargetPath=$env:TARGET; $s.WorkingDirectory=Split-Path $env:TARGET; if(Test-Path $env:ICO){$s.IconLocation=$env:ICO+',0'}; $s.WindowStyle=1; $s.Description='RVCE LinkGuard - Auto-start Wi-Fi & Sophos Portal Guard'; $s.Save()"
    echo [ON] RVCE LinkGuard auto-start ENABLED.
    echo      After restarts, RVCE LinkGuard will start automatically when Windows signs in.
)
echo.
pause
