@echo off
rem Boots Linux (unkernel.exe) with the Ubuntu Base disk as the root file system.
rem
rem   ubuntu.cmd                      interactive shell on Ubuntu
rem   ubuntu.cmd -m 2G                extra unkernel options are passed through
rem   ubuntu.cmd -c "cat /etc/os-release"
rem   set UBUNTU_IMG=D:\disks\my.img  use another disk image
rem   set UBUNTU_RO=1                 open the image read-only (nothing is written)
setlocal
set "BIN=%~dp0.bin"
set "EXE=%BIN%\unkernel.exe"
if not defined UBUNTU_IMG set "UBUNTU_IMG=%BIN%\ubuntu.img"

if not exist "%EXE%" (
    echo ubuntu.cmd: %EXE% not found. Build it first:  powershell -File "%~dp0build.ps1"
    exit /b 1
)
if not exist "%UBUNTU_IMG%" (
    echo ubuntu.cmd: %UBUNTU_IMG% not found. Create it:  powershell -File "%~dp0build.ps1" -Ubuntu
    exit /b 1
)

set "DISK=%UBUNTU_IMG%"
if "%UBUNTU_RO%"=="1" set "DISK=%UBUNTU_IMG%,ro"

"%EXE%" -d "%DISK%" -r /dev/vda %*
exit /b %ERRORLEVEL%
