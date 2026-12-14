@echo off
REM Command-line scan. Example: scan.bat "%APPDATA%\.minecraft\mods" --html report.html
cd /d "%~dp0"
set "PYEXE="
if exist ".python" set /p PYEXE=<".python"
if defined PYEXE if exist "%PYEXE%" ( "%PYEXE%" -m mcjarguard scan %* & exit /b )
where py >nul 2>&1 && ( py -3 -m mcjarguard scan %* & exit /b )
python -m mcjarguard scan %*
