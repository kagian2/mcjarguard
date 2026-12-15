@echo off
rem MCJarGuard command line. Examples:
rem   cli.bat scan "%APPDATA%\.minecraft\mods" --html report.html
rem   cli.bat history        cli.bat sigs update        cli.bat --help
setlocal
set "PYTHONPATH=%~dp0;%PYTHONPATH%"
set "PYEXE="
if exist "%~dp0.python" set /p PYEXE=<"%~dp0.python"
if defined PYEXE if exist "%PYEXE%" ( "%PYEXE%" -m mcjarguard %* & exit /b )
where py >nul 2>&1 && ( py -3 -m mcjarguard %* & exit /b )
python -m mcjarguard %*
