@echo off
rem Opens the MCJarGuard app with the Python that install.bat set up.
cd /d "%~dp0"
set "PYEXE="
if exist ".python" set /p PYEXE=<".python"
if defined PYEXE if exist "%PYEXE%" (
  set "PYW=%PYEXE:python.exe=pythonw.exe%"
  if exist "%PYW%" ( start "" "%PYW%" MCJarGuard.pyw ) else ( start "" "%PYEXE%" MCJarGuard.pyw )
  exit /b
)
where pyw >nul 2>&1 && ( start "" pyw -3 MCJarGuard.pyw & exit /b )
start "" pythonw MCJarGuard.pyw
