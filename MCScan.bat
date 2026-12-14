@echo off
rem Opens the MCScan app with the Python that install.bat set up.
cd /d "%~dp0"
set "PYEXE="
if exist ".python" set /p PYEXE=<".python"
if defined PYEXE if exist "%PYEXE%" (
  set "PYW=%PYEXE:python.exe=pythonw.exe%"
  if exist "%PYW%" ( start "" "%PYW%" MCScan.pyw ) else ( start "" "%PYEXE%" MCScan.pyw )
  exit /b
)
where pyw >nul 2>&1 && ( start "" pyw -3 MCScan.pyw & exit /b )
start "" pythonw MCScan.pyw
