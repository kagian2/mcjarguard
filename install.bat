@echo off
setlocal
title MCJarGuard setup
cd /d "%~dp0"
echo.
echo  MCJarGuard setup - installs the optional libraries (YARA rules, drag and drop, tray protection)
echo.

rem Use the same Python that opens MCJarGuard.pyw (the "py" launcher default), else python on PATH.
set "PY="
py -3 -c "import sys" >nul 2>&1 && set "PY=py -3"
if not defined PY python -c "import sys" >nul 2>&1 && set "PY=python"
if not defined PY (
  echo  Python 3.10 or newer was not found.
  echo  Install it from https://www.python.org/downloads/ and tick "Add python.exe to PATH".
  echo.
  pause
  exit /b 1
)

%PY% -c "import sys; assert sys.version_info >= (3, 10)" >nul 2>&1 || (
  echo  MCJarGuard needs Python 3.10 or newer. Found:
  %PY% --version
  pause
  exit /b 1
)
for /f "delims=" %%i in ('%PY% -c "import sys; print(sys.executable)"') do set "PYEXE=%%i"
echo  Using %PYEXE%
echo.

%PY% -m pip install --upgrade --disable-pip-version-check -r requirements.txt
if errorlevel 1 (
  echo.
  echo  Installing failed. See the messages above.
  pause
  exit /b 1
)

echo.
%PY% -c "import tkinter; print('  [ok] Tk interface')" || echo   [!!] Tk is missing - reinstall Python with "tcl/tk and IDLE" ticked
%PY% -c "import yara; print('  [ok] YARA rules  (yara-python', yara.__version__ + ')')" || echo   [!!] yara-python did not import
%PY% -c "import tkinterdnd2; print('  [ok] Drag and drop')" || echo   [!!] tkinterdnd2 did not import
%PY% -c "import pystray, PIL; print('  [ok] Background protection (tray icon)')" || echo   [!!] pystray / Pillow did not import

rem Remember which Python to use so MCJarGuard.bat and scan.bat match what was installed here.
> "%~dp0.python" echo %PYEXE%
echo.
echo  Done. Start MCJarGuard with MCJarGuard.bat (or double-click MCJarGuard.pyw).
echo.
pause
