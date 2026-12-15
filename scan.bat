@echo off
rem Command-line scan. Example: scan.bat "%APPDATA%\.minecraft\mods" --html report.html
call "%~dp0cli.bat" scan %*
