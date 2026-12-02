@echo off
setlocal
call "%~dp0find-python.bat"
if defined TB_ACTIVE_TOOL (
  call "%TB_ACTIVE_TOOL%\Run-CLI.bat" %*
  exit /b
)
if not defined TB_PYTHON (
  echo Python 3.10+ was not found. Set DEVTOOLBOX_PYTHON to python.exe.
  exit /b 5
)
set "PYTHONIOENCODING=utf-8"
"%TB_PYTHON%" "%~dp0code_flow\cli.py" %*
exit /b %ERRORLEVEL%
