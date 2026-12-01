@echo off
rem Sets TB_PYTHON: DEVTOOLBOX_PYTHON > .venv > py -3 > python (skips the WindowsApps stub).
set "TB_PYTHON="
if defined DEVTOOLBOX_PYTHON if exist "%DEVTOOLBOX_PYTHON%" set "TB_PYTHON=%DEVTOOLBOX_PYTHON%"
if not defined TB_PYTHON if exist "%~dp0.venv\Scripts\python.exe" set "TB_PYTHON=%~dp0.venv\Scripts\python.exe"
if not defined TB_PYTHON (
  for /f "delims=" %%I in ('py -3 -c "import sys;print(sys.executable)" 2^>nul') do set "TB_PYTHON=%%I"
)
if not defined TB_PYTHON (
  for /f "delims=" %%I in ('where python 2^>nul ^| findstr /v /i "WindowsApps"') do if not defined TB_PYTHON set "TB_PYTHON=%%I"
)
