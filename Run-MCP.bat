@echo off
rem stdio MCP server for OpenCode. Usage: Run-MCP.bat [--platform <name>]
setlocal
call "%~dp0find-python.bat"
if not defined TB_PYTHON (
  echo Python 3.10+ was not found. Set DEVTOOLBOX_PYTHON to python.exe. 1>&2
  exit /b 5
)
set "PYTHONIOENCODING=utf-8"
"%TB_PYTHON%" "%~dp0mcp_server.py" %*
exit /b %ERRORLEVEL%
