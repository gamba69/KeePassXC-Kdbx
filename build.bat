@echo off
setlocal EnableExtensions
set "ROOT=%~dp0"
set "PS_ARGS=-Full -EnforceCoverage"
set "NO_PAUSE="
:parse
if "%~1"=="" goto run
if /I "%~1"=="quick" if defined PS_ARGS (
  set "PS_ARGS="
  shift
  goto parse
)
if /I "%~1"=="-NoPause" if not defined NO_PAUSE (
  set "NO_PAUSE=1"
  shift
  goto parse
)
>&2 echo [FAIL] Unknown build argument
>&2 echo Usage: build.bat [quick] [-NoPause]
exit /b 2
:run
where dotnet >nul 2>&1
if errorlevel 1 (
  >&2 echo [FAIL] .NET 10 SDK is required
  set "RESULT=1"
  goto finish
)
pushd "%ROOT%"
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%ROOT%scripts\build.ps1" %PS_ARGS%
set "RESULT=%ERRORLEVEL%"
popd
:finish
if "%RESULT%"=="0" (echo [PASS] Build) else (>&2 echo [FAIL] Build / error %RESULT%)
if not defined NO_PAUSE pause
exit /b %RESULT%
