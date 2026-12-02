@echo off
setlocal EnableExtensions
set "ROOT=%~dp0"
set "PS_ARGS=-Full -EnforceCoverage"
if "%~1"=="" goto run
if /I "%~1"=="quick" if "%~2"=="" (
  set "PS_ARGS="
  goto run
)
>&2 echo [FAIL] Unknown build argument
>&2 echo Usage: build.bat [quick]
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
pause
exit /b %RESULT%
