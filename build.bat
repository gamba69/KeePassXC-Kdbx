@echo off
setlocal EnableExtensions
set "ROOT=%~dp0"
set "RELEASE=0"
set "COVER=0"
:parse
if "%~1"=="" goto run
if /I "%~1"=="release" (
  set "RELEASE=1"
  shift /1
  goto parse
)
if /I "%~1"=="cover" (
  set "COVER=1"
  shift /1
  goto parse
)
>&2 echo [FAIL] Unknown build argument
>&2 echo Usage: build.bat [release] [cover]
exit /b 2
:run
set "PS_ARGS="
if "%RELEASE%"=="1" set "PS_ARGS=-Full"
if "%COVER%"=="1" set "PS_ARGS=%PS_ARGS% -EnforceCoverage"
echo [INFO] Extended release tests: %RELEASE% / Strict coverage: %COVER%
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
