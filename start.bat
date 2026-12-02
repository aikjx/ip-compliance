@echo off
setlocal
pushd "%~dp0"
if "%~1"=="" (
    python -m ipguard serve --open
) else (
    python -m ipguard %*
)
set "IPGUARD_EXIT=%ERRORLEVEL%"
popd
exit /b %IPGUARD_EXIT%
