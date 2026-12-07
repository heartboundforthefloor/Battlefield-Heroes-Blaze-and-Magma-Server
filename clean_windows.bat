@echo off
rem Deletes everything the servers create while running, so the folder is back to the clean package:
rem player accounts and wallets, Magma's request log, Blaze's certificate, backups, Python cache.
rem Keeps code, catalog, pictures, *.example.json and any server_config.json you made.
rem This removes all players' data. Stop the servers first (stop_windows.bat).
cd /d "%~dp0"
powershell -NoProfile -Command "if (Get-CimInstance Win32_Process | Where-Object { $_.Name -eq 'python.exe' -and $_.CommandLine -match 'bfh_blaze_server\.py|magma_server\.py' }) { exit 1 }"
if errorlevel 1 (
  echo Blaze or Magma is still running. Run stop_windows.bat first.
  pause
  exit /b 1
)
set /p OK=Delete all players' data and server-created files? Type yes: 
if /i not "%OK%"=="yes" (
  echo Nothing deleted.
  exit /b 0
)
for %%f in (blaze\bfh_accounts.json blaze\bfh_games.json magma\magma_state.json magma\magma_tokens.json) do if exist "%%f" ( del /q "%%f" & echo deleted %%f )
for %%d in (blaze\certs blaze\backups blaze\mission_picks blaze\__pycache__ magma\magma_log magma\__pycache__ logs) do if exist "%%d" ( rd /s /q "%%d" & echo deleted %%d\ )
for %%f in (magma\*.tmp) do ( del /q "%%f" & echo deleted %%f )
echo Done: back to the clean package.
