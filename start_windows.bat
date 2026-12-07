@echo off
rem Starts Blaze and Magma, each in its own window. Edit the three lines below first (see README.txt).
set HOST=127.0.0.1
set MAGMA_PORT=80
set PEER=

cd /d "%~dp0"
if not exist blaze\bfh_accounts.json copy blaze\bfh_accounts.example.json blaze\bfh_accounts.json >nul
if not exist blaze\bfh_games.json copy blaze\bfh_games.example.json blaze\bfh_games.json >nul
set PEERARG=
if not "%PEER%"=="" set PEERARG=--peer %PEER%
start "BFH Blaze" /d "%~dp0blaze" cmd /k python bfh_blaze_server.py --host %HOST% --config bfh_accounts.json --games bfh_games.json
start "BFH Magma" /d "%~dp0magma" cmd /k python magma_server.py --port %MAGMA_PORT% --accounts ..\blaze\bfh_accounts.json %PEERARG%
