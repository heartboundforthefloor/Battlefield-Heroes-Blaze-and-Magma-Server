@echo off
rem Starts Blaze and Magma, each in its own window. Edit the lines below first (see README.txt).
set HOST=127.0.0.1
set MAGMA_PORT=80
set PEER=
rem Optional: game servers on other machines (comma list) allowed to credit wallets and send end-of-round
rem reports, besides this PC and PEER, e.g. set SERVER_IPS=203.0.113.5,203.0.113.6
set SERVER_IPS=
rem The game server's soldier name (its +soldierName); only it may send end-of-round reports.
set SERVER_SOLDIER=GameServer

cd /d "%~dp0"
if not exist blaze\bfh_accounts.json copy blaze\bfh_accounts.example.json blaze\bfh_accounts.json >nul
if not exist blaze\bfh_games.json copy blaze\bfh_games.example.json blaze\bfh_games.json >nul
set PEERARG=
set BFH_MAGMA_SERVER_IPS=%SERVER_IPS%
set BFH_SERVER_SOLDIER=%SERVER_SOLDIER%
if not "%PEER%"=="" set PEERARG=--peer %PEER%
start "BFH Blaze" /d "%~dp0blaze" cmd /k python bfh_blaze_server.py --host %HOST% --config bfh_accounts.json --games bfh_games.json
start "BFH Magma" /d "%~dp0magma" cmd /k python magma_server.py --port %MAGMA_PORT% --accounts ..\blaze\bfh_accounts.json %PEERARG%
