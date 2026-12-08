#!/bin/bash
# Starts Blaze and Magma in the background. Logs: logs/blaze.log, logs/magma.log. See README.txt.
HOST=${HOST:-127.0.0.1}        # address the game clients use to reach this machine
MAGMA_PORT=${MAGMA_PORT:-8080} # ports below 1024 need root on Linux
PEER=${PEER:-}                 # game server IP:PORT for the demangler, e.g. 192.168.0.10:18567 (optional)
# Optional: game servers on other machines (comma list) allowed to credit wallets and send end-of-round reports,
# besides this machine and PEER, e.g. SERVER_IPS=203.0.113.5,203.0.113.6
export BFH_MAGMA_SERVER_IPS=${SERVER_IPS:-${BFH_MAGMA_SERVER_IPS:-}}
# The game server's soldier name (its +soldierName); only it may send end-of-round reports.
export BFH_SERVER_SOLDIER=${SERVER_SOLDIER:-${BFH_SERVER_SOLDIER:-GameServer}}
cd "$(dirname "$0")"; D=$(pwd); mkdir -p logs
[ -e blaze/bfh_accounts.json ] || cp blaze/bfh_accounts.example.json blaze/bfh_accounts.json
[ -e blaze/bfh_games.json ] || cp blaze/bfh_games.example.json blaze/bfh_games.json
cd "$D/blaze" && nohup python3 -u bfh_blaze_server.py --host "$HOST" --config bfh_accounts.json --games bfh_games.json \
  > "$D/logs/blaze.log" 2>&1 < /dev/null & echo $! > "$D/logs/blaze.pid"
cd "$D/magma" && nohup python3 -u magma_server.py --port "$MAGMA_PORT" --accounts ../blaze/bfh_accounts.json ${PEER:+--peer "$PEER"} \
  > "$D/logs/magma.log" 2>&1 < /dev/null & echo $! > "$D/logs/magma.pid"
sleep 2; tail -n 4 "$D/logs/blaze.log" "$D/logs/magma.log"
