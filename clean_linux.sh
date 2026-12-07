#!/bin/bash
# Deletes everything the servers create while running, so the folder is back to the clean package:
# player accounts and wallets, Magma's request log, Blaze's certificate, backups, Python cache, logs/.
# Keeps code, catalog, pictures, *.example.json and any server_config.json you made.
# This removes all players' data. Stop the servers first (./stop_linux.sh).
cd "$(dirname "$0")"
if pgrep -f 'bfh_blaze_server\.py|magma_server\.py' > /dev/null; then
  echo "Blaze or Magma is still running. Run ./stop_linux.sh first."; exit 1
fi
read -r -p "Delete all players' data and server-created files? Type yes: " OK
[ "$OK" = "yes" ] || { echo "Nothing deleted."; exit 0; }
for p in blaze/bfh_accounts.json blaze/bfh_games.json magma/magma_state.json magma/magma_tokens.json magma/*.tmp \
         blaze/certs blaze/backups blaze/mission_picks blaze/__pycache__ magma/magma_log magma/__pycache__ logs; do
  if [ -e "$p" ]; then rm -rf -- "$p" && echo "deleted $p"; fi
done
echo "Done: back to the clean package."
