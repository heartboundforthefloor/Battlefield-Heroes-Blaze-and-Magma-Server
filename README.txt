BFH backend: Blaze (login, stats) and Magma (store, wallets, items)
=====================================================================

Needs Python 3.8 or newer (tested with 3.12 and 3.14). Nothing to install with pip.

Before the first start
----------------------
- HOST: the IP address the game clients use to reach this machine (127.0.0.1 if the game runs on the
  same PC). Set it at the top of start_windows.bat, or as an environment variable for start_linux.sh.
- blaze/bfh_games.json (made from bfh_games.example.json on the first start): set "ip" and "port" to
  your game server's address.
- blaze/bfh_accounts.json (made from bfh_accounts.example.json on the first start) holds the accounts and
  their heroes. Each person who plays gets their own account; manage it with blaze/manage_players.py
  (stop the servers first):
      python blaze/manage_players.py add-account --session NAME     new account, logs in with +sessionId NAME
      python blaze/manage_players.py add HERO --account ID --team 1|2 --kit 0|1|2   level-1 hero in it
      python blaze/manage_players.py add-session NAME --account ID  another session id for an account
      python blaze/manage_players.py list
  For the example account, map your session id once: python blaze/manage_players.py add-session local1 --account 22
- The TLS certificate Blaze needs is generated on the first start (blaze/certs/). Nothing to do.
- Game clients need this hosts-file line pointing at this machine (no other hosts lines; Magma is
  found through +magmaHost):
      <HOST>  gosredirector.ea.com demangler.ea.com
  and start with: BFHeroes.exe +sessionId local1 +magma 1 +magmaHost <HOST> +magmaProtocol http
                  +webBrowser 1 +lang en +soldierName "Example"   (add :<MAGMA_PORT> if not 80)
  <HOST> is 127.0.0.1 on this PC; from another PC use this machine's IP address in both places.

Windows
-------
Start: double-click start_windows.bat. Blaze and Magma open in their own windows.
       Magma uses port 80 by default; if that is refused, run it as administrator or set MAGMA_PORT.
Stop:  double-click stop_windows.bat (or close the two windows).

Linux
-----
Start: ./start_linux.sh   (or e.g.  HOST=192.168.0.10 PEER=192.168.0.10:18567 ./start_linux.sh)
       Logs go to logs/blaze.log and logs/magma.log. Magma uses port 8080 here (ports below 1024
       need root); the game client then needs +magmaHost <host>:8080.
Stop:  ./stop_linux.sh

Starting over
-------------
clean_windows.bat / ./clean_linux.sh delete everything the servers created (players, wallets,
logs, certificate, backups) and put the folder back to the clean package. Stop the servers first;
it asks before deleting. Your server_config.json files are kept.

Ports (open them in the firewall for other PCs)
-----------------------------------------------
42127 TCP  Blaze redirector
10041 TCP  Blaze
80 TCP     Magma (8080 with start_linux.sh; MAGMA_PORT changes it)
3658 TCP   Magma demangler

Settings (variables at the top of start_windows.bat / environment variables for start_linux.sh)
-----------------------------------------------------------------------------------------------
HOST        address clients use to reach Blaze (default 127.0.0.1)
MAGMA_PORT  Magma's web port (default 80 on Windows, 8080 on Linux)
PEER        optional: game server IP:PORT that the demangler hands out
SERVER_IPS  optional: game servers on other machines (comma list) allowed to make the server-only
            Magma calls; see "Game server only" below
SERVER_SOLDIER  the game server's soldier name (its +soldierName, default GameServer)

Store pictures
--------------
Magma serves the store's Hot Deals pictures itself (magma/static/hotdeals/); the game asks no other
server for them. Their address is http://<the +magmaHost address>/static/hotdeals/..., always without a
port, because the game cannot load pictures from an address with a port. So they show only when Magma
answers on port 80 of that address; on port 8080 the store works but the picture slots stay empty.
4 of the pictures have no copy and always show empty.

Config files
------------
blaze/server_config.example.json and magma/server_config.example.json list every setting with its
default. To change one, copy the file to server_config.json in the same folder (or pass
--server-config FILE) and edit it; delete any line whose default you want to keep. The names are the
command-line options with '_' for '-', and an option given on the command line overrides the file.
magma's "server_ips" is the allowlist of extra game server addresses (comma list); see
"Game server only".

Optional environment variables
------------------------------
BFH_MAGMA_IMAGE_BASE  base address for the store pictures, without a port, e.g. http://192.168.0.10 .
                      Only needed when Magma does not run on port 80 but port 80 on that host forwards
                      to it.
BFH_MAGMA_LOCAL_IMAGES=0  don't serve the store pictures (empty picture slots).
BFH_MAGMA_URL         where Blaze reaches Magma (default: 127.0.0.1:8080, then :80). Set it if Magma runs
                      on another machine or port, e.g. http://192.168.0.10:8080 .

New heroes
----------
A hero gets 5000 Valor Points, 5 treasure chest keys and 5 treasure chests the first time it reaches
Magma. Change it in magma/server_config.json (copy server_config.example.json): "start_valor",
"start_keys", "start_chests". Heroes that already exist keep what they have.

Game server only
----------------
Some calls pay out, so only the game server may make them:
- Blaze accepts end-of-round reports (XP, levels, stats, missions) only from the game server's
  soldier, SERVER_SOLDIER / BFH_SERVER_SOLDIER (default GameServer; a comma list allows several).
  Anyone else gets an error and a REFUSED line in the log.
- Magma answers wallet credits, api/game/eorreported, api/warRoom/clearUserStats, entitlement
  useCount/status and stackEntitlementUseCount only from this machine (127.0.0.1), the PEER address
  and the allowlist: SERVER_IPS (start scripts), BFH_MAGMA_SERVER_IPS, --server-ips, or "server_ips"
  in magma/server_config.json. Anyone else gets 403 and a REFUSED line. Magma prints the allowed
  addresses when it starts. Purchases, refunds and wallet reads stay open to players.
If your game server runs on another machine and is not the PEER address, list its IP in SERVER_IPS,
or its Valor Points, end-of-round reports and treasure chests are refused.

Who can log in
--------------
Magma gives a login token only to a +sessionId mapped to an account (magma/magma_state.json "sessions",
written by manage_players.py add-account/add-session); an unknown session id is refused, so it can never
land in someone else's account. Blaze ("accept_any_token": true) logs in a token Magma issued to that
account and refuses any other. There is no password login yet: anyone who knows a mapped session id can
play that account's heroes, so treat session ids like passwords and only open the ports to people you trust.
For a quick single-player test, set BFH_UNKNOWN_SESSION=first for both servers: every unknown session id
then logs in to the first account (the old behaviour).

Files the servers create while running (keep them, they are the players' data)
-------------------------------------------------------------------------------
blaze/bfh_accounts.json, blaze/bfh_games.json, blaze/certs/, blaze/mission_picks/,
magma/magma_state.json, magma/magma_tokens.json, magma/magma_log/
