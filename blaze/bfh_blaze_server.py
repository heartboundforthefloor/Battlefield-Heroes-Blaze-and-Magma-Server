#!/usr/bin/env python3
"""
bfh_blaze_server.py -- a Battlefield Heroes Blaze (3.19.05.0) login server.

Runs two listeners, the same way EA's service was laid out:

  * Redirector  (default port 42127, SSL)  -- answers Redirector.getServerInstance
                                              and points the client at the Blaze server.
  * Blaze server (default port 10041)      -- the login session: Util.preAuth, ping,
                                              Authentication.login / loginPersona,
                                              Util.postAuth, UserSessions.updateNetworkInfo,
                                              persona switching and logout, plus the
                                              simple post-login calls the client makes
                                              straight after (client config, user
                                              settings, census, stat key scopes).

Both listeners auto-detect SSL: if the first bytes on a connection are an
SSL/TLS ClientHello they do the handshake (SSL 3.0 or TLS 1.0, RC4-SHA/RC4-MD5,
via legacy_tls.py -- no OpenSSL needed); otherwise they speak plain Blaze, which
is what the captured client did on port 10041.

Every response schema here comes from the three captures in chatgptpython/
(BFH_Blaze_pcap_analysis.json): field labels, TDF types, field order and, for
the login responses, total sizes were checked against the real server's bytes
(see test_bfh_login.py). Where the captures only kept the first 48 bytes of a
payload, the rest of the layout was reconstructed from the field strings and
payload length; those spots are marked "reconstructed" below.

USAGE
-----
  python bfh_blaze_server.py --host 192.168.1.50
  python bfh_blaze_server.py --host 127.0.0.1 --config bfh_accounts.json --trace trace.jsonl

  # replay real responses for commands without a handler (e.g. Stats.getStatGroup)
  python bfh_blaze_server.py --host 127.0.0.1 --capture-stream server_stream.bin

Requires blaze_proto.py (one folder up, or next to this file) and legacy_tls.py.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import socket
import socketserver
import struct
import sys
import threading
import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(1, str(HERE.parent))
import blaze_proto as bp  # noqa: E402
import legacy_tls  # noqa: E402
import passwords  # noqa: E402

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------

QT_REQUEST, QT_RESPONSE, QT_NOTIFY, QT_ERROR = 0x0000, 0x1000, 0x2000, 0x3000

C_AUTH, C_GAMEMANAGER, C_REDIRECTOR, C_STATS, C_UTIL, C_CENSUS, C_USERSESSIONS = 0x1, 0x4, 0x5, 0x7, 0x9, 0xA, 0x7802
C_GAMEREPORTING = 0x1C

# GameManager PlayerRemoved REAS values seen in the captures (Blaze 3 PlayerRemovedReason):
# 4 = GAME_DESTROYED (server-side, capture9_11), 6 = PLAYER_LEFT (client removePlayer).
REMOVED_GAME_DESTROYED, REMOVED_PLAYER_LEFT = 4, 6
# startMatchmaking error when no game fits (capture9_11: every game was in CRIT.AGAM.GIDL).
ERR_MATCHMAKING_NO_GAME = 301

COMMAND_NAMES = {
    (0x1, 0x28): "Authentication.login",
    (0x1, 0x46): "Authentication.logout",
    (0x1, 0x64): "Authentication.listPersonas",
    (0x1, 0x6E): "Authentication.loginPersona",
    (0x1, 0x78): "Authentication.logoutPersona",
    (0x4, 0x0B): "GameManager.removePlayer",
    (0x4, 0x0D): "GameManager.startMatchmaking",
    (0x4, 0x0E): "GameManager.cancelMatchmaking",
    (0x4, 0x1D): "GameManager.updateMeshConnection",
    (0x5, 0x01): "Redirector.getServerInstance",
    (0x7, 0x02): "Stats.getStats",
    (0x7, 0x04): "Stats.getStatGroup",
    (0x7, 0x0F): "Stats.getKeyScopesMap",
    (0x7, 0x10): "Stats.getStatsByGroupAsync",
    (0x7, 0x32): "Stats.GetStatsAsyncNotification",
    (0x9, 0x01): "Util.fetchClientConfig",
    (0x9, 0x02): "Util.ping",
    (0x9, 0x07): "Util.preAuth",
    (0x9, 0x08): "Util.postAuth",
    (0x9, 0x0B): "Util.userSettingsSave",
    (0x9, 0x0C): "Util.userSettingsLoadAll",
    (0xA, 0x05): "Census.getCensusData(?)",
    (0x7802, 0x0C): "UserSessions.lookupUser",
    (0x7802, 0x14): "UserSessions.updateNetworkInfo",
}

NOTIFY_NAMES = {
    (0x7802, 0x01): "UserSessions.UserSessionExtendedDataUpdate",
    (0x7802, 0x02): "UserSessions.UserAdded",
    (0x7802, 0x03): "UserSessions.UserRemoved",
    (0x7802, 0x05): "UserSessions.UserUpdated",
    (0x7802, 0x08): "UserSessions.UserAuthenticated",
    (0x7802, 0x09): "UserSessions.UserUnauthenticated",
    (0x4, 0x14): "GameManager.GameSetup",
    (0x4, 0x1E): "GameManager.PlayerJoinCompleted",
    (0x4, 0x28): "GameManager.PlayerRemoved",
    (0x4, 0x74): "GameManager.PlayerStateChange",
}

# The only requests a connection may make before Authentication.login succeeds (checked against
# every connection in the dedicated-server and client traces). Anything else gets ERR_NOT_LOGGED_IN,
# so a stranger can't save settings, submit game reports or join games without logging in.
PRE_LOGIN_OK = {(C_REDIRECTOR, 0x01), (C_UTIL, 0x07), (C_UTIL, 0x02), (C_UTIL, 0x01), (C_AUTH, 0x28)}
ERR_NOT_LOGGED_IN = 0x0B

# TDF labels that carry credentials: never written to the trace or the console.
# PASS/TOKN = Authentication.login request, SKEY = login response, KEY = loginPersona response.
SECRET_LABELS = {"PASS", "TOKN", "SKEY"}
SECRET_LABELS_BY_COMMAND = {(C_AUTH, 0x6E): {"KEY"}}


def redact_tdfs(tdfs, labels):
    """Copy of a decoded TDF list with the values of the given labels replaced. Returns (copy, hit)."""
    hit = False

    def walk(x):
        nonlocal hit
        if isinstance(x, list):
            return [walk(v) for v in x]
        if isinstance(x, dict):
            out = {}
            for k, v in x.items():
                out[k] = walk(v)
            if x.get("label") in labels and "value" in x:
                out["value"] = "<redacted>"
                hit = True
            return out
        return x

    return walk(tdfs), hit


@dataclass
class Limits:
    """Resource limits for strangers. Every field is a command-line option and a server_config.json key."""
    max_connections: int = 256          # open TCP connections, both listeners together
    max_conn_per_ip: int = 16           # open connections from one address (loopback is exempt)
    conn_rate_per_ip: int = 30          # new connections per address per minute (loopback is exempt)
    max_packet: int = 256 * 1024        # largest Blaze packet accepted after login (clients send a few KB at most)
    max_packet_prelogin: int = 16 * 1024  # ... and before login (preAuth, the biggest, is 241 bytes)
    handshake_timeout: float = 15.0     # seconds to finish the SSL handshake / send the first bytes
    idle_timeout: float = 120.0         # seconds with no packet before a connection is dropped (clients ping every 15 s)
    max_failed_logins: int = 5          # per connection, then it is closed


class ConnectionGate:
    """Caps open connections overall and per address, and the rate of new connections per address."""

    def __init__(self, limits: Limits):
        self.limits = limits
        self.lock = threading.Lock()
        self.total = 0
        self.per_ip: Dict[str, int] = {}
        self.recent: Dict[str, List[float]] = {}

    @staticmethod
    def _exempt(ip: str) -> bool:
        return ip.startswith("127.") or ip == "::1"

    def acquire(self, ip: str) -> Optional[str]:
        """None if the connection may proceed (call release() later), else the reason it was refused."""
        lim = self.limits
        now = time.monotonic()
        with self.lock:
            if self.total >= lim.max_connections:
                return f"server full ({lim.max_connections} connections)"
            if not self._exempt(ip):
                if self.per_ip.get(ip, 0) >= lim.max_conn_per_ip:
                    return f"too many open connections from this address ({lim.max_conn_per_ip})"
                stamps = [t for t in self.recent.get(ip, []) if now - t < 60]
                if len(stamps) >= lim.conn_rate_per_ip:
                    self.recent[ip] = stamps
                    return f"too many new connections from this address ({lim.conn_rate_per_ip}/min)"
                stamps.append(now)
                self.recent[ip] = stamps
                if len(self.recent) > 4096:  # forget quiet addresses
                    self.recent = {k: v for k, v in self.recent.items() if v and now - v[-1] < 60}
            self.total += 1
            self.per_ip[ip] = self.per_ip.get(ip, 0) + 1
        return None

    def release(self, ip: str):
        with self.lock:
            self.total -= 1
            n = self.per_ip.get(ip, 1) - 1
            if n <= 0:
                self.per_ip.pop(ip, None)
            else:
                self.per_ip[ip] = n


# Telemetry "disabled countries" list, copied from the captured Util.postAuth.
TELE_DISA = ("AD,AF,AG,AI,AL,AM,AN,AO,AQ,AR,AS,AW,AX,AZ,BA,BB,BD,BF,BH,BI,BJ,BM,BN,BO,BR,BS,BT,BV,BW,BY,BZ,"
             "CC,CD,CF,CG,CI,CK,CL,CM,CN,CO,CR,CU,CV,CX,DJ,DM,DO,DZ,EC,EG,EH,ER,ET,FJ,FK,FM,FO,GA,GD,GE,GF,GG,"
             "GH,GI,GL,GM,GN,GP,GQ,GS,GT,GU,GW,GY,HM,HN,HT,ID,IL,IM,IN,IO,IQ,IR,IS,JE,JM,JO,KE,KG,KH,KI,KM,KN,"
             "KP,KR,KW,KY,KZ,LA,LB,LC,LI,LK,LR,LS,LY,MA,MC,MD,ME,MG,MH,ML,MM,MN,MO,MP,MQ,MR,MS,MU,MV,MW,MY,MZ,"
             "NA,NC,NE,NF,NG,NI,NP,NR,NU,OM,PA,PE,PF,PG,PH,PK,PM,PN,PS,PW,PY,QA,RE,RS,RW,SA,SB,SC,SD,SG,SH,SJ,"
             "SL,SM,SN,SO,SR,ST,SV,SY,SZ,TC,TD,TF,TG,TH,TJ,TK,TL,TM,TN,TO,TT,TV,TZ,UA,UG,UM,UY,UZ,VA,VC,VE,VG,"
             "VN,VU,WF,WS,YE,YT,ZM,ZW,ZZ")

# User settings the Phoenix server returned for each persona (Util.userSettingsLoadAll
# in phoenix_only_11_28_26.pcapng). Used for the built-in default account.
DEFAULT_USER_SETTINGS = {
    "appearance": "969;10433",
    "equipment": "3217;3060;2027;3156;2005;2046;2091;0;0;0",
    "emotes": "5000;5007;5016;0;0;0;0;0;0",
}
DEFAULT_USER_SETTINGS_2 = {
    "appearance": "10;978;980",
    "equipment": "3309;3264;2021;3158;2005;2086;0;0;0;2075",
    "emotes": "5000;5007;5016;0;0;0;0;0;0",
}


# --------------------------------------------------------------------------
# TDF node helpers (thin sugar over blaze_proto's dict format)
# --------------------------------------------------------------------------

def I(label: str, value: int) -> dict:
    if value < 0:
        raise ValueError(f"{label}: negative integers are not supported by blaze_proto's encoder")
    return {"label": label, "type": "integer", "value": int(value)}


def S(label: str, value: str) -> dict:
    return {"label": label, "type": "string", "value": str(value)}


def STRUCT(label: str, children: List[dict]) -> dict:
    return {"label": label, "type": "struct", "value": children}


def LIST_INT(label: str, values: List[int]) -> dict:
    return {"label": label, "type": "list", "subtype": "integer", "value": list(values)}


def LIST_STRUCT(label: str, items: List[List[dict]]) -> dict:
    return {"label": label, "type": "list", "subtype": "struct", "value": items}


def MAP(label: str, ktype: str, vtype: str, keys: list, values: list) -> dict:
    return {"label": label, "type": "doublelist", "subtype1": ktype, "subtype2": vtype,
            "value1": list(keys), "value2": list(values)}


def UNION(label: str, member: int, node: Optional[dict]) -> dict:
    return {"label": label, "type": "union", "union_type": member, "value": node}


def tdf_get(nodes: Optional[List[dict]], *path, default=None):
    """tdf_get(req, "ADDR", "VALU", "INIP", "IP") -- walks struct/union children by label."""
    cur = nodes
    for label in path:
        if cur is None:
            return default
        if isinstance(cur, dict):
            if cur.get("type") == "union":
                cur = cur.get("value")
                if cur is None:
                    return default
                if cur.get("label", "").strip() == label:
                    continue
                return default
            cur = cur.get("value")
        found = None
        for n in cur or []:
            if isinstance(n, dict) and n.get("label", "").strip() == label:
                found = n
                break
        if found is None:
            return default
        cur = found
    if isinstance(cur, dict):
        if cur.get("type") in ("struct", "union", "list", "doublelist"):
            return cur
        return cur.get("value", default)
    return cur


def ip_to_int(ip: str) -> int:
    try:
        return bp.ip_from_string(ip)
    except Exception:
        return 0


# --------------------------------------------------------------------------
# Accounts / personas
# --------------------------------------------------------------------------

@dataclass
class Persona:
    id: int
    name: str
    country: str = "US"
    lang: str = "en"
    settings: Dict[str, str] = field(default_factory=dict)
    stats: Dict[str, List[str]] = field(default_factory=dict)  # stat group name -> values, in definition order


@dataclass
class Account:
    user_id: int
    email: str = ""
    password_hash: str = ""   # passwords.hash_password(); "" = no password set
    tokens: List[str] = field(default_factory=list)   # passwords.hash_token() digests, never raw tokens
    personas: List[Persona] = field(default_factory=list)


class AccountStore:
    """Accounts live in a small JSON file (see bfh_accounts.example.json). With
    accept_any_token on (the default), any launcher token logs in to the first
    account, which is what you want for a single-player LAN setup."""

    def __init__(self, path: Optional[str]):
        self.path = Path(path) if path else None
        self.lock = threading.Lock()
        self.accept_any_token = True
        self.accounts: List[Account] = []
        # Magma's issued tokens ({token: user_id}, written by magma_server.py next to its state file). With
        # accept_any_token on, a token Magma issued logs in to the account Magma issued it for (Magma maps each
        # +sessionId to an account) instead of the first account. Env BFH_MAGMA_TOKENS overrides the path.
        self.magma_tokens_path = Path(os.environ.get("BFH_MAGMA_TOKENS") or
                                      Path(__file__).resolve().parent.parent / "magma" / "magma_tokens.json")
        self._magma_tokens: Dict[str, int] = {}
        self._magma_tokens_mtime: Optional[float] = None
        self.next_id = 1000
        if self.path and self.path.exists():
            data = json.loads(self.path.read_text(encoding="utf-8"))
            # Older files keep "password" in plaintext and raw launcher tokens: hash them once and
            # rewrite the file without the plaintext (no backup is made, on purpose).
            migrated = sum(passwords.migrate_account(a) for a in data.get("accounts", []))
            self._load(data)
            if migrated:
                self.save()
                print(f"[blaze] {self.path.name}: hashed the passwords/tokens of {migrated} account(s) "
                      "and removed the plaintext", flush=True)
        if not self.accounts:
            self.accounts = [Account(user_id=22, email="", personas=[
                Persona(id=23, name="Example", settings=dict(DEFAULT_USER_SETTINGS)),
                Persona(id=339, name="CoolerExample", settings=dict(DEFAULT_USER_SETTINGS_2)),
            ])]

    def _load(self, data: dict):
        self.accept_any_token = bool(data.get("accept_any_token", True))
        for a in data.get("accounts", []):
            personas = [Persona(id=int(p["id"]), name=p["name"], country=p.get("country", "US"),
                                lang=p.get("lang", "en"), settings=dict(p.get("settings", {})),
                                stats={g: [str(x) for x in v] for g, v in p.get("stats", {}).items()})
                        for p in a.get("personas", [])]
            self.accounts.append(Account(user_id=int(a["user_id"]), email=a.get("email", ""),
                                         password_hash=a.get("password_hash", ""),
                                         tokens=list(a.get("tokens", [])), personas=personas))
        ids = [a.user_id for a in self.accounts] + [p.id for a in self.accounts for p in a.personas]
        self.next_id = max(ids + [999]) + 1

    def save(self):
        if not self.path:
            return
        with self.lock:
            data = {"accept_any_token": self.accept_any_token, "accounts": [
                {"user_id": a.user_id, "email": a.email, "password_hash": a.password_hash, "tokens": a.tokens,
                 "personas": [{"id": p.id, "name": p.name, "country": p.country, "lang": p.lang,
                               "settings": p.settings, "stats": p.stats} for p in a.personas]}
                for a in self.accounts]}
            # write-then-rename, so a crash mid-write can't leave a truncated accounts file
            tmp = self.path.with_name(self.path.name + ".tmp")
            tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
            os.replace(tmp, self.path)

    def persona_by_id(self, pid: int) -> Optional[Persona]:
        for a in self.accounts:
            for p in a.personas:
                if p.id == pid:
                    return p
        return None

    def authenticate(self, email: str, password: str, token: str) -> Optional[Account]:
        with self.lock:
            accounts = list(self.accounts)
        for a in accounts:
            if token and passwords.token_matches(token, a.tokens):
                return a
        if email:
            for a in accounts:
                if a.email and a.email.lower() == email.lower():
                    if not a.password_hash:
                        return a          # account without a password (LAN setup)
                    # A known email with the wrong password is refused outright: it must not fall
                    # through to accept_any_token and land in the first account.
                    return a if passwords.verify_password(password or "", a.password_hash) else None
        if self.accept_any_token and accounts:
            # Only with accept_any_token on: a token Magma issued logs in to the account Magma issued it for (each
            # person has their own account, mapped from their +sessionId). Any other token is refused: it must not
            # land in someone else's account. BFH_UNKNOWN_SESSION=first brings back the old LAN fallback (the first
            # account), matching Magma's option of the same name.
            uid = self.magma_token_user(token)
            for a in accounts:
                if uid is not None and a.user_id == uid:
                    return a
            if os.environ.get("BFH_UNKNOWN_SESSION") == "first":
                return accounts[0]
            print(f"[blaze] login refused: token not issued by Magma for a known account", flush=True)
        return None

    def magma_token_user(self, token: str) -> Optional[int]:
        """The user id Magma issued this token for, or None (unknown token, or no readable magma_tokens.json)."""
        if not token:
            return None
        try:
            mtime = self.magma_tokens_path.stat().st_mtime
            if mtime != self._magma_tokens_mtime:
                data = json.loads(self.magma_tokens_path.read_text(encoding="utf-8"))
                self._magma_tokens = {str(k): int(v) for k, v in data.items()} if isinstance(data, dict) else {}
                self._magma_tokens_mtime = mtime
        except (OSError, ValueError, TypeError):
            return None
        return self._magma_tokens.get(token)


# --------------------------------------------------------------------------
# Per-connection session
# --------------------------------------------------------------------------

_conn_ids = iter(range(1, 1 << 30))


@dataclass
class Session:
    conn_id: int
    peer_ip: str
    peer_port: int
    account: Optional[Account] = None
    persona: Optional[Persona] = None
    session_key: str = ""
    internal_ip: int = 0
    internal_port: int = 0
    external_ip: int = 0
    external_port: int = 0
    nat_type: int = 4  # what the captured server reports before updateNetworkInfo arrives
    game_id: int = 0   # the game this session is in (0 = none)
    failed_logins: int = 0
    close_after_reply: bool = False
    visible: Optional[List[Persona]] = None  # the account's personas this connection is shown (set at login)


# --------------------------------------------------------------------------
# Response builders (shared with the test so the schemas live in one place)
# --------------------------------------------------------------------------

def shown(s: "Session") -> List[Persona]:
    """The personas a connection is shown: the account's, less the game server's own (see BlazeServer.is_server_conn)."""
    return s.visible if s.visible is not None else s.account.personas


def server_persona_names() -> set:
    """BFH_SERVER_SOLDIER (default GameServer; comma list), lower case: the game server's own persona(s)."""
    return {n.strip().lower() for n in os.environ.get("BFH_SERVER_SOLDIER", "GameServer").split(",") if n.strip()}


def persona_struct(p: Persona) -> List[dict]:
    # Persona layout from the captured login / listPersonas / loginPersona responses.
    return [
        I("CPFT", 0),
        S("CTRY", p.country),
        S("DSNM", p.name),
        I("FTCH", 0),
        S("LANG", p.lang),
        I("LAST", 0),
        I("PID", p.id),
        I("PLAT", 4),
        I("STAS", 2),
        I("TEXT", 0),
        I("XREF", 0),
    ]


# seed_values entry used for a persona that has neither saved stats nor its own seed (see stat_values)
SEED_TEMPLATE = "339"


def load_stat_groups(path: Optional[str]):
    """Returns ({group name: definition}, {persona id: {group: values}}) from
    bfh_stat_groups.json (definitions copied from the Phoenix server)."""
    if not path or not Path(path).exists():
        return {}, {}
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return data.get("groups", {}), data.get("seed_values", {})


STAT_FIELDS = ("CATG", "DFLT", "DRVD", "FRMT", "KIND", "LDSC", "META", "NAME", "SDSC", "TYPE")


def stat_group_tdfs(name: str, g: dict) -> List[dict]:
    # Byte-identical to the captured Stats.getStatGroup responses.
    stats = [[I(k, st[k]) if isinstance(st[k], int) else S(k, st[k]) for k in STAT_FIELDS] for st in g["stats"]]
    return [S("CNAM", g["CNAM"]), S("DESC", g["DESC"]), {"label": "ETYP", "type": "doubleval", "value": list(g["ETYP"])},
            S("NAME", name), LIST_STRUCT("STAT", stats)]


def ip_pair(ext_ip: int, ext_port: int, int_ip: int, int_port: int) -> dict:
    return UNION("ADDR", 2, STRUCT("VALU", [
        STRUCT("EXIP", [I("IP", ext_ip), I("PORT", ext_port)]),
        STRUCT("INIP", [I("IP", int_ip), I("PORT", int_port)]),
    ]))


# --------------------------------------------------------------------------
# Games (matchmaking)
# --------------------------------------------------------------------------

# Values every game in both_together.pcapng carried; a game in bfh_games.json can override any of them.
GAME_DEFAULTS = {
    "name": "Local Server",
    "ip": None,              # game server address the client connects to (default: --host)
    "port": 18567,           # UDP port in HNET; every captured server used 18567
    "attr_port": None,       # ATTR "port" (default: same as port)
    "map": "seaside_skirmish",
    "password": False,
    "capacity": 16,
    "team_capacity": 8,
    "host_name": "GameServer",  # the dedicated server's Blaze user (UserAdded before GameSetup)
    "host_id": 1,
    "uuid": "f5193367-c991-4429-aee4-8d5f3adab938",
    "version": "1.126.254667.0",
    "ping_site": None,       # PSAS (default: the game name, as captured)
    "seed": 754058383,
}


@dataclass
class Game:
    gid: int
    cfg: dict
    players: Dict[int, int] = field(default_factory=dict)  # persona id -> slot id
    teams: Dict[int, int] = field(default_factory=dict)    # persona id -> team index

    def __getitem__(self, k):
        return self.cfg[k]

    def add_player(self, pid: int, team: Optional[int] = None) -> Tuple[int, int]:
        """team: the hero's own side (1 National, 2 Royal), which the game also plays the hero on; anything else
        (unknown) falls back to the smaller team."""
        if pid not in self.players:
            used = set(self.players.values())
            slot = next(i for i in range(1, 1000) if i not in used)
            t1 = sum(1 for t in self.teams.values() if t == 1)
            t2 = sum(1 for t in self.teams.values() if t == 2)
            self.players[pid] = slot
            self.teams[pid] = team if team in (1, 2) else (1 if t1 <= t2 else 2)
        return self.players[pid], self.teams[pid]

    def remove_player(self, pid: int):
        self.players.pop(pid, None)
        self.teams.pop(pid, None)


def load_games(path: Optional[str], default_ip: str) -> List[Game]:
    """Reads bfh_games.json ({"games": [{...}, ...]}); with no file, one local game."""
    entries = [{}]
    if path and Path(path).exists():
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        entries = data.get("games", data if isinstance(data, list) else [{}]) or [{}]
    games = []
    for i, e in enumerate(entries):
        cfg = dict(GAME_DEFAULTS)
        cfg.update(e)
        cfg["ip"] = cfg["ip"] or default_ip
        cfg["attr_port"] = str(cfg["attr_port"] or cfg["port"])
        cfg["ping_site"] = cfg["ping_site"] or cfg["name"]
        games.append(Game(gid=int(e.get("gid", 16 + i)), cfg=cfg))
    return games


def addr_union(label: str, ext_ip: int, ext_port: int, int_ip: int, int_port: int) -> dict:
    return UNION(label, 2, STRUCT("VALU", [
        STRUCT("EXIP", [I("IP", ext_ip), I("PORT", ext_port)]),
        STRUCT("INIP", [I("IP", int_ip), I("PORT", int_port)]),
    ]))


class Responses:
    """Builds the TDF payloads. Values default to what the captured server sent."""

    def __init__(self, host: str, server_version: str = "Blaze 3.19.05.0 (BFH)",
                 service_name: str = "battlefield-heroes-pc"):
        self.host = host
        self.server_version = server_version
        self.service_name = service_name

    def redirector_instance(self, port: int, secure: bool) -> List[dict]:
        ip = ip_to_int(self.host)
        return [
            UNION("ADDR", 0, STRUCT("VALU", [S("HOST", self.host), I("IP", ip), I("PORT", port)])),
            I("SECU", 1 if secure else 0),
            I("XDNS", ip),
        ]

    def pre_auth(self) -> List[dict]:
        # Captured response is 172 bytes; this encodes to the same 172.
        return [
            I("ANON", 0),
            LIST_INT("CIDS", [C_AUTH, C_GAMEMANAGER, C_REDIRECTOR, 6, C_STATS, C_UTIL, C_CENSUS, 0x1C, C_USERSESSIONS]),
            MAP("CONF", "string", "string", ["pingPeriod", "connIdleTimeout"], ["15000", "300000"]),
            S("INST", self.service_name),
            S("NASP", "cem_ea_id"),
            S("PLAT", "Windows"),
            STRUCT("QOSS", []),
            S("RSRC", "306118"),
            S("SVER", self.server_version),
        ]

    def ping(self) -> List[dict]:
        return [I("STIM", int(time.time()))]

    def login(self, s: Session) -> List[dict]:
        a = s.account
        return [
            I("ANON", 0),
            I("NTOS", 0),
            S("PCTK", ""),
            LIST_STRUCT("PLST", [persona_struct(p) for p in shown(s)]),
            S("SKEY", s.session_key),
            I("SPAM", 1),
            I("UID", a.user_id),
            I("UNDR", 0),
        ]

    def list_personas(self, s: Session) -> List[dict]:
        return [LIST_STRUCT("PINF", [persona_struct(p) for p in shown(s)])]

    def login_persona(self, s: Session) -> List[dict]:
        a, p = s.account, s.persona
        # PDTL: a map of index -> persona for every persona on the account
        # (reconstructed: the capture shows both persona names in this response
        # and the byte count matches this layout exactly).
        return [
            I("BUID", p.id),
            I("FRST", 0),
            S("KEY", s.session_key),
            I("LLOG", 0),
            S("MAIL", a.email),
            MAP("PDTL", "integer", "struct", list(range(len(shown(s)))),
                [persona_struct(x) for x in shown(s)]),
            I("UID", a.user_id),
        ]

    def post_auth(self, s: Session) -> List[dict]:
        uid = s.account.user_id if s.account else s.conn_id  # the captured server put the account id in TICK and UROP
        return [
            STRUCT("PSS", [S("ADRS", self.host), S("PJID", "123071"), I("PORT", 80), I("RPRT", 9)]),
            STRUCT("TELE", [
                S("ADRS", self.host), I("ANON", 0), S("DISA", TELE_DISA), S("FILT", ""), I("LOC", 1701729619),
                S("NOOK", "US, CA, MX"), I("PORT", 80), I("SDLY", 15000), S("SESS", "tele_sess"),
                S("SKEY", "some_tele_key"), I("SPCT", 75), S("STIM", "Default"),
            ]),
            STRUCT("TICK", [
                S("ADRS", self.host), I("PORT", 80),
                S("SKEY", f"{uid},{self.host}:80,{self.service_name},10,50,50,50,50,0,0"),
            ]),
            STRUCT("UROP", [I("TMOP", 1), I("UID", uid)]),
        ]

    # --- UserSessions notifications -----------------------------------------
    def user_ext_data(self, s: Session) -> dict:
        # Exact layout from phoenix_only_11_28_26.pcapng.
        return STRUCT("DATA", [
            ip_pair(s.external_ip, s.external_port, s.internal_ip, s.internal_port),
            STRUCT("QDAT", [I("DBPS", 0), I("NATT", s.nat_type), I("UBPS", 0)]),
        ])

    def notify_user_added(self, s: Session) -> List[dict]:
        p = s.persona
        return [
            self.user_ext_data(s),
            STRUCT("USER", [I("AID", s.account.user_id), I("ALOC", 1701729619), I("EXID", 0),
                            I("ID", p.id), S("NAME", p.name)]),
        ]

    def notify_user_updated(self, s: Session) -> List[dict]:
        return [I("FLGS", 3), I("ID", s.persona.id)]

    def notify_user_authenticated(self, s: Session) -> List[dict]:
        p, a = s.persona, s.account
        # 49 bytes in the capture; this layout is complete (all 8 fields seen).
        return [I("BUID", p.id), S("DSNM", p.name), I("FRST", 0), I("LLOG", 0), S("MAIL", a.email if a.email else ""),
                I("PID", p.id), I("PLAT", 4), I("UID", a.user_id)]

    def notify_ext_data_update(self, s: Session) -> List[dict]:
        return [self.user_ext_data(s), I("USID", s.account.user_id if s.account else 0)]

    def notify_user_unauthenticated(self, s: Session, persona: Persona) -> List[dict]:
        return [I("BID", persona.id), I("LOTP", 0)]

    def notify_user_removed(self, persona: Persona) -> List[dict]:
        return [I("BUID", persona.id)]

    # -- GameManager (layouts from both_together.pcapng) ---------------------
    def notify_host_added(self, g: Game) -> List[dict]:
        ip = ip_to_int(g["ip"])
        return [
            STRUCT("DATA", [
                addr_union("ADDR", ip, g["port"], ip, g["port"]),
                STRUCT("QDAT", [I("DBPS", 0), I("NATT", 4), I("UBPS", 0)]),
            ]),
            STRUCT("USER", [I("AID", g["host_id"]), I("ALOC", 1701729619), I("EXID", g["host_id"]),
                            I("ID", g["host_id"]), S("NAME", g["host_name"])]),
        ]

    def notify_host_updated(self, g: Game) -> List[dict]:
        return [I("FLGS", 3), I("ID", g["host_id"])]

    def game_struct(self, g: Game) -> dict:
        ip = ip_to_int(g["ip"])
        hid = g["host_id"]
        return STRUCT("GAME", [
            LIST_INT("ADMN", [hid]),
            MAP("ATTR", "string", "string", ["has_password", "port", "map_name"],
                ["yes" if g["password"] else "no", g["attr_port"], g["map"]]),
            LIST_INT("CAP", [g["capacity"], 0]),
            I("GID", g.gid),
            S("GNAM", g["name"]),
            I("GPVH", 1638),
            I("GSET", 0),
            I("GSID", 1),
            I("GSTA", 130),
            S("GTYP", ""),
            S("GURL", ""),
            # HNET elements carry the 0x02 "startswith2" marker byte, exactly as Phoenix sent them. A stock client
            # stops decoding GameSetup without it (REAS stays unset, so it never joins and sits in "Match making").
            # With the tunnel proxy on (BFH_TUNNEL_PROXY=1) HNET points at the proxy, which answers the stock
            # client's ConnApi tunnel and relays its game packets to the server's own port.
            dict(LIST_STRUCT("HNET", [[STRUCT("EXIP", [I("IP", ip), I("PORT", g.cfg.get("hnet_port", g["port"]))]),
                                       STRUCT("INIP", [I("IP", ip), I("PORT", g.cfg.get("hnet_port", g["port"]))])]]),
                 startswith2=True),
            I("HSES", hid),
            I("IGNO", 0),
            MAP("MATR", "string", "string", [], []),
            I("MCAP", g["capacity"]),
            STRUCT("NQOS", [I("DBPS", 0), I("NATT", 4), I("UBPS", 0)]),
            I("NRES", 0),
            I("NTOP", 1),
            S("PGID", ""),
            STRUCT("PHST", [I("HPID", hid), I("HSLT", 0)]),
            I("PRES", 1),
            S("PSAS", g["ping_site"]),
            I("QCAP", g["team_capacity"]),
            I("SEED", g["seed"]),
            I("TCAP", g["team_capacity"]),
            STRUCT("THST", [I("HPID", hid), I("HSLT", 0)]),
            LIST_INT("TIDS", [1, 2]),
            S("UUID", g["uuid"]),
            I("VOIP", 0),
            S("VSTR", g["version"]),
        ])

    def notify_game_setup(self, s: Session, g: Game, slot: int, team: int) -> List[dict]:
        p, a = s.persona, s.account
        ext_ip = s.external_ip or ip_to_int(s.peer_ip)
        player = [
            {"label": "BLOB", "type": "blob", "value": ""},
            I("EXID", p.id),
            I("GID", g.gid),
            I("LOC", 1701729619),
            S("NAME", p.name),
            I("PID", p.id),
            addr_union("PNET", ext_ip, s.internal_port, s.internal_ip, s.internal_port),
            I("SID", slot),
            I("STAT", 2),
            I("TIDX", team),
            I("TIME", int(time.time())),
            I("UID", a.user_id),
        ]
        return [
            self.game_struct(g),
            LIST_STRUCT("PROS", [player]),
            UNION("REAS", 3, STRUCT("VALU", [I("FIT", 1024), I("MAXF", 1024), I("MSID", g.gid),
                                             I("RSLT", 2), I("USID", 0)])),
        ]

    def notify_player_state(self, gid: int, pid: int, stat: int) -> List[dict]:
        return [I("GID", gid), I("PID", pid), I("STAT", stat)]

    def notify_join_completed(self, gid: int, pid: int) -> List[dict]:
        return [I("GID", gid), I("PID", pid)]

    def notify_player_removed(self, gid: int, pid: int, reason: int = 6, cntx: int = 0) -> List[dict]:
        return [I("CNTX", cntx), I("GID", gid), I("PID", pid), I("REAS", reason)]


# --------------------------------------------------------------------------
# Dispatcher
# --------------------------------------------------------------------------

class Reply:
    """What a handler returns: the response payload plus any notifications to
    send right after it (component, command, tdfs)."""

    def __init__(self, tdfs: Optional[List[dict]] = None, notify: Optional[list] = None,
                 error: int = 0, raw: Optional[bytes] = None, pre_notify: Optional[list] = None):
        self.tdfs = tdfs or []
        self.notify = notify or []
        self.pre_notify = pre_notify or []  # sent before the response (removePlayer does this)
        self.error = error
        self.raw = raw


Handler = Callable[[Session, Optional[List[dict]]], Reply]


class BlazeServer:
    def __init__(self, host: str, blaze_port: int, accounts: AccountStore, secure_blaze: bool = False,
                 trace_path: Optional[str] = None, verbose: bool = False,
                 stats_path: Optional[str] = str(HERE / "bfh_stat_groups.json"),
                 games_path: Optional[str] = None, limits: Optional[Limits] = None,
                 trace_secrets: bool = False):
        self.host = host
        self.limits = limits or Limits()
        self.gate = ConnectionGate(self.limits)
        self.trace_secrets = trace_secrets
        self.blaze_port = blaze_port
        self.accounts = accounts
        self.secure_blaze = secure_blaze
        self.r = Responses(host)
        self.verbose = verbose
        self.trace_lock = threading.Lock()
        self.trace = open(trace_path, "a", encoding="utf-8") if trace_path else None
        self.handlers: Dict[Tuple[int, int], Handler] = {}
        self.replay_exact: Dict[Tuple[int, int, bytes], bytes] = {}
        self.replay_loose: Dict[Tuple[int, int], bytes] = {}
        self.sessions_lock = threading.Lock()
        self.sessions: Dict[int, Session] = {}
        self.stat_groups, self.stat_seed = load_stat_groups(stats_path)
        self.games_lock = threading.Lock()
        self.games: Dict[int, Game] = {g.gid: g for g in load_games(games_path, host)}
        # GameReporting requests (raw, decoded) are appended here, next to the accounts file
        self.reports_path = (accounts.path.parent if accounts.path else HERE) / "game_reports.jsonl"
        # The game server's persona (BFH_SERVER_SOLDIER) sits in a player account (the LAN setup has one account), so
        # players saw "GameServer" in their hero list and could pick it. It is shown to, and may log in from, only the
        # game server's own addresses: loopback, this server's --host, and BFH_BLAZE_SERVER_IPS (comma list) for
        # game servers on other machines.
        self.server_personas = server_persona_names()
        self.server_ips = {"127.0.0.1", "::1", host} | {x.strip() for x in
                                                       os.environ.get("BFH_BLAZE_SERVER_IPS", "").split(",") if x.strip()}
        self._register()

    def is_server_conn(self, s: Session) -> bool:
        ip = s.peer_ip[7:] if s.peer_ip.startswith("::ffff:") else s.peer_ip
        return ip in self.server_ips

    def pick_game(self, avoid: List[int]) -> Optional[Game]:
        """First game with room, preferring ones the client didn't ask to avoid."""
        with self.games_lock:
            open_games = [g for g in self.games.values() if len(g.players) < g["capacity"]]
        for g in open_games:
            if g.gid not in avoid:
                return g
        return open_games[0] if open_games else None

    def leave_game(self, s: Session):
        if s.game_id and s.persona:
            g = self.games.get(s.game_id)
            if g:
                with self.games_lock:
                    g.remove_player(s.persona.id)
        s.game_id = 0

    def hero_team(self, p: Optional[Persona]) -> Optional[int]:
        """The hero's side from its CoreStats "team" stat (1 National, 2 Royal), or None if unknown."""
        g = self.stat_groups.get("CoreStats")
        if p is None or not g:
            return None
        names = [st["NAME"] for st in g["stats"]]
        if "team" not in names:
            return None
        try:
            team = int(float(self.stat_values(p, "CoreStats", g)[names.index("team")]))
        except (TypeError, ValueError):
            return None
        return team if team in (1, 2) else None

    def stat_values(self, p: Optional[Persona], name: str, g: dict) -> List[str]:
        """A persona's values for one stat group: saved values, else the captured
        seed values for that persona id, else the template seed (persona 339's, the tested set: a persona added by
        hand without a seed then gets the same War Room/mission data), else each stat's default."""
        n = len(g["stats"])
        vals = None
        if p is not None:
            vals = (p.stats.get(name) or self.stat_seed.get(str(p.id), {}).get(name)
                    or self.stat_seed.get(SEED_TEMPLATE, {}).get(name))
        if not vals or len(vals) != n:
            vals = [st["DFLT"] for st in g["stats"]]
        return [str(v) for v in vals]

    # -- capture replay (optional) -------------------------------------------
    def load_capture_stream(self, client_stream: Optional[str], server_stream: str) -> int:
        """Loads a reassembled server->client stream (and optionally the matching
        client->server stream) as raw responses for commands with no handler."""
        reqs: Dict[Tuple[int, int, int], bytes] = {}
        if client_stream:
            for hdr, payload in _iter_frames(Path(client_stream).read_bytes()):
                if hdr[4] & 0xF000 == QT_REQUEST:
                    reqs[(hdr[1], hdr[2], hdr[5])] = payload
        n = 0
        for hdr, payload in _iter_frames(Path(server_stream).read_bytes()):
            comp, cmd, qtype, pid = hdr[1], hdr[2], hdr[4], hdr[5]
            if qtype & 0xF000 != QT_RESPONSE:
                continue
            self.replay_loose[(comp, cmd)] = payload
            req = reqs.get((comp, cmd, pid))
            if req is not None:
                self.replay_exact[(comp, cmd, req)] = payload
            n += 1
        return n

    # -- handlers ------------------------------------------------------------
    def _register(self):
        h = self.handlers
        r = self.r

        def on(comp, cmd):
            def deco(fn):
                h[(comp, cmd)] = fn
                return fn
            return deco

        @on(C_REDIRECTOR, 0x01)
        def get_server_instance(s, req):
            return Reply(r.redirector_instance(self.blaze_port, self.secure_blaze))

        @on(C_UTIL, 0x07)
        def pre_auth(s, req):
            return Reply(r.pre_auth())

        @on(C_UTIL, 0x02)
        def ping(s, req):
            return Reply(r.ping())

        @on(C_AUTH, 0x28)
        def login(s, req):
            email = tdf_get(req, "MAIL", default="") or ""
            password = tdf_get(req, "PASS", default="") or ""
            token = tdf_get(req, "TOKN", default="") or ""
            acct = self.accounts.authenticate(email, password, token)
            del password, token  # never logged or kept
            if acct is None:
                s.failed_logins += 1
                self.log(s, f"login REJECTED from {s.peer_ip} (attempt {s.failed_logins}"
                            f"{', email given' if email else ''})")
                if s.failed_logins >= self.limits.max_failed_logins:
                    self.log(s, "too many failed logins on this connection; closing it")
                    s.close_after_reply = True
                return Reply(error=0x0B)  # treated by the client as a failed login
            s.account = acct
            s.visible = None if self.is_server_conn(s) else                 [p for p in acct.personas if p.name.lower() not in self.server_personas]
            s.session_key = secrets.token_hex(16)
            self.log(s, f"login OK -> account {acct.user_id} with personas {[p.name for p in acct.personas]}")
            return Reply(r.login(s))

        @on(C_AUTH, 0x64)
        def list_personas(s, req):
            if not s.account:
                return Reply(error=0x0B)
            return Reply(r.list_personas(s))

        @on(C_AUTH, 0x6E)
        def login_persona(s, req):
            if not s.account:
                return Reply(error=0x0B)
            name = tdf_get(req, "PNAM", default="") or ""
            persona = next((p for p in s.account.personas if p.name.lower() == name.lower()), None)
            if persona is None:
                self.log(s, f"loginPersona: unknown persona {name!r}")
                return Reply(error=0x0B)
            if persona.name.lower() in self.server_personas and not self.is_server_conn(s):
                self.log(s, f"loginPersona: REFUSED {persona.name} from {s.peer_ip}: the game server's own persona "
                            f"(BFH_SERVER_SOLDIER) logs in only from {', '.join(sorted(self.server_ips))}"
                            f" (BFH_BLAZE_SERVER_IPS)")
                return Reply(error=0x0B)
            s.persona = persona
            self.log(s, f"persona {persona.name} (id {persona.id}) logged in")
            return Reply(r.login_persona(s), notify=[
                (C_USERSESSIONS, 0x02, r.notify_user_added(s)),
                (C_USERSESSIONS, 0x05, r.notify_user_updated(s)),
                (C_USERSESSIONS, 0x08, r.notify_user_authenticated(s)),
            ])

        @on(C_AUTH, 0x78)
        def logout_persona(s, req):
            p = s.persona
            s.persona = None
            if p is None:
                return Reply()
            self.log(s, f"persona {p.name} logged out")
            return Reply(notify=[
                (C_USERSESSIONS, 0x09, r.notify_user_unauthenticated(s, p)),
                (C_USERSESSIONS, 0x03, r.notify_user_removed(p)),
            ])

        @on(C_AUTH, 0x46)
        def logout(s, req):
            self.log(s, "logout")
            s.persona = None
            s.account = None
            return Reply()

        @on(C_UTIL, 0x08)
        def post_auth(s, req):
            return Reply(r.post_auth(s))

        @on(C_USERSESSIONS, 0x14)
        def update_network_info(s, req):
            s.internal_ip = tdf_get(req, "ADDR", "VALU", "INIP", "IP", default=0) or 0
            s.internal_port = tdf_get(req, "ADDR", "VALU", "INIP", "PORT", default=0) or 0
            ext_ip = tdf_get(req, "ADDR", "VALU", "EXIP", "IP", default=0) or 0
            # A client on the server's own machine reaches us over loopback, so its peer address would be
            # 127.0.0.1, the same as the game host's HNET. A stock client that sees its own external IP equal
            # to the host's never starts the UDP connect after GameSetup, so give it its LAN (internal) address.
            peer = ip_to_int(s.peer_ip)
            if (peer >> 24) == 127 and s.internal_ip:
                peer = s.internal_ip
            s.external_ip = ext_ip or peer
            s.external_port = tdf_get(req, "ADDR", "VALU", "EXIP", "PORT", default=0) or 0
            s.nat_type = tdf_get(req, "NQOS", "NATT", default=s.nat_type)
            self.log(s, f"network info: internal {_ip_str(s.internal_ip)}:{s.internal_port}, "
                        f"external {_ip_str(s.external_ip)}:{s.external_port}")
            notify = [(C_USERSESSIONS, 0x01, r.notify_ext_data_update(s))] if s.persona else []
            return Reply(notify=notify)

        @on(C_USERSESSIONS, 0x0C)
        def lookup_user(s, req):
            # UserSessions.lookupUser: request is a UserIdentification (AID/ALOC/EXBB/EXID/ID/NAME),
            # response is UserData {EDAT, FLGS, USER}. Command id confirmed from the client's RPC name table.
            # Called by the dedicated server (bfhdedi blaze/dedicated_trace*.jsonl) with NAME "Player1"/"Player2"
            # as players join; added in bfhdedi commit 27531f7 (11/29/26).
            want_id = tdf_get(req, "ID", default=0) or 0
            want_name = (tdf_get(req, "NAME", default="") or "").strip().lower()
            self.log(s, f"lookupUser: ID={want_id} NAME={want_name!r}")
            # Prefer an online session (it has real network info), then any configured persona.
            with self.sessions_lock:
                online = list(self.sessions.values())
            target = None
            # The client asks for NAME "Current" (no ID): treat that as "the caller".
            if want_name == "current" and not want_id and s.persona:
                target = s
            for o in ([] if target else online):
                if o.persona and ((want_id and o.persona.id == want_id) or
                                  (want_name and o.persona.name.lower() == want_name)):
                    target = o
                    break
            if target is None:
                for a in self.accounts.accounts:
                    for p in a.personas:
                        if (want_id and p.id == want_id) or (want_name and p.name.lower() == want_name):
                            target = Session(conn_id=0, peer_ip="0.0.0.0", peer_port=0)
                            target.account, target.persona = a, p
                            break
                    if target:
                        break
            if target is None:
                self.log(s, "lookupUser: not found")
                return Reply(error=0x0B)
            p, a = target.persona, target.account
            flags = 3 if target.conn_id else 0
            return Reply([
                STRUCT("EDAT", r.user_ext_data(target)["value"]),
                I("FLGS", flags),
                STRUCT("USER", [I("AID", a.user_id), I("ALOC", 1701729619), I("EXID", 0),
                                I("ID", p.id), S("NAME", p.name)]),
            ])

        # --- GameManager: matchmaking and joining a game -------------------
        @on(C_GAMEMANAGER, 0x0D)
        def start_matchmaking(s, req):
            if s.persona is None or s.account is None:
                return Reply(error=0x4004)  # no persona logged in
            avoid = tdf_get(req, "CRIT", "AGAM", "GIDL", default=[]) or []
            g = self.pick_game(list(avoid))
            if g is None:
                self.log(s, "startMatchmaking: no game with room")
                return Reply(error=ERR_MATCHMAKING_NO_GAME)
            self.leave_game(s)
            with self.games_lock:
                slot, team = g.add_player(s.persona.id, self.hero_team(s.persona))
            s.game_id = g.gid
            self.log(s, f"matchmaking: {s.persona.name} -> game {g.gid} '{g['name']}' at "
                        f"{g['ip']}:{g['port']} (slot {slot}, team {team})")
            return Reply([I("MSID", g.gid)], notify=[
                (C_USERSESSIONS, 0x02, r.notify_host_added(g)),
                (C_USERSESSIONS, 0x05, r.notify_host_updated(g)),
                (C_GAMEMANAGER, 0x14, r.notify_game_setup(s, g, slot, team)),
            ])

        @on(C_GAMEMANAGER, 0x0E)
        def cancel_matchmaking(s, req):
            self.leave_game(s)
            return Reply()

        @on(C_GAMEMANAGER, 0x1D)
        def update_mesh_connection(s, req):
            gid = tdf_get(req, "GID", default=s.game_id) or s.game_id
            targ = tdf_get(req, "TARG", default=None)
            items = targ["value"] if targ else []
            pid = s.persona.id if s.persona else 0
            notify, pre = [], []
            for it in items:
                stat = tdf_get(it, "STAT", default=0)
                if stat == 2:  # connected to the game server
                    self.log(s, f"connected to game {gid}")
                    # Phoenix sent this pair twice: once for the game server's side of the
                    # connection and once for the client's. Depending on timing, the first pair
                    # arrived just before or just after this response; both orders appear in
                    # the captures.
                    for _ in range(2):
                        notify.append((C_GAMEMANAGER, 0x74, r.notify_player_state(gid, pid, 4)))
                        notify.append((C_GAMEMANAGER, 0x1E, r.notify_join_completed(gid, pid)))
                else:  # 0 = lost/could not keep the connection to the game server
                    # A client launched with blazeSockets off (bindhook/join_client.py) joins the game server
                    # directly after PLAY NOW, but its Blaze tunnel link carries no game data and reports STAT 0
                    # about 15 s later. Removing it then makes it leave the server ("Connection to server was
                    # lost (3)", 2026-12-07). The game server drops players that really leave on its own, so by
                    # default the player stays in the game here (BFH_MESH_LOST_REMOVES=1: remove as Phoenix did).
                    if os.environ.get("BFH_MESH_LOST_REMOVES") != "1":
                        self.log(s, f"client reports lost connection to game {gid} (STAT {stat}); keeping it in the "
                                    f"game (the game server drops players that leave)")
                        continue
                    # capture9_11.pcapng (blazeonly): the client sent STAT 2 then STAT 0 for
                    # game 2; the server pushed PlayerRemoved with REAS 4 (GAME_DESTROYED)
                    # *before* the empty response to the STAT 0 update.
                    self.log(s, f"lost connection to game {gid} (STAT {stat}); removing player")
                    self.leave_game(s)
                    pre.append((C_GAMEMANAGER, 0x28,
                                r.notify_player_removed(gid, pid, REMOVED_GAME_DESTROYED)))
            return Reply(notify=notify, pre_notify=pre)

        @on(C_GAMEMANAGER, 0x0B)
        def remove_player(s, req):
            gid = tdf_get(req, "GID", default=s.game_id) or s.game_id
            pid = tdf_get(req, "PID", default=s.persona.id if s.persona else 0)
            reas = tdf_get(req, "REAS", default=6)
            cntx = tdf_get(req, "CNTX", default=0)
            self.log(s, f"left game {gid} (reason {reas})")
            self.leave_game(s)
            # captured order: PlayerRemoved first, then the empty response
            return Reply(pre_notify=[(C_GAMEMANAGER, 0x28, r.notify_player_removed(gid, pid, reas, cntx))])

        # --- the simple calls the client makes right after login ------------
        @on(C_STATS, 0x0F)
        def get_key_scopes_map(s, req):
            return Reply([MAP("KSIT", "string", "struct", [], [])])

        @on(C_UTIL, 0x01)
        def fetch_client_config(s, req):
            return Reply([MAP("CONF", "string", "string", [], [])])

        @on(C_CENSUS, 0x05)
        def census(s, req):
            return Reply([MAP("PCNT", "string", "integer", [], [])])

        @on(C_UTIL, 0x0C)
        def user_settings_load_all(s, req):
            settings = (s.persona.settings if s.persona else {}) or {}
            return Reply([MAP("SMAP", "string", "string", list(settings.keys()), list(settings.values()))])

        @on(C_UTIL, 0x0B)
        def user_settings_save(s, req):
            # The client names the persona in UID (the capture shows it saving for
            # the other persona on the account too, e.g. from the hero screen).
            key = tdf_get(req, "KEY", default=None)
            data = tdf_get(req, "DATA", default=None)
            uid = tdf_get(req, "UID", default=None)
            target = s.persona
            if s.account and uid is not None:
                target = next((p for p in s.account.personas if p.id == uid), target)
            if target and key is not None and data is not None:
                target.settings[str(key)] = str(data)
                self.accounts.save()
                self.log(s, f"saved user setting {key!r} for {target.name}")
            return Reply()

        # --- Stats: definitions from the capture, values per persona -----------
        @on(C_STATS, 0x04)
        def get_stat_group(s, req):
            name = tdf_get(req, "NAME", default="") or ""
            g = self.stat_groups.get(name)
            if g is None:
                self.log(s, f"getStatGroup: unknown group {name!r}")
                return Reply()
            return Reply(stat_group_tdfs(name, g))

        # Stats.getStats (0x02, synchronous). The game server polls it every ~130 s for CAT "WarRoomGlobalStats",
        # keyscope territory=1, stats territoryId and versionId (decoded from trace.jsonl). Reply = KeyScopedStatValues
        # (pristine exe TDF table 0x1064a6c): KSSV map<keyscope string, StatValues{AGGR, STAT list<EntityStats{EID,
        # ETYP, POFF, STAT list<string>}>}>. The server's reply callback 0x752f97 ignores the map key, takes the first
        # EntityStats of each entry and, when it has exactly 2 values, stores territoryId -> versionId. Phoenix's
        # War Room counters were all at their default 0 (bfh_stat_groups.json), so versionId is 0 unless
        # BFH_WARROOM_VERSION says otherwise. Other categories get the persona's saved/seeded value per stat name.
        # BFH_GETSTATS=0 brings back the old empty reply.
        @on(C_STATS, 0x02)
        def get_stats(s, req):
            if os.environ.get("BFH_GETSTATS") == "0":
                return Reply()
            def node(label):
                return next((n for n in (req or []) if str(n.get("label", "")).strip() == label), None)
            cat = str((node("CAT") or {}).get("value") or "")
            eids = (node("EID") or {}).get("value") or [0]
            names = [str(n) for n in ((node("NAME") or {}).get("value") or [])]
            etyp = (node("ETYP") or {}).get("value") or [0, 0]
            ks = node("KSLS") or {}
            scope = {str(k): v for k, v in zip(ks.get("value1") or [], ks.get("value2") or [])}
            def value(eid, stat):
                if cat == "WarRoomGlobalStats":
                    if stat == "territoryId":
                        return str(scope.get("territory", 0))
                    if stat == "versionId":
                        return str(int(os.environ.get("BFH_WARROOM_VERSION", "0") or 0))
                p = self.accounts.persona_by_id(eid) if eid else None
                for gname, g in self.stat_groups.items():
                    stat_names = [st["NAME"] for st in g["stats"]]
                    if stat in stat_names and (g.get("CNAM") == cat or any(st.get("CATG") == cat for st in g["stats"])):
                        return self.stat_values(p, gname, g)[stat_names.index(stat)]
                return "0"
            rows = [[I("EID", int(eid)), {"label": "ETYP", "type": "doubleval", "value": list(etyp)}, I("POFF", 0),
                     {"label": "STAT", "type": "list", "subtype": "string", "value": [value(eid, n) for n in names]}]
                    for eid in eids]
            key = ",".join(f"{k}={v}" for k, v in scope.items()) or "No_Scope_Defined"
            self.log(s, f"getStats {cat!r} scope {scope} -> {[r[3]['value'] for r in rows]}")
            return Reply([MAP("KSSV", "string", "struct", [key], [[LIST_STRUCT("AGGR", []), LIST_STRUCT("STAT", rows)]])])

        @on(C_STATS, 0x10)
        def get_stats_by_group_async(s, req):
            name = tdf_get(req, "NAME", default="") or ""
            vid = tdf_get(req, "VID", default=0) or 0
            eids = tdf_get(req, "EID", default=None)
            eids = eids["value"] if isinstance(eids, dict) else []
            g = self.stat_groups.get(name)
            if g is None:
                return Reply()
            rows = []
            for eid in eids:
                p = self.accounts.persona_by_id(eid)
                if p is not None and name in ("MissionStats", "MissionSlotStats"):
                    self.apply_mission_picks(p)
                values = self.stat_values(p, name, g)
                rows.append([I("EID", eid), {"label": "ETYP", "type": "doubleval", "value": list(g["ETYP"])},
                             I("POFF", 0), {"label": "STAT", "type": "list", "subtype": "string", "value": values}])
            return Reply(notify=[(C_STATS, 0x32, [
                S("GRNM", name), S("KEY", "No_Scope_Defined"), I("LAST", 1),
                STRUCT("STS", [LIST_STRUCT("AGGR", []), LIST_STRUCT("STAT", rows)]),
                I("VID", vid),
            ])])

        # --- GameReporting (0x1C): the dedicated server's end-of-round report --------
        # The game server submits through its own Blaze connection (GameReporter.cpp, pristine exe 0x80d640:
        # submitTrustedEndGameReport / submitTrustedMidGameReport, game types "BFHFullReport" and "BFHWarRoom").
        # Every request is saved to game_reports.jsonl (next to the accounts file) and applied by apply_game_report.
        # Only the game server's own login may report: its persona is BFH_SERVER_SOLDIER (default GameServer, the
        # same variable dedi_crash.py passes as +soldierName; a comma list names several servers). Anyone else
        # could otherwise send a made-up report and give any hero XP, levels and stats. Others get an error and a log line.
        server_personas = self.server_personas
        self.log(None, f"GameReporting: accepted only from the game server persona(s) {sorted(server_personas)}"
                       f" (BFH_SERVER_SOLDIER)")

        def game_reporting(s, req, cmd=0):
            name = COMMAND_NAMES.get((C_GAMEREPORTING, cmd), f"GameReporting 0x{cmd:X}")
            if s.persona is None or s.persona.name.lower() not in server_personas:
                self.log(s, f"{name}: REFUSED from {s.persona.name if s.persona else 'a connection with no persona'}"
                            f" at {s.peer_ip}: only the game server's login ({', '.join(sorted(server_personas))}) may"
                            f" report; nothing saved or applied")
                return Reply(error=0x0B)
            rec = {"t": round(time.time(), 3), "conn": s.conn_id, "command": cmd, "name": name,
                   "persona": s.persona.id if s.persona else None, "tdfs": req}
            with self.trace_lock:
                with open(self.reports_path, "a", encoding="utf-8") as f:
                    f.write(json.dumps(rec, default=str) + "\n")
            try:
                changed = self.apply_game_report(req or [])
                self.log(s, f"{name}: saved; stats updated for {changed or 'no personas'}")
            except Exception:
                self.log(s, f"{name}: saved; could not apply:\n{traceback.format_exc()}")
            return Reply()

        for _cmd in range(0x00, 0x80):
            h[(C_GAMEREPORTING, _cmd)] = (lambda c: lambda s, req: game_reporting(s, req, c))(_cmd)

    # -- game reports -> persona stats ------------------------------------------
    # Per-round player fields of a "BFHFullReport" -> GeneralStats.Light stat added up. The report labels are the
    # exe's (0x80e354); which GeneralStats.Light stat each one feeds is a best guess from the GameReporter's stat
    # name list (ct rs ts ki ka ks dt ds su win los fi hi he cs cpc rc ...), in the same order.
    REPORT_TO_GENERAL = {"SC": "rs", "TS": "ts", "KI": "ki", "KAS": "ka", "KIS": "ks", "DI": "dt", "DIS": "ds",
                         "SU": "su", "SHT": "fi", "HIT": "hi", "HEAL": "he", "CPS": "cs", "CPC": "cpc", "RC": "rc"}

    # -- levels and Hero Points ------------------------------------------------
    # XP needed to go from level L-1 to L (the original game's level table, 30 levels: the fan database
    # bfh-info.cs-heroes.cz/en/game/level, matching the Battlefield wiki). The saved CoreStats 'xp' is the XP
    # gained inside the current level, not a running total: the Phoenix seeds are level 6 with xp 2930 and
    # level 5 with xp 1835, both below the next level's length (8100, 5500) but far below the running totals
    # (13100, 7600). The game server reports LVL 0 and XP 0 (the backend did this), so Blaze levels up here.
    LEVEL_LENGTH = {2: 600, 3: 1200, 4: 2200, 5: 3600, 6: 5500, 7: 8100, 8: 11500, 9: 15900, 10: 22800,
                    11: 31300, 12: 41300, 13: 52800, 14: 65100, 15: 77900, 16: 90600, 17: 102900, 18: 114200,
                    19: 124600, 20: 134000, 21: 149800, 22: 165400, 23: 180900, 24: 196000, 25: 211100,
                    26: 226200, 27: 241100, 28: 256100, 29: 271200, 30: 286400}
    MAX_LEVEL = 30

    @classmethod
    def level_up(cls, level: int, xp: int) -> Tuple[int, int, int]:
        """(level, xp in level) after adding XP -> (new level, xp left in it, Hero Points earned).
        One Hero Point for every even level reached: level L has L // 2 in total (Phoenix captures: a level-6 hero owned 3 _DH ranks with 0 left, a level-5 hero 2 with 0 left)."""
        hp = 0
        level = max(1, level)
        while level < cls.MAX_LEVEL and xp >= cls.LEVEL_LENGTH[level + 1]:
            xp -= cls.LEVEL_LENGTH[level + 1]
            level += 1
            if level % 2 == 0:
                hp += 1
        return level, xp, hp

    # XP Boosters (Items_server.zip Boosters.xml): item id -> <mod>; the hero's XP is multiplied by 1 + mod
    XP_BOOSTERS = {9000: 0.5, 9001: 1.0, 9002: 1.5}

    @classmethod
    def xp_multiplier(cls, persona_id: int) -> float:
        """1 + the best active XP Booster the hero owns in Magma. The game server applies the same multiplier
        itself (giveXP 0x6e4890 scales by player stats +0x18: 2.0 for a hero with 9001 XPBooster100, box run
        2026-12-06), but that XP never reaches the report here (giveXP is gated off, see apply_game_report), so the
        score stand-in applies it. BFH_XP_BOOSTERS=0: off. A Magma failure counts as no booster."""
        if os.environ.get("BFH_XP_BOOSTERS") == "0":
            return 1.0
        import re as _re, urllib.request
        urls = [u for u in (os.environ.get("BFH_MAGMA_URL"),) if u] or ["http://127.0.0.1:8080", "http://127.0.0.1:80"]
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        for u in urls:
            try:
                with urllib.request.urlopen(f"{u.rstrip('/')}/nucleus/entitlements/{persona_id}", timeout=2) as r:
                    body = r.read().decode("utf-8", "replace")
            except Exception:
                continue
            best = 0.0
            for e in _re.findall(r"<entitlement>(.*?)</entitlement>", body, _re.S):
                tag = _re.search(r"<entitlementTag>(\d+)-", e)
                if not tag or int(tag.group(1)) not in cls.XP_BOOSTERS or "<status>ACTIVE</status>" not in e:
                    continue
                term = _re.search(r"<terminationDate>([^<]+)</terminationDate>", e)
                if term and term.group(1)[:19] < now[:19]:
                    continue
                best = max(best, cls.XP_BOOSTERS[int(tag.group(1))])
            return 1.0 + best
        return 1.0

    @staticmethod
    def credit_hero_points(persona_id: int, n: int, why: str):
        """Hero Points are Magma's _DH wallet. The game server would credit them itself when the GLGiveHeroPoints
        effect fills a player's '!heroPoints' score (ServerInterface 0x6c7c95); nothing fires that effect here, so
        Blaze credits them through Magma's own wallet call. Magma: BFH_MAGMA_URL, else 127.0.0.1:8080 then :80.
        Runs in the background; a failure is only logged."""
        import urllib.request
        urls = [u for u in (os.environ.get("BFH_MAGMA_URL"),) if u] or ["http://127.0.0.1:8080", "http://127.0.0.1:80"]

        def run():
            for u in urls:
                try:
                    req = urllib.request.Request(f"{u.rstrip('/')}/nucleus/wallets/{persona_id}/_DH/{n}/{why}",
                                                 data=b"", method="POST")
                    with urllib.request.urlopen(req, timeout=5) as r:
                        body = r.read(400).decode("utf-8", "replace")
                    print(f"[blaze] hero points: persona {persona_id} +{n} _DH via {u}: {body[-160:]}", flush=True)
                    return
                except Exception as e:
                    err = e
            print(f"[blaze] hero points: persona {persona_id} +{n} _DH NOT credited ({err}); "
                  f"set BFH_MAGMA_URL to Magma's address", flush=True)
        threading.Thread(target=run, daemon=True).start()

    def apply_game_report(self, req: List[dict]) -> List[int]:
        """Adds a submitted end-of-round report (GameReporting submitTrustedEndGameReport, TDFs
        RPRT{GAME(variable){GAME{PLYR map persona id -> player struct}}, GRID, GTYP}) to each
        reported persona's saved stats:
          CoreStats: games +1, ct + TP (seconds played), xp + the report's XP (PRG1/PRG2 XP), or the
                     round score SC times the hero's XP Booster (xp_multiplier) when the report carries no
                     XP. The report's XP stays 0 here because the server's giveXP is gated off: ServerGameLogic
                     vfn 0x368 0x52bc99 allows XP only when the "Backend" module is up, settings +0x8c is set and
                     the round is not in warmup (+0x4f8); box run 2026-12-06 saw gate 0 for every addScore.
                     elo + ELO, prestigePoints + PPT, kit/team = KIT/TEAM
          GeneralStats.Light: REPORT_TO_GENERAL fields added up, win/los from VIC.
        Players with no time played (TP 0, e.g. the warmup's report) are skipped, unless the entry counts a game
        (GMS >= 1) and earned XP, score or PPT. Then the level is worked out from xp with LEVEL_LENGTH (BFH_LEVELUP=0: off) and Hero Points for
        each even level reached are credited to Magma's _DH wallet (BFH_LEVELUP_HEROPOINTS=0: off). Returns the persona ids changed."""
        def field(nodes, label):
            return next((n for n in nodes or [] if n.get("label", "").strip() == label), None)

        def ival(nodes, label):
            n = field(nodes, label)
            return int(n["value"]) if n is not None and n.get("type") == "integer" else 0

        rprt = field(req, "RPRT")
        if rprt is None:
            return []
        gtyp = field(rprt["value"], "GTYP")
        if gtyp is not None and gtyp.get("value") != "BFHFullReport":
            return []  # war room reports are logged only
        outer = field(rprt["value"], "GAME")
        inner = field(outer.get("value") if outer else None, "GAME")
        plyr = field(inner.get("value") if inner else None, "PLYR")
        if plyr is None or plyr.get("type") != "doublelist":
            return []
        changed = []
        for pid, pnodes in zip(plyr["value1"], plyr["value2"]):
            p = self.accounts.persona_by_id(int(pid))
            tp = ival(pnodes, "TP")
            if p is None:
                continue
            report_xp = report_ppt = 0
            for n in pnodes:
                if n.get("label", "").strip().startswith("PRG") and n.get("type") == "struct":
                    report_xp += ival(n["value"], "XP")
                    report_ppt += ival(n["value"], "PPT")
            sc = ival(pnodes, "SC")
            # TP 0 is skipped (the warmup's report, which has TP 0 and GMS 0 and can still carry XP: test 2026-12-08
            # saw XP 100 there from the test XP setting), except a played round's entry (GMS >= 1) that earned
            # something: the game sometimes gives TP 0 to a player who did play (box run 20261208, the round after
            # a level-up: TP 0, GMS 1, XP 200). Replaying the 776 saved entries, only that one changes.
            if tp <= 0 and (ival(pnodes, "GMS") <= 0 or (report_xp <= 0 and sc <= 0 and report_ppt <= 0)):
                continue
            # the round's XP: the report's own XP when it has any (that already includes boosters), else the
            # score stand-in times the hero's XP Booster (scoringCommon.addScore: XP = score points * xpMod, and
            # giveXP multiplies by the booster)
            mult = 1.0 if report_xp or sc <= 0 else self.xp_multiplier(p.id)
            round_xp = report_xp if report_xp else int(max(sc, 0) * mult)
            core_g = self.stat_groups.get("CoreStats")
            if core_g:
                names = [st["NAME"] for st in core_g["stats"]]
                vals = self.stat_values(p, "CoreStats", core_g)

                def add(stat, d):
                    if stat in names:
                        i = names.index(stat)
                        vals[i] = str(int(float(vals[i] or 0)) + int(d))
                add("games", 1)
                add("ct", tp)
                add("xp", round_xp)
                add("elo", ival(pnodes, "ELO"))
                add("prestigePoints", report_ppt)
                for stat, label in (("kit", "KIT"), ("team", "TEAM")):
                    if stat in names and field(pnodes, label) is not None:
                        vals[names.index(stat)] = str(ival(pnodes, label))
                if os.environ.get("BFH_LEVELUP") != "0" and "level" in names and "xp" in names:
                    li, xi = names.index("level"), names.index("xp")
                    old_l, old_x = int(float(vals[li] or 1)), int(float(vals[xi] or 0))
                    new_l, new_x, hp = self.level_up(old_l, old_x)
                    if new_l != old_l:
                        vals[li], vals[xi] = str(new_l), str(new_x)
                        print(f"[blaze] level up: persona {p.id} {p.name}: level {old_l} -> {new_l}, xp {old_x} -> "
                              f"{new_x} (next level at {self.LEVEL_LENGTH.get(new_l + 1, '-')}), "
                              f"+{hp} Hero Point(s)", flush=True)
                        if hp and os.environ.get("BFH_LEVELUP_HEROPOINTS") != "0":
                            self.credit_hero_points(p.id, hp, f"levelup{new_l}")
                p.stats["CoreStats"] = vals
            gen_g = self.stat_groups.get("GeneralStats.Light")
            if gen_g:
                names = [st["NAME"] for st in gen_g["stats"]]
                vals = self.stat_values(p, "GeneralStats.Light", gen_g)
                deltas = {stat: ival(pnodes, label) for label, stat in self.REPORT_TO_GENERAL.items()}
                won = ival(pnodes, "VIC") > 0
                deltas["win"], deltas["los"] = (1, 0) if won else (0, 1)
                for stat, d in deltas.items():
                    if stat in names and d:
                        i = names.index(stat)
                        vals[i] = str(int(float(vals[i] or 0)) + d)
                p.stats["GeneralStats.Light"] = vals
            self.apply_mission_report(p, pnodes)
            changed.append(p.id)
            print(f"[blaze] report: persona {p.id} {p.name}: +1 game, {tp} s, score {sc}, "
                  f"xp +{round_xp}{'' if report_xp else ' (score x%g XP Booster; report XP 0)' % mult}, "
                  f"{'win' if ival(pnodes, 'VIC') > 0 else 'loss'}", flush=True)
        if changed:
            self.accounts.save()
        return changed

    # Report labels that are not mission data (doublelists seen in BFHFullReport player entries)
    _NON_MISSION_LISTS = {"IGED", "KITD", "VEHI", "WPND", "MAPD", "TEQ", "KIBY"}

    def apply_mission_picks(self, p):
        """Missions picked in the game's menu. The client keeps a pick to itself (ClientMissionManager setWished, no
        command sends it), so our launcher posts it to Magma, which leaves mission_picks/<persona>.json next to the
        accounts file: {"<slot>": <mission id>, ...}, -1 = slot emptied. Applied here when the persona's mission stats
        are downloaded (the game server does that at join): activeMissionId_missionslot<slot> = the pick and, when the
        slot's mission changes, its crit0..5 = 0 (a new mission starts from nothing). The game server still checks the
        mission at join (level, prerequisites, one-time missions) and empties the slot if it is not allowed.
        The file is deleted once applied. BFH_MISSION_PICKS=0: leave picks alone."""
        if os.environ.get("BFH_MISSION_PICKS") == "0" or not self.accounts.path:
            return
        f = self.accounts.path.parent / "mission_picks" / f"{p.id}.json"
        try:
            raw = f.read_text(encoding="utf-8")
            picks = json.loads(raw)
        except FileNotFoundError:
            return
        except Exception as e:
            print(f"[blaze] missions: persona {p.id} {p.name}: bad {f.name} ({e}), ignored", flush=True)
            return
        ms_g, sl_g = self.stat_groups.get("MissionStats"), self.stat_groups.get("MissionSlotStats")
        if not ms_g or not sl_g:
            return
        ms_names = [st["NAME"] for st in ms_g["stats"]]
        sl_names = [st["NAME"] for st in sl_g["stats"]]
        ms_vals = self.stat_values(p, "MissionStats", ms_g)
        sl_vals = self.stat_values(p, "MissionSlotStats", sl_g)
        notes = []
        for slot, mid in sorted(picks.items()):
            slot, mid = int(slot), max(0, int(mid))
            key = f"activeMissionId_missionslot{slot}"
            if key not in ms_names:
                continue
            i = ms_names.index(key)
            if int(ms_vals[i] or 0) == mid:
                notes.append(f"slot {slot} already mission {mid}")
                continue
            notes.append(f"slot {slot} mission {ms_vals[i]} -> {mid}")
            ms_vals[i] = str(mid)
            for c in range(6):
                ck = f"crit{c}_missionslot{slot}"
                if ck in sl_names:
                    sl_vals[sl_names.index(ck)] = "0"
        p.stats["MissionStats"] = ms_vals
        p.stats["MissionSlotStats"] = sl_vals
        self.accounts.save()
        try:  # a pick posted while this ran stays for next time
            if f.read_text(encoding="utf-8") == raw:
                f.unlink()
        except OSError:
            pass
        print(f"[blaze] missions: persona {p.id} {p.name}: menu picks applied: {', '.join(notes) or 'none'}", flush=True)

    def apply_mission_report(self, p, pnodes):
        """Mission progress from a player's report entry into MissionStats/MissionSlotStats, so it survives a relog.
        MSLT (PlayerReport::mMissionSlots) maps a mission slot (0..2) to {ASMI, MID, ASC0..5, CRT0..5}, sent for slots
        whose values changed (box report 2026-12-07: slot 0 ASC0 1 CRT0 10, ASMI 0 MID 0; the round's Spare Parts
        Scramble progress). Read as: ASCi = criteria i changed, CRTi = its value (the script commits absolute
        progress); ASMI = the slot's mission changed, MID = the new mission id (0 = slot emptied).
        BFH_MISSION_SAVE=0: log only. MDAT (completions) is read below; all mission lists are also logged."""
        def field(nodes, label):
            return next((n for n in nodes or [] if str(n.get("label", "")).strip() == label), None)

        def ival(nodes, label):
            n = field(nodes, label)
            return int(n["value"]) if n is not None and n.get("type") == "integer" else 0

        for n in pnodes:
            lab = str(n.get("label", "")).strip()
            if n.get("type") == "doublelist" and lab not in self._NON_MISSION_LISTS and lab != "MSLT":
                print(f"[blaze] missions: persona {p.id} {p.name}: report list {lab} "
                      f"{json.dumps(n.get('value1'))[:200]} {json.dumps(n.get('value2'), default=str)[:600]}", flush=True)
        mslt = field(pnodes, "MSLT")
        mdat = field(pnodes, "MDAT")
        if mslt is not None and mslt.get("type") != "doublelist":
            mslt = None
        if mdat is not None and mdat.get("type") != "doublelist":
            mdat = None
        if mslt is None and mdat is None:
            return
        ms_g, sl_g = self.stat_groups.get("MissionStats"), self.stat_groups.get("MissionSlotStats")
        if not ms_g or not sl_g:
            return
        ms_names = [st["NAME"] for st in ms_g["stats"]]
        sl_names = [st["NAME"] for st in sl_g["stats"]]
        ms_vals = self.stat_values(p, "MissionStats", ms_g)
        sl_vals = self.stat_values(p, "MissionSlotStats", sl_g)
        notes = []
        # MDAT (PlayerReport::mMissionData): mission id -> {TC}, sent for a mission completed this round (box report
        # 2026-12-07: MDAT [6001] TC 1 when Combat Mastery II completed). Read as this round's completions and added to
        # timesCompleted_mission<id>, which the game server reads at join for prerequisites and one-time missions.
        for mid, mnodes in zip((mdat or {}).get("value1") or [], (mdat or {}).get("value2") or []):
            tc = ival(mnodes, "TC")
            key = f"timesCompleted_mission{int(mid)}"
            if tc > 0 and key in ms_names:
                i = ms_names.index(key)
                ms_vals[i] = str(int(ms_vals[i] or 0) + tc)
                notes.append(f"{key} = {ms_vals[i]}")
        for slot, snodes in zip((mslt or {}).get("value1") or [], (mslt or {}).get("value2") or []):
            slot = int(slot)
            if ival(snodes, "ASMI"):
                key = f"activeMissionId_missionslot{slot}"
                if key in ms_names:
                    ms_vals[ms_names.index(key)] = str(ival(snodes, "MID"))
                notes.append(f"slot {slot} mission -> {ival(snodes, 'MID')}")
            for i in range(6):
                if ival(snodes, f"ASC{i}"):
                    key = f"crit{i}_missionslot{slot}"
                    if key in sl_names:
                        sl_vals[sl_names.index(key)] = str(ival(snodes, f"CRT{i}"))
                    notes.append(f"slot {slot} criteria {i} = {ival(snodes, f'CRT{i}')}")
        save = os.environ.get("BFH_MISSION_SAVE") != "0"
        if save:
            p.stats["MissionStats"] = ms_vals
            p.stats["MissionSlotStats"] = sl_vals
        print(f"[blaze] missions: persona {p.id} {p.name}: {', '.join(notes) or 'no changes'}"
              f"{'' if save else ' (BFH_MISSION_SAVE=0: not saved)'}", flush=True)

    # -- plumbing ------------------------------------------------------------
    def log(self, s: Optional[Session], msg: str):
        tag = f"conn {s.conn_id}" if s else "server"
        print(f"[blaze] {tag}: {msg}", flush=True)

    def _trace(self, s: Session, direction: str, comp: int, cmd: int, qtype: int, pid: int, err: int,
               payload: bytes, tdfs):
        if not self.trace:
            return
        hexed = payload.hex()
        if not self.trace_secrets:
            labels = SECRET_LABELS | SECRET_LABELS_BY_COMMAND.get((comp, cmd), set())
            tdfs, hit = redact_tdfs(tdfs, labels)
            if hit or (comp == C_AUTH and tdfs is None):
                hexed = ""  # the raw bytes hold the secret too
        rec = {"t": round(time.time(), 3), "conn": s.conn_id, "dir": direction, "component": comp,
               "command": cmd, "qtype": qtype, "id": pid, "error": err,
               "name": COMMAND_NAMES.get((comp, cmd)) or NOTIFY_NAMES.get((comp, cmd)),
               "payload_hex": hexed, "tdfs": tdfs}
        with self.trace_lock:
            self.trace.write(json.dumps(rec, default=str) + "\n")
            self.trace.flush()

    def _send(self, sock, s: Session, comp: int, cmd: int, qtype: int, pid: int, err: int,
              tdfs: Optional[List[dict]] = None, raw: Optional[bytes] = None):
        if raw is not None:
            pkt = bp.build_packet_from_raw_content(comp, cmd, err, qtype, pid, raw)
            payload = raw
        else:
            pkt = bp.build_packet(comp, cmd, err, qtype, pid, tdfs or [])
            payload = pkt[14:] if len(pkt) > 12 and (pkt[9] & 0x10) else pkt[12:]
        sock.sendall(pkt)
        self._trace(s, "s2c", comp, cmd, qtype, pid, err, payload, tdfs)

    def handle_connection(self, sock, peer: Tuple[str, int], listener: str):
        s = Session(conn_id=next(_conn_ids), peer_ip=peer[0], peer_port=peer[1])
        with self.sessions_lock:
            self.sessions[s.conn_id] = s
        self.log(s, f"connected to {listener} from {peer[0]}:{peer[1]}")
        try:
            if self.limits.idle_timeout:
                sock.settimeout(self.limits.idle_timeout)
            while not s.close_after_reply:
                try:
                    header, payload = bp.read_packet(sock, max_len=self.limits.max_packet if s.account
                                                     else min(self.limits.max_packet, self.limits.max_packet_prelogin))
                except socket.timeout:
                    self.log(s, f"no packet for {self.limits.idle_timeout:.0f} s; closing")
                    return
                except bp.PacketTooLarge as exc:
                    self.log(s, f"{exc}; closing")
                    return
                except (ConnectionError, OSError):
                    self.log(s, "disconnected")
                    return
                comp, cmd, pid = header.component, header.command, header.id
                name = COMMAND_NAMES.get((comp, cmd), f"0x{comp:X}/0x{cmd:X}")
                try:
                    # GameReporting payloads use TDF type 0x7 as a "variable" (the report body), not an integer list
                    read = bp.read_tdf_stream_variable if comp == C_GAMEREPORTING else bp.read_tdf_stream
                    req = read(payload) if payload else []
                except Exception as exc:
                    req = None
                    if self.verbose:
                        self.log(s, f"(could not fully decode {name} request: {exc})")
                self._trace(s, "c2s", comp, cmd, header.qtype, pid, header.error, payload, req)
                if (comp, cmd) != (C_UTIL, 0x02) or self.verbose:
                    self.log(s, f"<- {name} id={pid} ({len(payload)} bytes)")

                handler = self.handlers.get((comp, cmd))
                if s.account is None and (comp, cmd) not in PRE_LOGIN_OK:
                    self.log(s, f"   {name} refused: not logged in")
                    reply = Reply(error=ERR_NOT_LOGGED_IN)
                elif handler is not None:
                    try:
                        reply = handler(s, req)
                    except Exception:
                        self.log(s, f"handler for {name} crashed:\n{traceback.format_exc()}")
                        reply = Reply()
                else:
                    raw = self.replay_exact.get((comp, cmd, payload)) or self.replay_loose.get((comp, cmd))
                    if raw is not None:
                        self.log(s, f"   no handler for {name}: replaying {len(raw)}-byte captured response")
                        reply = Reply(raw=raw)
                    else:
                        self.log(s, f"   no handler for {name}: sending an empty response")
                        reply = Reply()

                for ncomp, ncmd, ntdfs in reply.pre_notify:
                    self._send(sock, s, ncomp, ncmd, QT_NOTIFY, 0, 0, tdfs=ntdfs)
                qtype = QT_ERROR if reply.error else QT_RESPONSE
                self._send(sock, s, comp, cmd, qtype, pid, reply.error, tdfs=reply.tdfs, raw=reply.raw)
                for ncomp, ncmd, ntdfs in reply.notify:
                    self._send(sock, s, ncomp, ncmd, QT_NOTIFY, 0, 0, tdfs=ntdfs)
                    if self.verbose:
                        self.log(s, f"   -> {NOTIFY_NAMES.get((ncomp, ncmd), hex(ncmd))}")
        finally:
            with self.sessions_lock:
                self.sessions.pop(s.conn_id, None)
            try:
                sock.close()
            except Exception:
                pass


def _ip_str(v: int) -> str:
    return ".".join(str((v >> sh) & 0xFF) for sh in (24, 16, 8, 0))


def _iter_frames(data: bytes):
    pos = 0
    while pos + 12 <= len(data):
        hdr = struct.unpack(">HHHHHH", data[pos:pos + 12])
        ln, qtype = hdr[0], hdr[4]
        pos += 12
        if qtype & 0x10:
            ln += struct.unpack(">H", data[pos:pos + 2])[0] << 16
            pos += 2
        yield hdr, data[pos:pos + ln]
        pos += ln


# --------------------------------------------------------------------------
# Listeners (auto-detect SSL vs plain Blaze on every connection)
# --------------------------------------------------------------------------

def serve(server: BlazeServer, bind: str, port: int, listener: str, tls_identity, require_tls: bool = False):
    key, chain = tls_identity

    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            raw = self.request
            peer = self.client_address
            why = server.gate.acquire(peer[0])
            if why:
                print(f"[{listener}] refused {peer[0]}:{peer[1]}: {why}", flush=True)
                return
            try:
                self._handle(raw, peer)
            finally:
                server.gate.release(peer[0])

        def _handle(self, raw, peer):
            try:
                raw.settimeout(server.limits.handshake_timeout)
                first = raw.recv(3, socket.MSG_PEEK)
                deadline = time.time() + 2
                while first and len(first) < 3 and time.time() < deadline:
                    time.sleep(0.02)  # wait for the rest of the first record header
                    first = raw.recv(3, socket.MSG_PEEK)
            except OSError:
                return
            if not first:
                return
            conn = raw
            if legacy_tls.looks_like_tls(first):
                tls = legacy_tls.LegacyTLSServerConnection(raw, key, chain, name=f"{listener}-tls")
                try:
                    tls.handshake()
                except Exception as exc:
                    print(f"[{listener}-tls] handshake with {peer[0]}:{peer[1]} failed: {exc}", flush=True)
                    if "alert" in str(exc):
                        print(f"[{listener}-tls]   (an alert right after our Certificate usually means the "
                              "client rejected the certificate -- see the README)", flush=True)
                    raw.close()
                    return
                conn = tls
            elif require_tls:
                print(f"[{listener}] {peer[0]} sent plain data but SSL is required; closing", flush=True)
                raw.close()
                return
            server.handle_connection(conn, peer, listener)

    class ThreadedServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
        # SO_REUSEADDR on Windows lets another program bind the same port and steal connections
        allow_reuse_address = os.name != "nt"
        daemon_threads = True

    srv = ThreadedServer((bind, port), Handler)
    print(f"[{listener}] listening on {bind}:{port} (SSL auto-detect)", flush=True)
    srv.serve_forever()


def start_tunnel_proxies(server, accounts, bind: str, first_port: int):
    """One tunnel_proxy.TunnelProxy per game, relaying to the game's own UDP port."""
    import tunnel_proxy

    def names():
        return [p.name for a in accounts.accounts for p in a.personas]

    for i, g in enumerate(server.games.values()):
        port = g.cfg.get("tunnel_port") or (first_port if i == 0 and first_port else g["port"] + 1000)
        target_ip = g["ip"] if not str(g["ip"]).startswith("0.") else "127.0.0.1"
        proxy = tunnel_proxy.TunnelProxy((bind, port), (target_ip, g["port"]),
                                         lambda g=g: [(g["uuid"], g["host_name"])], names,
                                         log=lambda m: print(m, flush=True))
        g.cfg["hnet_port"] = port
        proxy.start_thread()


def load_server_config(path: Optional[str]) -> dict:
    """server_config.json: the same keys as the long command-line options, with '_' for '-'
    (e.g. {"host": "203.0.113.5", "bind": "0.0.0.0", "max_conn_per_ip": 8}). Options on the
    command line win. Keys starting with '#' or '_' are comments."""
    if not path or not Path(path).exists():
        return {}
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return {k.replace("-", "_"): v for k, v in data.items() if not k.startswith(("#", "_"))}


def main(argv=None):
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--server-config", default=os.environ.get("BFH_BLAZE_CONFIG", str(HERE / "server_config.json")))
    cfg_path = pre.parse_known_args(argv)[0].server_config

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                 parents=[pre])
    ap.add_argument("--host", default="127.0.0.1",
                    help="address the redirector hands to the client for the Blaze server (this PC's LAN IP)")
    ap.add_argument("--bind", default="0.0.0.0",
                    help="interface for every listener (0.0.0.0 = all; 127.0.0.1 = this PC only)")
    ap.add_argument("--redirector-bind", help="interface for the redirector only (default: --bind)")
    ap.add_argument("--blaze-bind", help="interface for the Blaze port only (default: --bind)")
    ap.add_argument("--tunnel-bind", help="interface for the tunnel proxies only (default: --bind)")
    ap.add_argument("--redirector-port", type=int, default=42127)
    ap.add_argument("--blaze-port", type=int, default=10041)
    ap.add_argument("--secure-blaze", action="store_true",
                    help="tell the client (SECU=1) to use SSL on the Blaze port too; the captured server used plain")
    ap.add_argument("--config", default=str(HERE / "bfh_accounts.json"),
                    help="accounts/personas JSON (created on first save); see bfh_accounts.example.json")
    ap.add_argument("--cert-dir", default=str(HERE / "certs"))
    ap.add_argument("--cert", help="PEM certificate (chain) to present instead of the generated one")
    ap.add_argument("--key", help="PEM RSA private key for --cert")
    ap.add_argument("--cert-cn", default="gosredirector.ea.com", help="CN for the generated certificate")
    ap.add_argument("--key-bits", type=int, default=1024)
    ap.add_argument("--no-protossl-bypass", action="store_true",
                    help="generate an ordinary sha1WithRSA certificate instead of the ProtoSSL-bypass one; "
                         "the stock client rejects a self-signed cert without the bypass")
    ap.add_argument("--capture-stream", help="raw server->client Blaze stream to replay for unhandled commands")
    ap.add_argument("--capture-client-stream", help="matching client->server stream (for exact request matching)")
    ap.add_argument("--games", default=str(HERE / "bfh_games.json"),
                    help="game list JSON for matchmaking (default: one game on --host:18567); see bfh_games.example.json")
    ap.add_argument("--trace", help="append every packet (both directions, decoded) to this JSONL file")
    ap.add_argument("--trace-secrets", action="store_true",
                    help="keep passwords, launcher tokens and session keys in the trace (off: they are redacted)")
    lim = Limits()
    g = ap.add_argument_group("limits (for servers open to strangers)")
    g.add_argument("--max-connections", type=int, default=lim.max_connections)
    g.add_argument("--max-conn-per-ip", type=int, default=lim.max_conn_per_ip,
                   help="open connections per address; loopback is exempt")
    g.add_argument("--conn-rate-per-ip", type=int, default=lim.conn_rate_per_ip,
                   help="new connections per address per minute; loopback is exempt")
    g.add_argument("--max-packet", type=int, default=lim.max_packet, help="largest Blaze packet in bytes")
    g.add_argument("--max-packet-prelogin", type=int, default=lim.max_packet_prelogin)
    g.add_argument("--handshake-timeout", type=float, default=lim.handshake_timeout)
    g.add_argument("--idle-timeout", type=float, default=lim.idle_timeout,
                   help="seconds without a packet before a connection is dropped (0 = never)")
    g.add_argument("--max-failed-logins", type=int, default=lim.max_failed_logins)
    ap.add_argument("-v", "--verbose", action="store_true")
    ap.add_argument("--tunnel-proxy", action="store_true", default=os.environ.get("BFH_TUNNEL_PROXY") == "1",
                    help="answer stock clients' ConnApi tunnel (tunnel_proxy.py) and relay them to the game port; "
                         "HNET then advertises the proxy port. Also on with BFH_TUNNEL_PROXY=1")
    ap.add_argument("--tunnel-port", type=int, default=int(os.environ.get("BFH_TUNNEL_PORT", "0") or 0),
                    help="proxy UDP port for the first game (default: game port + 1000; per game: \"tunnel_port\" "
                         "in bfh_games.json). Also BFH_TUNNEL_PORT")
    cfg = load_server_config(cfg_path)
    known = {a.dest for a in ap._actions}
    unknown = sorted(set(cfg) - known)
    if unknown:
        ap.error(f"{cfg_path}: unknown key(s) {', '.join(unknown)}")
    ap.set_defaults(**cfg)
    args = ap.parse_args(argv)
    if cfg:
        print(f"[blaze] settings from {cfg_path}: {', '.join(sorted(cfg))}", flush=True)
    limits = Limits(**{f: getattr(args, f) for f in Limits.__dataclass_fields__})

    identity = legacy_tls.load_or_create_identity(args.cert_dir, args.cert_cn, args.cert, args.key, args.key_bits,
                                                  protossl_bypass=not args.no_protossl_bypass)
    accounts = AccountStore(args.config)
    server = BlazeServer(args.host, args.blaze_port, accounts, secure_blaze=args.secure_blaze,
                         trace_path=args.trace, verbose=args.verbose, games_path=args.games, limits=limits,
                         trace_secrets=args.trace_secrets)
    if args.capture_stream:
        n = server.load_capture_stream(args.capture_client_stream, args.capture_stream)
        print(f"[blaze] loaded {n} captured responses for replay", flush=True)

    print(f"[blaze] accounts: " + ", ".join(f"{a.user_id}:{[p.name for p in a.personas]}" for a in accounts.accounts)
          + (" (any token accepted)" if accounts.accept_any_token else ""), flush=True)
    if accounts.accept_any_token and (args.blaze_bind or args.bind) not in ("127.0.0.1", "localhost", "::1"):
        print("[blaze] WARNING: accept_any_token is on, so anyone who can reach this server logs in to the first "
              "account and can play any of its soldiers. Only expose it to people you trust "
              "(see 'Who can log in' in README.txt).", flush=True)
    threads = [
        threading.Thread(target=serve, args=(server, args.redirector_bind or args.bind, args.redirector_port,
                                             "redirector", identity), daemon=True),
        threading.Thread(target=serve, args=(server, args.blaze_bind or args.bind, args.blaze_port, "blaze", identity),
                         daemon=True),
    ]
    for t in threads:
        t.start()
    if args.tunnel_proxy:
        start_tunnel_proxies(server, accounts, args.tunnel_bind or args.bind, args.tunnel_port)
    for g in server.games.values():
        print(f"[blaze] game {g.gid}: '{g['name']}' at {g['ip']}:{g['port']} map {g['map']}"
              + (f", HNET -> tunnel proxy :{g.cfg['hnet_port']}" if "hnet_port" in g.cfg else ""), flush=True)
    print(f"[blaze] redirector -> {args.host}:{args.blaze_port}. Ctrl+C to stop.", flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n[blaze] shutting down")


if __name__ == "__main__":
    main()
