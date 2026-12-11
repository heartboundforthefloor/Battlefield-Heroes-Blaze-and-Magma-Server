#!/usr/bin/env python3
"""
magma_server.py - a local Magma web service for Battlefield Heroes (client 1.126.254667.0).

Answers the HTTP calls BFHeroes.exe makes to its Magma host, using the reply
formats captured from Phoenix on 28 Nov 2026 (magma_capture2 / magma_capture3).
Standard library only. Every request is logged to --log-dir, so any call we
don't know yet shows up there with its method, headers and body.

Run it
------
  python magma_server.py --accounts ..\\blaze\\bfh_accounts.json ^
                         --catalog-dir catalog --web-dir web

Then start the game with
  BFHeroes.exe +magma 1 +magmaHost 127.0.0.1 +magmaProtocol http +sessionId test ...
(or point your +magmaHost name at this PC in the hosts file).

  --port 80              Magma HTTP port (the game's api/* calls always use port 80)
  --demangler-port 3658  stand-in for demangler.ea.com:3658 (0 = off). Add
                         "127.0.0.1 demangler.ea.com" to the hosts file to use it.
  --peer IP:PORT         address the demangler hands back (your game server's UDP
                         address). Without it the demangler answers status=failed.
  --accounts FILE        the Blaze login server's bfh_accounts.json (read only):
                         users, persona ids and names come from there
  --state FILE           Magma's own data: wallets, inventory, chests, sessions
                         (default magma_state.json, created on first run)
  --catalog-dir DIR      products.xml and bundles.xml. Copy them from a capture:
                           magma_capture2\\0009_GET_ofb_products.xml   -> products.xml
                           magma_capture2\\0010_GET_en_game_bundles.xml -> bundles.xml
                         Without them a two-item demo catalogue is served.
  --web-dir DIR          optional HTML/PNG for the in-game pages (store.html,
                         serverBrowser.html, banner.png, loading.png)
  --start-valor N        Valor Points for a new persona (default 5000)
  --start-keys N         treasure chest keys a new persona starts with (default 5)
  --start-chests N       treasure chests a new persona starts with (default 5)
  --server-ips IP,IP     extra addresses allowed to call the game-server-only
                         routes (wallet credit, eorreported, clearUserStats,
                         entitlement useCount/status, stackEntitlementUseCount),
                         on top of the --peer IP and loopback. Default: env
                         BFH_MAGMA_SERVER_IPS. Anyone else gets 403.

Sessions and tokens
-------------------
The launcher normally gets a sessionId (the magma= cookie). Each person who
plays has their own account; a sessionId is mapped to one in magma_state.json
"sessions" (blaze/manage_players.py add-account --session NAME writes it).
An unknown sessionId gets no token (403) and is not remembered, so it can never
land in someone else's account; --unknown-session first (env
BFH_UNKNOWN_SESSION=first) maps it to the first account instead (old LAN
behaviour), and --session-user N maps every unknown one to account N. nucleus/authToken issues a 43-character token, the one
the client then sends to Blaze Authentication.login. Issued tokens are written
to magma_tokens.json ({token: user_id}) next to the state file; with
accept_any_token on, Blaze logs such a token in to that user_id's account.

What is captured vs designed
----------------------------
Captured from Phoenix (exact layouts): serverBrowserEnabled, authToken,
check/user, wallets, entitlements, ofb/products, bundles, api/user/<id>/personas,
purchase, getTreasureChestData, buyTreasureChestKeys, openTreasureChest,
roster, mayupload, demangler, equipCustomization (Workbench bind),
refundAbilities (REFUNDED: ranks removed, Hero Points back; NO_CHANGE if none).
Designed (not seen on the wire yet, marked GUESS below): nucleus/name,
nucleus/personas search, wallet credit, useCount/status, unequipCustomization,
War Room, eorreported, purchase errors.
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import random
import re
import secrets
import socket
import threading
import time
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlsplit
from xml.sax.saxutils import escape

XML_DECL = '<?xml version="1.0" encoding="utf-8"?>'
CT_XML = "text/xml; charset=utf-8"
CT_JSON = "application/json; charset=utf-8"

# War Room territories (GET /api/warRoom/getAllTerritories). Phoenix answers {"data":{}} (magma_capture4/5), and
# with that the end-of-round "war stats" page does not open here (TEST_PLAN G3). The client's parser (pristine
# _BFHeroes.exe 0x82fc1f, MagmaAssetManager) reads "data" as a list of territory nodes, each with string fields
# id, name, version, defenderTeam, defenderLevel, attackerProgress, nationalShareOfArmy, royalShareOfArmy (every
# one through atoi except name); id is split into id // 100 and id % 100. The territory names in the exe are the
# NATO alphabet (Alpha..Zulu, with Gamma for Golf) plus "Unassigned".
# BFH_WARROOM_TERRITORIES: unset or 0 = Phoenix's empty reply (stock); 1 = the built-in list below; or a path to
# a JSON file holding the whole reply. EXPERIMENT: whether a list makes the page open is not confirmed yet.
WARROOM_NAMES = ["Alpha", "Bravo", "Charlie", "Delta", "Echo", "Foxtrot", "Gamma", "Hotel", "India", "Juliet",
                 "Kilo", "Lima", "Mike", "November", "Oscar", "Papa", "Quebec", "Romeo", "Sierra", "Tango",
                 "Uniform", "Victor", "Whiskey", "Xray", "Yankee", "Zulu"]


def warroom_territories_json(setting: str | None = None) -> str:
    setting = (os.environ.get("BFH_WARROOM_TERRITORIES", "") if setting is None else setting).strip()
    if setting in ("", "0"):
        return '{"data":{}}'
    if setting != "1":
        try:
            body = Path(setting).read_text(encoding="utf-8")
            json.loads(body)
            return body
        except (OSError, ValueError) as e:
            print(f"[magma] BFH_WARROOM_TERRITORIES {setting!r}: {e}; serving the empty list", flush=True)
            return '{"data":{}}'
    data = {}
    for i, name in enumerate(WARROOM_NAMES, 1):
        tid = 100 + i
        data[str(tid)] = {"id": str(tid), "name": name, "version": "0", "defenderTeam": str(1 + i % 2),
                          "defenderLevel": "1", "attackerProgress": "0",
                          "nationalShareOfArmy": "50", "royalShareOfArmy": "50"}
    return json.dumps({"data": data}, separators=(",", ":"))
# 1x1 transparent PNG for banner/loading when no image is supplied.
BLANK_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg==")

DEMO_PRODUCTS = (XML_DECL +
    '<products>'
    '<product productId="1"><status>published</status><attributes>'
    '<attribute name="Product Id" value="1" /><attribute name="Product Name" value="WEST_Custom_Item_1" />'
    '<attribute name="Short Description" value="WEST_Custom_Item_1_ShortDesc" />'
    '<attribute name="Long Description" value="WEST_Custom_Item_1_LongDesc" />'
    '<attribute name="entitlementTag" value="1-UNLM-" /><attribute name="groupName" value="BFHPC_Knife" />'
    '<attribute name="duration" value="" /><attribute name="durationType" value="" />'
    '<attribute name="useCount" value="" /><attribute name="sortKey" value="" /></attributes>'
    '<productName>WEST_Custom_Item_1</productName><pricePoints><pricePoint locale="en_US" priceType="SALE_PRICE" '
    'currencyType="VIRTUAL_REWARD" currency="_DV" price="140" startDate="" endDate="" /></pricePoints></product>'
    '<product productId="3"><status>published</status><attributes>'
    '<attribute name="Product Id" value="3" /><attribute name="Product Name" value="WEST_Custom_Item_3" />'
    '<attribute name="Short Description" value="WEST_Custom_Item_3_ShortDesc" />'
    '<attribute name="Long Description" value="WEST_Custom_Item_3_LongDesc" />'
    '<attribute name="entitlementTag" value="3-UNLM-" /><attribute name="groupName" value="BFHPC_Knife" />'
    '<attribute name="duration" value="" /><attribute name="durationType" value="" />'
    '<attribute name="useCount" value="" /><attribute name="sortKey" value="" /></attributes>'
    '<productName>WEST_Custom_Item_3</productName><pricePoints><pricePoint locale="en_US" priceType="SALE_PRICE" '
    'currencyType="VIRTUAL_REWARD" currency="_DV" price="160" startDate="" endDate="" /></pricePoints></product>'
    '</products>').encode()
DEMO_BUNDLES = (XML_DECL + "<products />").encode()

# --------------------------------------------------------------- hardening

@dataclass
class Limits:
    """Resource limits for a server open to strangers. Each is a command-line option and a
    server_config.json key."""
    max_connections: int = 256      # open HTTP connections, Magma and demangler together
    max_conn_per_ip: int = 16       # loopback is exempt
    conn_rate_per_ip: int = 120     # new connections per address per minute; loopback is exempt
    max_body: int = 2 * 1024 * 1024  # request body (mugshot uploads are the biggest)
    request_timeout: float = 30.0   # seconds a client may take to send a request
    max_sessions: int = 2000        # remembered magma= session cookies (oldest are forgotten)
    max_tokens: int = 2000          # remembered nucleus/authToken tokens (oldest are forgotten)
    max_status_entries: int = 2000  # relationships/status entries kept
    max_status_len: int = 1024      # bytes of one status body kept
    log_max_files: int = 5000       # request log files written to --log-dir before logging stops


class ConnectionGate:
    """Caps open connections overall and per address, and new connections per address per minute."""

    def __init__(self, limits: Limits):
        self.limits = limits
        self.lock = threading.Lock()
        self.total = 0
        self.per_ip: dict[str, int] = {}
        self.recent: dict[str, list[float]] = {}

    @staticmethod
    def _exempt(ip: str) -> bool:
        return ip.startswith("127.") or ip == "::1"

    def acquire(self, ip: str) -> str | None:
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
                if len(self.recent) > 4096:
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


class GatedHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer that refuses connections over the ConnectionGate limits."""
    # SO_REUSEADDR on Windows lets another program bind the same port and steal connections
    allow_reuse_address = os.name != "nt"
    gate: ConnectionGate

    def verify_request(self, request, client_address):
        why = self.gate.acquire(client_address[0])
        if why:
            print(f"[magma] refused {client_address[0]}:{client_address[1]}: {why}", flush=True)
            return False
        with self._gated_lock:
            self._gated[id(request)] = client_address[0]
        return True

    def shutdown_request(self, request):
        # called once per accepted connection (also for refused ones, which were never counted)
        with self._gated_lock:
            ip = self._gated.pop(id(request), None)
        if ip is not None:
            self.gate.release(ip)
        super().shutdown_request(request)

    def __init__(self, addr, handler, gate: ConnectionGate):
        self.gate = gate
        self._gated: dict[int, str] = {}
        self._gated_lock = threading.Lock()
        super().__init__(addr, handler)


# Values that must never reach the console or the request log: session cookies, launcher/auth
# tokens and passwords, wherever they appear (headers, query strings, form bodies, XML replies).
_SECRET_HEADERS = {"cookie", "set-cookie", "authorization", "x-auth-token", "x-session-id"}
_SECRET_RE = re.compile(
    r"(?i)((?:token|password|passwd|pass|sessionid|session|magma|authcode|auth)=)[^&;\s\"'<]+"
    r"|(<(token|password|sessionId)>)[^<]*(</\3>)")


def redact(text: str) -> str:
    return _SECRET_RE.sub(lambda m: (m.group(1) + "<redacted>") if m.group(1)
                          else (m.group(2) + "<redacted>" + m.group(4)), text)


def _trim(d: dict, keep: int):
    """Forget the oldest entries of an insertion-ordered dict beyond keep."""
    while len(d) > keep:
        d.pop(next(iter(d)))


# Treasure-chest key packs, exactly as Phoenix lists them.
KEY_PACKS = {"keys-1": (1, 75), "keys-5": (5, 375), "keys-10": (10, 750), "keys-25": (25, 1875)}


def now_iso() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


# Time-limited items (entitlementTag "<id>-TLMD-", catalogue duration + durationType, e.g. 1 DAY or 3 DAY) need a
# terminationDate. Phoenix sets grantDate + duration (magma_capture3: 3218-TLMD- granted 2026-11-28T23:44:45Z,
# terminationDate 2026-11-29T23:44:45Z). With an empty one the client drops the item when it re-reads its entitlements
# (human test 20261206: 3301-TLMD- bought and equipped, gone from the equipment setting 23 s later, after a relogin).
DURATION_UNITS = {"MINUTE": 60, "HOUR": 3600, "DAY": 86400, "WEEK": 7 * 86400, "MONTH": 30 * 86400}  # only DAY in the catalogue


def termination_iso(info: dict, start: float | None = None) -> str:
    try:
        n = float(info.get("duration") or 0)
    except ValueError:
        n = 0
    unit = DURATION_UNITS.get(str(info.get("durationType") or "").upper())
    if n <= 0 or not unit:
        return ""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime((start if start is not None else time.time()) + n * unit))


# ------------------------------------------------------------------ catalogue

class Catalogue:
    """ofb/products and bundles: served byte-for-byte, and indexed for purchases."""

    def __init__(self, folder: str | None):
        self.products_xml, self.bundles_xml = DEMO_PRODUCTS, DEMO_BUNDLES
        if folder:
            d = Path(folder)
            if (d / "products.xml").exists():
                self.products_xml = (d / "products.xml").read_bytes()
            if (d / "bundles.xml").exists():
                self.bundles_xml = (d / "bundles.xml").read_bytes()
        self.items: dict[str, dict] = {}     # productId -> info, from products.xml
        self.bundles: dict[str, dict] = {}   # productId -> info, from bundles.xml
        self.item_xml: dict[str, str] = {}   # productId -> <product> element text (for replies)
        self._index()

    @staticmethod
    def _info(p: ET.Element) -> dict:
        attrs = {a.get("name"): a.get("value", "") for a in p.iter("attribute")}
        pp = p.find("pricePoints")
        if pp is None:
            pp = p.find("PricePoints")
        price = pp.find("pricePoint") if pp is not None else None
        return {
            "id": p.get("productId"),
            "tag": attrs.get("entitlementTag", f"{p.get('productId')}-UNLM-"),
            "group": attrs.get("groupName", ""),
            "useCount": attrs.get("useCount", ""),
            "duration": attrs.get("duration", ""),
            "durationType": attrs.get("durationType", ""),
            "random": attrs.get("randomContent", "").upper() == "YES",
            "price": int(float(price.get("price", "0"))) if price is not None else 0,
            "currency": price.get("currency", "_DV") if price is not None else "_DV",
        }

    def _index(self):
        root = ET.fromstring(self.products_xml)
        for p in root.findall("product"):
            info = self._info(p)
            self.items[info["id"]] = info
            self.item_xml[info["id"]] = ET.tostring(p, encoding="unicode", short_empty_elements=True)
        root = ET.fromstring(self.bundles_xml)
        for p in root.findall("product"):
            info = self._info(p)
            assoc = p.find("association")
            info["contents"] = [self._info(c) for c in assoc.findall("product")] if assoc is not None else []
            self.bundles[info["id"]] = info

    def product_reply(self, pid: str, use_count: str | None = None, no_price: bool = False) -> str:
        """A <products> reply holding one product, in the captured layout."""
        x = self.item_xml.get(pid)
        if x is None:
            # Not in products.xml (e.g. only inside a bundle): build the same layout.
            info = self.items.get(pid) or next((c for b in self.bundles.values() for c in b.get("contents", [])
                                                if c["id"] == pid), {})
            n = f"WEST_Custom_Item_{pid}"
            x = (f'<product productId="{pid}"><status>published</status><attributes>'
                 f'<attribute name="Product Id" value="{pid}" /><attribute name="Product Name" value="{n}" />'
                 f'<attribute name="Short Description" value="{n}_ShortDesc" />'
                 f'<attribute name="Long Description" value="{n}_LongDesc" />'
                 f'<attribute name="entitlementTag" value="{escape(info.get("tag", pid + "-UNLM-"))}" />'
                 f'<attribute name="groupName" value="{escape(info.get("group") or "BFHPC_Knife")}" />'
                 f'<attribute name="duration" value="" /><attribute name="durationType" value="" />'
                 f'<attribute name="useCount" value="" /><attribute name="sortKey" value="" /></attributes>'
                 f'<productName>{n}</productName><pricePoints /></product>')
        if use_count is not None:
            x = re.sub(r'(<attribute name="useCount" value=")[^"]*(")', rf"\g<1>{use_count}\2", x)
        if no_price:
            x = re.sub(r"<pricePoints>.*?</pricePoints>", "<pricePoints />", x, flags=re.S)
        return XML_DECL + "<products>" + x + "</products>"


# ---------------------------------------------------------------------- state

class UnknownPersona(KeyError):
    pass


class State:
    """Accounts come from the Blaze server's JSON (read only); everything Magma
    owns lives in its own JSON file."""

    def __init__(self, accounts_path: str | None, state_path: str, start_valor: int, session_user: int | None,
                 limits: Limits | None = None, unknown_session: str = "refuse"):
        self.limits = limits or Limits()
        self.lock = threading.RLock()
        self.accounts_path = Path(accounts_path) if accounts_path else None
        self.path = Path(state_path)
        self.tokens_path = self.path.with_name("magma_tokens.json")
        self.start_valor = start_valor
        self.start_keys = 5
        self.start_chests = 5
        self.session_user = session_user
        self.unknown_session = unknown_session  # "refuse" (default) or "first" (old LAN behaviour)
        self.data = {"sessions": {}, "tokens": {}, "personas": {}, "status": {}, "pending_join": {}, "next_ent": 100000}
        if self.path.exists():
            self.data.update(json.loads(self.path.read_text(encoding="utf-8")))

    # -- accounts (shared with Blaze) --
    def accounts(self) -> list[dict]:
        if self.accounts_path and self.accounts_path.exists():
            try:
                return json.loads(self.accounts_path.read_text(encoding="utf-8")).get("accounts", [])
            except Exception:
                pass
        return [{"user_id": 22, "personas": [{"id": 23, "name": "Example"}, {"id": 339, "name": "CoolerExample"}]}]

    def account(self, uid: int) -> dict | None:
        return next((a for a in self.accounts() if int(a["user_id"]) == uid), None)

    def hero_side(self, pid: int) -> str | None:
        """"N" (National) or "R" (Royal) from the hero's CoreStats "team" stat that Blaze keeps in the accounts file
        (1 National, 2 Royal; stat names from bfh_stat_groups.json next to it), or None if unknown."""
        _, persona = self.persona_owner(pid)
        vals = ((persona or {}).get("stats") or {}).get("CoreStats")
        if not vals or not self.accounts_path:
            return None
        try:
            groups = json.loads((self.accounts_path.parent / "bfh_stat_groups.json").read_text(encoding="utf-8"))["groups"]
            names = [st["NAME"] for st in groups["CoreStats"]["stats"]]
            return {1: "N", 2: "R"}.get(int(float(vals[names.index("team")]))) if len(names) == len(vals) else None
        except Exception:
            return None

    def persona_owner(self, pid: int) -> tuple[dict | None, dict | None]:
        for a in self.accounts():
            for p in a.get("personas", []):
                if int(p["id"]) == pid:
                    return a, p
        return None, None

    def save(self):
        with self.lock:
            tmp = self.path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.data, indent=1), encoding="utf-8")
            tmp.replace(self.path)
            tmp = self.tokens_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(self.data["tokens"], indent=1), encoding="utf-8")
            tmp.replace(self.tokens_path)

    # -- sessions / tokens --
    def user_for_session(self, session: str | None) -> int | None:
        """The account a launcher session id belongs to, or None (unknown id, refused)."""
        with self.lock:
            if session and session in self.data["sessions"]:
                return self.data["sessions"][session]
            if self.session_user:
                uid = self.session_user
            elif self.unknown_session == "first" and self.accounts():
                uid = int(self.accounts()[0]["user_id"])
            else:
                return None
            if session and len(session) <= 128:
                self.data["sessions"][session] = uid
                _trim(self.data["sessions"], self.limits.max_sessions)
                self.save()
            return uid

    def issue_token(self, uid: int) -> str:
        tok = secrets.token_urlsafe(32)[:43]   # same 43-char base64url shape as Phoenix
        with self.lock:
            self.data["tokens"][tok] = uid
            _trim(self.data["tokens"], self.limits.max_tokens)
            self.save()
        return tok

    # -- per-persona data --
    def persona(self, pid: int) -> dict:
        with self.lock:
            key = str(pid)
            p = self.data["personas"].get(key)
            if p is None and self.persona_owner(pid)[1] is None:
                # Only personas in the accounts file get Magma data: otherwise anyone could grow
                # magma_state.json without bound by asking for made-up persona ids.
                raise UnknownPersona(pid)
            if p is None:
                p = {"wallet": {"_DH": 0, "_DV": self.start_valor}, "entitlements": [],
                     "keys": self.start_keys, "chests": self.start_chests,
                     # Defaults copied from the captured personas reply.
                     "profile": {"team": 1, "kit": 1, "level": 1, "face": 0, "hair": 0, "facialHair": 0,
                                 "skinColor": 0, "hairColor": 0, "appearance": ""}}
                self.data["personas"][key] = p
                self.save()
            return p

    def grant(self, pid: int, tag: str, group: str, use_count: int = 0, weapon_id: int | None = None,
              termination: str = "") -> dict:
        with self.lock:
            # Phoenix numbers equipped-upgrade entitlements from 1000000000000 (captures 3 and 10).
            key = "next_equip_ent" if weapon_id is not None else "next_ent"
            self.data.setdefault("next_equip_ent", 1000000000000)
            ent = {"entitlementId": self.data[key], "entitlementTag": tag, "useCount": use_count,
                   "grantDate": now_iso(), "terminationDate": termination, "status": "ACTIVE", "groupName": group}
            if weapon_id is not None:
                ent["weaponId"] = weapon_id
            self.data[key] += 1
            self.persona(pid)["entitlements"].append(ent)
            self.save()
            return ent


# ------------------------------------------------------------------ replies

def xml_wallets(p: dict) -> str:
    accts = "".join(f"<walletAccount><currency>{c}</currency><balance>{b}</balance></walletAccount>"
                    for c, b in p["wallet"].items())
    return XML_DECL + f"<billingAccounts>{accts}</billingAccounts>"


def xml_entitlements(p: dict, tag: str | None) -> str:
    out = []
    for e in p["entitlements"]:
        if tag and e["entitlementTag"] != tag:
            continue
        term = f"<terminationDate>{e['terminationDate']}</terminationDate>" if e["terminationDate"] else "<terminationDate />"
        out.append(f"<entitlement><entitlementId>{e['entitlementId']}</entitlementId>"
                   f"<entitlementTag>{escape(e['entitlementTag'])}</entitlementTag><useCount>{e['useCount']}</useCount>"
                   f"<grantDate>{e['grantDate']}</grantDate>{term}<status>{e['status']}</status>"
                   f"<groupName>{escape(e['groupName'])}</groupName>"
                   + (f"<weaponId>{e['weaponId']}</weaponId>" if e.get("weaponId") is not None else "")
                   + "</entitlement>")
    return XML_DECL + ("<entitlements>" + "".join(out) + "</entitlements>" if out else "<entitlements />")


def xml_failure(cause: str, field: str = "") -> str:
    # GUESS: the exe parses <failure><cause>/<field>; exact wrapper not captured.
    f = f"<field>{field}</field>" if field else ""
    return XML_DECL + f"<error><failure><cause>{cause}</cause>{f}</failure></error>"


SUCCESS = XML_DECL + "<success />"


def use_count(info: dict) -> int:
    """useCount a new entitlement starts with: the catalogue's useCount attribute
    (1 for weapon upgrades, 25/50 for limited items, empty for permanent ones)."""
    try:
        return int(info.get("useCount") or 0)
    except ValueError:
        return 0


# Workbench slots (West_FE_Workbench_Slot0..3). Slot 0 "Upgrade" = the WeaponGear
# upgrade_<weapon>_<mag|power|control|payload|range>_* items (assetIds read from
# Objects/Weapons_server.zip); slot 2 "Secondary Fire" = handheld Upgrade_Common_*
# and the Standard ... variants; slot 3 "Special Feature" = scope; the rest
# (Dr. Bullet, Berserk, Explosion Demotion, Meep meep!, Heavy 'n Steady) = slot 1 "Effect".
def upgrade_slot(item_id: int) -> int:
    if 8008 <= item_id <= 8070 or item_id == 8089:
        return 0
    if item_id <= 8005 or 8071 <= item_id <= 8084:
        return 2
    if item_id == 8006:
        return 3
    return 1


def load_chest_prizes(cat, here: Path):
    """Treasure chest prizes (openTreasureChest): the ids in chest_prizes.json next to this script (built by
    make_chest_prizes.py from the client's files: permanent items with a chest reveal picture and a name, plus named
    consumables; "sides" gives a prize's side, N or R, and a chest gives only prizes for the opening hero's side or
    for both). BFH_CHEST_PRIZES=<file> reads another list; BFH_CHEST_PRIZES=all, or no list, = any catalogue item
    (the old behaviour: it gave time-limited copies and items with no picture or name). Returns (prizes, sides);
    prizes None = the whole catalogue."""
    setting = os.environ.get("BFH_CHEST_PRIZES", "")
    if setting.lower() == "all":
        print("[magma] chest prizes: any catalogue item (BFH_CHEST_PRIZES=all)", flush=True)
        return None, {}
    f = Path(setting) if setting else here / "chest_prizes.json"
    try:
        d = json.loads(f.read_text(encoding="utf-8"))
        prizes = [cat.items[str(i)] for i in list(d.get("items", [])) + list(d.get("consumables", [])) if str(i) in cat.items]
    except Exception as e:
        print(f"[magma] chest prizes: no list ({f}: {e}); any catalogue item", flush=True)
        return None, {}
    if not prizes:
        print(f"[magma] chest prizes: {f} names no catalogue item; any catalogue item", flush=True)
        return None, {}
    sides = {str(k): v for k, v in (d.get("sides") or {}).items() if v in ("N", "R")}
    n = sum(1 for i in prizes if i["tag"].endswith("-LMCT-"))
    print(f"[magma] chest prizes: {len(prizes) - n} items and {n} consumables from {f}; National pool "
          f"{sum(1 for i in prizes if sides.get(i['id'], 'N') == 'N')}, Royal pool "
          f"{sum(1 for i in prizes if sides.get(i['id'], 'R') == 'R')}", flush=True)
    return prizes, sides


EQUIPPED_GROUP = "BFHPC_EquippedWeaponUpgrade"
UPGRADE_GROUP = "BFHPC_WeaponUpgrade"


# ------------------------------------------------------------------- server

class MagmaHandler(BaseHTTPRequestHandler):
    server_version = "Kestrel"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    # set on the class by main()
    timeout = 30.0          # socket timeout: a client that stalls mid-request is dropped
    limits = Limits()
    state: State
    cat: Catalogue
    log_dir: Path
    web_dir: Path | None
    chest_prizes: list | None = None   # None = any catalogue item; see load_chest_prizes()
    chest_sides: dict = {}             # prize id -> "N"/"R" (absent = both sides)
    counter = [0]
    counter_lock = threading.Lock()
    server_ips: frozenset = frozenset()   # besides loopback; see from_game_server()

    def log_message(self, fmt, *args):
        pass

    # ---- plumbing ----
    def _body(self) -> bytes:
        """Request body, or None after an error reply (bad or over-limit Content-Length)."""
        raw = self.headers.get("Content-Length")
        if self.headers.get("Transfer-Encoding"):
            self.close_connection = True
            self._send(411, xml_failure("LENGTH_REQUIRED"))
            return None
        try:
            n = int(raw or 0)
            if n < 0:
                raise ValueError
        except ValueError:
            self.close_connection = True
            self._send(400, xml_failure("BAD_CONTENT_LENGTH"))
            return None
        if n > self.limits.max_body:
            self.close_connection = True
            self._send(413, xml_failure("BODY_TOO_LARGE"))
            return None
        return self.rfile.read(n) if n else b""

    def _send(self, status: int, body: bytes | str, ctype: str = CT_XML, extra: dict | None = None):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        if body or ctype:
            self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store,no-cache")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)
        self._log(status, body, ctype)

    def _log(self, status: int, body: bytes, ctype: str):
        with self.counter_lock:
            self.counter[0] += 1
            n = self.counter[0]
        path = urlsplit(self.path).path
        tag = "" if getattr(self, "matched", True) else "  <-- UNKNOWN, logged"
        print(f"[magma {n:04d}] {self.client_address[0]} {self.command} {redact(self.path[:100])} -> {status} "
              f"{len(body)}B{tag}", flush=True)
        if not self.log_dir:
            return
        if n > self.limits.log_max_files:
            if n == self.limits.log_max_files + 1:
                print(f"[magma] {self.limits.log_max_files} request logs written to {self.log_dir}; "
                      "no more this run (--log-max-files)", flush=True)
            return
        name = f"{n:04d}_{self.command}_{re.sub(r'[^A-Za-z0-9._-]+', '_', path.strip('/'))[:90]}.txt"
        lines = [f"# {time.strftime('%Y-%m-%d %H:%M:%S')}  {'' if getattr(self, 'matched', True) else 'UNKNOWN ROUTE'}",
                 f"{self.command} {redact(self.path)} {self.request_version}"]
        lines += [f"{k}: {'<redacted>' if k.lower() in _SECRET_HEADERS else redact(v)}" for k, v in self.headers.items()]
        if getattr(self, "req_body", None):
            lines += ["", redact(self.req_body[:20000].decode("utf-8", "replace"))]
        lines += ["", "# ---- reply ----", f"{status}  {ctype}", ""]
        lines.append(redact(body.decode("utf-8", "replace")) if ctype.startswith(("text", "application"))
                     and len(body) < 20000 else f"<{len(body)} bytes>")
        (self.log_dir / name).write_text("\n".join(lines), encoding="utf-8")

    def _session(self) -> str | None:
        m = re.search(r"(?:^|;\s*)magma=([^;]+)", self.headers.get("Cookie", ""))
        return m.group(1) if m else None

    def _uid(self) -> int | None:
        return self.state.user_for_session(self._session())

    # ---- dispatch ----
    def do_GET(self):
        self._dispatch()

    def do_POST(self):
        self._dispatch()

    def do_PUT(self):
        self._dispatch()

    def do_DELETE(self):
        self._dispatch()

    def _dispatch(self):
        self.matched = True
        self.req_body = b""
        body = self._body()
        if body is None:
            return
        self.req_body = body
        parts = urlsplit(self.path)
        path = unquote(parts.path).rstrip("/") or "/"
        self.query = parse_qs(parts.query)
        for method, rx, fn in ROUTES:
            if method not in ("*", self.command):
                continue
            m = re.fullmatch(rx, path)
            if m:
                if fn in SERVER_ONLY and not self.from_game_server():
                    print(f"[magma] REFUSED {self.command} {path} from {self.client_address[0]}: only the game server"
                          f" may call it (--peer IP, loopback, --server-ips / BFH_MAGMA_SERVER_IPS)", flush=True)
                    return self._send(403, xml_failure("FORBIDDEN", "game server only"))
                try:
                    return fn(self, *m.groups())
                except UnknownPersona as e:
                    return self._send(404, xml_failure("PERSONA_NOT_FOUND", str(e)))
                except Exception as e:  # keep the game going, log the problem
                    print(f"[magma] handler error on {path}: {e!r}", flush=True)
                    return self._send(500, xml_failure("INTERNAL_ERROR"))
        self.matched = False
        # Unknown call: answer an empty success so the client carries on, and log it.
        return self._send(200, SUCCESS)

    def from_game_server(self) -> bool:
        """True for loopback (the game server on this PC; also Blaze) and for the allowed server addresses."""
        ip = self.client_address[0]
        if ip.startswith("::ffff:"):
            ip = ip[7:]
        return ip.startswith("127.") or ip == "::1" or ip in self.server_ips

    # ---- api/* (always plain http on port 80) ----
    def h_browser_enabled(self):
        self._send(200, '{"data":{"serverBrowserEnabled":"true"}}', CT_JSON)

    def h_personas(self, uid):
        acct = self.state.account(int(uid)) or {"personas": []}
        out = []
        for p in acct.get("personas", []):
            prof = self.state.persona(int(p["id"]))["profile"]
            appearance = prof.get("appearance") or (p.get("settings") or {}).get("appearance", "")
            out.append(f'<persona id="{p["id"]}"><team>{prof["team"]}</team><kit>{prof["kit"]}</kit>'
                       f'<level>{prof["level"]}</level><face>{prof["face"]}</face><hair>{prof["hair"]}</hair>'
                       f'<facialHair>{prof["facialHair"]}</facialHair><skinColor>{prof["skinColor"]}</skinColor>'
                       f'<hairColor>{prof["hairColor"]}</hairColor><appearance>{escape(appearance)}</appearance></persona>')
        self._send(200, XML_DECL + ("<personas>" + "".join(out) + "</personas>" if out else "<personas />"))

    def h_mayupload(self, pid):
        self._send(200, SUCCESS)

    def h_upload(self, pid, name):
        self._send(200, SUCCESS)

    def h_eorreported(self):
        # The game's backend::Magma vfn 0xb8 (0x6d0a74) POSTs which personas were in an end-of-round report:
        # <eorreport><persona><personaid>N</personaid></persona>...</eorreport>. The stats themselves go to
        # Blaze GameReporting; this only acknowledges them. The reply was never captured: <success /> is a guess.
        body = (self.req_body or b"").decode("utf-8", "replace")
        ids = [int(x) for x in re.findall(r"<personaid>\s*(\d+)\s*</personaid>", body)]
        print(f"[magma] eorreported: personas {ids or 'none'}", flush=True)
        self._send(200, SUCCESS)

    # The client calls these two at the end of every round (end-of-round War Room
    # screen): magma_capture4/5 (11/30/26) show the pair once per round, ~1 min after
    # the round ended. Replies are Phoenix's, byte for byte.
    def h_warroom_status(self, uid):
        self._send(200, '{"data":{"status":"user_game_not_in_game","gameStatus":"","fightsFor":"0",'
                        '"gameRewardTier":"reward_tier_game_basic","currentBattlePoints":"0",'
                        '"territoryRewardTier":"reward_tier_territory_basic","averagePointsForGame":"0",'
                        '"ownedTerritories":"0","territoryBonus":"0"}}', CT_JSON)

    def h_warroom_territories(self):
        self._send(200, warroom_territories_json(), CT_JSON)

    def h_warroom_clear(self, rest=""):
        self._send(200, SUCCESS)  # GUESS

    # ---- nucleus/* ----
    def h_auth_token(self):
        uid = self._uid()
        if uid is None:
            print(f"[magma] authToken refused: session id {self._session()!r} is not mapped to an account "
                  "(manage_players.py add-account --session NAME)", flush=True)
            self._send(403, xml_failure("UnknownSession", "sessionId"))
            return
        tok = self.state.issue_token(uid)
        self._send(200, XML_DECL + f"<success><token>{tok}</token></success>")

    def h_check(self, kind, ident):
        self._send(200, SUCCESS)

    def h_wallets(self, pid):
        self._send(200, xml_wallets(self.state.persona(int(pid))))

    def h_wallet_credit(self, pid, currency, amount, reason):
        # GUESS: server-side credit (CreditWalletTransaction). Reply = updated wallets.
        # The last segment is the game server's transaction id, and it sends the same one again: the Valor Points of a
        # completed mission came twice with one id (box 2026-12-07, Combat Mastery II 15 VP). A repeated id is credited once.
        with self.state.lock:
            p = self.state.persona(int(pid))
            seen = p.setdefault("wallet_txns", [])
            if reason in seen:
                print(f"[magma] wallet {pid}: transaction {reason} ({amount} {currency}) already credited, ignored", flush=True)
            else:
                p["wallet"][currency] = p["wallet"].get(currency, 0) + int(amount)
                seen.append(reason)
                del seen[:-200]
                self.state.save()
        self._send(200, xml_wallets(p))

    def h_mission_pick(self, who, slot, mid):
        # Not a Phoenix call: our client launcher (bindhook/join_client.py) posts a mission picked in the game's menu
        # here, because the client never sends picks to the game server. <who> = persona id or name, <slot> 0..2,
        # <mid> = mission id (-1 = slot emptied). Kept in mission_picks/<persona>.json next to the accounts file;
        # Blaze applies it to the persona's MissionStats the next time they are downloaded and deletes the file.
        slot, mid = int(slot), int(mid)
        pid = int(who) if who.isdigit() else next((int(p["id"]) for a in self.state.accounts()
                                                  for p in a.get("personas", []) if p.get("name") == who), 0)
        _, persona = self.state.persona_owner(pid)
        if persona is None or not 0 <= slot <= 2 or not (mid == -1 or 1 <= mid <= 99999) or not self.state.accounts_path:
            print(f"[magma] mission pick refused: persona {who!r} slot {slot} mission {mid}", flush=True)
            self._send(400, '{"result":"error"}', CT_JSON)
            return
        d = self.state.accounts_path.parent / "mission_picks"
        f = d / f"{pid}.json"
        with self.state.lock:
            d.mkdir(exist_ok=True)
            try:
                picks = json.loads(f.read_text(encoding="utf-8"))
            except Exception:
                picks = {}
            picks[str(slot)] = mid
            tmp = f.with_suffix(".tmp")
            tmp.write_text(json.dumps(picks), encoding="utf-8")
            tmp.replace(f)
        print(f"[magma] mission pick: persona {pid} {persona.get('name')}: slot {slot} -> mission {mid} "
              f"(pending {picks})", flush=True)
        self._send(200, json.dumps({"result": "ok", "pending": picks}), CT_JSON)

    def h_entitlements(self, pid):
        tag = (self.query.get("entitlementTag") or [None])[0]
        self._send(200, xml_entitlements(self.state.persona(int(pid)), tag))

    def h_ent_usecount(self, eid, count):
        self._update_ent(eid, useCount=int(count))  # GUESS

    def h_ent_status(self, eid, status):
        self._update_ent(eid, status=status)  # GUESS

    def _update_ent(self, eid, **changes):
        with self.state.lock:
            for p in self.state.data["personas"].values():
                for e in p["entitlements"]:
                    if str(e["entitlementId"]) == str(eid) or e["entitlementTag"] == eid:
                        e.update(changes)
                        self.state.save()
                        return self._send(200, SUCCESS)
        self._send(404, xml_failure("NO_SUCH_ENTITLEMENT"))

    def h_name(self, ident):
        # GUESS: MagmaNameResult reads a <name> node.
        acct = self.state.account(int(ident))
        _, pers = self.state.persona_owner(int(ident))
        name = (pers or {}).get("name") or ((acct or {}).get("personas") or [{}])[0].get("name", "")
        self._send(200, XML_DECL + f"<name>{escape(name)}</name>")

    def h_persona_search(self, text):
        # GUESS: MagmaPersonaSearchResult reads persona/userId/displayName/namespaceName.
        out = []
        for a in self.state.accounts():
            for p in a.get("personas", []):
                if text.lower().rstrip("*") in p["name"].lower():
                    out.append(f"<persona><userId>{a['user_id']}</userId><displayName>{escape(p['name'])}</displayName>"
                               f"<namespaceName>bfheroes_web</namespaceName></persona>")
        self._send(200, XML_DECL + ("<personas>" + "".join(out) + "</personas>" if out else "<personas />"))

    def h_refund(self, pid):
        # Refund every ability rank (a permanent entitlement whose catalogue price is in _DH, Hero Points:
        # ability ids 2006-2152) and give its price back. Captured (magma_capture10, persona 23 owning
        # 2091-2093, _DH 0 before):
        #   <success code="REFUNDED"><walletAccount><currency>_DH</currency><balance>3</balance></walletAccount>
        #   <walletAccount>..._DV...</walletAccount><refunded><item>2091</item>...</refunded></success>
        # and with nothing left to refund: <success code="NO_CHANGE" />.
        # BFH_REFUND_ABILITIES=0 brings back the old reply (always NO_CHANGE, nothing removed).
        if os.environ.get("BFH_REFUND_ABILITIES") == "0":
            return self._send(200, XML_DECL + '<success code="NO_CHANGE" />')
        pid_i = int(pid)
        with self.state.lock:
            p = self.state.persona(pid_i)
            keep, refunded, credit = [], [], 0
            for e in p["entitlements"]:
                tag = str(e.get("entitlementTag", ""))
                item = tag.split("-")[0]
                info = self.cat.items.get(item) or {}
                if tag.endswith("-UNLM-") and info.get("currency") == "_DH":
                    refunded.append(item)
                    credit += int(info.get("price") or 0)
                else:
                    keep.append(e)
            if not refunded:
                return self._send(200, XML_DECL + '<success code="NO_CHANGE" />')
            p["entitlements"] = keep
            p["wallet"]["_DH"] = p["wallet"].get("_DH", 0) + credit
            self.state.save()
            accts = "".join(f"<walletAccount><currency>{c}</currency><balance>{b}</balance></walletAccount>"
                            for c, b in p["wallet"].items())
        items = "".join(f"<item>{i}</item>" for i in refunded)
        print(f"[magma] refundAbilities {pid_i}: {len(refunded)} rank(s) {refunded}, +{credit} _DH", flush=True)
        self._send(200, XML_DECL + f'<success code="REFUNDED">{accts}<refunded>{items}</refunded></success>')

    # Workbench. Captured (magma_capture10):
    #   POST nucleus/equipCustomization/<persona>/<weaponId>/<upgradeItemId>  ->  <success />
    # and the entitlements list afterwards (captures 3 and 10): the owned upgrade
    # (BFHPC_WeaponUpgrade) drops from useCount 1 to 0, and a new entitlement in
    # BFHPC_EquippedWeaponUpgrade with the same tag, useCount 1 and <weaponId> appears.
    def h_equip(self, pid, weapon, item):
        pid_i, weapon_i, item_i = int(pid), int(weapon), int(item)
        prefix = f"{item_i}-"
        with self.state.lock:
            p = self.state.persona(pid_i)
            owned = [e for e in p["entitlements"]
                     if e["groupName"] == UPGRADE_GROUP and e["entitlementTag"].startswith(prefix)]
            if not owned:
                return self._send(200, xml_failure("NO_SUCH_ENTITLEMENT", "itemId"))  # GUESS
            src = max(owned, key=lambda e: int(e["useCount"]))
            # "eventual previous upgrades in this slot will be discarded"
            slot = upgrade_slot(item_i)
            p["entitlements"] = [e for e in p["entitlements"] if not (
                e["groupName"] == EQUIPPED_GROUP and e.get("weaponId") == weapon_i
                and upgrade_slot(int(e["entitlementTag"].split("-")[0])) == slot)]
            src["useCount"] = max(0, int(src["useCount"]) - 1)
            self.state.grant(pid_i, src["entitlementTag"], EQUIPPED_GROUP, use_count=1, weapon_id=weapon_i)
        self._send(200, SUCCESS)

    # GUESS: not captured yet. Same path shape as equip (the exe's format string is
    # nucleus/unequipCustomization/%I64d/%d/%d). "Restore default upgrade" says the
    # current upgrade is lost, so it is removed, not returned.
    def h_unequip(self, pid, weapon, item):
        pid_i, weapon_i, item_i = int(pid), int(weapon), int(item)
        with self.state.lock:
            p = self.state.persona(pid_i)
            before = len(p["entitlements"])
            p["entitlements"] = [e for e in p["entitlements"] if not (
                e["groupName"] == EQUIPPED_GROUP and e.get("weaponId") == weapon_i
                and e["entitlementTag"].startswith(f"{item_i}-"))]
            if len(p["entitlements"]) != before:
                self.state.save()
        self._send(200, SUCCESS)

    def h_chest_data(self, uid, pid):
        p = self.state.persona(int(pid))
        packs = {k: {"id": k, "useCount": n, "price": price, "currency": "_DV"} for k, (n, price) in KEY_PACKS.items()}
        self._send(200, json.dumps({"data": {"keyCount": p["keys"], "treasureChestCount": p["chests"],
                                             "products": packs}}, separators=(",", ":")), CT_JSON)

    def h_stack_chests(self, uid, pid, count):
        with self.state.lock:
            p = self.state.persona(int(pid))
            p["chests"] += int(count)
            self.state.save()
        self._send(200, SUCCESS)  # GUESS

    # ---- ofb/* ----
    def h_products(self):
        self._send(200, self._local_images(self.cat.products_xml))

    def h_bundles(self):
        self._send(200, self._local_images(self.cat.bundles_xml))

    # ---- the catalogue's pictures (static/hotdeals/, list in static/manifest.json) ----
    # The bundle catalogue's Hot Deals pictures (gameSmallImage/gameBigImage) are written in catalog/bundles.xml as
    # {MAGMA_IMAGES}/<file name>; every reply fills in this server's own address, so the client never asks another host.
    # static/hotdeals/ holds the pictures (4 of the 32 never had a copy: the client shows those slots empty).
    # The Windows client caches each picture under Documents\Battlefield Heroes\HttpCache\HotDeals\ with a file
    # name made from the URL, keeping any ':'; NTFS takes "host:port..." as an alternate data stream and the
    # picture never shows. So the address never has a port: pictures load only when port 80 of that host reaches
    # Magma (Magma on port 80, or a forward; BFH_MAGMA_IMAGE_BASE such as http://192.168.1.50 names the host when
    # the client reaches Magma under another one). BFH_MAGMA_LOCAL_IMAGES=0 stops serving the pictures (the
    # addresses still point here, so the client shows empty slots and asks no other server).
    static_dir: Path | None = None
    IMAGES_TOKEN = b"{MAGMA_IMAGES}"
    def _local_images(self, body: bytes) -> bytes:
        if self.IMAGES_TOKEN not in body:
            return body
        base = os.environ.get("BFH_MAGMA_IMAGE_BASE", "").rstrip("/")
        if not re.fullmatch(r"http://[A-Za-z0-9.\-]+", base):
            host = re.sub(r":\d+$", "", self.headers.get("Host", ""))  # drop the port (see above)
            if not re.fullmatch(r"[A-Za-z0-9.\-]+", host):
                host = "127.0.0.1"
            base = "http://" + host
        return body.replace(self.IMAGES_TOKEN, f"{base}/static/hotdeals".encode())

    def h_static(self, rel):
        d = self.static_dir
        f = (d / rel).resolve() if d else None
        if not f or not f.is_file() or d.resolve() not in f.parents or f.name == "manifest.json" \
                or os.environ.get("BFH_MAGMA_LOCAL_IMAGES") == "0":
            return self._send(404, b"not found", "text/plain")
        ctype = {".png": "image/png", ".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".gif": "image/gif"}.get(
            f.suffix.lower(), "application/octet-stream")
        self._send(200, f.read_bytes(), ctype)

    def h_purchase(self, pid, product_id):
        pid_i = int(pid)
        info = self.cat.bundles.get(product_id) or self.cat.items.get(product_id)
        if info is None:
            return self._send(404, xml_failure("NO_SUCH_PRODUCT", "productId"))
        with self.state.lock:
            p = self.state.persona(pid_i)
            cur, price = info["currency"], info["price"]
            if p["wallet"].get(cur, 0) < price:
                return self._send(200, xml_failure("INSUFFICIENT_FUNDS", "balance"))  # GUESS
            p["wallet"][cur] = p["wallet"].get(cur, 0) - price
            if info.get("contents") and info.get("random"):
                # Random bundle: grant one of its contents and reply with it (captured layout).
                won = random.choice(info["contents"])
                self.state.grant(pid_i, won["tag"], won["group"], self._count(won), termination=self._term(won))
                return self._send(200, self.cat.product_reply(won["id"]))
            for item in info.get("contents") or [info]:
                self.state.grant(pid_i, item["tag"], item["group"], self._count(item), termination=self._term(item))
            self.state.save()
        self._send(200, SUCCESS)

    def _count(self, info: dict) -> int:
        """useCount for a newly granted item: its own catalogue count, else (bundle contents carry none) that of the
        same product id in products.xml. Bandages (2005-LMCT-, count 5) won from a supplies box came with 0 and
        could not be used as a widget (human test 2026-12-10)."""
        return use_count(info) or use_count(self.cat.items.get(str(info.get("id")), {}))

    def _term(self, info: dict) -> str:
        """terminationDate for a newly granted item: its own catalogue duration, else (bundle contents carry
        none) that of the same product id in products.xml."""
        t = termination_iso(info)
        if not t and str(info.get("tag", "")).endswith("-TLMD-"):
            t = termination_iso(self.cat.items.get(str(info.get("id")), {}))
        return t

    def h_buy_keys(self, pack):
        n, price = KEY_PACKS.get(pack, (0, 0))
        pid = self._active_persona()
        with self.state.lock:
            p = self.state.persona(pid)
            if not n or p["wallet"].get("_DV", 0) < price:
                return self._send(200, json.dumps({"data": {"keyCount": p["keys"]}}), CT_JSON)
            p["wallet"]["_DV"] -= price
            p["keys"] += n
            self.state.save()
        self._send(200, json.dumps({"data": {"keyCount": p["keys"]}}, separators=(",", ":")), CT_JSON)

    def h_open_chest(self, pid):
        pid_i = int(pid)
        with self.state.lock:
            p = self.state.persona(pid_i)
            if p["keys"] < 1 or p["chests"] < 1:
                return self._send(200, xml_failure("NO_KEYS_OR_CHESTS"))  # GUESS
            p["keys"] -= 1
            p["chests"] -= 1
            owned = {e["entitlementTag"] for e in p["entitlements"]}
            prizes = self.chest_prizes if self.chest_prizes is not None else list(self.cat.items.values())
            side = self.state.hero_side(pid_i) if self.chest_prizes is not None else None
            if side:  # only the hero's side's prizes and those for both sides; side unknown = the whole list
                prizes = [i for i in prizes if self.chest_sides.get(i["id"], side) == side] or prizes
            # a consumable can be won again (its count is added); a permanent item the hero owns cannot
            pool = [i for i in prizes if i["tag"] not in owned or i["tag"].endswith("-LMCT-")] or prizes
            won = random.choice(pool)
            have = next((e for e in p["entitlements"] if e["entitlementTag"] == won["tag"]), None) \
                if won["tag"].endswith("-LMCT-") else None
            if have is not None:
                have["useCount"] = int(have.get("useCount") or 0) + self._count(won)
                self.state.save()
            else:
                self.state.grant(pid_i, won["tag"], won["group"], self._count(won), termination=self._term(won))
            print(f"[magma] chest: persona {pid_i} ({ {'N': 'National', 'R': 'Royal'}.get(side, 'side unknown') }) "
                  f"won {won['id']} {won['tag']}"
                  + (f" (+{self._count(won)} uses)" if won["tag"].endswith("-LMCT-") else ""), flush=True)
        # the captured reply (a permanent item) says useCount 0; a consumable gets its new total, or the client shows
        # 0 uses until the next login (human test 2026-12-10: Festive Egg and Health Tonic showed 0)
        count = next((int(e.get("useCount") or 0) for e in p["entitlements"] if e["entitlementTag"] == won["tag"]), 0) \
            if won["tag"].endswith("-LMCT-") else 0
        self._send(200, self.cat.product_reply(won["id"], use_count=str(count), no_price=True))

    def _active_persona(self) -> int:
        # buyTreasureChestKeys carries no persona id; use the last persona that asked
        # for chest data in this session, else the account's first persona.
        uid = self._uid()
        acct = (self.state.account(uid) if uid is not None else None) or {"personas": [{"id": 0}]}
        return int(self.state.data.get("last_chest_persona", {}).get(str(uid), acct["personas"][0]["id"]))

    # ---- relationships/* ----
    def h_roster(self, rest):
        self._send(200, XML_DECL + "<roster />")

    def h_rel_status(self, who):
        with self.state.lock:
            st = self.state.data["status"]
            st.pop(who, None)
            st[who[:128]] = self.req_body[:self.limits.max_status_len].decode("utf-8", "replace")
            _trim(st, self.limits.max_status_entries)
            self.state.save()
        self._send(200, SUCCESS)

    def h_rel_change(self, verb, rest):
        self._send(200, SUCCESS)  # GUESS

    # ---- dc/* ----
    def h_dc(self, kind=""):
        self._send(200, SUCCESS)

    # ---- in-game web pages ----
    def _web_file(self, name: str, ctype: str, fallback: bytes):
        f = self.web_dir / name if self.web_dir else None
        self._send(200, f.read_bytes() if f and f.exists() else fallback, ctype)

    def h_banner(self):
        self._web_file("banner.png", "image/png", BLANK_PNG)

    def h_loading(self, lang):
        self._web_file("loading.png", "image/png", BLANK_PNG)

    def h_store(self, lang):
        self._web_file("store.html", "text/html; charset=utf-8",
                       b"<!DOCTYPE html><html><body style='background:#222;color:#ddd;font:14px Arial'>"
                       b"<h2>Store</h2><p>Local server: no store page installed.</p></body></html>")

    def h_server_browser(self, lang, persona, version):
        f = self.web_dir / "serverBrowser.html" if self.web_dir else None
        if f and f.exists():
            return self._send(200, f.read_bytes(), "text/html; charset=utf-8")
        # Minimal page: one "Play" button that does what Phoenix's page does
        # (POST join, then GAME.playNow()).
        page = f"""<!DOCTYPE html><html><head><title>Server Browser</title></head>
<body style="background:#222;color:#ddd;font:14px Arial" onload="if(typeof GAME!=='undefined'&&GAME)GAME.onLoaded();">
<h2>Local servers</h2>
<button onclick="join(1)">Play on local server</button> <span id="m"></span>
<script type="text/javascript">
function join(id){{var r=new XMLHttpRequest();r.open('POST','/{lang}/game/serverBrowser/join',true);
r.setRequestHeader('Content-Type','application/x-www-form-urlencoded');
r.onreadystatechange=function(){{if(r.readyState!==4)return;
if(r.responseText.indexOf('"ok"')!==-1&&typeof GAME!=='undefined'&&GAME){{GAME.playNow();}}
else{{document.getElementById('m').innerHTML='Open this inside the game to join.';}}}};
r.send('gameId='+id+'&token={escape(version)}');}}
</script></body></html>"""
        self._send(200, page, "text/html; charset=utf-8")

    def h_join(self, lang):
        form = parse_qs(self.req_body.decode("utf-8", "replace"))
        game_id = (form.get("gameId") or [""])[0]
        with self.state.lock:
            # The Blaze server can read this to place the player in the chosen game.
            uid = self._uid()
            if uid is not None:
                self.state.data["pending_join"][str(uid)] = {"gameId": game_id, "time": time.time()}
                self.state.save()
        self._send(200, '{"result":"ok"}', CT_JSON)

    def h_store_buy(self, lang):
        self._send(200, '{"result":"ok"}', CT_JSON)  # GUESS: Phoenix's own web store endpoint


H = MagmaHandler
NUM = r"(\d+)"
SEG = r"([^/]+)"
ROUTES = [
    ("GET", r"/api/game/serverBrowserEnabled", H.h_browser_enabled),
    ("GET", rf"/api/user/{NUM}/personas", H.h_personas),
    ("GET", rf"/api/mugshot/mayupload/{NUM}", H.h_mayupload),
    ("*", rf"/api/mugshot/upload/{NUM}/{SEG}", H.h_upload),
    ("*", r"/api/game/eorreported", H.h_eorreported),
    ("GET", rf"/api/warRoom/checkUserStatus/{NUM}", H.h_warroom_status),
    ("GET", r"/api/warRoom/getAllTerritories", H.h_warroom_territories),
    ("*", r"/api/warRoom/clearUserStats(.*)", H.h_warroom_clear),
    ("GET", r"/nucleus/authToken", H.h_auth_token),
    ("GET", rf"/nucleus/check/{SEG}/{NUM}", H.h_check),
    ("POST", rf"/bfh/missionpick/{SEG}/{NUM}/(-?\d+)", H.h_mission_pick),
    ("GET", rf"/nucleus/wallets/{NUM}", H.h_wallets),
    ("*", rf"/nucleus/wallets/{NUM}/{SEG}/(-?\d+)/{SEG}", H.h_wallet_credit),
    ("GET", rf"/nucleus/entitlements/{NUM}", H.h_entitlements),
    ("*", rf"/nucleus/entitlement/{SEG}/useCount/(-?\d+)", H.h_ent_usecount),
    ("*", rf"/nucleus/entitlement/{SEG}/status/{SEG}", H.h_ent_status),
    ("GET", rf"/nucleus/name/{NUM}", H.h_name),
    ("GET", rf"/nucleus/personas/{SEG}", H.h_persona_search),
    ("*", rf"/nucleus/refundAbilities/{NUM}", H.h_refund),
    ("*", rf"/nucleus/equipCustomization/{NUM}/{NUM}/{NUM}", H.h_equip),
    ("*", rf"/nucleus/unequipCustomization/{NUM}/{NUM}/{NUM}", H.h_unequip),
    ("GET", rf"/nucleus/getTreasureChestData/{NUM}/{NUM}", H.h_chest_data),
    ("*", rf"/nucleus/stackEntitlementUseCount/{NUM}/{NUM}/BFH_TREASURE_CHEST/{NUM}", H.h_stack_chests),
    ("GET", r"/ofb/products", H.h_products),
    ("GET", r"/(?:[a-z]{2}/)?game/bundles", H.h_bundles),
    ("POST", rf"/ofb/purchase/{NUM}/{SEG}", H.h_purchase),
    ("POST", rf"/ofb/buyTreasureChestKeys/{SEG}", H.h_buy_keys),
    ("POST", rf"/ofb/openTreasureChest/{NUM}", H.h_open_chest),
    ("GET", r"/relationships/roster/(.+)", H.h_roster),
    ("POST", r"/relationships/status/(.+)", H.h_rel_status),
    ("*", r"/relationships/(increase|decrease|acknowledge)/(.+)", H.h_rel_change),
    ("POST", r"/dc/submit(Telemetry)?", H.h_dc),
    ("GET", r"/game/banner", H.h_banner),
    ("GET", r"/static/(.+)", H.h_static),
    ("GET", r"/([a-z]{2})/game/loading", H.h_loading),
    ("GET", r"/([a-z]{2})/game/store", H.h_store),
    # in-game store panel shown during a match (same params and page as /game/store
    # in magma_capture5; Phoenix serves its store page here too)
    ("GET", r"/([a-z]{2})/game/ingameAd", H.h_store),
    ("POST", r"/([a-z]{2})/game/store/buy", H.h_store_buy),
    ("GET", rf"/([a-z]{{2}})/game/serverBrowser/{NUM}/{SEG}", H.h_server_browser),
    ("POST", r"/([a-z]{2})/game/serverBrowser/join", H.h_join),
]

# Routes only the game server calls (pristine exe: backend::Magma vfns 0xa4 wallet credit, 0xa8 entitlement useCount,
# 0xac entitlement status, 0xb4 stackEntitlementUseCount, 0xb8 eorreported; the War Room reset is the server's too).
# Open to anyone, they would let a player give himself Valor Points, consumables or chests, or reset another
# player's War Room stats. Allowed from loopback, the --peer IP and --server-ips (BFH_MAGMA_SERVER_IPS); others get 403.
SERVER_ONLY = {H.h_wallet_credit, H.h_eorreported, H.h_warroom_clear, H.h_ent_usecount, H.h_ent_status,
               H.h_stack_chests}


# Remember which persona last asked for chest data, so buyTreasureChestKeys
# (which has no persona in its path) charges the right wallet.
_orig_chest = MagmaHandler.h_chest_data


def _chest_with_memory(self, uid, pid):
    with self.state.lock:
        self.state.data.setdefault("last_chest_persona", {})[str(uid)] = int(pid)
    return _orig_chest(self, uid, pid)


ROUTES = [(m, rx, _chest_with_memory if fn is _orig_chest else fn) for m, rx, fn in ROUTES]


# ---------------------------------------------------------------- demangler

class DemanglerHandler(BaseHTTPRequestHandler):
    """Stand-in for demangler.ea.com:3658 (EA's NAT-traversal helper).
    Captured format: plain text key=value lines, groups separated by blank lines."""
    protocol_version = "HTTP/1.1"
    timeout = 30.0
    peer: str | None = None

    def log_message(self, fmt, *args):
        pass

    def _reply(self, text: str):
        body = text.encode()
        self.send_response(200)
        self.send_header("content-type", "text/plain;charset=UTF-8")
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
        print(f"[demangler] {self.client_address[0]} {self.command} {redact(self.path[:80])} -> "
              f"{text.splitlines()[0] if text else '(empty)'}", flush=True)

    def do_GET(self):
        if urlsplit(self.path).path == "/getPeerAddress":
            if self.peer:
                ip, port = self.peer.rsplit(":", 1)
                return self._reply(f"status=success\n\n\npeerIP={ip}\npeerPort={port}\n")
            return self._reply("status=failed\n")
        self._reply("")

    def do_POST(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            n = -1
        if not 0 <= n <= 65536:
            self.close_connection = True
            self.send_error(413 if n > 0 else 400)
            return
        if n:
            self.rfile.read(n)
        self._reply("")   # connectionStatus: empty 200, as captured


# --------------------------------------------------------------------- main

def load_server_config(path: str | None) -> dict:
    """server_config.json: the same keys as the long command-line options, with '_' for '-'
    (e.g. {"bind": "0.0.0.0", "port": 8080, "peer": "203.0.113.5:18568"}). The command line wins.
    Keys starting with '#' or '_' are comments."""
    if not path or not Path(path).exists():
        return {}
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    return {k.replace("-", "_"): v for k, v in data.items() if not k.startswith(("#", "_"))}


def main(argv=None):
    here = Path(__file__).resolve().parent
    pre = argparse.ArgumentParser(add_help=False)
    pre.add_argument("--server-config", default=os.environ.get("BFH_MAGMA_CONFIG", str(here / "server_config.json")))
    cfg_path = pre.parse_known_args(argv)[0].server_config

    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                 parents=[pre])
    ap.add_argument("--bind", default="0.0.0.0", help="interface for both listeners (127.0.0.1 = this PC only)")
    ap.add_argument("--demangler-bind", help="interface for the demangler only (default: --bind)")
    ap.add_argument("--port", type=int, default=80)
    ap.add_argument("--demangler-port", type=int, default=3658)
    ap.add_argument("--peer", default=None, help="IP:PORT the demangler returns (your game server)")
    ap.add_argument("--accounts", default=None, help="the Blaze server's bfh_accounts.json (read only)")
    ap.add_argument("--state", default="magma_state.json")
    ap.add_argument("--catalog-dir", default="catalog")
    ap.add_argument("--web-dir", default="web")
    ap.add_argument("--log-dir", default="magma_log", help="'' to turn request logging off")
    ap.add_argument("--start-valor", type=int, default=5000)
    ap.add_argument("--start-keys", type=int, default=5, help="treasure chest keys a new persona starts with")
    ap.add_argument("--start-chests", type=int, default=5, help="treasure chests a new persona starts with")
    ap.add_argument("--session-user", type=int, default=None, help="user_id every unknown sessionId maps to")
    ap.add_argument("--unknown-session", choices=("refuse", "first"),
                    default=os.environ.get("BFH_UNKNOWN_SESSION", "refuse"),
                    help="a sessionId not in magma_state.json: refuse (no token, default) or map it to the first "
                         "account (old LAN behaviour); env BFH_UNKNOWN_SESSION"),
    ap.add_argument("--server-ips", default=os.environ.get("BFH_MAGMA_SERVER_IPS", ""),
                    help="comma list of extra game server addresses allowed to call the server-only routes "
                         "(wallet credit, eorreported, ...), on top of the --peer IP and loopback "
                         "(default: env BFH_MAGMA_SERVER_IPS)")
    lim = Limits()
    g = ap.add_argument_group("limits (for servers open to strangers)")
    g.add_argument("--max-connections", type=int, default=lim.max_connections)
    g.add_argument("--max-conn-per-ip", type=int, default=lim.max_conn_per_ip, help="loopback is exempt")
    g.add_argument("--conn-rate-per-ip", type=int, default=lim.conn_rate_per_ip,
                   help="new connections per address per minute; loopback is exempt")
    g.add_argument("--max-body", type=int, default=lim.max_body, help="largest request body in bytes")
    g.add_argument("--request-timeout", type=float, default=lim.request_timeout)
    g.add_argument("--max-sessions", type=int, default=lim.max_sessions)
    g.add_argument("--max-tokens", type=int, default=lim.max_tokens)
    g.add_argument("--max-status-entries", type=int, default=lim.max_status_entries)
    g.add_argument("--max-status-len", type=int, default=lim.max_status_len)
    g.add_argument("--log-max-files", type=int, default=lim.log_max_files,
                   help="request log files written per run before logging stops")
    cfg = load_server_config(cfg_path)
    unknown = sorted(set(cfg) - {a.dest for a in ap._actions})
    if unknown:
        ap.error(f"{cfg_path}: unknown key(s) {', '.join(unknown)}")
    ap.set_defaults(**cfg)
    args = ap.parse_args(argv)
    if cfg:
        print(f"[magma] settings from {cfg_path}: {', '.join(sorted(cfg))}")
    limits = Limits(**{f: getattr(args, f) for f in Limits.__dataclass_fields__})

    MagmaHandler.limits = limits
    MagmaHandler.timeout = DemanglerHandler.timeout = limits.request_timeout
    MagmaHandler.state = State(args.accounts, args.state, args.start_valor, args.session_user, limits,
                               unknown_session=args.unknown_session)
    MagmaHandler.state.start_keys = args.start_keys
    MagmaHandler.state.start_chests = args.start_chests
    MagmaHandler.cat = Catalogue(args.catalog_dir)
    MagmaHandler.chest_prizes, MagmaHandler.chest_sides = load_chest_prizes(MagmaHandler.cat, here)
    MagmaHandler.web_dir = Path(args.web_dir) if args.web_dir else None
    sd = here / "static"
    if sd.is_dir():
        MagmaHandler.static_dir = sd
        n = len([f for f in (sd / "hotdeals").glob("*") if f.is_file()]) if (sd / "hotdeals").is_dir() else 0
        print(f"[magma] catalogue pictures: {n} in {sd / 'hotdeals'}"
              + (" (not served: BFH_MAGMA_LOCAL_IMAGES=0)" if os.environ.get("BFH_MAGMA_LOCAL_IMAGES") == "0" else ""))
    MagmaHandler.log_dir = Path(args.log_dir) if args.log_dir else None
    if MagmaHandler.log_dir:
        MagmaHandler.log_dir.mkdir(parents=True, exist_ok=True)
    DemanglerHandler.peer = args.peer
    ips = [x.strip() for x in (",".join(args.server_ips) if isinstance(args.server_ips, list)
                               else str(args.server_ips or "")).split(",") if x.strip()]
    if args.peer:
        ips.insert(0, args.peer.rsplit(":", 1)[0])
    allowed = set()
    for ip in ips:
        try:
            allowed.add(socket.gethostbyname(ip))   # a name is resolved once, at start-up
        except OSError:
            print(f"[magma] server address {ip!r} could not be resolved; ignored", flush=True)
    MagmaHandler.server_ips = frozenset(allowed)
    print(f"[magma] game-server-only routes allowed from loopback"
          + (f" and {', '.join(sorted(allowed))}" if allowed else " only (no --peer / --server-ips)"))

    cat = MagmaHandler.cat
    print(f"[magma] catalogue: {len(cat.items)} products, {len(cat.bundles)} bundles"
          + ("" if Path(args.catalog_dir, "products.xml").exists() else " (demo - see --catalog-dir)"))
    print(f"[magma] accounts: " + ", ".join(f"{a['user_id']}:{[p['name'] for p in a.get('personas', [])]}"
                                            for a in MagmaHandler.state.accounts()))
    gate = ConnectionGate(limits)
    servers = [GatedHTTPServer((args.bind, args.port), MagmaHandler, gate)]
    print(f"[magma] listening on http://{args.bind}:{args.port}")
    if args.demangler_port:
        dbind = args.demangler_bind or args.bind
        servers.append(GatedHTTPServer((dbind, args.demangler_port), DemanglerHandler, gate))
        print(f"[demangler] listening on {dbind}:{args.demangler_port} "
              f"({'peer ' + args.peer if args.peer else 'answers status=failed; pass --peer IP:PORT'})")
    for s in servers[1:]:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    try:
        servers[0].serve_forever()
    except KeyboardInterrupt:
        print("\n[magma] stopped")


if __name__ == "__main__":
    main()
