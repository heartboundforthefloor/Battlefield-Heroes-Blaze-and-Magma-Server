"""List, add and remove players (Blaze personas) for the local BFH backend.

    python manage_players.py list
    python manage_players.py add-account [--id N] [--email EMAIL] [--session NAME ...]
    python manage_players.py add-session NAME --account ID
    python manage_players.py add NAME [--account ID] [--like PERSONA] [--team 1|2] [--kit 0|1|2] [--copy-look]
    python manage_players.py remove NAME
    python manage_players.py set-password ACCOUNT [--email EMAIL] [--clear]

A player is a persona (hero) in an account of bfh_accounts.json; each person who plays gets their own account with
their own heroes. add-account makes an empty account (id: the next free one, or --id) and, with --session NAME, maps
that launcher session id (+sessionId NAME) to it in Magma's magma_state.json, so a client started with it logs in to
that account and picks its hero by name (+soldierName NAME). add puts the hero in the account given with --account
(user_id or email); with only one account in the file --account may be left out, with more it is required (a hero
never lands in another person's account by default). What the other parts read:
  * Blaze: the persona (id, name, settings) and its stats; a persona's "stats" override its seed in
    bfh_stat_groups.json, and a persona with neither gets persona 339's seed (SEED_TEMPLATE).
  * dedi_crash.py: builds its hero table (team, kit, level, name tag, appearance) from the same files at launch.
  * Magma: re-reads bfh_accounts.json on every request; it creates a persona's wallet/items on first use.
  * tunnel_proxy.py: knows every persona name in bfh_accounts.json.

add copies CoreStats from --like (default CoolerExample; only read), then makes it a fresh hero: level 1,
xp/elo/games/time 0, team --team (default: the team with fewer players) and kit --kit (default: the template's); team 1
is National, 2 Royal; kit 0 Commando, 1 Soldier, 2 Gunner. The other stat groups (missions, mission slots, War Room,
general stats) start at their defaults: no mission done; --copy-progress copies them from the template instead (the
old behaviour). The new id is the next free one, the same rule Blaze uses.
The hero gets the game's own starter look, weapons, ability and emotes for its side and class (STARTER, from
Items_server.zip DefaultCustomization.xml), as a hero made in the game would. Without them a client sent straight to a
server with +joinServer joins with nothing equipped (PLAY NOW makes the player pick weapons first; +joinServer skips
that), and a template's weapons don't fit another class. --copy-look copies the template's look/loadout instead; the
client resets a look to "0" unless the hero owns its non-starter items, so then add also copies the template's Magma
entitlements for the items in the look to the new hero in magma_state.json (refused while Magma runs; --no-magma
skips it).
remove deletes the persona and its Magma data (magma_state.json); it refuses the server's own soldier (GameServer,
or BFH_SERVER_SOLDIER) and the last player. Seeds in bfh_stat_groups.json are never touched.

Blaze reads bfh_accounts.json only at start and rewrites it after every round, so both commands refuse while Blaze
is running (port 10041); remove also refuses while Magma is running (port 80 or 8080), which rewrites
magma_state.json. Every file is copied to blaze/backups/ before it is written.

set-password stores a salted PBKDF2 hash (passwords.py) for an account (its user_id or email), for MAIL/PASS
logins; the password is read from the terminal, never from the command line. An accounts file that still has a
plaintext "password" or raw launcher tokens is hashed in place the first time this script or Blaze loads it.
"""
import argparse, getpass, json, os, re, shutil, socket, sys, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import passwords  # noqa: E402

HERE = os.path.dirname(os.path.abspath(__file__))
SERVER_SOLDIER = os.environ.get("BFH_SERVER_SOLDIER", "GameServer")
SEED_TEMPLATE = "339"
# (team, kit) -> starter appearance / equipment / emotes, from DefaultCustomization.xml (male kits 0-2) in
# mods/bfheroes/Objects/Items_server.zip. Equipment and emotes are padded with 0 to the 10 / 9 slots the client saves
# (the Phoenix captures in bfh_accounts.example.json have the same layout, e.g. 3217;3060;2027;3156;2005;2046;2091;0;0;0).
_STARTER_XML = {
    (1, 0): ("10;981;979;56", "3002;3014;2141;3155;2005"), (1, 1): ("10;980;978;56", "3012;3010;2075;3155;2005"),
    (1, 2): ("10;73;9;56", "3004;3010;2026;3155;2005"),
    (2, 0): ("4;5;32;29", "3001;3013;2136;3156;2005"), (2, 1): ("4;936;935;29", "3011;3009;2075;3156;2005"),
    (2, 2): ("4;36;444;29", "3003;3009;2026;3156;2005"),
}


def _pad(ids, n):
    v = ids.split(";")
    return ";".join(v + ["0"] * (n - len(v)))


STARTER = {k: {"appearance": a, "equipment": _pad(e, 10), "emotes": _pad("5000;5007;5016", 9)}
           for k, (a, e) in _STARTER_XML.items()}
FRESH = {"level": 1, "xp": 0, "elo": 0, "games": 0, "ct": 0}


def port_open(port):
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=0.5):
            return True
    except OSError:
        return False


def backup(path, backups):
    if not os.path.exists(path):
        return None
    os.makedirs(backups, exist_ok=True)
    dst = os.path.join(backups, "%s.%s.bak" % (os.path.basename(path), time.strftime("%Y%m%d_%H%M%S")))
    shutil.copy2(path, dst)
    return dst


def load(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def save(path, data, indent=2):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        f.write(json.dumps(data, indent=indent))
    os.replace(tmp, path)


class Data:
    def __init__(self, a):
        self.a = a
        self.accounts = load(a.accounts)
        # hash any plaintext password / raw token before anything (including a backup) copies the file
        if sum(passwords.migrate_account(x) for x in self.accounts.get("accounts", [])):
            save(a.accounts, self.accounts)
            print("hashed the plaintext passwords/tokens in %s" % os.path.basename(a.accounts))
        sg = load(a.stat_groups) if os.path.exists(a.stat_groups) else {}
        self.groups, self.seeds = sg.get("groups", {}), sg.get("seed_values", {})
        self.core_names = [s.get("NAME") for s in self.groups.get("CoreStats", {}).get("stats", [])]

    def personas(self):
        return [(acc, p) for acc in self.accounts.get("accounts", []) for p in acc.get("personas", [])]

    def find(self, name):
        return next(((acc, p) for acc, p in self.personas() if p["name"].lower() == name.lower()), (None, None))

    def values(self, p, group):
        """(values, source) Blaze serves for one stat group of persona p."""
        n = len(self.groups.get(group, {}).get("stats", []))
        for src, v in (("saved", (p.get("stats") or {}).get(group)), ("seed", self.seeds.get(str(p["id"]), {}).get(group)),
                       ("template", self.seeds.get(SEED_TEMPLATE, {}).get(group))):
            if v and len(v) == n:
                return [str(x) for x in v], src
        return [str(s.get("DFLT", "0")) for s in self.groups.get(group, {}).get("stats", [])], "defaults"

    def core(self, p, name, dflt=0):
        vals, _ = self.values(p, "CoreStats")
        try:
            return int(vals[self.core_names.index(name)])
        except (ValueError, IndexError):
            return dflt


def cmd_list(d, a):
    rows = []
    for acc, p in d.personas():
        _, src = d.values(p, "CoreStats")
        role = "server soldier" if p["name"].lower() == SERVER_SOLDIER.lower() else ""
        rows.append((p["name"], str(p["id"]), str(acc["user_id"]), str(d.core(p, "team")), str(d.core(p, "kit")),
                     str(d.core(p, "level")), (p.get("settings") or {}).get("appearance", ""), src, role))
    head = ("name", "id", "account", "team", "kit", "level", "appearance", "stats", "")
    w = [max(len(r[i]) for r in rows + [head]) for i in range(len(head))]
    for r in [head] + rows:
        print("  ".join(c.ljust(w[i]) for i, c in enumerate(r)).rstrip())


def refuse_if_running(what):
    busy = [n for n, port in what if port_open(port)]
    if busy:
        sys.exit("refusing: %s running (stop it first; Blaze rewrites bfh_accounts.json and Magma magma_state.json)" % " and ".join(busy))


def find_account(d, key):
    return next((x for x in d.accounts.get("accounts", []) if str(x["user_id"]) == str(key) or
                 (x.get("email") and x["email"].lower() == str(key).lower())), None)


def next_id(d):
    ids = [int(x["user_id"]) for x in d.accounts.get("accounts", [])] + [int(p["id"]) for _, p in d.personas()]
    return max(ids + [999]) + 1


def cmd_add_account(d, a):
    refuse_if_running([("Blaze (port 10041)", 10041)] +
                      ([("Magma (port 80)", 80), ("Magma (port 8080)", 8080)] if a.session else []))
    accounts = d.accounts.setdefault("accounts", [])
    uid = a.id if a.id is not None else next_id(d)
    taken = [int(x["user_id"]) for x in accounts] + [int(p["id"]) for _, p in d.personas()]
    if uid in taken:
        sys.exit("id %d is already used by an account or a persona" % uid)
    if a.email and any((x.get("email") or "").lower() == a.email.lower() for x in accounts):
        sys.exit("an account with email %s already exists" % a.email)
    if a.session:
        st = load(a.magma_state) if os.path.exists(a.magma_state) else {}
        clash = ["%s (account %s)" % (s, st.get("sessions", {})[s]) for s in a.session
                 if s in st.get("sessions", {}) and int(st["sessions"][s]) != uid]
        if clash:  # checked before the account is written, so a refusal changes nothing
            sys.exit("session id already maps to another account: %s" % ", ".join(clash))
        for s in a.session:
            if not re.fullmatch(r"[A-Za-z0-9_\-]{1,64}", s):
                sys.exit("session id must be 1-64 letters, digits, _ or -: %r" % s)
    acc = {"user_id": uid, "personas": []}
    if a.email:
        acc["email"] = a.email
    b = backup(a.accounts, a.backups)
    accounts.append(acc)
    save(a.accounts, d.accounts)
    print("added account %d%s (no heroes yet: add NAME --account %d)" % (uid, " (%s)" % a.email if a.email else "", uid))
    print("backup:", b)
    if a.session:
        b2 = map_sessions(a, a.session, uid)
        if b2:
            print("backup:", b2)
    print("set a password for MAIL/PASS logins with: set-password %d" % uid)


def map_sessions(a, names, uid):
    """Map launcher session ids to account uid in magma_state.json (exits on a bad id or one owned by another
    account). Returns the backup path, or None."""
    for s in names:
        if not re.fullmatch(r"[A-Za-z0-9_\-]{1,64}", s):
            sys.exit("session id must be 1-64 letters, digits, _ or -: %r" % s)
    st = load(a.magma_state) if os.path.exists(a.magma_state) else {"sessions": {}, "personas": {}}
    sessions = st.setdefault("sessions", {})
    clash = ["%s (account %s)" % (s, sessions[s]) for s in names if s in sessions and int(sessions[s]) != uid]
    if clash:
        sys.exit("session id already maps to another account: %s" % ", ".join(clash))
    b = backup(a.magma_state, a.backups)
    for s in names:
        sessions[s] = uid
    save(a.magma_state, st, indent=1)
    print("Magma: session id(s) %s -> account %d (start the client with +sessionId %s)" % (", ".join(names), uid, names[0]))
    return b


def cmd_add_session(d, a):
    refuse_if_running([("Magma (port 80)", 80), ("Magma (port 8080)", 8080)])
    acc = find_account(d, a.account)
    if acc is None:
        sys.exit("no account with user_id or email %s (see list, or add-account)" % a.account)
    b = map_sessions(a, a.name, int(acc["user_id"]))
    if b:
        print("backup:", b)


def cmd_add(d, a):
    refuse_if_running([("Blaze (port 10041)", 10041)])
    name = a.name
    if not re.fullmatch(r"[A-Za-z0-9_\-]{3,32}", name):
        sys.exit("name must be 3-32 letters, digits, _ or -")
    if d.find(name)[1] is not None:
        sys.exit("a persona named %s already exists" % d.find(name)[1]["name"])
    _, tpl = d.find(a.like)
    if tpl is None:
        sys.exit("template persona %s not found (see list)" % a.like)
    accounts = d.accounts.get("accounts", [])
    if not accounts:
        sys.exit("bfh_accounts.json has no account (add-account first)")
    if a.account is not None:
        target = find_account(d, a.account)
        if target is None:
            sys.exit("no account with user_id or email %s (see list, or add-account)" % a.account)
    elif len(accounts) == 1:
        target = accounts[0]
    else:
        sys.exit("there are %d accounts: say which one gets the hero with --account ID (%s)" % (
            len(accounts), ", ".join(str(x["user_id"]) for x in accounts)))
    pid = next_id(d)
    stats = {}
    for group in d.groups:
        vals, src = d.values(tpl, group)
        if group == "CoreStats" or a.copy_progress:
            if src != "defaults":
                stats[group] = list(vals)
        else:
            # a new hero starts with nothing done: write the group's defaults, so Blaze does not fall back to the
            # template seed (persona 339's, which has Combat Mastery I completed) or copy another hero's missions
            stats[group] = [str(x.get("DFLT", "0")) for x in d.groups[group].get("stats", [])]
    core = stats.get("CoreStats") or list(d.values(tpl, "CoreStats")[0])
    players = [p for _, p in d.personas() if p["name"].lower() != SERVER_SOLDIER.lower()]
    if a.team is None:
        counts = {1: 0, 2: 0}
        for p in players:
            t = d.core(p, "team")
            if t in counts:
                counts[t] += 1
        a.team = 1 if counts[1] <= counts[2] else 2
    fresh = dict(FRESH, team=a.team)
    if a.kit is not None:
        fresh["kit"] = a.kit
    for k, v in fresh.items():
        if k in d.core_names and len(core) == len(d.core_names):
            core[d.core_names.index(k)] = str(v)
    stats["CoreStats"] = core
    p = {"id": pid, "name": name, "country": tpl.get("country", "US"), "lang": tpl.get("lang", "en"),
         "settings": dict(tpl.get("settings") or {}), "stats": stats}
    kit_now = int(core[d.core_names.index("kit")]) if "kit" in d.core_names and len(core) == len(d.core_names) else None
    if not a.copy_look:
        if (a.team, kit_now) not in STARTER:
            sys.exit("no starter look/loadout for team %s kit %s (use --copy-look)" % (a.team, kit_now))
        p["settings"].update(STARTER[(a.team, kit_now)])
    # the client resets a hero's look to "0" unless it owns every non-starter item in it, so the new hero gets the
    # template's Magma entitlements for the appearance items (starter items have none and need none)
    st, grants, starters = None, [], []
    if a.copy_look and not a.no_magma and os.path.exists(a.magma_state):
        st = load(a.magma_state)
        grants, starters = appearance_grants(st, tpl, p["settings"].get("appearance", ""))
        if grants:
            refuse_if_running([("Magma (port 80)", 80), ("Magma (port 8080)", 8080)])
    b = backup(a.accounts, a.backups)
    target.setdefault("personas", []).append(p)
    save(a.accounts, d.accounts)
    print("added %s (id %d, account %s) like %s: team %d kit %s level 1, appearance %s" % (
        name, pid, target["user_id"], tpl["name"], a.team, core[d.core_names.index("kit")] if "kit" in d.core_names else "?",
        p["settings"].get("appearance", "")))
    print("backup:", b)
    if grants:
        b2 = backup(a.magma_state, a.backups)
        mp = st["personas"].get(str(pid))
        if mp is None:  # the same new-persona entry Magma would make (magma_server.py State.persona, default flags)
            mp = st["personas"][str(pid)] = {
                "wallet": {"_DH": 0, "_DV": a.start_valor}, "entitlements": [], "keys": a.start_keys, "chests": a.start_chests,
                "profile": {"team": 1, "kit": 1, "level": 1, "face": 0, "hair": 0, "facialHair": 0,
                            "skinColor": 0, "hairColor": 0, "appearance": ""}}
        now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        st.setdefault("next_ent", 100000)
        for e in grants:
            mp["entitlements"].append({"entitlementId": st["next_ent"], "entitlementTag": e["entitlementTag"],
                                       "useCount": e.get("useCount", 0), "grantDate": now, "terminationDate": "",
                                       "status": "ACTIVE", "groupName": e.get("groupName", "BFHPC_Knife")})
            st["next_ent"] += 1
        save(a.magma_state, st, indent=1)
        print("granted in Magma: %s (as %s owns them)" % (", ".join(e["entitlementTag"] for e in grants), tpl["name"]))
        print("backup:", b2)
    elif a.no_magma:
        print("--no-magma: no Magma items granted; the client resets the look to 0 if it has items %s doesn't own" % name)
    if starters:
        print("starter items (no entitlement needed): %s" % ";".join(starters))
    print("restart Blaze to load it; then start a client with +soldierName %s" % name)


def appearance_grants(st, tpl, appearance):
    """(entitlements to copy, starter ids): for each item id in the appearance, the template persona's active
    Magma entitlement for it (tag "<id>-..."); an id the template has no entitlement for is a starter item."""
    ents = (st.get("personas", {}).get(str(tpl["id"])) or {}).get("entitlements", [])
    grants, starters = [], []
    for item in [x.strip() for x in appearance.split(";") if x.strip() not in ("", "0")]:
        own = next((e for e in ents if e.get("status", "ACTIVE") == "ACTIVE" and "weaponId" not in e
                    and str(e.get("entitlementTag", "")).split("-")[0] == item), None)
        if own is None:
            starters.append(item)
        elif own not in grants:
            grants.append(own)
    return grants, starters


def cmd_remove(d, a):
    refuse_if_running([("Blaze (port 10041)", 10041), ("Magma (port 80)", 80), ("Magma (port 8080)", 8080)])
    acc, p = d.find(a.name)
    if p is None:
        sys.exit("no persona named %s" % a.name)
    if p["name"].lower() == SERVER_SOLDIER.lower():
        sys.exit("refusing: %s is the dedicated server's own soldier (BFH_SERVER_SOLDIER)" % p["name"])
    players = [x for _, x in d.personas() if x["name"].lower() != SERVER_SOLDIER.lower()]
    if len(players) <= 1:
        sys.exit("refusing: %s is the last player" % p["name"])
    b1 = backup(a.accounts, a.backups)
    acc["personas"] = [x for x in acc["personas"] if x is not p]
    save(a.accounts, d.accounts)
    msg = "removed %s (id %s) from %s" % (p["name"], p["id"], os.path.basename(a.accounts))
    b2 = None
    if os.path.exists(a.magma_state):
        st = load(a.magma_state)
        if str(p["id"]) in st.get("personas", {}):
            b2 = backup(a.magma_state, a.backups)
            del st["personas"][str(p["id"])]
            save(a.magma_state, st, indent=1)
            msg += " and its Magma data"
    print(msg)
    print("backup:", ", ".join(x for x in (b1, b2) if x))
    if str(p["id"]) in d.seeds:
        print("note: its seed in bfh_stat_groups.json is left in place (seeds are shared test data)")


def cmd_set_password(d, a):
    refuse_if_running([("Blaze (port 10041)", 10041)])
    accs = d.accounts.get("accounts", [])
    acc = next((x for x in accs if str(x["user_id"]) == a.account or
                (x.get("email") and x["email"].lower() == a.account.lower())), None)
    if acc is None:
        sys.exit("no account with user_id or email %s" % a.account)
    if a.email is not None:
        acc["email"] = a.email
    if a.clear:
        acc.pop("password_hash", None)
        what = "cleared the password of"
    else:
        pw = getpass.getpass("new password: ")
        if len(pw) < 8:
            sys.exit("use at least 8 characters")
        if getpass.getpass("again: ") != pw:
            sys.exit("the two passwords differ")
        acc["password_hash"] = passwords.hash_password(pw)
        what = "set the password of"
    b = backup(a.accounts, a.backups)
    save(a.accounts, d.accounts)
    print("%s account %s%s" % (what, acc["user_id"], " (%s)" % acc["email"] if acc.get("email") else ""))
    if d.accounts.get("accept_any_token", True):
        print("note: accept_any_token is on, so a login with a launcher token still lands in the first account; "
              "set it to false for a public server")
    print("backup:", b)


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0], formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--accounts", default=os.path.join(HERE, "bfh_accounts.json"))
    ap.add_argument("--stat-groups", default=os.path.join(HERE, "bfh_stat_groups.json"))
    ap.add_argument("--magma-state", default=os.path.join(HERE, "..", "magma", "magma_state.json"))
    ap.add_argument("--backups", default=os.path.join(HERE, "backups"))
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="show every persona with its team, kit, level and look")
    p = sub.add_parser("add-account", help="add an empty account (one per person who plays)")
    p.add_argument("--id", type=int, help="its user_id (default: the next free id)")
    p.add_argument("--email", help="its email (the login name for MAIL/PASS logins)")
    p.add_argument("--session", action="append", help="launcher session id (+sessionId) that logs in to it; "
                   "written to Magma's magma_state.json (refused while Magma runs); may be given more than once")
    p = sub.add_parser("add-session", help="map launcher session id(s) (+sessionId) to an existing account")
    p.add_argument("name", nargs="+")
    p.add_argument("--account", required=True, help="user_id or email")
    p = sub.add_parser("add", help="add a player")
    p.add_argument("name")
    p.add_argument("--account", help="user_id or email of the account that gets the hero (required when there is "
                   "more than one account)")
    p.add_argument("--like", default="CoolerExample", help="persona to copy the look, loadout and stats from")
    p.add_argument("--team", type=int, choices=(1, 2))
    p.add_argument("--kit", type=int, choices=(0, 1, 2), help="0 Commando, 1 Soldier, 2 Gunner (GameLogicInit.con setKit)")
    p.add_argument("--no-magma", action="store_true", help="don't grant the look's items in magma_state.json")
    p.add_argument("--copy-progress", action="store_true",
                   help="also copy the template's missions, War Room and other stat groups (default: a new hero starts "
                   "with none, as a player's first hero does)")
    p.add_argument("--copy-look", action="store_true",
                   help="copy the template's look and loadout instead of the side/class starter set")
    p.add_argument("--start-valor", type=int, default=5000, help="Valor Points if Magma has no entry for the new hero "
                   "yet (match magma_server.py --start-valor)")
    p.add_argument("--start-keys", type=int, default=5, help="keys if Magma has no entry for the new hero yet "
                   "(match magma_server.py --start-keys)")
    p.add_argument("--start-chests", type=int, default=5, help="treasure chests if Magma has no entry for the new hero "
                   "yet (match magma_server.py --start-chests)")
    p = sub.add_parser("remove", help="remove a player")
    p.add_argument("name")
    p = sub.add_parser("set-password", help="set (or --clear) an account's password for MAIL/PASS logins")
    p.add_argument("account", help="user_id or email")
    p.add_argument("--email", help="also set the account's email (the login name)")
    p.add_argument("--clear", action="store_true")
    a = ap.parse_args(argv)
    if not os.path.exists(a.accounts):
        sys.exit("%s not found (copy bfh_accounts.example.json)" % a.accounts)
    d = Data(a)
    {"list": cmd_list, "add-account": cmd_add_account, "add-session": cmd_add_session, "add": cmd_add, "remove": cmd_remove, "set-password": cmd_set_password}[a.cmd](d, a)


if __name__ == "__main__":
    main()
