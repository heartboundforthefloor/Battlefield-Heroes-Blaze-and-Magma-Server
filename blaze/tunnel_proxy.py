#!/usr/bin/env python3
"""
tunnel_proxy.py -- lets a stock BFH client (Blaze game sockets on) join our dedicated
server, which runs with Blaze game sockets off and speaks plain Refractor UDP.

A retail client that finishes matchmaking does not talk Refractor to the server
directly. It opens a DirtySDK ConnApi link to the game's host (HNET address):

    UDP datagram = u16 BE word counter + RC4(payload)           (ProtoTunnel)
      payload    = u16 (len<<4 | port) + sub-packet              (port 0 = game link)
      sub-packet = u32 seq + u32 ack + NetGameLink packet       (CommUDP)
      NetGameLink= body + [12-byte sync] + kind byte            (kind 7 data, 0x40 sync flag)
      body       = the Refractor packet our server already speaks

plus a tunnel control handshake before any of that:

    client: 0067 00c0 00 <client id> 00000000 01 <connident> <client id>
    host:   0067 0080 00 <host id>   01000000 02 <connident>

The RC4 key is "%08x-%08x-%s" % (lower id, higher id, game UUID); both directions
use the same keystream, each from its own word position (the counter in front).
The ids are the client's NetHash (BFHeroes.exe 0x99fa40) of the persona names:
the client's own persona and the host's Blaze user ("GameServer"). For example:
NetHash("CoolerExample") = 2b3580bc, NetHash("GameServer") = ee1ab635,
NetHash("Example") = bef642e2.

This proxy plays the host's side: it answers the control handshake, the CommUDP
connect, acks and syncs the way Phoenix's servers did (both_together.pcapng,
185.167.61.250:63800), unwraps the Refractor bodies and sends them to the real
server from one UDP socket per client, and wraps the server's replies back.
A sender whose first packet is not a tunnel INIT (e.g. a client with Blaze game
sockets off) is passed through unchanged.

Run standalone:
    python tunnel_proxy.py --listen 18569 --target 127.0.0.1:18568 --names CoolerExample,Example
or from bfh_blaze_server.py with BFH_TUNNEL_PROXY=1 (see there).
"""
from __future__ import annotations

import argparse
import os
import select
import socket
import struct
import threading
import time
from typing import Callable, Dict, Iterable, List, Optional, Tuple

# ---------------------------------------------------------------- NetHash (client 0x99fa40)
_NH_MUL = 0x1a042e5b
_NH_TAB = (0x28a74349, 0x37aac989, 0x0a1bb3fb, 0x07cf29a1, 0x373ffd6b, 0x061b514d, 0x206bf9d5, 0x2e405531,
           0x07b76bb5, 0x2f478557, 0x33e08817, 0x1b1f6eef, 0x2c92a617, 0x2b5d8e15, 0x19b34415, 0x1efbf11f)


def nethash(name: str) -> int:
    h = 0
    for i, c in enumerate(name.encode("latin-1", "replace")):
        if i % 16 == 0:
            h = (h * _NH_MUL) & 0xFFFFFFFF
        h = (h + c * _NH_TAB[i % 16]) & 0xFFFFFFFF
    return h


def tunnel_key(id_a: int, id_b: int, uuid: str) -> bytes:
    lo, hi = sorted((id_a & 0xFFFFFFFF, id_b & 0xFFFFFFFF))
    return ("%08x-%08x-%s" % (lo, hi, uuid)).encode()


# ---------------------------------------------------------------- RC4 keystream, addressable
class Keystream:
    """One RC4 stream shared by both directions; bytes before `trim_below` are dropped."""

    def __init__(self, key: bytes):
        S = list(range(256))
        j = 0
        for i in range(256):
            j = (j + S[i] + key[i % len(key)]) & 0xFF
            S[i], S[j] = S[j], S[i]
        self.S, self.i, self.j = S, 0, 0
        self.base = 0              # absolute byte position of buf[0]
        self.buf = bytearray()

    def _gen(self, n: int):
        S, i, j = self.S, self.i, self.j
        out = bytearray(n)
        for k in range(n):
            i = (i + 1) & 0xFF
            j = (j + S[i]) & 0xFF
            S[i], S[j] = S[j], S[i]
            out[k] = S[(S[i] + S[j]) & 0xFF]
        self.i, self.j = i, j
        self.buf += out

    def xor(self, pos: int, data: bytes) -> Optional[bytes]:
        if pos < self.base:
            return None            # too old (trimmed)
        end = pos + len(data)
        have = self.base + len(self.buf)
        if end > have:
            self._gen(end - have)
        off = pos - self.base
        ks = self.buf[off:off + len(data)]
        return bytes(a ^ b for a, b in zip(data, ks))

    def trim_below(self, pos: int):
        cut = pos - self.base
        if cut > 65536:
            del self.buf[:cut]
            self.base = pos


def advance(words: int, plain_len: int) -> int:
    return words + (plain_len >> 2) + (1 if plain_len & 3 else 0)


SYNC_SIZE = 12
KIND_DATA = 0x07
KIND_SYNC = 0x40
CTRL_INIT = b"\x00\x67\x00\xc0"
SEQ_NONE = 0x00FFFFFF


def _ms() -> int:
    return int(time.monotonic() * 1000) & 0xFFFFFFFF


class TunnelClient:
    def __init__(self, proxy: "TunnelProxy", addr, key: bytes, name: str, host_id: int, init_words: int):
        self.proxy, self.addr, self.name, self.host_id = proxy, addr, name, host_id
        self.key = key
        self.ks = Keystream(key)
        self.connident: Optional[bytes] = None
        self.rx_hi = init_words           # highest absolute rx word position seen
        self.tx_words = advance(init_words, 22)   # Phoenix started its counter after the client's INIT
        self.rx_rel: Optional[int] = None  # last reliable seq received in order
        self.tx_rel_next = 0x100           # next reliable seq we send
        self.tx_rel_pending: Optional[Tuple[int, bytes]] = None  # (seq, payload) not acked yet
        self.tx_rel_sent_at = 0.0
        self.tx_unrel = 0x80
        self.remote_tick: Optional[int] = None
        self.last_sync_tx = 0.0
        self.next_rel_sync = 0.0
        self.last_rx = time.monotonic()
        self.up: Optional[socket.socket] = None
        self.stats = {"rx": 0, "tx": 0, "up": 0, "down": 0}
        self.last_up = self.last_down = 0.0

    # ---- crypto framing
    def rx_words(self, counter: int) -> int:
        """Absolute word position for a received u16 counter (handles wrap)."""
        cand = (self.rx_hi & ~0xFFFF) | counter
        if cand < self.rx_hi - 0x8000:
            cand += 0x10000
        elif cand > self.rx_hi + 0x8000:
            cand -= 0x10000
        if cand > self.rx_hi:
            self.rx_hi = cand
        return cand

    def decrypt(self, data: bytes) -> Optional[bytes]:
        w = self.rx_words(int.from_bytes(data[:2], "big"))
        pt = self.ks.xor(4 * w, data[2:])
        self.ks.trim_below(4 * min(self.rx_hi, self.tx_words) - 65536)
        return pt

    def send_plain(self, pt: bytes):
        w = self.tx_words
        ct = self.ks.xor(4 * w, pt)
        self.tx_words = advance(w, len(pt))
        self.proxy.sock.sendto((w & 0xFFFF).to_bytes(2, "big") + ct, self.addr)
        self.stats["tx"] += 1

    def send_link(self, seq: int, payload: bytes):
        body = struct.pack(">II", seq, SEQ_NONE if self.rx_rel is None else self.rx_rel) + payload
        self.send_plain(struct.pack(">H", (len(body) << 4) | 0) + body)

    # ---- NetGameLink sync block: echo(remote tick) repl(our tick) late(u16) count(u8) size(u8)
    def sync_block(self) -> bytes:
        now = _ms()
        echo = self.remote_tick if self.remote_tick is not None else now
        return struct.pack(">IIHBB", echo, now, 0x20, 1, SYNC_SIZE)

    def send_ack(self):
        self.send_link(self.tx_rel_next, b"")

    def send_rel_sync(self):
        seq = self.tx_rel_next
        self.tx_rel_next += 1
        self.tx_rel_pending = (seq, None)
        self.tx_rel_sent_at = time.monotonic()
        self.send_link(seq, self.sync_block() + bytes([KIND_SYNC]))

    def send_data(self, body: bytes):
        now = time.monotonic()
        if now - self.last_sync_tx > 0.5:
            self.last_sync_tx = now
            payload = body + self.sync_block() + bytes([KIND_DATA | KIND_SYNC])
        else:
            payload = body + bytes([KIND_DATA])
        seq = self.tx_unrel
        self.tx_unrel = 0x80 if self.tx_unrel >= 0xFF else self.tx_unrel + 1
        self.send_link(seq, payload)
        self.stats["down"] += 1
        self.last_down = now

    # ---- receive
    def new_session_init(self, data: bytes) -> bool:
        """True if this is a tunnel INIT of a NEW session from the same address (the client was restarted). Its
        counter starts again near 0, so it is decrypted at its own position, not after our rx position."""
        if len(data) != 24 or self.connident is None:
            return False
        w = int.from_bytes(data[:2], "big")
        ks = self.ks if self.ks.base <= 4 * w else Keystream(self.key)
        pt = ks.xor(4 * w, data[2:])
        return pt is not None and pt[:4] == CTRL_INIT and pt[14:18] != self.connident

    def on_packet(self, data: bytes):
        self.last_rx = time.monotonic()
        self.stats["rx"] += 1
        pt = self.decrypt(data)
        if not pt or len(pt) < 2:
            return
        if pt[:4] == CTRL_INIT:
            self.answer_init(pt)
            return
        off = 0
        while off + 2 <= len(pt):
            hdr = struct.unpack_from(">H", pt, off)[0]
            ln, port = hdr >> 4, hdr & 15
            sub = pt[off + 2:off + 2 + ln]
            off += 2 + ln
            if port != 0 or len(sub) < 8:
                self.proxy.log(f"{self.tag()} sub-packet port {port} len {len(sub)} ignored: {pt[:24].hex()}")
                continue
            self.on_link(sub)

    def answer_init(self, pt: bytes):
        connident = pt[14:18]
        if self.connident is None:
            self.connident = connident
        reply = b"\x00\x67\x00\x80\x00" + struct.pack(">I", self.host_id) + b"\x01\x00\x00\x00\x02" + connident
        self.send_plain(reply)

    def on_link(self, sub: bytes):
        seq, ack = struct.unpack_from(">II", sub, 0)
        payload = sub[8:]
        if self.tx_rel_pending and ack != SEQ_NONE and ack >= self.tx_rel_pending[0]:
            self.tx_rel_pending = None
        if not payload:                       # pure ack / connect
            if self.up is None:
                self.open_upstream()
                self.proxy.log(f"{self.tag()} link up")
                self.send_ack()
                self.send_rel_sync()
            return
        if seq >= 0x100:                      # reliable
            if self.rx_rel is None or seq == self.rx_rel + 1:
                self.rx_rel = seq
                self.on_ngl(payload)
            self.send_ack()
            return
        self.on_ngl(payload)                  # unreliable (0x80..0xff)

    def on_ngl(self, p: bytes):
        kind = p[-1]
        body = p[:-1]
        if kind & KIND_SYNC and len(body) >= SYNC_SIZE and body[-1] == SYNC_SIZE:
            sync = body[-SYNC_SIZE:]
            body = body[:-SYNC_SIZE]
            self.remote_tick = struct.unpack_from(">I", sync, 4)[0]
        k = kind & 0x3F
        if not body:
            return
        if k == KIND_DATA:
            if self.up is None:
                self.open_upstream()
            self.up.send(body)
            self.stats["up"] += 1
            self.last_up = time.monotonic()
        else:
            self.proxy.log(f"{self.tag()} NetGameLink kind {kind:#x} len {len(body)} not forwarded: {body[:16].hex()}")

    def open_upstream(self):
        if self.up is None:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.bind((self.proxy.upstream_bind, 0))
            s.connect(self.proxy.target)
            s.setblocking(False)
            self.up = s
            self.proxy.up_map[s.fileno()] = self

    def tick(self, now: float):
        for what in ("up", "down"):            # note when game data stops in one direction
            last = getattr(self, "last_" + what)
            flag = "_quiet_" + what
            if last and now - last > 3 and not getattr(self, flag, False):
                setattr(self, flag, True)
                self.proxy.log(f"[tunnel] {time.strftime('%H:%M:%S')} {self.tag()} no game data {what} for 3 s; "
                               f"{self.stats} words rx {self.rx_hi} tx {self.tx_words}")
            elif last and now - last < 1 and getattr(self, flag, False):
                setattr(self, flag, False)
                self.proxy.log(f"[tunnel] {time.strftime('%H:%M:%S')} {self.tag()} game data {what} again")
        if self.tx_rel_pending and now - self.tx_rel_sent_at > 0.25:   # resend our reliable sync
            seq = self.tx_rel_pending[0]
            self.tx_rel_sent_at = now
            self.send_link(seq, self.sync_block() + bytes([KIND_SYNC]))
        if self.up is not None and not self.tx_rel_pending and now >= self.next_rel_sync:
            self.next_rel_sync = now + 1.0
            self.send_rel_sync()

    def close(self):
        if self.up is not None:
            self.proxy.up_map.pop(self.up.fileno(), None)
            self.up.close()
            self.up = None

    def tag(self) -> str:
        return f"[tunnel {self.addr[0]}:{self.addr[1]} {self.name}]"


class PlainClient:
    """A sender whose first packet was not a tunnel INIT: relay as-is."""

    def __init__(self, proxy: "TunnelProxy", addr):
        self.proxy, self.addr = proxy, addr
        self.last_rx = time.monotonic()
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.bind((proxy.upstream_bind, 0))
        s.connect(proxy.target)
        s.setblocking(False)
        self.up = s
        proxy.up_map[s.fileno()] = self
        self.name = "plain"
        self.stats = {"rx": 0, "tx": 0, "up": 0, "down": 0}

    def on_packet(self, data: bytes):
        self.last_rx = time.monotonic()
        self.stats["rx"] += 1
        self.stats["up"] += 1
        self.up.send(data)

    def send_data(self, body: bytes):
        self.proxy.sock.sendto(body, self.addr)
        self.stats["down"] += 1

    def tick(self, now: float):
        pass

    def close(self):
        self.proxy.up_map.pop(self.up.fileno(), None)
        self.up.close()


class TunnelProxy:
    """games_fn() -> [(uuid, host_name)], names_fn() -> candidate client persona names."""

    def __init__(self, listen: Tuple[str, int], target: Tuple[str, int],
                 games_fn: Callable[[], Iterable[Tuple[str, str]]], names_fn: Callable[[], Iterable[str]],
                 log: Callable[[str], None] = print, idle_timeout: float = 60.0,
                 max_clients: int = 64, max_clients_per_ip: int = 8, identify_per_sec: int = 200):
        self.listen, self.target = listen, target
        # Each client holds an upstream socket, and identifying a new sender costs a keystream per
        # persona: cap both so spoofed or junk UDP can't exhaust sockets or CPU.
        self.max_clients, self.max_clients_per_ip = max_clients, max_clients_per_ip
        self.identify_per_sec = identify_per_sec
        self._ident_window, self._ident_count = 0, 0
        self.refused = 0
        self.games_fn, self.names_fn, self.log = games_fn, names_fn, log
        self.idle_timeout = idle_timeout
        self.upstream_bind = "127.0.0.1" if target[0].startswith("127.") else "0.0.0.0"
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        if os.name != "nt":  # on Windows SO_REUSEADDR lets another program take over the port
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(listen)
        self.sock.setblocking(False)
        self.clients: Dict[tuple, object] = {}
        self.up_map: Dict[int, object] = {}
        self.unknown_tries: Dict[tuple, int] = {}

    def identify(self, addr, data: bytes):
        if len(data) != 24:
            return None
        ct = data[2:]
        words = int.from_bytes(data[:2], "big")
        for uuid, host_name in self.games_fn():
            hid = nethash(host_name)
            for name in self.names_fn():
                cid = nethash(name)
                key = tunnel_key(cid, hid, uuid)
                ks = Keystream(key)
                pt = ks.xor(4 * words, ct)
                if pt[:4] == CTRL_INIT and pt[5:9] == struct.pack(">I", cid):
                    self.log(f"[tunnel] {addr[0]}:{addr[1]} is '{name}' (id {cid:08x}), host '{host_name}' "
                             f"(id {hid:08x}), game {uuid}")
                    return TunnelClient(self, addr, key, name, hid, words)
        return None

    def on_datagram(self, data: bytes, addr):
        c = self.clients.get(addr)
        if isinstance(c, TunnelClient) and c.new_session_init(data):
            self.log(f"[tunnel] {time.strftime('%H:%M:%S')} {c.tag()} new session from the same address "
                     f"(client restarted): dropping the old one; {c.stats}")
            c.close()
            del self.clients[addr]
            c = None
        if c is None:
            if len(self.clients) >= self.max_clients or \
                    sum(1 for a in self.clients if a[0] == addr[0]) >= self.max_clients_per_ip:
                self.refused += 1
                if self.refused in (1, 10, 100) or self.refused % 1000 == 0:
                    self.log(f"[tunnel] client limit reached ({self.max_clients} total, {self.max_clients_per_ip} "
                             f"per address); dropped packets from new senders: {self.refused}")
                return
            sec = int(time.monotonic())
            if sec != self._ident_window:
                self._ident_window, self._ident_count = sec, 0
            self._ident_count += 1
            if self._ident_count > self.identify_per_sec:
                return
            if len(self.unknown_tries) > 4096:
                self.unknown_tries.clear()
            c = self.identify(addr, data)
            if c is None:
                n = self.unknown_tries.get(addr, 0) + 1
                self.unknown_tries[addr] = n
                if len(data) == 24 and n < 5:
                    self.log(f"[tunnel] {addr[0]}:{addr[1]}: 24-byte packet matches no known persona/game, "
                             f"try {n}; packet {data.hex()}")
                    return
                c = PlainClient(self, addr)
                self.log(f"[tunnel] {addr[0]}:{addr[1]}: not a tunnel client, relaying as plain UDP")
            self.unknown_tries.pop(addr, None)
            self.clients[addr] = c
        c.on_packet(data)

    def run(self):
        self.log(f"[tunnel] listening on {self.listen[0]}:{self.listen[1]} -> server {self.target[0]}:{self.target[1]}")
        last_stats = time.monotonic()
        while True:
            fds = [self.sock] + [c.up for c in self.clients.values() if c.up is not None]
            r, _, _ = select.select(fds, [], [], 0.05)
            for s in r:
                if s is self.sock:
                    while True:
                        try:
                            data, addr = self.sock.recvfrom(65535)
                        except (BlockingIOError, ConnectionResetError, OSError):
                            break
                        try:
                            self.on_datagram(data, addr)
                        except Exception as e:  # keep the proxy alive
                            self.log(f"[tunnel] error on packet from {addr}: {e!r}")
                else:
                    c = self.up_map.get(s.fileno())
                    while c is not None:
                        try:
                            data = s.recv(65535)
                        except (BlockingIOError, ConnectionRefusedError, OSError):
                            break
                        try:
                            c.send_data(data)
                        except Exception as e:
                            self.log(f"[tunnel] error sending to {c.addr}: {e!r}")
                            break
            now = time.monotonic()
            for addr, c in list(self.clients.items()):
                try:
                    c.tick(now)
                except Exception as e:
                    self.log(f"[tunnel] tick error {addr}: {e!r}")
                if now - c.last_rx > self.idle_timeout:
                    self.log(f"[tunnel] {time.strftime('%H:%M:%S')} {addr[0]}:{addr[1]} ({c.name}) idle "
                             f"{self.idle_timeout:.0f} s, dropped; {c.stats}")
                    c.close()
                    del self.clients[addr]
            if now - last_stats > 10 and self.clients:
                last_stats = now
                for addr, c in self.clients.items():
                    extra = (f" words rx {c.rx_hi} tx {c.tx_words} rel rx {c.rx_rel} tx {c.tx_rel_next}"
                             if isinstance(c, TunnelClient) else "")
                    self.log(f"[tunnel] {time.strftime('%H:%M:%S')} {addr[0]}:{addr[1]} {c.name}: {c.stats}{extra}")

    def start_thread(self) -> threading.Thread:
        t = threading.Thread(target=self.run, name="tunnel-proxy", daemon=True)
        t.start()
        return t


def _selftest():
    assert nethash("CoolerExample") == 0x2b3580bc
    assert nethash("GameServer") == 0xee1ab635
    assert nethash("Example") == 0xbef642e2
    assert tunnel_key(0xee1ab635, 0x2b3580bc, "u") == b"2b3580bc-ee1ab635-u"
    a, b = Keystream(b"k"), Keystream(b"k")
    assert b.xor(400, a.xor(400, b"hello")) == b"hello"
    print("tunnel_proxy self-test OK")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--listen", type=int, default=18569)
    ap.add_argument("--bind", default="0.0.0.0")
    ap.add_argument("--target", default="127.0.0.1:18568")
    ap.add_argument("--uuid", default="f5193367-c991-4429-aee4-8d5f3adab938")
    ap.add_argument("--host-name", default="GameServer")
    ap.add_argument("--names", default="", help="comma-separated client persona names")
    ap.add_argument("--selftest", action="store_true")
    a = ap.parse_args()
    if a.selftest:
        _selftest()
        return
    th, tp = a.target.rsplit(":", 1)
    names = [n for n in a.names.split(",") if n]
    TunnelProxy((a.bind, a.listen), (th, int(tp)), lambda: [(a.uuid, a.host_name)], lambda: names).run()


if __name__ == "__main__":
    main()
