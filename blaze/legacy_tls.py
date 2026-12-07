"""
legacy_tls.py -- a small, dependency-free SSL 3.0 / TLS 1.0 *server* for old
EA DirtySDK "ProtoSSL" clients (Battlefield Heroes, BlazeSDK 3.19 / DirtySDK
8.18).

Why this exists
---------------
Modern OpenSSL builds (and therefore Python's ssl module) usually refuse
SSL 3.0 outright and make RC4 hard or impossible to enable. ssl3proxy.py tries
to unlock RC4 through OpenSSL's legacy provider, which only works on some
builds and never brings back SSL 3.0. This module implements the handful of
pieces the old client actually needs, in plain Python:

  * SSL 3.0 and TLS 1.0 record layer and handshake (server side)
  * RSA key exchange with TLS_RSA_WITH_RC4_128_SHA (0x0005) and
    TLS_RSA_WITH_RC4_128_MD5 (0x0004)
  * SSLv2-compatible ClientHello (some old clients open with one)
  * RSA key generation, a self-signed X.509 certificate, and PEM load/save

It is NOT a general-purpose or secure TLS stack (RC4 and SSL 3.0 are broken by
design). Use it only to talk to the old game client on your own network.

Usage
-----
    key, chain = legacy_tls.load_or_create_identity("certs", common_name="gosredirector.ea.com")
    conn = legacy_tls.LegacyTLSServerConnection(raw_socket, key, chain)
    conn.handshake()
    data = conn.recv(4096)       # socket-like API
    conn.sendall(b"...")
"""

from __future__ import annotations

import base64
import datetime as _dt
import hashlib
import hmac
import os
import secrets
import socket
import struct
import time
from pathlib import Path
from typing import List, Optional, Tuple

# --------------------------------------------------------------------------
# Constants
# --------------------------------------------------------------------------

SSL3 = 0x0300
TLS1 = 0x0301

CT_CHANGE_CIPHER_SPEC = 20
CT_ALERT = 21
CT_HANDSHAKE = 22
CT_APPLICATION_DATA = 23

HT_CLIENT_HELLO = 1
HT_SERVER_HELLO = 2
HT_CERTIFICATE = 11
HT_SERVER_HELLO_DONE = 14
HT_CLIENT_KEY_EXCHANGE = 16
HT_FINISHED = 20

# suite id -> (name, mac hash name, mac length)
SUITES = {
    0x0005: ("TLS_RSA_WITH_RC4_128_SHA", "sha1", 20),
    0x0004: ("TLS_RSA_WITH_RC4_128_MD5", "md5", 16),
}
# SSLv2 cipher-spec equivalents (3-byte codes) that map onto the suites above
SSL2_SPEC_TO_SUITE = {
    0x000005: 0x0005,
    0x000004: 0x0004,
    0x010080: 0x0004,  # SSL2_RC4_128_WITH_MD5 -> closest SSL3 suite
}

SUITE_NAMES = {
    0x0000: "NULL_WITH_NULL_NULL", 0x0001: "RSA_WITH_NULL_MD5", 0x0002: "RSA_WITH_NULL_SHA",
    0x0003: "RSA_EXPORT_WITH_RC4_40_MD5", 0x0004: "RSA_WITH_RC4_128_MD5", 0x0005: "RSA_WITH_RC4_128_SHA",
    0x0009: "RSA_WITH_DES_CBC_SHA", 0x000A: "RSA_WITH_3DES_EDE_CBC_SHA",
    0x002F: "RSA_WITH_AES_128_CBC_SHA", 0x0035: "RSA_WITH_AES_256_CBC_SHA",
    0x00FF: "EMPTY_RENEGOTIATION_INFO_SCSV",
}

MAX_FRAGMENT = 16384
MAX_HANDSHAKE_MESSAGE = 65536   # the client's ClientHello/ClientKeyExchange/Finished are a few hundred bytes


class LegacyTLSError(Exception):
    pass


# --------------------------------------------------------------------------
# RC4
# --------------------------------------------------------------------------

class RC4:
    def __init__(self, key: bytes):
        s = list(range(256))
        j = 0
        klen = len(key)
        for i in range(256):
            j = (j + s[i] + key[i % klen]) & 0xFF
            s[i], s[j] = s[j], s[i]
        self.s, self.i, self.j = s, 0, 0

    def crypt(self, data: bytes) -> bytes:
        s, i, j = self.s, self.i, self.j
        out = bytearray(len(data))
        for k, b in enumerate(data):
            i = (i + 1) & 0xFF
            j = (j + s[i]) & 0xFF
            s[i], s[j] = s[j], s[i]
            out[k] = b ^ s[(s[i] + s[j]) & 0xFF]
        self.i, self.j = i, j
        return bytes(out)


# --------------------------------------------------------------------------
# Minimal DER encoding / decoding
# --------------------------------------------------------------------------

def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def _der(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def _der_int(v: int) -> bytes:
    raw = v.to_bytes(max(1, (v.bit_length() + 8) // 8), "big")  # +8 keeps the sign bit clear
    return _der(0x02, raw)


def _der_seq(*items: bytes) -> bytes:
    return _der(0x30, b"".join(items))


def _der_set(*items: bytes) -> bytes:
    return _der(0x31, b"".join(items))


def _der_oid(dotted: str) -> bytes:
    parts = [int(p) for p in dotted.split(".")]
    body = bytearray([parts[0] * 40 + parts[1]])
    for p in parts[2:]:
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        body += bytes(reversed(chunk))
    return _der(0x06, bytes(body))


def _der_null() -> bytes:
    return b"\x05\x00"


def _der_read(buf: bytes, pos: int) -> Tuple[int, bytes, int]:
    """Returns (tag, body, next_pos)."""
    tag = buf[pos]
    pos += 1
    ln = buf[pos]
    pos += 1
    if ln & 0x80:
        nb = ln & 0x7F
        ln = int.from_bytes(buf[pos:pos + nb], "big")
        pos += nb
    return tag, buf[pos:pos + ln], pos + ln


def _der_children(body: bytes) -> List[Tuple[int, bytes]]:
    out, pos = [], 0
    while pos < len(body):
        tag, child, pos = _der_read(body, pos)
        out.append((tag, child))
    return out


OID_RSA_ENCRYPTION = "1.2.840.113549.1.1.1"
OID_SHA1_WITH_RSA = "1.2.840.113549.1.1.5"
OID_CN, OID_O, OID_OU, OID_C = "2.5.4.3", "2.5.4.10", "2.5.4.11", "2.5.4.6"
OID_ST, OID_L = "2.5.4.8", "2.5.4.7"

SHA1_DIGEST_INFO = bytes.fromhex("3021300906052b0e03021a05000414")


# --------------------------------------------------------------------------
# RSA
# --------------------------------------------------------------------------

def _is_probable_prime(n: int, rounds: int = 40) -> bool:
    if n < 2:
        return False
    small = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for p in small:
        if n % p == 0:
            return n == p
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for _ in range(rounds):
        a = secrets.randbelow(n - 3) + 2
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    return True


def _random_prime(bits: int) -> int:
    while True:
        c = secrets.randbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if _is_probable_prime(c):
            return c


class RSAKey:
    def __init__(self, n: int, e: int, d: int, p: int = 0, q: int = 0):
        self.n, self.e, self.d, self.p, self.q = n, e, d, p, q

    @property
    def size_bytes(self) -> int:
        return (self.n.bit_length() + 7) // 8

    @classmethod
    def generate(cls, bits: int = 1024, e: int = 65537) -> "RSAKey":
        while True:
            p = _random_prime(bits // 2)
            q = _random_prime(bits - bits // 2)
            if p == q:
                continue
            phi = (p - 1) * (q - 1)
            try:
                d = pow(e, -1, phi)
            except ValueError:
                continue
            n = p * q
            if n.bit_length() == bits:
                return cls(n, e, d, p, q)

    # -- PEM -------------------------------------------------------------
    def to_pem(self) -> str:
        p, q, d = self.p, self.q, self.d
        body = _der_seq(
            _der_int(0), _der_int(self.n), _der_int(self.e), _der_int(d), _der_int(p), _der_int(q),
            _der_int(d % (p - 1)), _der_int(d % (q - 1)), _der_int(pow(q, -1, p)),
        )
        return _pem("RSA PRIVATE KEY", body)

    @classmethod
    def from_pem(cls, text: str) -> "RSAKey":
        label, der = _pem_first(text, ("RSA PRIVATE KEY", "PRIVATE KEY"))
        if label == "PRIVATE KEY":  # PKCS#8 wrapper -> inner PKCS#1
            kids = _der_children(_der_read(der, 0)[1])
            der = kids[2][1]
        kids = _der_children(_der_read(der, 0)[1])
        ints = [int.from_bytes(b, "big") for t, b in kids if t == 0x02]
        _, n, e, d, p, q = ints[:6]
        return cls(n, e, d, p, q)

    # -- operations --------------------------------------------------------
    def public_key_der(self) -> bytes:
        return _der_seq(_der_int(self.n), _der_int(self.e))

    def decrypt_pkcs1_v15(self, ciphertext: bytes) -> Optional[bytes]:
        k = self.size_bytes
        if len(ciphertext) != k:
            return None
        m = pow(int.from_bytes(ciphertext, "big"), self.d, self.n).to_bytes(k, "big")
        if m[0] != 0 or m[1] != 2:
            return None
        sep = m.find(b"\x00", 2)
        if sep < 10:
            return None
        return m[sep + 1:]

    def sign_sha1(self, data: bytes) -> bytes:
        k = self.size_bytes
        t = SHA1_DIGEST_INFO + hashlib.sha1(data).digest()
        em = b"\x00\x01" + b"\xff" * (k - len(t) - 3) + b"\x00" + t
        return pow(int.from_bytes(em, "big"), self.d, self.n).to_bytes(k, "big")


def _pem(label: str, der: bytes) -> str:
    b64 = base64.b64encode(der).decode()
    lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


def _pem_all(text: str, label: str) -> List[bytes]:
    out = []
    begin, end = f"-----BEGIN {label}-----", f"-----END {label}-----"
    pos = 0
    while True:
        a = text.find(begin, pos)
        if a < 0:
            return out
        b = text.find(end, a)
        out.append(base64.b64decode("".join(text[a + len(begin):b].split())))
        pos = b + len(end)


def _pem_first(text: str, labels) -> Tuple[str, bytes]:
    for label in labels:
        found = _pem_all(text, label)
        if found:
            return label, found[0]
    raise LegacyTLSError(f"no PEM block of type {labels} found")


# --------------------------------------------------------------------------
# Self-signed certificate
# --------------------------------------------------------------------------

def _name_dn(dn: dict) -> bytes:
    """Builds an X.500 Name from a dict with keys C, ST, L, O, OU, CN (any subset),
    in the standard RDN order. Country is a PrintableString; the rest UTF8String."""
    rdns = []
    for key, oid, tag in (("C", OID_C, 0x13), ("ST", OID_ST, 0x0C), ("L", OID_L, 0x0C),
                          ("O", OID_O, 0x0C), ("OU", OID_OU, 0x0C), ("CN", OID_CN, 0x0C)):
        val = dn.get(key, "")
        if val:
            rdns.append(_der_set(_der_seq(_der_oid(oid), _der(tag, val.encode()))))
    return _der_seq(*rdns)


def _name(cn: str, o: str = "", ou: str = "", c: str = "") -> bytes:
    return _name_dn({"CN": cn, "O": o, "OU": ou, "C": c})


# The two certificate-authority idents that Battlefield Heroes' ProtoSSL trusts,
# read straight from BFHeroes.exe. Before the client checks a certificate's
# signature it requires the certificate's *issuer* to match one of these exactly
# (it compares C, ST, L, O and CN). A self-signed certificate whose issuer is our
# own name never matches, so the client rejects it before the signature-algorithm
# bypass is ever reached -- which is why a plain self-signed bypass certificate
# does not work. Issuing our certificate under this name clears that gate; the
# ProtoSSL signature-algorithm bypass then lets the (unmatchable) signature pass.
EA_CA_ISSUER = {
    "C": "US",
    "ST": "California",
    "L": "Redwood City",
    "O": "Electronic Arts, Inc.",
    "OU": "Online Technology Group",
    "CN": "OTG3 Certificate Authority",
}


def make_self_signed_cert(key: RSAKey, common_name: str, organization: str = "",
                          org_unit: str = "", country: str = "US",
                          protossl_bypass: bool = False, issuer: Optional[dict] = None) -> bytes:
    """Returns a DER X.509 v3 certificate (no extensions), signed sha1WithRSA.

    With protossl_bypass, the outer signatureAlgorithm OID is set to rsaEncryption
    (1.2.840.113549.1.1.1) instead of sha1WithRSA. The old ProtoSSL used by EA
    games (Battlefield Heroes included) does not recognise that OID as a hash
    algorithm, so _ParseCertificate leaves iHashSize at 0 and the later
    memcmp(signatureHash, computedHash, 0) trivially passes -- the client accepts
    the self-signed certificate without a client patch. This is the documented
    Aim4kill "Bug_OldProtoSSL" technique, and it only affects our own certificate.
    The TBSCertificate's inner signature field is left as sha1WithRSA and the
    signature itself is a real sha1 signature, so the certificate still parses
    normally everywhere else."""
    def utc(t: _dt.datetime) -> bytes:
        return _der(0x17, t.strftime("%y%m%d%H%M%SZ").encode())

    subject = _name(common_name, organization, org_unit, country)
    issuer_name = _name_dn(issuer) if issuer else subject
    sig_alg = _der_seq(_der_oid(OID_SHA1_WITH_RSA), _der_null())
    # The outer signatureAlgorithm is the one ProtoSSL reads to pick the hash.
    outer_sig_alg = _der_seq(_der_oid(OID_RSA_ENCRYPTION), _der_null()) if protossl_bypass else sig_alg
    spki = _der_seq(_der_seq(_der_oid(OID_RSA_ENCRYPTION), _der_null()),
                    _der(0x03, b"\x00" + key.public_key_der()))
    tbs = _der_seq(
        _der(0xA0, _der_int(2)),                         # v3
        _der_int(secrets.randbits(63) | 1),              # serial
        sig_alg,
        issuer_name,                                     # issuer (an EA CA when bypassing)
        _der_seq(utc(_dt.datetime(2005, 1, 1)), utc(_dt.datetime(2049, 12, 31, 23, 59, 59))),
        subject,                                         # subject
        spki,
    )
    sig = key.sign_sha1(tbs)
    return _der_seq(tbs, outer_sig_alg, _der(0x03, b"\x00" + sig))


def load_or_create_identity(cert_dir: str, common_name: str = "gosredirector.ea.com",
                            cert_path: Optional[str] = None, key_path: Optional[str] = None,
                            bits: int = 1024, organization: str = "BFH Private Server",
                            org_unit: str = "", protossl_bypass: bool = False,
                            log=print) -> Tuple[RSAKey, List[bytes]]:
    """Loads key + certificate chain from PEM files, or creates a self-signed pair
    in cert_dir (key.pem / cert.pem) the first time. Returns (key, [cert_der, ...])."""
    if cert_path or key_path:
        if not (cert_path and key_path):
            raise LegacyTLSError("give both --cert and --key, or neither")
        key = RSAKey.from_pem(Path(key_path).read_text())
        chain = _pem_all(Path(cert_path).read_text(), "CERTIFICATE")
        if not chain:
            raise LegacyTLSError(f"no CERTIFICATE block in {cert_path}")
        log(f"[tls] loaded key {key_path} ({key.n.bit_length()}-bit) and {len(chain)} cert(s) from {cert_path}")
        return key, chain

    d = Path(cert_dir)
    kp, cp = d / "key.pem", d / "cert.pem"
    if kp.exists() and cp.exists():
        key = RSAKey.from_pem(kp.read_text())
        chain = _pem_all(cp.read_text(), "CERTIFICATE")
        log(f"[tls] using existing {kp} / {cp}")
        return key, chain

    d.mkdir(parents=True, exist_ok=True)
    log(f"[tls] generating a {bits}-bit RSA key and self-signed certificate for CN={common_name}"
        + (" (ProtoSSL-bypass signature algorithm)" if protossl_bypass else "") + " ...")
    key = RSAKey.generate(bits)
    cert = make_self_signed_cert(key, common_name, organization, org_unit,
                                 protossl_bypass=protossl_bypass,
                                 issuer=EA_CA_ISSUER if protossl_bypass else None)
    kp.write_text(key.to_pem())
    cp.write_text(_pem("CERTIFICATE", cert))
    log(f"[tls] wrote {kp} and {cp}")
    return key, [cert]


# --------------------------------------------------------------------------
# Key derivation (SSL 3.0 and TLS 1.0)
# --------------------------------------------------------------------------

def _ssl3_hash_block(secret: bytes, seed: bytes, length: int) -> bytes:
    out = bytearray()
    i = 0
    while len(out) < length:
        label = bytes([0x41 + i]) * (i + 1)  # 'A', 'BB', 'CCC', ...
        out += hashlib.md5(secret + hashlib.sha1(label + secret + seed).digest()).digest()
        i += 1
    return bytes(out[:length])


def _p_hash(name: str, secret: bytes, seed: bytes, length: int) -> bytes:
    out = bytearray()
    a = seed
    while len(out) < length:
        a = hmac.new(secret, a, name).digest()
        out += hmac.new(secret, a + seed, name).digest()
    return bytes(out[:length])


def tls1_prf(secret: bytes, label: bytes, seed: bytes, length: int) -> bytes:
    half = (len(secret) + 1) // 2
    s1, s2 = secret[:half], secret[len(secret) - half:]
    md5 = _p_hash("md5", s1, label + seed, length)
    sha = _p_hash("sha1", s2, label + seed, length)
    return bytes(x ^ y for x, y in zip(md5, sha))


# --------------------------------------------------------------------------
# The connection
# --------------------------------------------------------------------------

class _CipherState:
    def __init__(self, version: int, mac_name: str, mac_secret: bytes, key: bytes):
        self.version = version
        self.mac_name = mac_name
        self.mac_secret = mac_secret
        self.rc4 = RC4(key)
        self.seq = 0
        self.mac_len = hashlib.new(mac_name).digest_size

    def _mac(self, ctype: int, data: bytes) -> bytes:
        seq = struct.pack(">Q", self.seq)
        if self.version == SSL3:
            pad_len = 48 if self.mac_name == "md5" else 40
            h = hashlib.new(self.mac_name)
            h.update(self.mac_secret + b"\x36" * pad_len + seq + bytes([ctype]) + struct.pack(">H", len(data)) + data)
            inner = h.digest()
            return hashlib.new(self.mac_name, self.mac_secret + b"\x5c" * pad_len + inner).digest()
        return hmac.new(self.mac_secret, seq + bytes([ctype]) + struct.pack(">HH", self.version, len(data)) + data,
                        self.mac_name).digest()

    def seal(self, ctype: int, data: bytes) -> bytes:
        mac = self._mac(ctype, data)
        self.seq += 1
        return self.rc4.crypt(data + mac)

    def open(self, ctype: int, data: bytes) -> bytes:
        plain = self.rc4.crypt(data)
        if len(plain) < self.mac_len:
            raise LegacyTLSError("record shorter than its MAC")
        body, mac = plain[:-self.mac_len], plain[-self.mac_len:]
        if not hmac.compare_digest(mac, self._mac(ctype, body)):
            raise LegacyTLSError("bad record MAC")
        self.seq += 1
        return body


class LegacyTLSServerConnection:
    """Wraps an accepted TCP socket. Call handshake(), then use recv/sendall."""

    def __init__(self, sock: socket.socket, key: RSAKey, cert_chain: List[bytes],
                 max_version: int = TLS1, min_version: int = SSL3,
                 suite_preference=(0x0005, 0x0004), log=print, name: str = "tls"):
        self.sock = sock
        self.key = key
        self.cert_chain = cert_chain
        self.max_version = max_version
        self.min_version = min_version
        self.suite_preference = suite_preference
        self.log = log
        self.name = name
        self.version = SSL3
        self.read_state: Optional[_CipherState] = None
        self.write_state: Optional[_CipherState] = None
        self._raw = bytearray()     # undecoded bytes from the socket
        self._hs_buf = bytearray()  # handshake message bytes not yet consumed
        self._app = bytearray()     # decrypted application data
        self._transcript = bytearray()
        self.closed = False
        self.suite = None
        self.client_version = None
        self.offered_suites: List[int] = []

    # -- low level ---------------------------------------------------------
    def _fill(self, n: int):
        while len(self._raw) < n:
            chunk = self.sock.recv(max(4096, n - len(self._raw)))
            if not chunk:
                raise ConnectionError("peer closed the connection")
            self._raw += chunk

    def _take(self, n: int) -> bytes:
        self._fill(n)
        out = bytes(self._raw[:n])
        del self._raw[:n]
        return out

    def _read_record(self) -> Tuple[int, bytes]:
        hdr = self._take(5)
        ctype, ver, ln = hdr[0], struct.unpack(">H", hdr[1:3])[0], struct.unpack(">H", hdr[3:5])[0]
        if ctype not in (20, 21, 22, 23):
            raise LegacyTLSError(f"not a TLS record (first bytes {hdr.hex()})")
        if ln > MAX_FRAGMENT + 2048:
            raise LegacyTLSError(f"record too long ({ln})")
        body = self._take(ln)
        if self.read_state is not None:
            body = self.read_state.open(ctype, body)
        if ctype == CT_ALERT:
            level, desc = (body[0], body[1]) if len(body) >= 2 else (0, 0)
            if desc == 0:  # close_notify
                self.closed = True
                raise ConnectionError("peer sent close_notify")
            raise LegacyTLSError(f"peer sent alert level={level} description={desc}")
        return ctype, body

    def _write_record(self, ctype: int, data: bytes):
        for off in range(0, max(len(data), 1), MAX_FRAGMENT):
            frag = data[off:off + MAX_FRAGMENT]
            if self.write_state is not None:
                frag = self.write_state.seal(ctype, frag)
            self.sock.sendall(bytes([ctype]) + struct.pack(">HH", self.version, len(frag)) + frag)

    def _send_alert(self, desc: int, level: int = 2):
        try:
            self._write_record(CT_ALERT, bytes([level, desc]))
        except Exception:
            pass

    def _read_handshake(self, expected: int) -> bytes:
        while len(self._hs_buf) < 4 or len(self._hs_buf) < 4 + int.from_bytes(self._hs_buf[1:4], "big"):
            ctype, body = self._read_record()
            if ctype != CT_HANDSHAKE:
                raise LegacyTLSError(f"expected handshake message {expected}, got record type {ctype}")
            self._hs_buf += body
            if len(self._hs_buf) > MAX_HANDSHAKE_MESSAGE:
                raise LegacyTLSError(f"handshake message too long ({len(self._hs_buf)} bytes buffered)")
        mtype = self._hs_buf[0]
        ln = int.from_bytes(self._hs_buf[1:4], "big")
        msg = bytes(self._hs_buf[:4 + ln])
        del self._hs_buf[:4 + ln]
        if mtype != expected:
            raise LegacyTLSError(f"expected handshake message {expected}, got {mtype}")
        return msg

    def _send_handshake(self, mtype: int, body: bytes):
        msg = bytes([mtype]) + len(body).to_bytes(3, "big") + body
        self._transcript += msg
        self._write_record(CT_HANDSHAKE, msg)

    # -- ClientHello parsing -----------------------------------------------
    def _read_client_hello(self) -> Tuple[int, bytes, List[int]]:
        self._fill(3)
        first = self._raw[0]
        if first & 0x80 and self._raw[2] == 0x01:
            # SSLv2-compatible ClientHello
            ln = ((self._raw[0] & 0x7F) << 8) | self._raw[1]
            raw = self._take(2 + ln)
            body = raw[2:]
            self._transcript += body
            ver = struct.unpack(">H", body[1:3])[0]
            cs_len, sid_len, ch_len = struct.unpack(">HHH", body[3:9])
            specs = body[9:9 + cs_len]
            challenge = body[9 + cs_len + sid_len:9 + cs_len + sid_len + ch_len]
            suites = []
            for i in range(0, len(specs), 3):
                code = int.from_bytes(specs[i:i + 3], "big")
                suites.append(SSL2_SPEC_TO_SUITE.get(code, code if code <= 0xFFFF else 0x10000 + code))
            client_random = challenge.rjust(32, b"\x00")[-32:]
            self.log(f"[{self.name}] SSLv2-format ClientHello, client version 0x{ver:04X}")
            return ver, client_random, suites

        msg = self._read_handshake(HT_CLIENT_HELLO)
        self._transcript += msg
        b = msg[4:]
        ver = struct.unpack(">H", b[0:2])[0]
        client_random = b[2:34]
        pos = 34
        sid_len = b[pos]
        pos += 1 + sid_len
        cs_len = struct.unpack(">H", b[pos:pos + 2])[0]
        pos += 2
        suites = [struct.unpack(">H", b[pos + i:pos + i + 2])[0] for i in range(0, cs_len, 2)]
        return ver, client_random, suites

    # -- handshake ---------------------------------------------------------
    def handshake(self):
        try:
            self._handshake()
        except LegacyTLSError:
            self._send_alert(40)  # handshake_failure
            raise

    def _handshake(self):
        client_ver, client_random, suites = self._read_client_hello()
        self.client_version = client_ver
        self.offered_suites = suites
        offered = ", ".join(SUITE_NAMES.get(s, f"0x{s:04X}") for s in suites)
        self.log(f"[{self.name}] ClientHello: version 0x{client_ver:04X}, suites: {offered}")

        if client_ver < self.min_version:
            raise LegacyTLSError(f"client version 0x{client_ver:04X} is older than SSL 3.0")
        self.version = min(client_ver, self.max_version)
        suite = next((s for s in self.suite_preference if s in suites), None)
        if suite is None:
            raise LegacyTLSError("client offered no RC4 suite this server supports (offered: " + offered + ")")
        self.suite = suite
        _, mac_name, mac_len = SUITES[suite]

        server_random = struct.pack(">I", int(time.time())) + os.urandom(28)
        session_id = os.urandom(32)

        self._send_handshake(HT_SERVER_HELLO, struct.pack(">H", self.version) + server_random +
                             bytes([len(session_id)]) + session_id + struct.pack(">H", suite) + b"\x00")
        certs = b"".join(len(c).to_bytes(3, "big") + c for c in self.cert_chain)
        self._send_handshake(HT_CERTIFICATE, len(certs).to_bytes(3, "big") + certs)
        self._send_handshake(HT_SERVER_HELLO_DONE, b"")

        # ClientKeyExchange
        msg = self._read_handshake(HT_CLIENT_KEY_EXCHANGE)
        self._transcript += msg
        enc = msg[4:]
        k = self.key.size_bytes
        if len(enc) == k + 2 and struct.unpack(">H", enc[:2])[0] == k:
            enc = enc[2:]  # TLS 1.0 length-prefixed form
        pre_master = self.key.decrypt_pkcs1_v15(enc)
        if pre_master is None or len(pre_master) != 48:
            self.log(f"[{self.name}] WARNING: could not decrypt the pre-master secret; "
                     "handshake will fail at Finished (wrong key/cert pair?)")
            pre_master = os.urandom(48)

        # Key derivation
        if self.version == SSL3:
            master = _ssl3_hash_block(pre_master, client_random + server_random, 48)
            key_block = _ssl3_hash_block(master, server_random + client_random, 2 * mac_len + 32)
        else:
            master = tls1_prf(pre_master, b"master secret", client_random + server_random, 48)
            key_block = tls1_prf(master, b"key expansion", server_random + client_random, 2 * mac_len + 32)
        c_mac, s_mac = key_block[:mac_len], key_block[mac_len:2 * mac_len]
        c_key, s_key = key_block[2 * mac_len:2 * mac_len + 16], key_block[2 * mac_len + 16:2 * mac_len + 32]
        self._master = master

        # ChangeCipherSpec from client
        ctype, body = self._read_record()
        if ctype != CT_CHANGE_CIPHER_SPEC:
            raise LegacyTLSError(f"expected ChangeCipherSpec, got record type {ctype}")
        self.read_state = _CipherState(self.version, mac_name, c_mac, c_key)

        # Client Finished
        expected = self._finished_verify(client=True)
        msg = self._read_handshake(HT_FINISHED)
        if not hmac.compare_digest(msg[4:], expected):
            raise LegacyTLSError("client Finished did not verify (key mismatch or transcript mismatch)")
        self._transcript += msg

        # Our ChangeCipherSpec + Finished
        self._write_record(CT_CHANGE_CIPHER_SPEC, b"\x01")
        self.write_state = _CipherState(self.version, mac_name, s_mac, s_key)
        fin = self._finished_verify(client=False)
        self._send_handshake(HT_FINISHED, fin)

        vname = "SSL 3.0" if self.version == SSL3 else "TLS 1.0"
        self.log(f"[{self.name}] handshake complete: {vname}, {SUITES[suite][0]}")

    def _finished_verify(self, client: bool) -> bytes:
        hs = bytes(self._transcript)
        m = self._master
        if self.version == SSL3:
            sender = b"CLNT" if client else b"SRVR"
            md5_in = hashlib.md5(hs + sender + m + b"\x36" * 48).digest()
            sha_in = hashlib.sha1(hs + sender + m + b"\x36" * 40).digest()
            return (hashlib.md5(m + b"\x5c" * 48 + md5_in).digest() +
                    hashlib.sha1(m + b"\x5c" * 40 + sha_in).digest())
        label = b"client finished" if client else b"server finished"
        return tls1_prf(m, label, hashlib.md5(hs).digest() + hashlib.sha1(hs).digest(), 12)

    # -- socket-like API -----------------------------------------------------
    def recv(self, n: int) -> bytes:
        while not self._app:
            if self.closed:
                return b""
            try:
                ctype, body = self._read_record()
            except ConnectionError:
                self.closed = True
                return b""
            if ctype == CT_APPLICATION_DATA:
                self._app += body
            elif ctype == CT_HANDSHAKE:
                # Renegotiation request (HelloRequest/ClientHello) -- politely refuse.
                self._send_alert(100, level=1)  # no_renegotiation (warning)
        out = bytes(self._app[:n])
        del self._app[:n]
        return out

    def sendall(self, data: bytes):
        self._write_record(CT_APPLICATION_DATA, bytes(data))

    def settimeout(self, t):
        self.sock.settimeout(t)

    def getpeername(self):
        return self.sock.getpeername()

    def close(self):
        if not self.closed and self.write_state is not None:
            self._send_alert(0, level=1)  # close_notify
        self.closed = True
        try:
            self.sock.close()
        except Exception:
            pass


def looks_like_tls(first_bytes: bytes) -> bool:
    """True if the first bytes on a fresh connection look like a TLS/SSL ClientHello
    (record type 0x16, or an SSLv2-format hello) rather than a plain Blaze header."""
    if len(first_bytes) < 3:
        return False
    if first_bytes[0] == 0x16 and first_bytes[1] == 0x03:
        return True
    if first_bytes[0] & 0x80 and first_bytes[2] == 0x01:
        return True
    return False
