"""Password and token hashing for bfh_accounts.json (standard library only).

Passwords are stored as PBKDF2-HMAC-SHA256 with a random 16-byte salt:

    "password_hash": "pbkdf2_sha256$600000$<salt b64>$<hash b64>"

Launcher tokens are long random strings, so they are stored as a plain SHA-256
digest ("sha256:<hex>"), which is enough to stop a leaked accounts file from
being replayed as a login.

An accounts file written by an older version keeps "password" (plaintext) and
raw tokens. AccountStore hashes them the first time it loads the file and
rewrites it without the plaintext (see migrate_account()).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os

ALGO = "pbkdf2_sha256"
ITERATIONS = 600_000      # OWASP 2023 guidance for PBKDF2-HMAC-SHA256
TOKEN_PREFIX = "sha256:"


def _b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def hash_password(password: str, iterations: int = ITERATIONS, salt: bytes | None = None) -> str:
    salt = salt if salt is not None else os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return f"{ALGO}${iterations}${_b64(salt)}${_b64(dk)}"


def verify_password(password: str, stored: str) -> bool:
    """True if password matches a hash made by hash_password(). Constant-time compare."""
    try:
        algo, iters, salt_b64, hash_b64 = stored.split("$")
        if algo != ALGO:
            return False
        iters = int(iters)
        if not 1000 <= iters <= 10_000_000:
            return False
        salt, want = base64.b64decode(salt_b64), base64.b64decode(hash_b64)
    except (ValueError, TypeError):
        return False
    got = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters)
    return hmac.compare_digest(got, want)


def hash_token(token: str) -> str:
    return TOKEN_PREFIX + hashlib.sha256(token.encode("utf-8")).hexdigest()


def is_hashed_token(t: str) -> bool:
    return t.startswith(TOKEN_PREFIX) and len(t) == len(TOKEN_PREFIX) + 64


def token_matches(token: str, stored_hashes) -> bool:
    if not token:
        return False
    h = hash_token(token)
    found = False
    for s in stored_hashes:
        found |= hmac.compare_digest(h, s)
    return found


def migrate_account(a: dict) -> bool:
    """Hash a plaintext "password" and raw "tokens" in one account dict, in place.
    Returns True if anything changed (the caller should then save the file)."""
    changed = False
    pw = a.pop("password", None)
    if pw:
        a["password_hash"] = hash_password(pw)
        changed = True
    elif pw is not None:
        changed = True  # drop the empty "password" key
    toks = a.get("tokens") or []
    new = [t if is_hashed_token(t) else hash_token(t) for t in toks]
    if new != toks:
        a["tokens"] = new
        changed = True
    return changed
