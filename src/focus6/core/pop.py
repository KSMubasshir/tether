"""Proof of possession (PoP) for NLIP messages.

A mandate is useless without the holder's private key: every NLIP request is
signed by its sender over a digest of the *whole message* (text, intent, data
and every mandate/delegation token), the intended recipient, a timestamp and a
fresh nonce.  This gives

* sender authentication at the NLIP layer (independent of TLS termination),
* holder binding — a stolen mandate token cannot be replayed by another agent,
* integrity — tokens cannot be swapped between messages,
* replay protection — the receiver remembers nonces inside the time window,
* audit cross-linking — the PoP carries the sender's current audit-log head.

The PoP itself travels as an NLIP ``token`` submessage with subformat
``authentication_pop``; it is excluded from the digest it signs.
"""

from __future__ import annotations

import os
import threading
from typing import Any

from . import errors as E
from .canonical import (
    EncodingError,
    b64u_decode,
    b64u_encode,
    canonical_json,
    decode_compact,
    digest,
    encode_compact,
)
from .identity import Identity, verify_signature

POP_PREFIX = "pop1"
POP_SUBFORMAT = "authentication_pop"


def _is_pop(sm: dict) -> bool:
    return str(sm.get("format", "")).lower() == "token" and str(sm.get("subformat", "")).lower() in (POP_SUBFORMAT, "authorization_pop")


def message_digest(msg_dict: dict) -> str:
    """Digest of an NLIP message (as a dict) with PoP submessages removed."""
    m = dict(msg_dict)
    m = {str(k).lower(): v for k, v in m.items()}
    normalized = [{str(k).lower(): v for k, v in s.items()} for s in (m.get("submessages") or [])]
    if sum(_is_pop(s) for s in normalized) > 1:
        raise ValueError("duplicate PoP tokens")
    subs = [s for s in normalized if not _is_pop(s)]
    if subs:
        m["submessages"] = subs
    else:
        m.pop("submessages", None)
    m = {k: v for k, v in m.items() if v is not None}
    m["submessages"] = [{k: v for k, v in s.items() if v is not None} for s in m.get("submessages", [])]
    return digest(m)


def make_pop(
    identity: Identity,
    audience: str,
    msg_digest: str,
    *,
    log_head: dict | None = None,
    clock,
) -> str:
    body = {
        "kid": identity.did,
        "aud": audience,
        "ts": int(clock()),
        "nonce": b64u_encode(os.urandom(16)),
        "msg": msg_digest,
        "lh": log_head,
    }
    sig = b64u_encode(identity.sign(canonical_json(body)))
    return encode_compact(POP_PREFIX, {**body, "sig": sig})


class ReplayCache:
    def __init__(self, window: int = 120):
        self.window = window
        self._seen: dict[str, int] = {}
        self._lock = threading.Lock()

    def check_and_add(self, nonce: str, ts: int, now: int) -> bool:
        with self._lock:
            if len(self._seen) > 10_000:
                self._seen = {n: t for n, t in self._seen.items() if t > now - 2 * self.window}
            if nonce in self._seen:
                return False
            self._seen[nonce] = ts
            return True


def verify_pop(
    token: str | None,
    *,
    audience: str,
    msg_digest: str,
    replay: ReplayCache | None,
    clock,
    window: int = 120,
) -> dict[str, Any]:
    """Verify a PoP token; returns its body (``kid`` is the authenticated sender)."""
    if replay is None:
        raise E.MandateError(E.POP_INVALID, "replay cache required")
    if not token:
        raise E.MandateError(E.POP_MISSING, "message is not signed by its sender")
    try:
        body = decode_compact(POP_PREFIX, token)
        sig = b64u_decode(body.pop("sig"))
        kid = body["kid"]
    except (EncodingError, KeyError, AttributeError, TypeError) as e:
        raise E.MandateError(E.POP_INVALID, f"malformed PoP: {e}") from e
    if set(body) != {"kid", "aud", "ts", "nonce", "msg", "lh"}:
        raise E.MandateError(E.POP_INVALID, "unexpected PoP fields")
    if not verify_signature(kid, canonical_json(body), sig):
        raise E.MandateError(E.POP_INVALID, "PoP signature does not verify")
    if body["aud"] != audience:
        raise E.MandateError(E.POP_INVALID, "PoP addressed to a different agent")
    if body["msg"] != msg_digest:
        raise E.MandateError(E.POP_INVALID, "message was modified after signing")
    now = int(clock())
    if not isinstance(body["ts"], int) or abs(now - body["ts"]) > window:
        raise E.MandateError(E.POP_STALE, f"PoP timestamp outside ±{window}s window")
    if replay is not None and not replay.check_and_add(body["nonce"], body["ts"], now):
        raise E.MandateError(E.POP_REPLAY, "nonce already used")
    return body


class SQLiteReplayCache:
    """Durable replay protection across process restarts."""
    def __init__(self, path: str, window: int = 120):
        import sqlite3
        self.path, self.window = str(path), window
        with sqlite3.connect(self.path) as db:
            db.execute("CREATE TABLE IF NOT EXISTS nonces (nonce TEXT PRIMARY KEY, expiry INTEGER NOT NULL)")

    def check_and_add(self, nonce: str, ts: int, now: int) -> bool:
        import sqlite3
        with sqlite3.connect(self.path, timeout=30) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("DELETE FROM nonces WHERE expiry < ?", (now,))
            try:
                db.execute("INSERT INTO nonces VALUES (?, ?)", (nonce, ts + self.window))
            except sqlite3.IntegrityError:
                return False
            return True
