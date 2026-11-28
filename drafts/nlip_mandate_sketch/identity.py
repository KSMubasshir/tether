"""Agent and principal identities: Ed25519 keys named by W3C ``did:key`` identifiers.

A ``did:key`` is self-certifying: the DID *is* the public key, so a verifier can
check a signature from the DID alone, without a directory lookup.  This matches
NLIP's peer-to-peer model where agents from different organisations meet
without a shared identity provider.
"""

from __future__ import annotations

import hashlib
from functools import lru_cache

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_ED25519_MULTICODEC = b"\xed\x01"
DID_KEY_PREFIX = "did:key:z"


def b58encode(data: bytes) -> str:
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = _B58[r] + out
    pad = len(data) - len(data.lstrip(b"\0"))
    return "1" * pad + out


def b58decode(text: str) -> bytes:
    n = 0
    for ch in text:
        idx = _B58.find(ch)
        if idx < 0:
            raise ValueError("invalid base58 character")
        n = n * 58 + idx
    body = n.to_bytes((n.bit_length() + 7) // 8, "big") if n else b""
    pad = len(text) - len(text.lstrip("1"))
    return b"\0" * pad + body


def did_from_public_bytes(pub: bytes) -> str:
    return DID_KEY_PREFIX + b58encode(_ED25519_MULTICODEC + pub)


@lru_cache(maxsize=4096)
def public_key_from_did(did: str) -> Ed25519PublicKey:
    if not isinstance(did, str) or not did.startswith(DID_KEY_PREFIX):
        raise ValueError(f"unsupported DID method: {did!r}")
    raw = b58decode(did[len(DID_KEY_PREFIX) :])
    if len(raw) != 34 or raw[:2] != _ED25519_MULTICODEC:
        raise ValueError("not an Ed25519 did:key")
    return Ed25519PublicKey.from_public_bytes(raw[2:])


def verify_signature(did: str, data: bytes, signature: bytes) -> bool:
    try:
        public_key_from_did(did).verify(signature, data)
        return True
    except (InvalidSignature, ValueError):
        return False


def short(did: str, n: int = 6) -> str:
    """Human-friendly abbreviation of a DID for logs."""
    return did if not did.startswith(DID_KEY_PREFIX) else "did:key:…" + did[-n:]


class Identity:
    """An Ed25519 key pair with a ``did:key`` name and an optional display name."""

    def __init__(self, private_key: Ed25519PrivateKey, name: str | None = None):
        self._sk = private_key
        self.public_bytes = private_key.public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )
        self.did = did_from_public_bytes(self.public_bytes)
        self.name = name or short(self.did)

    @classmethod
    def generate(cls, name: str | None = None) -> "Identity":
        return cls(Ed25519PrivateKey.generate(), name)

    @classmethod
    def from_seed(cls, seed: str, name: str | None = None) -> "Identity":
        """Deterministic identity (for reproducible demos and experiments only)."""
        sk = Ed25519PrivateKey.from_private_bytes(hashlib.sha256(seed.encode()).digest())
        return cls(sk, name or seed)

    def sign(self, data: bytes) -> bytes:
        return self._sk.sign(data)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"Identity({self.name}, {short(self.did)})"
