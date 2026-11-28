"""Signed revocations.

A revocation names a grant by its content hash (gid).  Anyone may *submit* a
revocation to a registry, but a verifier only *honours* it if the revoker is
entitled to revoke that grant in the presented chain: the issuer of the grant or
of any ancestor (authority flows down, so revocation does too), or the grant's
own holder (renunciation).  This prevents a third party from cancelling someone
else's delegation (a revocation-DoS), while letting the human at the root cut
off any descendant in one step.  Revoking a grant implicitly revokes its whole
subtree, because every descendant chain contains it.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass

from .canonical import b64u_decode, b64u_encode, canonical_json, EncodingError
from .identity import Identity, verify_signature


@dataclass(frozen=True)
class Revocation:
    gid: str
    revoker: str
    ts: int
    reason: str
    sig: str

    def body(self) -> dict:
        return {"gid": self.gid, "revoker": self.revoker, "ts": self.ts, "reason": self.reason}

    def to_dict(self) -> dict:
        return {**self.body(), "sig": self.sig}

    @classmethod
    def from_dict(cls, d: dict) -> "Revocation":
        return cls(d["gid"], d["revoker"], int(d["ts"]), str(d.get("reason", "")), d["sig"])

    @classmethod
    def create(cls, revoker: Identity, gid: str, reason: str = "", clock=time.time) -> "Revocation":
        body = {"gid": gid, "revoker": revoker.did, "ts": int(clock()), "reason": reason}
        return cls(**body, sig=b64u_encode(revoker.sign(canonical_json(body))))

    def signature_ok(self) -> bool:
        try:
            sig = b64u_decode(self.sig)
        except EncodingError:
            return False
        return verify_signature(self.revoker, canonical_json(self.body()), sig)


class RevocationStore:
    """In-memory registry.  Exposed over NLIP by :mod:`nlip_mandate.registry`."""

    def __init__(self):
        self._by_gid: dict[str, list[Revocation]] = {}
        self._lock = threading.Lock()

    def add(self, rev: Revocation) -> bool:
        if not rev.signature_ok():
            return False
        with self._lock:
            lst = self._by_gid.setdefault(rev.gid, [])
            if rev not in lst:
                lst.append(rev)
        return True

    def lookup(self, gids) -> dict[str, list[Revocation]]:
        with self._lock:
            return {g: list(self._by_gid[g]) for g in gids if g in self._by_gid}

    def __len__(self) -> int:
        return sum(len(v) for v in self._by_gid.values())
