"""Grants and delegation chains ("mandates").

A *grant* is a signed statement "``iss`` grants ``sub`` the authority to perform
``scope`` for ``purpose`` under ``caveats`` between ``nbf`` and ``exp``, with at
most ``depth`` further re-delegations".  Each non-root grant names its parent by
hash, so a chain is a hash-linked list from a resource owner (root) to the
current holder (leaf).

Wire format: the chain is the JSON array of grant objects, canonically encoded
and wrapped as an opaque NLIP token string ``nm1.<base64url>``.

Grant object fields::

    v        int      format version (1)
    id       str      random nonce, makes every grant unique
    iss      did      issuer (signer)
    sub      did      subject / holder this grant is delegated to
    parent   str|null hash (gid) of the parent grant; null for a root grant
    scope    [ {action, resource} ]   permitted effects (trailing-* patterns)
    deny     [ {action, resource} ]   explicit prohibitions for the subtree
    purpose  str      dotted purpose all uses must fall within
    caveats  [ {type, on?, when?, ...} ]  see caveats.py
    aud      [pattern]|null  verifiers (DIDs) allowed to accept this grant
    nbf,exp  int      validity window (unix seconds)
    depth    int      remaining re-delegation depth (0 = may not delegate)
    sig      str      Ed25519 signature by iss over the canonical body
"""

from __future__ import annotations

import os
import copy
from typing import Iterable, Sequence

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
from .caveats import CaveatError, validate_caveat, widening
from .identity import Identity, verify_signature
from .patterns import (
    PatternError,
    contained,
    matches,
    purpose_within,
    validate_pattern,
    validate_purpose,
)

TOKEN_PREFIX = "nm1"
MAX_CHAIN = 32
MAX_DEPTH = 16
_FIELDS = {
    "v", "id", "iss", "sub", "parent", "scope", "deny", "purpose",
    "caveats", "aud", "nbf", "exp", "depth", "sig", "status",
}


def _int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _validate_scope_list(lst, name: str, allow_empty: bool) -> None:
    if not isinstance(lst, list) or (not lst and not allow_empty):
        raise E.MandateError(E.MALFORMED, f"'{name}' must be a{' ' if allow_empty else ' non-empty '}list")
    for s in lst:
        if not isinstance(s, dict) or set(s) != {"action", "resource"}:
            raise E.MandateError(E.MALFORMED, f"'{name}' entries need exactly action+resource")
        try:
            validate_pattern(s["action"])
            validate_pattern(s["resource"])
        except PatternError as e:
            raise E.MandateError(E.MALFORMED, str(e)) from e


class Grant:
    """Immutable view over a grant dict (the dict is what gets signed and sent)."""

    __slots__ = ("_d", "_gid")

    @property
    def d(self):
        return copy.deepcopy(self._d)

    def __init__(self, d: dict):
        self._d = copy.deepcopy(d)
        self._gid: str | None = None
        self._validate()

    # -- structure -----------------------------------------------------------
    def _validate(self) -> None:
        d = self.d
        if not isinstance(d, dict) or set(d) != _FIELDS:
            missing = _FIELDS - set(d) if isinstance(d, dict) else _FIELDS
            raise E.MandateError(E.MALFORMED, f"grant fields mismatch (missing={sorted(missing)})")
        if d["v"] != 1:
            raise E.MandateError(E.MALFORMED, "unsupported grant version")
        for k in ("id", "iss", "sub", "purpose", "sig"):
            if not isinstance(d[k], str) or not d[k]:
                raise E.MandateError(E.MALFORMED, f"'{k}' must be a non-empty string")
        if d["parent"] is not None and not isinstance(d["parent"], str):
            raise E.MandateError(E.MALFORMED, "'parent' must be a string or null")
        _validate_scope_list(d["scope"], "scope", allow_empty=False)
        _validate_scope_list(d["deny"], "deny", allow_empty=True)
        try:
            validate_purpose(d["purpose"])
        except PatternError as e:
            raise E.MandateError(E.MALFORMED, str(e)) from e
        if not isinstance(d["caveats"], list):
            raise E.MandateError(E.MALFORMED, "'caveats' must be a list")
        for c in d["caveats"]:
            try:
                validate_caveat(c)
            except CaveatError as e:
                raise E.MandateError(E.UNKNOWN_CAVEAT if e.unknown else E.MALFORMED, str(e)) from e
        if d["aud"] is not None:
            if not isinstance(d["aud"], list) or not d["aud"]:
                raise E.MandateError(E.MALFORMED, "'aud' must be null or a non-empty list")
            for a in d["aud"]:
                try:
                    validate_pattern(a)
                except PatternError as e:
                    raise E.MandateError(E.MALFORMED, str(e)) from e
        if not (_int(d["nbf"]) and _int(d["exp"]) and d["nbf"] < d["exp"]):
            raise E.MandateError(E.MALFORMED, "need integer nbf < exp")
        if not (_int(d["depth"]) and 0 <= d["depth"] <= MAX_DEPTH):
            raise E.MandateError(E.MALFORMED, f"depth must be an int in [0, {MAX_DEPTH}]")

    # -- accessors ---------------------------------------------------------------
    iss = property(lambda s: s.d["iss"])
    sub = property(lambda s: s.d["sub"])
    parent = property(lambda s: s.d["parent"])
    scope = property(lambda s: s.d["scope"])
    deny = property(lambda s: s.d["deny"])
    purpose = property(lambda s: s.d["purpose"])
    caveats = property(lambda s: s.d["caveats"])
    aud = property(lambda s: s.d["aud"])
    nbf = property(lambda s: s.d["nbf"])
    exp = property(lambda s: s.d["exp"])
    depth = property(lambda s: s.d["depth"])

    def body(self) -> dict:
        return {k: v for k, v in self.d.items() if k != "sig"}

    @property
    def gid(self) -> str:
        """Content hash of the full signed grant; the grant's global identifier."""
        if self._gid is None:
            self._gid = digest(self.d)
        return self._gid

    def signature_ok(self) -> bool:
        try:
            sig = b64u_decode(self.d["sig"])
        except EncodingError:
            return False
        return verify_signature(self.iss, canonical_json(self.body()), sig)

    def __repr__(self) -> str:  # pragma: no cover
        return f"Grant({self.gid[:8]} {self.iss[-6:]}->{self.sub[-6:]} {self.scope})"


Chain = Sequence[Grant]


# ----------------------------------------------------------------- encoding

def encode_chain(chain: Chain) -> str:
    return encode_compact(TOKEN_PREFIX, [g.d for g in chain])


def decode_chain(token: str) -> list[Grant]:
    try:
        raw = decode_compact(TOKEN_PREFIX, token)
    except EncodingError as e:
        raise E.MandateError(E.BAD_ENCODING, str(e)) from e
    if not isinstance(raw, list) or not raw:
        raise E.MandateError(E.MALFORMED, "a mandate is a non-empty list of grants")
    if len(raw) > MAX_CHAIN:
        raise E.MandateError(E.MALFORMED, f"chain longer than {MAX_CHAIN}")
    out = []
    for i, d in enumerate(raw):
        try:
            out.append(Grant(d))
        except E.MandateError as e:
            e.index = i
            raise
    return out


def chain_id(chain: Chain) -> str:
    """Identifier of a whole chain (hash of its leaf, which commits to all parents)."""
    return chain[-1].gid


# --------------------------------------------------------------- attenuation

def attenuation_problems(child: Grant, parent: Grant) -> list[tuple[str, str]]:
    """Static monotonicity check of ``child`` against ``parent``.

    Returns ``(code, detail)`` pairs; empty means the child is a valid
    attenuation.  Linkage (iss/sub/parent-hash) is checked separately.
    """
    probs: list[tuple[str, str]] = []
    if parent.depth < 1 or child.depth > parent.depth - 1:
        probs.append((E.DEPTH_EXCEEDED, f"parent depth {parent.depth}, child depth {child.depth}"))
    for s in child.scope:
        if not any(
            contained(s["action"], p["action"]) and contained(s["resource"], p["resource"])
            for p in parent.scope
        ):
            probs.append((E.ESCALATION, f"scope {s} not contained in parent scope"))
    if not purpose_within(child.purpose, parent.purpose):
        probs.append((E.ESCALATION, f"purpose {child.purpose!r} not within {parent.purpose!r}"))
    if child.nbf < parent.nbf or child.exp > parent.exp:
        probs.append((E.ESCALATION, "validity window extends beyond parent's"))
    if parent.aud is not None and not any(matches(a, child.sub) for a in parent.aud):
        probs.append((E.ESCALATION, "child subject not in parent audience"))
    for pc in parent.caveats:
        if pc not in child.caveats:
            probs.append((E.ESCALATION, "parent caveat omitted"))
    for cc in child.caveats:
        if cc in parent.caveats:
            continue
        for pc in parent.caveats:
            w = widening(cc, pc)
            if w:
                probs.append((E.ESCALATION, w))
    return probs


# ------------------------------------------------------------------- issuing

def _scope(entries: Iterable) -> list[dict]:
    out = []
    for e in entries:
        if isinstance(e, (tuple, list)):
            action, resource = e
            out.append({"action": action, "resource": resource})
        else:
            out.append({"action": e["action"], "resource": e["resource"]})
    return out


def sign_grant(issuer: Identity, body: dict) -> Grant:
    if body["iss"] != issuer.did:
        raise ValueError("issuer key does not match 'iss'")
    sig = b64u_encode(issuer.sign(canonical_json(body)))
    return Grant({**body, "sig": sig})


def issue(
    issuer: Identity,
    sub: str,
    scope: Iterable,
    purpose: str,
    *,
    caveats: Iterable[dict] = (),
    deny: Iterable = (),
    aud: Sequence[str] | None = None,
    depth: int = 0,
    status: dict | None = None,
    ttl: int = 3600,
    nbf: int | None = None,
    exp: int | None = None,
    parent: Chain | None = None,
    clock,
    check: bool = True,
) -> list[Grant]:
    """Issue a root grant, or delegate (attenuate) an existing chain.

    Returns the new chain.  When ``parent`` is given the issuer must be the
    parent's holder.  With ``check=True`` (the default, used by honest
    runtimes) an escalating delegation is refused locally with
    :class:`MandateError`; verifiers re-check regardless.
    """
    now = int(clock())
    parent = list(parent or [])
    p = parent[-1] if parent else None
    if p is not None and p.sub != issuer.did:
        raise E.MandateError(E.HOLDER_MISMATCH, "only the holder of a chain may delegate it")
    nbf_v = nbf if nbf is not None else max(now - 1, p.nbf if p else now - 1)
    exp_v = exp if exp is not None else (min(now + ttl, p.exp) if p else now + ttl)
    if exp_v <= nbf_v:
        raise E.MandateError(E.EXPIRED, "parent chain has already expired")
    body = {
        "status": status if not p else None,
        "v": 1,
        "id": b64u_encode(os.urandom(12)),
        "iss": issuer.did,
        "sub": sub,
        "parent": p.gid if p else None,
        "scope": _scope(scope),
        "deny": _scope(deny),
        "purpose": purpose,
        "caveats": [dict(c) for c in caveats],
        "aud": list(aud) if aud is not None else (list(p.aud) if p and p.aud else None),
        "nbf": nbf_v,
        "exp": exp_v,
        "depth": depth,
    }
    g = sign_grant(issuer, body)
    if check and p is not None:
        probs = attenuation_problems(g, p)
        if probs:
            code, detail = probs[0]
            raise E.MandateError(code, detail, index=len(parent))
    return parent + [g]
