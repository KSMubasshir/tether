"""Chain verification.

Checks, in order: structure, signatures, hash linkage, root anchoring, validity
window, re-delegation depth, monotone attenuation, audience, revocation and
holder binding.  Any failure raises :class:`MandateError` with a precise code
and the index of the offending link.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Sequence

from . import errors as E
from .grant import Grant, attenuation_problems, decode_chain, encode_chain
from .patterns import contained, matches


@dataclass(frozen=True)
class TrustAnchor:
    """Declares which roots a verifier accepts for which effects.

    ``did`` is an exact DID or ``*``.  Resource patterns may contain the
    placeholder ``{root}``, replaced by the root issuer's DID — e.g. the
    anchor ``TrustAnchor("*", ["ticket.*"], ["traveler:{root}"])`` lets any
    principal authorize bookings *in their own name* (self-sovereign data).
    """

    did: str
    actions: tuple = ("*",)
    resources: tuple = ("*",)

    def covers(self, root: str, action: str, resource: str) -> bool:
        if self.did != "*" and self.did != root:
            return False
        return any(contained(action, a) for a in self.actions) and any(
            contained(resource, r.replace("{root}", root)) for r in self.resources
        )


@dataclass
class VerifyOptions:
    check_attenuation: bool = True
    check_time: bool = True
    clock_skew: int = 1


@dataclass
class VerifiedChain:
    grants: list
    token: str = ""
    revocation_checked: bool = False

    @property
    def root(self) -> str:
        return self.grants[0].iss

    @property
    def holder(self) -> str:
        return self.grants[-1].sub

    @property
    def leaf(self) -> Grant:
        return self.grants[-1]

    @property
    def gids(self) -> list[str]:
        return [g.gid for g in self.grants]

    def participants(self) -> set[str]:
        out = set()
        for g in self.grants:
            out.add(g.iss)
            out.add(g.sub)
        return out


class Verifier:
    def __init__(
        self,
        self_did: str,
        anchors: Sequence[TrustAnchor],
        *,
        clock,
        options: VerifyOptions | None = None,
    ):
        self.self_did = self_did
        self.anchors = list(anchors)
        self.clock = clock
        self.options = options or VerifyOptions()

    def verify_token(self, token: str, **kw) -> VerifiedChain:
        vc = self.verify(decode_chain(token), **kw)
        vc.token = token
        return vc

    def verify(
        self,
        chain: Sequence[Grant],
        *,
        expected_holder: str | None = None,
        expected_issuer_of_leaf: str | None = None,
        live_lease=None, max_age=None, pop=None, msg_digest=None, replay=None,
        proof_by_issuer=False, min_epoch=None, require_live=True,
    ) -> VerifiedChain:
        o = self.options
        if not chain:
            raise E.MandateError(E.MALFORMED, "empty chain")
        now = self.clock()

        # 1. signatures and hash linkage
        for i, g in enumerate(chain):
            if not g.signature_ok():
                raise E.MandateError(E.BAD_SIGNATURE, "signature does not verify", i)
            if i == 0:
                if g.parent is not None:
                    raise E.MandateError(E.BROKEN_CHAIN, "root grant has a parent", 0)
            else:
                prev = chain[i - 1]
                if g.iss != prev.sub:
                    raise E.MandateError(E.BROKEN_CHAIN, "issuer is not the parent's holder", i)
                if g.parent != prev.gid:
                    raise E.MandateError(E.BROKEN_CHAIN, "parent hash mismatch", i)

        # 2. root anchoring: the root must own what it grants
        root = chain[0]
        for s in root.scope:
            if not any(a.covers(root.iss, s["action"], s["resource"]) for a in self.anchors):
                raise E.MandateError(
                    E.UNTRUSTED_ROOT,
                    f"{root.iss[-8:]} is not a trust anchor for {s['action']} on {s['resource']}",
                    0,
                )

        # 3. validity window
        if o.check_time:
            for i, g in enumerate(chain):
                if now + o.clock_skew < g.nbf:
                    raise E.MandateError(E.NOT_YET_VALID, f"nbf={g.nbf} now={now}", i)
                if now >= g.exp:
                    raise E.MandateError(E.EXPIRED, f"exp={g.exp} now={now}", i)

        # 4. depth (structural, always enforced) and 5. monotone attenuation
        for i in range(1, len(chain)):
            child, parent = chain[i], chain[i - 1]
            if parent.depth < 1 or child.depth > parent.depth - 1:
                raise E.MandateError(
                    E.DEPTH_EXCEEDED, f"parent depth {parent.depth}, child depth {child.depth}", i
                )
            if o.check_attenuation:
                probs = [p for p in attenuation_problems(child, parent) if p[0] != E.DEPTH_EXCEEDED]
                if probs:
                    raise E.MandateError(probs[0][0], probs[0][1], i)

        # 6. audience
        for i, g in enumerate(chain):
            if proof_by_issuer and len(chain) == 1 and i == 0:
                continue  # a directly delivered root's audience names its next hop
            if g.aud is not None and not any(matches(a, chain[i + 1].sub if i + 1 < len(chain) else self.self_did) for a in g.aud):
                raise E.MandateError(E.AUDIENCE_MISMATCH, "verifier not in grant audience", i)

        # Enforcement requires a fresh root-anchored lease and authenticated PoP.
        from ..lease.live import verify_live
        if require_live:
            if live_lease is None or max_age is None:
                raise E.MandateError(E.REVOKED, "path lease required")
            try:
                verify_live(live_lease, chain=chain, authority_key=chain[0].d["status"]["key"], now=self.clock(), max_age=max_age, skew=o.clock_skew, min_epoch=min_epoch)
            except (ValueError, KeyError, TypeError) as exc:
                raise E.MandateError(E.REVOKED, "invalid path lease") from exc
        checked = require_live
        from .pop import verify_pop
        authenticated = verify_pop(pop, audience=self.self_did, msg_digest=msg_digest, replay=replay, clock=self.clock)
        if proof_by_issuer and chain[-1].sub != self.self_did:
            raise E.MandateError(E.HOLDER_MISMATCH, "delegation must name receiver")
        if authenticated.get("kid") != (chain[-1].iss if proof_by_issuer else chain[-1].sub):
            raise E.MandateError(E.HOLDER_MISMATCH, "verified holder proof required")
        if expected_holder is not None and chain[-1].sub != expected_holder:
            raise E.MandateError(E.HOLDER_MISMATCH, "leaf subject mismatch")
        if expected_issuer_of_leaf is not None and chain[-1].iss != expected_issuer_of_leaf:
            raise E.MandateError(E.HOLDER_MISMATCH, "delegation was not issued by the sender")

        return VerifiedChain(list(chain), revocation_checked=checked)

    def encode(self, vc: VerifiedChain) -> str:  # convenience
        return vc.token or encode_chain(vc.grants)
