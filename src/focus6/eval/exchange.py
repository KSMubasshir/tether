"""B2: per-hop token exchange in the style of RFC 8693 with proof of possession (RFC 9449).

Tokens are single-link grants issued by the token service (the root's authority key), so the production verifier
checks their signature, audience, holder proof and expiry unchanged. Each hop exchanges the token it holds or
received for a new one whose audience is the next hop, whose holder is the actor, and whose scope is a subset of the
parent's. Faithful to the baseline, tokens carry no purpose, cumulative caveats, depth or status: they lapse only at
their expiry, and nothing is registered or accounted.
"""
from ..authority.service import _prove
from ..core.grant import decode_chain, encode_chain, issue
from ..core.patterns import contained


def scope_pairs(scope):
    return [(s['action'], s['resource']) if isinstance(s, dict) else tuple(s) for s in scope]


class ExchangeService:
    def __init__(self, signer, clock):
        self.key, self.clock = signer, clock

    def _now(self):
        return self.clock.now() if hasattr(self.clock, 'now') else self.clock()

    def mint(self, *, subject, audience, scopes, exp, status):
        """Token issued at approval time: held by ``subject`` and addressed to ``audience``."""
        return encode_chain(issue(self.key, subject, scope_pairs(scopes), '*', aud=[audience], depth=0, exp=exp,
                                  status=status, clock=self._now))

    def exchange(self, *, subject_token, actor, audience, scopes, proof):
        _prove(actor, proof, 'exchange', subject_token, actor, audience, [list(s) for s in scope_pairs(scopes)])
        chain = decode_chain(subject_token)
        if len(chain) != 1 or chain[0].iss != self.key.did or not chain[0].signature_ok():
            raise ValueError('subject token not issued by this token service')
        parent = chain[0]
        if self._now() >= parent.exp:
            raise ValueError('subject token expired')
        if actor != parent.sub and actor not in (parent.aud or []):
            raise ValueError('actor is neither holder nor audience of the subject token')
        wanted = scope_pairs(scopes)
        if not all(any(contained(a, s['action']) and contained(r, s['resource']) for s in parent.scope)
                   for a, r in wanted):
            raise ValueError('scope expansion')
        return encode_chain(issue(self.key, actor, wanted, '*', aud=[audience], depth=0, exp=parent.exp,
                                  status=parent.d.get('status'), clock=self._now))


def exchange_body(identity, subject_token, audience, scopes):
    pairs = [list(s) for s in scope_pairs(scopes)]
    return {'subject_token': subject_token, 'actor': identity.did, 'audience': audience, 'scopes': pairs,
            'proof': _proof(identity, subject_token, audience, pairs)}


def _proof(identity, subject_token, audience, pairs):
    from ..authority.service import proof
    return proof(identity, 'exchange', subject_token, identity.did, audience, pairs)
