"""Evaluation configurations (§7): baselines B0-B5, ablations A-push/A-ledger, and Tether ("Ours").

A configuration is consulted by the production components (inbound/outbound PEPs, delegator, resource guards,
authority HTTP API and audit log); ``config=None`` is Tether and is the only mode used outside the evaluation.

- B0  stock NLIP: no authorization; tools run with the agent's own privileges.
- B1  bearer token: the root grant is forwarded unchanged; static scope only (no PoP, audience, purpose, caveats,
      depth); Type-3 calls use ambient privileges; revocation only at expiry; no budgets.
- B2  per-hop token exchange (RFC 8693 + PoP): authority-issued single-link tokens, audience = next hop, scope a
      subset of the parent's; no purpose, cumulative caveats, depth, registration or budgets; revocation at expiry.
- B3  Tether chains + PoP + resource-side ledgers with ancestor accounting; no authority contact at run time.
- B4  Tether chains + PoP + an online check and atomic reservation at the authority for every effect.
- B5  Tether with liveness leases replaced by parent-signed heartbeats delivered per link (uniform window).
- A-push    Tether without liveness leases: verifiers rely on pushed (root, epoch) revocation notices.
- A-ledger  Tether without escrow: budgets only through independent resource-side ledgers.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Config:
    name: str
    scope: bool = True
    tool_scope: bool = True
    pop: bool = True
    audience: bool = True
    attenuation: bool = True
    purpose: bool = True
    caveats: bool = True
    depth: bool = True
    revocation: str = 'lease'  # expiry, online, heartbeat, push, lease
    accounting: str = 'escrow'  # none, local, online, escrow
    audit: bool = True


CONFIGS = {
    'B0':Config('B0',False,False,False,False,False,False,False,False,'expiry','none',False),
    'B1':Config('B1',True,False,False,False,False,False,False,False,'expiry','none',False),
    'B2':Config('B2',True,True,True,True,True,False,False,False,'expiry','none',False),
    'B3':Config('B3',revocation='expiry', accounting='local', audit=False),
    'B4':Config('B4',revocation='online', accounting='online'),
    'B5':Config('B5',revocation='heartbeat', accounting='escrow'),
    'A-push':Config('A-push',revocation='push'),
    'A-ledger':Config('A-ledger',accounting='local'),
    'Ours':Config('Ours'),
}
