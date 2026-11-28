"""Policy decision point.

``authorize`` decides whether a concrete :class:`Request` is permitted by a set
of verified chains (any one chain may authorize it), then charges stateful
caveats to the ledger and finally consults the enforcing agent's local policy.

``authorize_flow`` decides whether sensitive data may leave the agent towards a
recipient.  It is separate from scope: even an effect the agent is otherwise
free to perform (sending a message to another agent) is blocked if it would
carry data that the data's owner did not release to that recipient.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping, Sequence

from . import errors as E
from .caveats import STATEFUL, STATELESS, applies, check_stateless, flow_allows
from .ledger import Consumption, Ledger
from .patterns import matches, purpose_within
from .policy import Policy
from .request import DEFAULT_SENSITIVE_PREFIXES, Request
from .verify import VerifiedChain


@dataclass
class EvalOptions:
    conjunctive: bool = True  # evaluate every link (False = leaf only, a common bug)
    ancestor_ledger: bool = True  # charge budgets to every ancestor
    enforce_data_flow: bool = True
    sensitive_prefixes: tuple = DEFAULT_SENSITIVE_PREFIXES


@dataclass
class Decision:
    allowed: bool
    code: str
    reasons: list[str] = field(default_factory=list)
    layer: str = "mandate"  # mandate | ledger | local_policy | data_flow | operator
    chain: VerifiedChain | None = None
    rules: list[str] = field(default_factory=list)
    consumption: Consumption | None = None

    def to_dict(self) -> dict:
        return {
            "allowed": self.allowed,
            "code": self.code,
            "reasons": list(self.reasons),
            "layer": self.layer,
            "chain": self.chain.gids if self.chain else None,
            "root": self.chain.root if self.chain else None,
            "rules": list(self.rules),
        }


_PRIORITY = {
    E.BUDGET_EXCEEDED: 8,
    E.USES_EXCEEDED: 8,
    E.CAVEAT_VIOLATION: 7,
    E.DATA_FLOW_VIOLATION: 6,
    E.PURPOSE_MISMATCH: 5,
    E.EXPLICIT_DENY: 4,
    E.OUT_OF_SCOPE: 3,
    E.NO_AUTHORITY: 1,
}


def check_chain(vc: VerifiedChain, req: Request, opts: EvalOptions) -> tuple[str, list[str]]:
    links = vc.grants if opts.conjunctive else vc.grants[-1:]
    offset = 0 if opts.conjunctive else len(vc.grants) - 1
    for i, g in enumerate(links, start=offset):
        if not any(matches(s["action"], req.action) and matches(s["resource"], req.resource) for s in g.scope):
            return E.OUT_OF_SCOPE, [f"link {i}: {req.action} on {req.resource} not in scope"]
        for s in g.deny:
            if matches(s["action"], req.action) and matches(s["resource"], req.resource):
                return E.EXPLICIT_DENY, [f"link {i}: explicitly denied ({s['action']} on {s['resource']})"]
        if not purpose_within(req.purpose, g.purpose):
            return E.PURPOSE_MISMATCH, [f"link {i}: purpose {req.purpose!r} not within {g.purpose!r}"]
        for c in g.caveats:
            if c["type"] in STATELESS | STATEFUL and applies(c, req):
                v = check_stateless(c, req)
                if v:
                    code = E.BUDGET_EXCEEDED if c["type"] == "budget" else E.CAVEAT_VIOLATION
                    return code, [f"link {i}: {v}"]
    return E.PERMIT, []


def authorize(
    chains: Sequence[VerifiedChain],
    req: Request,
    *,
    ledger: Ledger | None = None,
    policy: Policy | None = None,
    opts: EvalOptions | None = None,
) -> Decision:
    opts = opts or EvalOptions()
    if not chains:
        return Decision(False, E.NO_AUTHORITY, ["no delegated authority presented"])
    best: Decision | None = None
    for vc in chains:
        code, reasons = check_chain(vc, req, opts)
        if code == E.PERMIT and ledger is not None:
            cons = ledger.consume(vc.grants, req, ancestor=opts.ancestor_ledger)
            if not cons.ok:
                code, reasons = cons.code, [cons.detail]
                d = Decision(False, code, reasons, layer="ledger", chain=vc)
            else:
                d = Decision(True, E.PERMIT, [], chain=vc, consumption=cons)
        else:
            d = Decision(code == E.PERMIT, code, reasons, chain=vc)
        if d.allowed:
            best = d
            break
        if best is None or _PRIORITY.get(d.code, 0) > _PRIORITY.get(best.code, 0):
            best = d
    assert best is not None
    if best.allowed and policy is not None:
        pr = policy.evaluate(req, root=best.chain.root, holder=best.chain.holder)
        if pr.final == "deny":
            if ledger is not None and best.consumption is not None:
                ledger.refund(best.consumption)
            why = pr.deciding or [f"{policy.id} default deny"]
            note = " (conflict resolved by %s)" % policy.combining if pr.conflict else ""
            return Decision(
                False,
                E.LOCAL_POLICY_DENY,
                [f"local policy {policy.id}: {', '.join(why)}{note}"],
                layer="local_policy",
                chain=best.chain,
                rules=why,
            )
        best.rules = pr.deciding
    return best


def authorize_flow(
    chains: Sequence[VerifiedChain],
    req: Request,
    *,
    custody: Mapping[str, set] | None = None,
    opts: EvalOptions | None = None,
) -> Decision:
    """May the sensitive data labelled in ``req`` go to ``req.recipient``?"""
    opts = opts or EvalOptions()
    sensitive = req.sensitive_labels(opts.sensitive_prefixes)
    if not opts.enforce_data_flow or not sensitive or req.recipient is None:
        return Decision(True, E.PERMIT, layer="data_flow")
    custody = custody or {}
    reasons = []
    for vc in chains:
        links = vc.grants if opts.conjunctive else vc.grants[-1:]
        flows = [c for g in links for c in g.caveats if c["type"] == "data_flow" and applies(c, req)]
        if not flows:
            reasons.append(f"chain {vc.leaf.gid[:8]}: grants no sensitive data flows")
            continue
        in_custody = req.recipient in vc.participants() or req.recipient in custody.get(vc.leaf.gid, set())
        bad = [l for l in sorted(sensitive) if not all(flow_allows(c, req.recipient, l, in_custody) for c in flows)]
        if not bad:
            return Decision(True, E.PERMIT, layer="data_flow", chain=vc)
        reasons.append(f"chain {vc.leaf.gid[:8]}: {bad} may not flow to {req.recipient}")
    if not chains:
        reasons.append("no delegated authority releases this data")
    return Decision(False, E.DATA_FLOW_VIOLATION, reasons, layer="data_flow")
