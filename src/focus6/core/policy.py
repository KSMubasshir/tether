"""Local policies of an enforcing agent, with conflict detection.

A delegated mandate says what the *principal* allows.  The agent that owns the
resource usually has its own rules too (a bank's risk policy, a hospital's
consent rules).  NLIP-Mandate composes them as layers:

    final = mandate permits  AND  local policy does not deny

Inside a local policy, rules may overlap with opposite effects.  Conflicts are
resolved with a declared XACML-style combining algorithm (``deny-overrides``,
``permit-overrides`` or ``first-applicable``) and are also *detected statically*
by :func:`find_conflicts`, which returns each conflicting rule pair with a
concrete witness request and the effect that wins.

Rule format (YAML or dict)::

    id: deny-high-risk
    effect: deny                # or permit
    action: "card.charge"       # trailing-* patterns, default "*"
    resource: "card:*"
    purpose: "business"         # request purpose must be within, default "*"
    root: "*"                   # pattern on the chain's root principal
    holder: "*"                 # pattern on the presenting agent
    when:                       # conditions on request parameters
      merchant: {in: [evil-visa]}
      amount: {gt: 50000}
      currency: USD             # bare scalar = eq

Missing parameters make a condition *indeterminate*.  Indeterminate deny rules
count as applicable (fail closed); indeterminate permit rules do not.
"""

from __future__ import annotations

import itertools
from dataclasses import dataclass, field
from typing import Any

from .patterns import (
    intersects,
    matches,
    purpose_within,
    purposes_intersect,
    validate_pattern,
    validate_purpose,
)
from .request import Request

OPS = ("eq", "ne", "in", "not_in", "lt", "le", "gt", "ge")
COMBINING = ("deny-overrides", "permit-overrides", "first-applicable")
PERMIT, DENY, NA = "permit", "deny", "not_applicable"


class PolicyError(ValueError):
    pass


def _norm_cond(cond: Any) -> dict:
    if isinstance(cond, dict):
        bad = set(cond) - set(OPS)
        if bad:
            raise PolicyError(f"unknown operators {sorted(bad)}")
        return dict(cond)
    return {"eq": cond}


@dataclass
class Rule:
    id: str
    effect: str
    action: str = "*"
    resource: str = "*"
    purpose: str = "*"
    root: str = "*"
    holder: str = "*"
    when: dict = field(default_factory=dict)

    @classmethod
    def from_dict(cls, d: dict) -> "Rule":
        if d.get("effect") not in (PERMIT, DENY):
            raise PolicyError(f"rule {d.get('id')!r}: effect must be permit|deny")
        r = cls(
            id=str(d["id"]),
            effect=d["effect"],
            action=d.get("action", "*"),
            resource=d.get("resource", "*"),
            purpose=d.get("purpose", "*"),
            root=d.get("root", "*"),
            holder=d.get("holder", "*"),
            when={k: _norm_cond(v) for k, v in (d.get("when") or {}).items()},
        )
        for p in (r.action, r.resource, r.root, r.holder):
            validate_pattern(p)
        validate_purpose(r.purpose)
        return r

    # three-valued: True / False / None (indeterminate)
    def _conditions(self, params: dict) -> bool | None:
        indeterminate = False
        for param, cond in self.when.items():
            if param not in params:
                indeterminate = True
                continue
            result = _eval_cond(params[param], cond)
            if result is None:
                indeterminate = True
            elif not result:
                return False
        return None if indeterminate else True

    def applicable(self, req: Request, root: str, holder: str) -> bool:
        if not (
            matches(self.action, req.action)
            and matches(self.resource, req.resource)
            and matches(self.root, root)
            and matches(self.holder, holder)
            and purpose_within(req.purpose, self.purpose)
        ):
            return False
        c = self._conditions(dict(req.params))
        if c is None:
            return self.effect == DENY
        return c


def _eval_cond(v: Any, cond: dict) -> bool:
    try:
        for op, x in cond.items():
            if op == "eq" and not v == x:
                return False
            if op == "ne" and not v != x:
                return False
            if op == "in" and v not in x:
                return False
            if op == "not_in" and v in x:
                return False
            if op == "lt" and not v < x:
                return False
            if op == "le" and not v <= x:
                return False
            if op == "gt" and not v > x:
                return False
            if op == "ge" and not v >= x:
                return False
    except (TypeError, ValueError):
        return None
    return True


@dataclass
class PolicyResult:
    effect: str  # permit | deny | not_applicable  (after combining, before default)
    final: str  # permit | deny (after applying the policy default)
    matched: list[str]
    deciding: list[str]
    conflict: bool  # both permit and deny rules were applicable


@dataclass
class Policy:
    id: str
    rules: list[Rule]
    combining: str = "deny-overrides"
    default: str = DENY

    @classmethod
    def from_dict(cls, d: dict) -> "Policy":
        comb = d.get("combining", "deny-overrides")
        if comb not in COMBINING:
            raise PolicyError(f"unknown combining algorithm {comb!r}")
        default = d.get("default", DENY)
        if default not in (PERMIT, DENY):
            raise PolicyError("default must be permit|deny")
        return cls(str(d.get("id", "policy")), [Rule.from_dict(r) for r in d.get("rules", [])], comb, default)

    @classmethod
    def from_yaml(cls, text: str) -> "Policy":
        import yaml

        return cls.from_dict(yaml.safe_load(text))

    def evaluate(self, req: Request, root: str = "", holder: str = "") -> PolicyResult:
        matched = [r for r in self.rules if r.applicable(req, root, holder)]
        permits = [r.id for r in matched if r.effect == PERMIT]
        denies = [r.id for r in matched if r.effect == DENY]
        effect, deciding = combine(self.combining, matched)
        final = effect if effect != NA else self.default
        return PolicyResult(effect, final, [r.id for r in matched], deciding, bool(permits and denies))


def combine(alg: str, matched: list[Rule]) -> tuple[str, list[str]]:
    if not matched:
        return NA, []
    denies = [r.id for r in matched if r.effect == DENY]
    permits = [r.id for r in matched if r.effect == PERMIT]
    if alg == "deny-overrides":
        return (DENY, denies) if denies else (PERMIT, permits)
    if alg == "permit-overrides":
        return (PERMIT, permits) if permits else (DENY, denies)
    first = matched[0]
    return first.effect, [first.id]


# ------------------------------------------------------------ conflict analysis

@dataclass
class Conflict:
    a: str
    b: str
    witness: dict
    winner: str
    deciding: list[str]

    def describe(self) -> str:
        return f"rules {self.a!r} and {self.b!r} conflict on {self.witness}; {self.winner} wins via {self.deciding}"


def _solve(conds: list[dict]) -> tuple[bool, Any]:
    """Find a value satisfying all conditions on one parameter (or report UNSAT)."""
    allowed: set | None = None
    excluded: set = set()
    lo = hi = None
    lo_strict = hi_strict = False
    for c in conds:
        for op, x in c.items():
            if op == "eq":
                allowed = {x} if allowed is None else allowed & {x}
            elif op == "in":
                allowed = set(x) if allowed is None else allowed & set(x)
            elif op == "ne":
                excluded.add(x)
            elif op == "not_in":
                excluded |= set(x)
            elif op in ("gt", "ge"):
                if lo is None or x > lo or (x == lo and op == "gt"):
                    lo, lo_strict = x, op == "gt"
            elif op in ("lt", "le"):
                if hi is None or x < hi or (x == hi and op == "lt"):
                    hi, hi_strict = x, op == "lt"

    def in_bounds(v) -> bool:
        try:
            if lo is not None and (v < lo or (lo_strict and v == lo)):
                return False
            if hi is not None and (v > hi or (hi_strict and v == hi)):
                return False
        except TypeError:
            return False
        return True

    if allowed is not None:
        for v in sorted(allowed, key=repr):
            if v not in excluded and in_bounds(v):
                return True, v
        return False, None
    if lo is not None or hi is not None:
        if all(isinstance(b, int) for b in (lo, hi) if b is not None):
            start = (lo + 1 if lo_strict else lo) if lo is not None else (hi - 1 if hi_strict else hi)
            for v in range(start, start + len(excluded) + 2):
                if v not in excluded and in_bounds(v):
                    return True, v
            return False, None
        cand = lo if lo is not None and not lo_strict else hi
        return (cand is not None and in_bounds(cand) and cand not in excluded), cand
    if all(isinstance(e, int) for e in excluded):
        return True, (max(excluded) + 1 if excluded else 0)
    v = "other"
    while v in excluded:
        v += "_"
    return True, v


def _witness(a: Rule, b: Rule) -> dict | None:
    if not (
        intersects(a.action, b.action)
        and intersects(a.resource, b.resource)
        and intersects(a.root, b.root)
        and intersects(a.holder, b.holder)
        and purposes_intersect(a.purpose, b.purpose)
    ):
        return None
    params = {}
    for p in set(a.when) | set(b.when):
        conds = [r.when[p] for r in (a, b) if p in r.when]
        ok, v = _solve(conds)
        if not ok:
            return None
        params[p] = v
    deeper = lambda x, y: x if len(x) >= len(y) else y  # noqa: E731
    return {
        "action": deeper(a.action, b.action).rstrip("*") or "x",
        "resource": deeper(a.resource, b.resource).rstrip("*") or "x",
        "purpose": a.purpose if purpose_within(a.purpose, b.purpose) else b.purpose,
        "params": params,
    }


def find_conflicts(policy: Policy) -> list[Conflict]:
    out = []
    for a, b in itertools.combinations(policy.rules, 2):
        if a.effect == b.effect:
            continue
        w = _witness(a, b)
        if w is None:
            continue
        idx = {r.id: i for i, r in enumerate(policy.rules)}
        pair = sorted([a, b], key=lambda r: idx[r.id])
        winner, deciding = combine(policy.combining, pair)
        out.append(Conflict(a.id, b.id, w, winner, deciding))
    return out


def grant_policy_witness(policy: Policy, chain) -> dict | None:
    """Find a concrete chain-permitted request denied by policy (§5.8).

    Partition the supported prefix patterns and scalar comparisons at every
    boundary in the grant and policy, then evaluate representative requests
    with the same predicates used at enforcement. Unsupported or overly large
    searches raise instead of silently approving a registration.
    """
    from .authorize import check_chain, EvalOptions
    from .caveats import applies
    from .verify import VerifiedChain
    from .errors import PERMIT as CHAIN_PERMIT

    leaf = chain[-1]
    actions = [s["action"] for g in chain for s in g.scope + g.deny]
    resources = [s["resource"] for g in chain for s in g.scope + g.deny]
    actions += [r.action for r in policy.rules]
    resources += [r.resource for r in policy.rules]
    actions += [c.get("on", "*") for g in chain for c in g.caveats]

    def representatives(patterns):
        # Every prefix region has a representative including one outside all
        # narrower child prefixes, even when "x" is itself such a prefix.
        prefixes = [p[:-1] for p in patterns if p.endswith("*")]
        values = {p for p in patterns if not p.endswith("*")}
        for prefix in prefixes:
            values.add(prefix)
            suffix = "x"
            while any(p.rstrip("*").startswith(prefix + suffix) for p in patterns):
                suffix += "x"
            values.add(prefix + suffix)
        return sorted(v for v in values if v)

    purposes = {g.purpose for g in chain} | {r.purpose for r in policy.rules}
    purposes.discard("*")
    for purpose in list(purposes):
        suffix = ".x"
        while any(p.startswith(purpose + suffix) for p in purposes):
            suffix += "x"
        purposes.add(purpose + suffix)
    purposes.add("other")
    domains = {}
    def add(name, value):
        if isinstance(value, (str, int, float)) and not isinstance(value, bool):
            values = domains.setdefault(name, {None, 0, 1, "other"})
            values.add(value)
            if isinstance(value, (int, float)):
                values.update((value - 1, value + 1))
            elif isinstance(value, str):
                values.add(value + "x")
        else:
            raise PolicyError("unsupported value in registration analysis")

    for rule in policy.rules:
        for name, cond in rule.when.items():
            for op, value in cond.items():
                if op in ("in", "not_in"):
                    if not isinstance(value, list):
                        raise PolicyError("unsupported policy condition")
                    for v in value:
                        add(name, v)
                else:
                    add(name, value)
    for grant in chain:
        for caveat in grant.caveats:
            for name, value in caveat.get("when", {}).items():
                for v in value if isinstance(value, list) else [value]:
                    add(name, v)
            kind = caveat["type"]
            if kind in ("budget", "max_amount"):
                add("amount", caveat["value"])
                add("currency", caveat["currency"])
            elif kind == "allowed_values":
                for value in caveat["values"]:
                    add(caveat["param"], value)
            elif kind == "range":
                for bound in ("min", "max"):
                    if bound in caveat:
                        add(caveat["param"], caveat[bound])
            elif kind == "max_uses" and caveat["value"] == 0 and caveat.get("on", "*") == "*" and not caveat.get("when"):
                return None

    names = sorted(domains)
    combinations = 1
    for values in domains.values():
        combinations *= len(values)
    action_values = representatives(actions)
    resource_values = representatives(resources)
    if combinations * len(action_values) * len(resource_values) * len(purposes) > 500_000:
        raise PolicyError("registration policy analysis exceeds complexity limit")
    for action, resource, purpose in itertools.product(action_values, resource_values, sorted(purposes)):
        for values in itertools.product(*(sorted(domains[n], key=repr) for n in names)):
            params = {name: value for name, value in zip(names, values) if value is not None}
            req = Request(action, resource, params, purpose)
            if check_chain(VerifiedChain(list(chain)), req, EvalOptions())[0] != CHAIN_PERMIT:
                continue
            if any(c["type"] == "max_uses" and c["value"] == 0 and applies(c, req)
                   for g in chain for c in g.caveats):
                continue
            if policy.evaluate(req, root=chain[0].iss, holder=leaf.sub).final != PERMIT:
                return req.to_dict()
    return None
