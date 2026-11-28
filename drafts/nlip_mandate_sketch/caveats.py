"""Caveats: typed constraints attached to a grant.

A caveat has a ``type``, an optional ``on`` action pattern (default ``*``) and an
optional ``when`` condition on request parameters.  Caveats are evaluated
*conjunctively over the whole chain*: a request must satisfy every applicable
caveat of every link, so a delegate can only ever add restrictions.

``when`` conditions are fail-closed: a caveat is skipped only if the request
*has* the parameter and it does not satisfy the condition.  Omitting the
parameter never lets a request slip past a caveat.

Unknown caveat types are rejected at verification time (fail closed), so an
older verifier never silently ignores a newer restriction.
"""

from __future__ import annotations

from typing import Any

from .patterns import (
    PatternError,
    contained,
    matches,
    validate_pattern,
)
from .request import Request

CUSTODY = "$custody"  # data_flow recipient: any agent the grant was delegated to

STATELESS = {"max_amount", "allowed_values", "range"}
STATEFUL = {"budget", "max_uses"}
FLOW = {"data_flow"}
KNOWN_TYPES = STATELESS | STATEFUL | FLOW


class CaveatError(ValueError):
    def __init__(self, msg: str, unknown: bool = False):
        super().__init__(msg)
        self.unknown = unknown


def _is_scalar(v: Any) -> bool:
    return isinstance(v, (str, int)) and not isinstance(v, bool)


def validate_caveat(c: Any) -> None:
    if not isinstance(c, dict) or "type" not in c:
        raise CaveatError("caveat must be an object with a 'type'")
    t = c["type"]
    if t not in KNOWN_TYPES:
        raise CaveatError(f"unknown caveat type {t!r}", unknown=True)
    try:
        validate_pattern(c.get("on", "*"))
    except PatternError as e:
        raise CaveatError(str(e)) from e
    when = c.get("when", {})
    if not isinstance(when, dict) or not all(
        _is_scalar(v) or (isinstance(v, list) and all(_is_scalar(x) for x in v))
        for v in when.values()
    ):
        raise CaveatError("'when' must map params to a scalar or a list of scalars")
    if t in ("max_amount", "budget"):
        if not isinstance(c.get("currency"), str) or not _nonneg_int(c.get("value")):
            raise CaveatError(f"{t} needs 'currency' (str) and 'value' (int >= 0)")
    elif t == "max_uses":
        if not _nonneg_int(c.get("value")):
            raise CaveatError("max_uses needs 'value' (int >= 0)")
    elif t == "allowed_values":
        vals = c.get("values")
        if not isinstance(c.get("param"), str) or not isinstance(vals, list) or not all(
            _is_scalar(v) for v in vals
        ):
            raise CaveatError("allowed_values needs 'param' and a list of scalar 'values'")
    elif t == "range":
        if not isinstance(c.get("param"), str) or ("min" not in c and "max" not in c):
            raise CaveatError("range needs 'param' and at least one of 'min'/'max'")
        bounds = [c[k] for k in ("min", "max") if k in c]
        if not all(_is_scalar(b) for b in bounds) or len({type(b) for b in bounds}) > 1:
            raise CaveatError("range bounds must be scalars of the same type")
    elif t == "data_flow":
        allow = c.get("allow")
        if not isinstance(allow, list):
            raise CaveatError("data_flow needs an 'allow' list")
        for entry in allow:
            if not isinstance(entry, dict) or not isinstance(entry.get("to"), str):
                raise CaveatError("data_flow entries need 'to'")
            if not isinstance(entry.get("classes"), list) or not entry["classes"]:
                raise CaveatError("data_flow entries need non-empty 'classes'")
            try:
                if entry["to"] != CUSTODY:
                    validate_pattern(entry["to"])
                for cl in entry["classes"]:
                    validate_pattern(cl)
            except PatternError as e:
                raise CaveatError(str(e)) from e


def _nonneg_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool) and v >= 0


def applies(c: dict, req: Request) -> bool:
    if not matches(c.get("on", "*"), req.action):
        return False
    for param, cond in c.get("when", {}).items():
        if param in req.params:  # absent params do NOT exempt the request
            allowed = cond if isinstance(cond, list) else [cond]
            if req.params[param] not in allowed:
                return False
    return True


def check_stateless(c: dict, req: Request) -> str | None:
    """Return a violation message, or ``None`` if the caveat is satisfied.

    Stateful caveats get a quick per-request upper-bound check here; cumulative
    accounting happens in :mod:`nlip_mandate.ledger`.
    """
    t = c["type"]
    p = req.params
    if t in ("max_amount", "budget"):
        amount, cur = p.get("amount"), p.get("currency")
        if not _nonneg_int(amount) or not isinstance(cur, str):
            return f"{t}: request lacks an integer 'amount' and 'currency'"
        if cur != c["currency"]:
            return f"{t}: currency {cur} not permitted (expected {c['currency']})"
        if amount > c["value"]:
            return f"{t}: amount {amount} exceeds limit {c['value']} {cur}"
        return None
    if t == "allowed_values":
        param = c["param"]
        if param not in p:
            return f"allowed_values: request lacks required parameter '{param}'"
        if p[param] not in c["values"]:
            return f"allowed_values: {param}={p[param]!r} not in {c['values']}"
        return None
    if t == "range":
        param = c["param"]
        if param not in p:
            return f"range: request lacks required parameter '{param}'"
        v = p[param]
        for bound, ok in (("min", lambda b: v >= b), ("max", lambda b: v <= b)):
            if bound in c:
                if type(v) is not type(c[bound]):
                    return f"range: {param} has wrong type"
                if not ok(c[bound]):
                    return f"range: {param}={v!r} violates {bound}={c[bound]!r}"
        return None
    return None  # max_uses / data_flow are not stateless checks


def flow_allows(c: dict, recipient: str, label: str, in_custody: bool) -> bool:
    for entry in c["allow"]:
        if not any(matches(cl, label) for cl in entry["classes"]):
            continue
        to = entry["to"]
        if to == CUSTODY:
            if in_custody:
                return True
        elif matches(to, recipient):
            return True
    return False


# ---------------------------------------------------------------- attenuation

def _same_when(a: dict, b: dict) -> bool:
    def norm(w):
        return {k: sorted(v) if isinstance(v, list) else [v] for k, v in w.items()}

    return norm(a.get("when", {})) == norm(b.get("when", {}))


def _flow_entry_contained(child: dict, parent: dict) -> bool:
    cto, pto = child["to"], parent["to"]
    if pto == CUSTODY:
        to_ok = cto == CUSTODY
    elif cto == CUSTODY:
        to_ok = pto == "*"
    else:
        to_ok = contained(cto, pto)
    return to_ok and all(
        any(contained(cc, pc) for pc in parent["classes"]) for cc in child["classes"]
    )


def widening(child: dict, parent: dict) -> str | None:
    """Detect an explicit attempt by ``child`` to loosen ``parent``.

    Only comparable pairs are checked (same type and ``when``, child's ``on``
    contained in the parent's).  Because evaluation is conjunctive, a widening
    caveat can never actually grant more authority; flagging it lets the
    verifier reject a malicious or buggy delegator early and with a clear reason.
    """
    t = child["type"]
    if t != parent["type"] or not _same_when(child, parent):
        return None
    if t != "data_flow" and not contained(child.get("on", "*"), parent.get("on", "*")):
        return None
    if t in ("max_amount", "budget"):
        if child["currency"] != parent["currency"]:
            return f"{t}: currency changed from {parent['currency']} to {child['currency']}"
        if child["value"] > parent["value"]:
            return f"{t}: {child['value']} exceeds parent limit {parent['value']}"
    elif t == "max_uses":
        if child["value"] > parent["value"]:
            return f"max_uses: {child['value']} exceeds parent limit {parent['value']}"
    elif t == "allowed_values":
        if child["param"] == parent["param"]:
            extra = [v for v in child["values"] if v not in parent["values"]]
            if extra:
                return f"allowed_values: {child['param']} adds {extra}"
    elif t == "range":
        if child["param"] == parent["param"]:
            for b in ("min", "max"):
                if b in parent:
                    if b not in child:
                        return f"range: drops {b} bound on {child['param']}"
                    if type(child[b]) is not type(parent[b]):
                        return f"range: changes type of {b} bound"
                    looser = child[b] < parent[b] if b == "min" else child[b] > parent[b]
                    if looser:
                        return f"range: loosens {b} on {child['param']}"
    elif t == "data_flow":
        for entry in child["allow"]:
            if not any(_flow_entry_contained(entry, pe) for pe in parent["allow"]):
                return f"data_flow: adds flow {entry}"
    return None
