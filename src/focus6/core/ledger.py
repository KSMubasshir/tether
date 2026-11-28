"""Usage ledger for stateful caveats (``budget``, ``max_uses``).

Static attenuation guarantees each child budget is <= its parent's, but it
cannot stop *fan-out amplification*: a delegate with a $3000 budget can issue
two sibling grants of $3000 each.  The ledger therefore charges every use
against **every ancestor** in the chain (ancestor accounting), so the sum of
all spending in a subtree never exceeds the budget at its root.

The ledger lives at the enforcement point that owns the resource (e.g. the card
issuer), which sees every use of the resource regardless of which branch of
the delegation tree it comes from.
"""

from __future__ import annotations

import threading
from dataclasses import dataclass, field
from typing import Sequence

from . import errors as E
from .caveats import applies
from .grant import Grant
from .request import Request


@dataclass
class Consumption:
    ok: bool
    code: str = E.PERMIT
    detail: str = ""
    plan: list = field(default_factory=list)  # [(kind, key, delta)]


class Ledger:
    def __init__(self):
        self._spent: dict[tuple, int] = {}
        self._uses: dict[tuple, int] = {}
        self._lock = threading.Lock()

    def consume(self, chain: Sequence[Grant], req: Request, *, ancestor: bool = True) -> Consumption:
        links = list(chain) if ancestor else list(chain)[-1:]
        with self._lock:
            plan = []
            for g in links:
                for idx, c in enumerate(g.caveats):
                    t = c["type"]
                    if t not in ("budget", "max_uses") or not applies(c, req):
                        continue
                    key = (g.gid, idx)
                    if t == "budget":
                        amount = req.params.get("amount")
                        if (not isinstance(amount, int) or isinstance(amount, bool) or amount < 0) or req.params.get("currency") != c["currency"]:
                            return Consumption(False, E.BUDGET_EXCEEDED, "budget: bad amount/currency")
                        spent = self._spent.get(key, 0)
                        if spent + amount > c["value"]:
                            return Consumption(
                                False,
                                E.BUDGET_EXCEEDED,
                                f"budget of grant {g.gid[:8]}: spent {spent} + {amount} > {c['value']} {c['currency']}",
                            )
                        plan.append(("spent", key, amount))
                    else:
                        used = self._uses.get(key, 0)
                        if used + 1 > c["value"]:
                            return Consumption(
                                False, E.USES_EXCEEDED, f"max_uses of grant {g.gid[:8]}: {used}/{c['value']} used"
                            )
                        plan.append(("uses", key, 1))
            for kind, key, delta in plan:
                store = self._spent if kind == "spent" else self._uses
                store[key] = store.get(key, 0) + delta
            return Consumption(True, plan=plan)

    def refund(self, consumption: Consumption) -> None:
        with self._lock:
            for kind, key, delta in consumption.plan:
                store = self._spent if kind == "spent" else self._uses
                store[key] = store.get(key, 0) - delta
            consumption.plan = []

    def spent(self, gid: str) -> int:
        return sum(v for (g, _), v in self._spent.items() if g == gid)
