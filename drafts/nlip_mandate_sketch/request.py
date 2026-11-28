"""The unit of authorization: a concrete *effect* an agent wants to cause.

NLIP traffic is natural language, and natural language cannot be authorized
directly.  NLIP-Mandate therefore authorizes effects, not utterances: whatever an
agent's model decides, the side effect it wants to cause (charge a card, send an
email, issue a ticket, release a record) is turned into a :class:`Request` at
the tool boundary and checked there.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping

DEFAULT_SENSITIVE_PREFIXES = ("pii.", "confidential.", "secret.", "financial.")


@dataclass(frozen=True)
class Request:
    action: str  # e.g. "card.charge"
    resource: str  # e.g. "card:acme/corp-4242"
    params: Mapping[str, Any] = field(default_factory=dict)
    purpose: str = "unspecified"  # dotted purpose the effect serves
    recipient: str | None = None  # set for outbound flows (email, NLIP send, ...)
    data_labels: frozenset = frozenset()  # labels of data leaving with this effect

    def sensitive_labels(self, prefixes=DEFAULT_SENSITIVE_PREFIXES) -> frozenset:
        return frozenset(l for l in self.data_labels if l.startswith(tuple(prefixes)))

    def to_dict(self) -> dict:
        return {
            "action": self.action,
            "resource": self.resource,
            "params": dict(self.params),
            "purpose": self.purpose,
            "recipient": self.recipient,
            "data_labels": sorted(self.data_labels),
        }
