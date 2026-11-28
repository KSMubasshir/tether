"""Binding of NLIP-Mandate onto NLIP messages (ECMA-430) over HTTP (ECMA-431).

Everything rides inside standard NLIP submessages, so a mandate-aware agent
stays a conforming NLIP endpoint and an unaware one simply sees extra tokens:

=========================  =========================  ===============================
NLIP format / subformat    content                    meaning
=========================  =========================  ===============================
token / authentication_mandate    ``nm1.…`` chain     credential *presented* by the
                                                      sender (leaf.sub == sender)
token / authentication_delegation ``nm1.…`` chain     authority *handed to* the
                                                      receiver (leaf.sub == receiver)
token / authentication_pop        ``pop1.…``          sender's signature over the msg
token / audit_receipt             JSON receipt        receiver's signed log commitment
structured / json, label=intent   {action,resource,…} machine-readable request (opt.)
structured / json, label=data     {labels, payload}   labelled data (for flow control)
structured / json, label=authz    decision            explainable allow/deny result
=========================  =========================  ===============================

ECMA-430 §5.3 reserves the token prefixes ``authentication`` and
``conversation`` and allows ``<prefix>_<suffix>`` subformats, which is exactly
what is used here.  §6.2 requires an endpoint to echo the peer's token
submessages unmodified in its response; :func:`echo_tokens` implements that.
``nlip_sdk`` 0.1.3 spells the reserved prefix ``authorization``; the legacy
spelling is accepted on input for interoperability.

Policy discovery uses NLIP *control* messages (ECMA-430 §5.1.1: control
messages "query about its applicable policies"): a client asks an agent which
roots, actions and purposes it accepts before sending a delegation.
"""

from __future__ import annotations

import json
import time

from nlip_sdk.nlip import AllowedFormats, NLIP_Factory, NLIP_Message, NLIP_SubMessage

from ..core.identity import Identity
from ..core.pop import POP_SUBFORMAT, make_pop, message_digest

SUB_MANDATE = "authentication_mandate"
SUB_DELEGATION = "authentication_delegation"
SUB_POP = POP_SUBFORMAT
SUB_RECEIPT = "audit_receipt"
SUB_LEASE = "authentication_lease"
SUB_BUDGET = "authentication_budget"
LABEL_INTENT = "intent"
LABEL_DATA = "data"
LABEL_AUTHZ = "authz"
CONTROL_QUERY = "mandate.requirements"
_LEGACY = ("authorization_", "authentication_")


def _canon_sub(subformat: str) -> str:
    s = subformat.lower()
    if s.startswith("authorization_"):
        s = "authentication_" + s[len("authorization_") :]
    return s


def add_token(msg: NLIP_Message, subformat: str, content, label: str | None = None) -> None:
    # NLIP_Message.add_token in nlip_sdk 0.1.3 passes `self` twice; build directly.
    msg.add_submessage(NLIP_SubMessage(format=AllowedFormats.token, subformat=subformat, content=content, label=label))


def add_json(msg: NLIP_Message, label: str, obj: dict) -> None:
    msg.add_submessage(NLIP_SubMessage(format=AllowedFormats.structured, subformat="json", content=obj, label=label))


def tokens(msg: NLIP_Message, subformat: str) -> list:
    want = _canon_sub(subformat)
    return [
        sm.content
        for sm in (msg.submessages or [])
        if sm.format == AllowedFormats.token and _canon_sub(sm.subformat) == want
    ]


def labelled_json(msg: NLIP_Message, label: str) -> dict | None:
    matches = [sm for sm in msg.submessages or []
               if sm.format == AllowedFormats.structured and (sm.subformat or "").lower() == "json"
               and (sm.label or "").lower() == label.lower()]
    if len(matches) > 1:
        raise ValueError("duplicate structured submessage")
    if matches:
        c = matches[0].content
        value = c if isinstance(c, dict) else json.loads(c)
        if not isinstance(value, dict):
            raise ValueError("structured submessage must be an object")
        return value
    if (msg.label or "").lower() == label and isinstance(msg.content, dict):
        return msg.content
    return None


def build_message(
    text: str,
    *,
    intent: dict | None = None,
    data: dict | None = None,
    labels=(),
    mandates=(),
    delegations=(),
    conversation: str | None = None,
) -> NLIP_Message:
    msg = NLIP_Factory.create_text(text)
    if intent is not None:
        add_json(msg, LABEL_INTENT, intent)
    if data is not None:
        add_json(msg, LABEL_DATA, {"labels": sorted(labels), "payload": data})
    for t in mandates:
        add_token(msg, SUB_MANDATE, t)
    for t in delegations:
        add_token(msg, SUB_DELEGATION, t)
    if conversation:
        msg.add_conversation_token(conversation)
    return msg


def digest_of(msg: NLIP_Message) -> str:
    return message_digest(msg.to_dict())


def sign_message(
    msg: NLIP_Message, identity: Identity, audience: str, *, log_head=None, clock=time.time
) -> str:
    """Attach a PoP to ``msg``; returns the message digest that was signed."""
    d = digest_of(msg)
    add_token(msg, SUB_POP, make_pop(identity, audience, d, log_head=log_head, clock=clock))
    return d


def echo_tokens(request: NLIP_Message, response: NLIP_Message) -> None:
    """ECMA-430 §6.2: return the peer's token submessages unmodified."""
    incoming = [sm for sm in request.submessages or []
                if str(getattr(sm.format, "value", sm.format)).lower() == "token"]
    remaining = [sm.model_dump() for sm in incoming]
    retained = []
    for sm in response.submessages or []:
        value = sm.model_dump()
        if value in remaining:
            remaining.remove(value)
        else:
            retained.append(sm)
    response.submessages = retained
    for sm in incoming:
        response.add_submessage(sm.model_copy(deep=True))



def single_token(msg: NLIP_Message, subformat: str, *, required: bool = False):
    """Return a single credential, rejecting ambiguity including aliases."""
    found = tokens(msg, subformat)
    if len(found) > 1 or (required and not found):
        raise ValueError(f"expected {'exactly' if required else 'at most'} one {subformat}")
    return found[0] if found else None


def denial_message(decision_dict: dict, text: str | None = None) -> NLIP_Message:
    code = decision_dict.get("code", "DENIED")
    reasons = "; ".join(decision_dict.get("reasons", []))
    msg = NLIP_Factory.create_text(text or f"Request refused [{code}]: {reasons}")
    add_json(msg, LABEL_AUTHZ, decision_dict)
    return msg


def control_query() -> NLIP_Message:
    msg = NLIP_Factory.create_control("Which delegations do you accept?")
    add_json(msg, "query", {"query": CONTROL_QUERY})
    return msg


def control_response(requirements: dict) -> NLIP_Message:
    msg = NLIP_Factory.create_control("Delegation requirements attached.")
    add_json(msg, CONTROL_QUERY, requirements)
    return msg


def validate_single_tokens(msg: NLIP_Message) -> None:
    """Reject ambiguous known credentials, including across SDK aliases."""
    for subformat in (SUB_MANDATE, SUB_DELEGATION, SUB_POP, SUB_LEASE, SUB_BUDGET, SUB_RECEIPT):
        single_token(msg, subformat)
