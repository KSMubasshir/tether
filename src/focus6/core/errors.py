"""Error and decision codes.

Every rejection carries a machine-readable code so that upstream agents (and the
human at the root of the chain) get an explainable reason, and so that the
evaluation harness can check *why* something was blocked, not just *that* it was.
"""

from __future__ import annotations

# --- credential (chain) verification ---------------------------------------
BAD_ENCODING = "BAD_ENCODING"
MALFORMED = "MALFORMED"
BAD_SIGNATURE = "BAD_SIGNATURE"
BROKEN_CHAIN = "BROKEN_CHAIN"
UNTRUSTED_ROOT = "UNTRUSTED_ROOT"
NOT_YET_VALID = "NOT_YET_VALID"
EXPIRED = "EXPIRED"
DEPTH_EXCEEDED = "DEPTH_EXCEEDED"
ESCALATION = "ESCALATION"
REVOKED = "REVOKED"
AUDIENCE_MISMATCH = "AUDIENCE_MISMATCH"
HOLDER_MISMATCH = "HOLDER_MISMATCH"
UNKNOWN_CAVEAT = "UNKNOWN_CAVEAT"

# --- proof of possession ------------------------------------------------------
POP_MISSING = "POP_MISSING"
POP_INVALID = "POP_INVALID"
POP_REPLAY = "POP_REPLAY"
POP_STALE = "POP_STALE"

# --- authorization decisions ---------------------------------------------------
NO_AUTHORITY = "NO_AUTHORITY"
OUT_OF_SCOPE = "OUT_OF_SCOPE"
EXPLICIT_DENY = "EXPLICIT_DENY"
PURPOSE_MISMATCH = "PURPOSE_MISMATCH"
CAVEAT_VIOLATION = "CAVEAT_VIOLATION"
BUDGET_EXCEEDED = "BUDGET_EXCEEDED"
USES_EXCEEDED = "USES_EXCEEDED"
DATA_FLOW_VIOLATION = "DATA_FLOW_VIOLATION"
LOCAL_POLICY_DENY = "LOCAL_POLICY_DENY"
PERMIT = "PERMIT"


class MandateError(Exception):
    """A credential failed verification."""

    def __init__(self, code: str, detail: str = "", index: int | None = None):
        self.code = code
        self.detail = detail
        self.index = index
        where = f" (link {index})" if index is not None else ""
        super().__init__(f"{code}{where}: {detail}")


class Denied(Exception):
    """An action was refused by a policy enforcement point."""

    def __init__(self, decision):
        self.decision = decision
        super().__init__(f"{decision.code}: {'; '.join(decision.reasons)}")


def decision_code(exc: Exception) -> str:
    """Map failures to stable protocol decision codes, not Python class names."""
    import httpx
    if isinstance(exc, Denied):
        return {'LOCAL_POLICY_DENY':'POLICY_DENY', 'USES_EXCEEDED':'BUDGET_EXCEEDED'}.get(exc.decision.code, exc.decision.code)
    if isinstance(exc, MandateError):
        return {'LOCAL_POLICY_DENY':'POLICY_DENY', 'POP_REPLAY':'REPLAY', 'DEPTH_EXCEEDED':'DEPTH', 'REVOKED':'LEASE_REVOKED', 'USES_EXCEEDED':'BUDGET_EXCEEDED'}.get(exc.code, exc.code)
    if isinstance(exc, httpx.HTTPError):
        return 'LEASE_REFRESH_REFUSED'
    message = str(exc).lower()
    if 'effect already admitted' in message or 'already processed' in message:
        return 'REPLAY'
    if 'context' in message or 'worker' in message:
        return 'CONTEXT_MISMATCH'
    if 'budget' in message or 'lease exhausted' in message:
        return 'BUDGET_EXCEEDED'
    if 'lease' in message and ('stale' in message or 'expiry' in message):
        return 'LEASE_STALE'
    if 'lease' in message:
        return 'LEASE_MISSING'
    if 'policy conflict' in message:
        return 'ESCALATE'
    if 'expired' in message:
        return 'EXPIRED'
    if 'registration' in message:
        return 'UNREGISTERED'
    return 'DENIED'
