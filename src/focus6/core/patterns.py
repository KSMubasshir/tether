"""Name patterns with decidable containment.

Actions, resources, recipients and data classes are matched with a deliberately
small pattern language: either an exact string, or a prefix followed by a single
trailing ``*``.  Restricting wildcards to the end keeps *containment* (is every
name matched by A also matched by B?) and *intersection* decidable in O(len),
which is what makes static attenuation checking and policy-conflict detection
sound rather than heuristic.

Purposes are hierarchical dotted names (``business.travel.conference``); a
purpose is *within* another if it is equal to it or a dotted descendant.
"""

from __future__ import annotations


class PatternError(ValueError):
    pass


def validate_pattern(p: str) -> None:
    if not isinstance(p, str) or not p:
        raise PatternError("pattern must be a non-empty string")
    if "*" in p[:-1]:
        raise PatternError(f"'*' is only allowed as the final character: {p!r}")


def _split(p: str) -> tuple[str, bool]:
    return (p[:-1], True) if p.endswith("*") else (p, False)


def matches(pattern: str, value: str) -> bool:
    prefix, wild = _split(pattern)
    return value.startswith(prefix) if wild else value == pattern


def contained(a: str, b: str) -> bool:
    """True iff every string matched by pattern ``a`` is matched by pattern ``b``."""
    pa, wa = _split(a)
    pb, wb = _split(b)
    if wb:
        return pa.startswith(pb)
    return (not wa) and pa == pb


def intersects(a: str, b: str) -> bool:
    """True iff some string is matched by both patterns."""
    pa, wa = _split(a)
    pb, wb = _split(b)
    if wa and wb:
        return pa.startswith(pb) or pb.startswith(pa)
    if wa:
        return pb.startswith(pa)
    if wb:
        return pa.startswith(pb)
    return pa == pb


def contained_in_any(a: str, bs) -> bool:
    return any(contained(a, b) for b in bs)


def matches_any(patterns, value: str) -> bool:
    return any(matches(p, value) for p in patterns)


# --------------------------------------------------------------------- purposes

def validate_purpose(p: str) -> None:
    if not isinstance(p, str) or not p:
        raise PatternError("purpose must be a non-empty string")
    if p != "*" and any(not seg for seg in p.split(".")):
        raise PatternError(f"malformed purpose {p!r}")


def purpose_within(child: str, parent: str) -> bool:
    """``child`` is equal to or a dotted refinement of ``parent`` (``*`` = any)."""
    if parent == "*":
        return True
    if child == "*":
        return False
    return child == parent or child.startswith(parent + ".")


def purposes_intersect(a: str, b: str) -> bool:
    return purpose_within(a, b) or purpose_within(b, a)
