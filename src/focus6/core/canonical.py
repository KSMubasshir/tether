"""Canonical encoding helpers.

Everything that is signed or hashed in NLIP-Mandate is first serialised with
:func:`canonical_json`: UTF-8, lexicographically sorted keys, no insignificant
whitespace.  Finite Python JSON numbers are accepted for lease timestamps. Amounts are
validated separately as integer minor units.
"""

from __future__ import annotations

import base64
import hashlib
import json
import math
from typing import Any


class EncodingError(ValueError):
    """Raised when data cannot be (de)serialised canonically."""


def _reject_floats(obj: Any, path: str = "$") -> None:
    if isinstance(obj, bool) or obj is None or isinstance(obj, (int, str)):
        return
    if isinstance(obj, float):
        if math.isfinite(obj):
            return
        raise EncodingError(f"non-finite number (at {path})")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise EncodingError(f"non-string key at {path}")
            _reject_floats(v, f"{path}.{k}")
        return
    if isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            _reject_floats(v, f"{path}[{i}]")
        return
    raise EncodingError(f"unsupported type {type(obj).__name__} at {path}")


def canonical_json(obj: Any) -> bytes:
    """Deterministic JSON encoding used for all signatures and hashes."""
    _reject_floats(obj)
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    """Strict base64url decoding: rejects padding and non-canonical encodings."""
    if not isinstance(text, str) or "=" in text:
        raise EncodingError("invalid base64url")
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except Exception as exc:  # binascii.Error
        raise EncodingError("invalid base64url") from exc
    if b64u_encode(raw) != text:
        raise EncodingError("non-canonical base64url")
    return raw


def sha256_b64u(data: bytes) -> str:
    return b64u_encode(hashlib.sha256(data).digest())


def digest(obj: Any) -> str:
    """Hash of the canonical encoding of ``obj`` (base64url SHA-256)."""
    return sha256_b64u(canonical_json(obj))


def encode_compact(prefix: str, obj: Any) -> str:
    """``<prefix>.<base64url(canonical_json(obj))>`` — an opaque NLIP token string."""
    return f"{prefix}.{b64u_encode(canonical_json(obj))}"


def decode_compact(prefix: str, token: str) -> Any:
    """Inverse of :func:`encode_compact`; requires the payload to be canonical."""
    if not isinstance(token, str) or not token.startswith(prefix + "."):
        raise EncodingError(f"expected a '{prefix}.' token")
    raw = b64u_decode(token[len(prefix) + 1 :])
    try:
        obj = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise EncodingError("payload is not JSON") from exc
    if canonical_json(obj) != raw:
        # Reject malleable encodings: the bytes on the wire must be canonical.
        raise EncodingError("payload is not canonical JSON")
    return obj
