"""Signed root-anchored path status (§5.5)."""
import math
from ..core.canonical import canonical_json, b64u_decode, b64u_encode
from ..core.identity import verify_signature

def sign_object(body, key):
    return {**body, 'sig': b64u_encode(key.sign(canonical_json(body)))}

def verify_object(obj, key):
    try:
        body = dict(obj)
        sig = b64u_decode(body.pop('sig'))
        if not verify_signature(key, canonical_json(body), sig):
            raise ValueError('invalid signature')
        return body
    except (KeyError, TypeError, ValueError) as e:
        raise ValueError('invalid signed object') from e

def verify_live(lease, *, chain, authority_key, now, max_age, skew, min_epoch=None):
    if not chain or not lease:
        raise ValueError('missing path lease')
    status = chain[0].d.get('status')
    if not isinstance(status, dict) or status.get('key') != authority_key:
        raise ValueError('authority key mismatch')
    body = verify_object(lease, authority_key)
    if set(body) != {'typ','root','path','epoch','iat','exp'} or body['typ'] != 'live':
        raise ValueError('invalid lease')
    iat, exp, epoch = body['iat'], body['exp'], body['epoch']
    if any(isinstance(x, bool) or not isinstance(x, (int,float)) or not math.isfinite(x) for x in (iat, exp, now, max_age, skew)) or max_age < 0 or skew < 0 or not isinstance(epoch, int) or isinstance(epoch, bool):
        raise ValueError('invalid lease values')
    if not (status['not_before'] <= iat < status['not_after'] and status['not_before'] <= now < status['not_after']):
        raise ValueError('authority key outside validity')
    if body['root'] != chain[0].gid or body['path'] != [g.gid for g in chain]:
        raise ValueError('path mismatch')
    if iat > now + skew or now - iat > max_age or now >= exp or exp <= iat or (min_epoch is not None and epoch < min_epoch):
        raise ValueError('stale or invalid lease')
    return body
