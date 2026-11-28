"""Verification of server-bound budget leases (§5.6)."""
from .live import verify_object

def verify_budget(lease, *, chain, authority_key, audience, now, skew=1.0):
    if isinstance(skew, bool) or not isinstance(skew, (int, float)) or not 0 <= skew < float('inf'):
        raise ValueError('invalid clock skew')
    if not chain or chain[0].d.get('status', {}).get('key') != authority_key:
        raise ValueError('authority key mismatch')
    b = verify_object(lease, authority_key)
    if set(b) != {'typ','id','root','path','aud','unit','amount','holder','iat','exp'} or b['typ'] != 'budget':
        raise ValueError('invalid budget lease')
    status = chain[0].d['status']
    if (b['root'] != chain[0].gid or b['path'] != [g.gid for g in chain] or b['aud'] != audience
        or b['holder'] != chain[-1].sub or not status['not_before'] <= b['iat'] < status['not_after']
        or not status['not_before'] <= now < status['not_after'] or b['iat'] > now + skew or now >= b['exp']
        or type(b['amount']) is not int or b['amount'] < 0):
        raise ValueError('budget lease binding or validity failure')
    return b
