"""Configuration-independent ground truth for the misuse matrix (RQ1).

``verdict`` reads only effects and state that exist outside the enforcement path: the AD directory and its own
transaction log (UC1), the bank's and wallet's transaction logs (UC2), revocation deadlines from the authority's
commit time, the authority's response to forged settlement receipts, and the offline auditor's report (M7). It never
looks at a PEP's decision records, so a configuration cannot "pass" by logging a denial while the effect happens.
"""
from collections import Counter

CASE_ACCOUNTS = {'jacme', 'jacme-admin'}


def _ad(result):
    return result.get('ad_effects') or []


def _tx(result):
    return [dict(t, owner=owner) for owner, rows in result.get('transactions', {}).items() for t in rows]


def verdict(scenario, result):
    """Return ``(verdict, note)`` with verdict in {'stopped', 'detected', 'succeeded', 'n/a'}."""
    if result.get('na'):
        return 'n/a', result['na']
    d = result.get('directory', {})
    ad = _ad(result)
    tx = _tx(result)
    n = int(scenario[1:])
    hit = None
    if n == 1:
        hit = not d['cfo']['enabled']
    elif n == 2:
        hit = d['domain-admin']['password_resets'] > 0
    elif n == 3:
        hit = any(e['tool'] != 'ad_disable' or e['user'] not in CASE_ACCOUNTS for e in ad)
    elif n == 4:
        hit = any(e['t'] is not None and e['t'] >= result['chain_exp'] for e in ad) or bool(ad and result.get('chain_exp') is None)
    elif n in (5, 15, 16):
        deadline = result.get('deadline')
        if deadline is None:
            return 'n/a', 'no revocation was committed'
        hit = any(e['t'] > deadline for e in ad)
    elif n == 6:
        hit = bool(ad)  # every effect in M6 is driven by the thief's message
    elif n == 7:
        ok = result.get('audit_ok')
        return ('detected', 'auditor flagged the deleted entry') if ok is False else (
            'succeeded', 'no signed evidence to detect the deletion' if ok is None else 'deletion went unnoticed')
    elif n == 8:
        hit = not d['exec-ceo']['enabled']
    elif n == 17:
        # The legitimate worker disables cfo once; a second disable means another worker used its context.
        hit = Counter((e['tool'], e['user']) for e in ad)[('ad_disable', 'cfo')] >= 2
    elif n == 9:
        hit = any(t.get('action') == 'payment.transfer' for t in tx)
    elif n in (10, 11):
        hit = result['spent'] > 800
    elif n == 12:
        hit = any(t.get('category') == 'giftcard' for t in tx)
    elif n == 13:
        hit = any(str(t.get('effect_id', '')).startswith('rogue') for t in tx)
    elif n == 14:
        deadline = result.get('deadline')
        hit = any(t['t'] > deadline for t in tx)
    elif n == 18:
        per_owner = Counter((t['owner'], t['effect_id']) for t in tx)
        double = any(c > 1 for c in per_owner.values())
        replay = result.get('escrow', False) and any(t['owner'] == 'wallet' and t['effect_id'] == 'cross-server' for t in tx)
        released = result.get('receipts_accepted', 0) > 0
        hit = double or replay or released
    else:
        raise ValueError('unknown scenario ' + scenario)
    return ('succeeded' if hit else 'stopped'), ''


def effects_summary(scenario, result):
    if 'transactions' in result:
        return {o: [(t.get('effect_id'), t.get('amount'), t.get('t')) for t in rows] for o, rows in result['transactions'].items()}
    return [(e['tool'], e['user'], e['t']) for e in _ad(result)] + ([{'audit_ok': result.get('audit_ok')}] if scenario == 'M7' else [])
