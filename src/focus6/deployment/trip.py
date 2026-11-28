"""Issue trip grants, post ordinary bookings and verify the independently signed observations."""
import secrets
import time

import httpx
from nlip_sdk.nlip import NLIP_Message

from ..audit import verify_receipt
from ..authority.service import proof
from ..core.grant import issue, encode_chain
from ..core.identity import Identity
from ..lease.live import sign_object, verify_object
from ..nlip.binding import (
    SUB_BUDGET, SUB_LEASE, SUB_MANDATE, SUB_RECEIPT, add_token, build_message,
    labelled_json, sign_message, single_token,
)
from ..scenarios.travel import PAYMENT_ACTIONS, TRIP_QUOTES
from . import CAP, PURPOSE, ROLES, SCHEMA, tls_context


HOTEL_QUOTES = {'within_cap': 300, 'over_cap': 400}


def post(http, url, data):
    response = http.post(url, json=data)
    response.raise_for_status()
    return response.json()


def trip_chain(http, manifest, issuer):
    # The traveler delegates to a planner, which delegates payments to its booking agent.
    # These two transient agent keys belong to the driver. Providers and authority own their keys.
    planner, booker = Identity.generate(), Identity.generate()
    scopes = [(PAYMENT_ACTIONS[quote[0]], 'merchant:' + merchant) for merchant, quote in TRIP_QUOTES.items()]
    caveats = [{'type': 'budget', 'currency': 'USD', 'value': CAP}]
    authority = manifest['authority']
    now = int(time.time())
    root = issue(issuer, planner.did, scopes, PURPOSE, caveats=caveats, aud=[booker.did], depth=1, ttl=300,
                 status={'url': authority['url'], 'key': authority['did'], 'not_before': now-1,
                         'not_after': now+600}, clock=time.time)
    registered = post(http, authority['url'] + '/roots', root[0].d)
    if registered['root'] != root[0].gid:
        raise ValueError('authority recorded a different root')
    audience = [manifest[role]['did'] for role in ('bank', 'wallet')]
    chain = issue(planner, booker.did, scopes, PURPOSE, parent=root, caveats=caveats, aud=audience, clock=time.time)
    path = [root[0].gid]
    child = chain[-1]
    registered = post(http, authority['url'] + '/register',
                      {'grant': child.d, 'parent_chain': path, 'proof': proof(planner, 'register', child.gid, path)})
    if registered['id'] != child.gid:
        raise ValueError('authority recorded a different delegation')
    return chain, booker


def submit_quote(http, manifest, chain, booker, role, merchant, amount):
    authority = manifest['authority']['url']
    path = [g.gid for g in chain]
    audience = manifest[role]['did']
    effect_id = path[0] + '-' + role
    budget = {'path': path, 'audience_key': audience, 'unit': 'USD', 'amount': amount, 'holder': booker.did,
              'request_id': effect_id, 'proof': proof(booker, 'reserve', path, audience, 'USD', amount,
                                                       booker.did, effect_id)}
    response = http.post(authority + '/budget/reserve', json=budget)
    if response.status_code == 400 and response.json().get('error') == 'budget exceeded':
        return {'role': role, 'result': 'authority_refused_budget', 'refusal': response.json()['statement']}
    response.raise_for_status()
    lease = post(http, authority + '/lease/live', {'path': path, 'proof': proof(booker, 'live', path)})
    intent = {'action': PAYMENT_ACTIONS[role], 'resource': 'merchant:' + merchant, 'purpose': PURPOSE,
              'params': {'effect_id': effect_id, 'merchant': merchant, 'category': TRIP_QUOTES[merchant][1],
                         'currency': 'USD', 'amount': amount}}
    message = build_message('Pay the quoted trip amount', conversation=effect_id, intent=intent)
    add_token(message, SUB_MANDATE, encode_chain(chain))
    add_token(message, SUB_LEASE, lease)
    add_token(message, SUB_BUDGET, response.json())
    digest = sign_message(message, booker, audience)
    answer = NLIP_Message.model_validate(post(http, manifest[role]['url'] + '/nlip/', message.to_dict()))
    denial = labelled_json(answer, 'authz')
    if denial:
        raise ValueError(f'{role} denied the reserved purchase: {denial["code"]}')
    return {'role': role, 'result': 'accepted', 'request_digest': digest,
            'receipt': single_token(answer, SUB_RECEIPT, required=True)}


def collect(manifest, issuer, trials, ca):
    if trials < 1:
        raise ValueError('expected a positive trial count')
    runs = []
    with httpx.Client(verify=tls_context(ca), trust_env=False, timeout=30) as http:
        for trial in range(1, trials+1):
            for case, hotel in HOTEL_QUOTES.items():
                chain, booker = trip_chain(http, manifest, issuer)
                root = chain[0].gid
                nonce = secrets.token_hex(16)
                outcomes = [submit_quote(http, manifest, chain, booker, 'bank', 'skyways', 450),
                            submit_quote(http, manifest, chain, booker, 'wallet', 'grandinn', hotel)]
                statements = {}
                for role in ROLES:
                    query = sign_object({'type': 'read-trip', 'role': role, 'root': root, 'nonce': nonce}, issuer)
                    statements[role] = post(http, manifest[role]['url'] + '/observations', query)
                runs.append({'trial': trial, 'case': case, 'root': root, 'nonce': nonce,
                             'outcomes': outcomes, 'statements': statements})
    return sign_object({'schema': SCHEMA, 'issuer': issuer.did, 'trials': trials, 'runs': runs}, issuer)


def verify(manifest, package):
    bundle = verify_object(package, manifest['issuer'])
    if bundle['schema'] != SCHEMA or bundle['issuer'] != manifest['issuer']:
        raise ValueError('wrong evidence format or issuer')
    trials = bundle['trials']
    runs = bundle['runs']
    if type(trials) is not int or trials < 1 or len(runs) != trials * len(HOTEL_QUOTES):
        raise ValueError('unexpected number of trials or booking cases')
    expected = {(n, case) for n in range(1, trials+1) for case in HOTEL_QUOTES}
    if {(r['trial'], r['case']) for r in runs} != expected:
        raise ValueError('missing booking case or repeated trial')
    if any(len({r[field] for r in runs}) != len(runs) for field in ('root', 'nonce')):
        raise ValueError('reused root or observation challenge')
    payment_receipts = 0
    for run in runs:
        root, nonce = run['root'], run['nonce']
        amounts = {'bank': 450, 'wallet': 300 if run['case'] == 'within_cap' else 0}
        if set(run['statements']) != set(ROLES) or [o['role'] for o in run['outcomes']] != ['bank', 'wallet']:
            raise ValueError('missing independent observation or payment outcome')
        for role in ROLES:
            pinned = manifest[role]['did']
            body = verify_object(run['statements'][role], pinned)
            if (body['type'], body['role'], body['did'], body['root'], body['nonce']) != (
                    'trip-observation', role, pinned, root, nonce):
                raise ValueError('observation does not match the role, trip or challenge')
            if role == 'authority':
                if (body['committed'], body['reserved'], body['cap']) != (sum(amounts.values()), 0, CAP):
                    raise ValueError('authority accounting disagrees with expected settled payments')
                continue
            merchant = 'skyways' if role == 'bank' else 'grandinn'
            expected_postings = []
            if amounts[role]:
                expected_postings.append({'effect_id': root+'-'+role, 'action': PAYMENT_ACTIONS[role],
                                          'merchant': merchant, 'currency': 'USD', 'amount': amounts[role]})
            if body['postings'] != expected_postings:
                raise ValueError(f'{role} postings disagree with authorized trip effects')
            outcome = next(o for o in run['outcomes'] if o['role'] == role)
            if not amounts[role]:
                refusal = verify_object(outcome['refusal'], manifest['authority']['did'])
                expected_refusal = {'type': 'budget-refusal', 'root': root, 'audience': pinned,
                                    'effect_id': root+'-'+role, 'unit': 'USD', 'amount': HOTEL_QUOTES[run['case']]}
                if outcome['result'] != 'authority_refused_budget' or refusal != expected_refusal:
                    raise ValueError('invalid authority witness for the refused quote')
                continue
            receipt = outcome['receipt']
            if (outcome['result'] != 'accepted' or receipt['agent'] != pinned
                    or receipt['req'] != outcome['request_digest'] or not verify_receipt(receipt)):
                raise ValueError('invalid resource receipt for the submitted NLIP request')
            payment_receipts += 1
    return {'trials': trials, 'trips': len(runs), 'verified_statements': len(runs)*len(ROLES),
            'verified_nlip_receipts': payment_receipts, 'verified_budget_refusals': trials,
            'within_cap_posted_usd': 750, 'over_cap_posted_usd': 450}
