"""Configurable, isolated payment workflows using Tether's real enforcement path.

Amounts are integer USD. Owners execute synthetic payments in-process; grants,
HTTP/NLIP requests, signatures, durable reservations, and audit checks are real.
The archived UC2 scenarios and their inputs are independent of this runner.
"""
from contextlib import AsyncExitStack
from contextvars import ContextVar
from pathlib import Path

from nlip_sdk.nlip import NLIP_Message
from nlip_server.server import setup_server

from ..agents import ScriptedAgent
from ..audit import AuditLog, cross_verify, verify_receipt
from ..authority.http import create_app
from ..authority.service import AuthorityService, proof
from ..clock import FakeClock
from ..core.grant import encode_chain, issue
from ..core.identity import Identity
from ..core.policy import Policy
from ..core.pop import SQLiteReplayCache
from ..core.verify import TrustAnchor, Verifier
from ..lease.freshness import FreshnessPolicy
from ..net import Network
from ..nlip.binding import (
    SUB_BUDGET, SUB_LEASE, SUB_MANDATE, SUB_RECEIPT, add_token,
    build_message, digest_of, labelled_json, sign_message, single_token,
)
from ..pep.context import ContextStore
from ..pep.inbound import InboundPEP
from ..pep.ledger import ResourceLedger
from ..pep.payment import PaymentGuard


ACTION = 'payment.pay'
_AUTHORITY_REFUSALS = {
    'budget exceeded': 'BUDGET_EXCEEDED',
    'unregistered or revoked path': 'LEASE_REVOKED',
    'grant outside validity': 'EXPIRED',
    'authority key outside validity': 'EXPIRED',
}
_INGRESS_REFUSALS = {
    'OUT_OF_SCOPE', 'PURPOSE_MISMATCH', 'CAVEAT_VIOLATION', 'POLICY_DENY',
    'ESCALATE', 'MERCHANT_MISMATCH', 'EXPIRED', 'LEASE_STALE',
}


async def run(config: dict, workdir: Path) -> dict:
    """Run validated inputs in a fresh, already-created directory.

    Each returned chain begins with the user's self-held consent root, followed
    by a link per configured agent. Thus the root's shared cap and the first
    agent's independently attenuated cap remain distinct and inspectable.
    """
    clock = FakeClock(1000)
    user, authority_key = Identity.generate(), Identity.generate()
    agent_specs = config['agents']
    agents = {a['id']: Identity.generate() for a in agent_specs}
    owners = {o['id']: Identity.generate() for o in config['owners']}
    # Roles have distinct namespaces even when the supplied IDs coincide.
    agent_urls = {key: f'https://agent-{i}.example' for i, key in enumerate(agents)}
    owner_urls = {key: f'https://owner-{i}.example' for i, key in enumerate(owners)}
    authority_url = 'https://authority.example'
    service = AuthorityService(workdir / 'authority.db', authority_key, clock,
                               lease_ttl=max(30, config['freshness_seconds']))
    network = Network(clock)
    network.mount(authority_url, create_app(service, network, base_url=authority_url))
    # One action for every owner, so owner IDs never change what a policy matches.
    scopes = [(ACTION, 'merchant:' + m) for m in config['allowed_merchants']]
    caveats = [
        {'type': 'budget', 'value': config['budget'], 'currency': 'USD'},
        {'type': 'allowed_values', 'param': 'category', 'values': config['allowed_categories']},
    ]
    # A self-held consent root keeps the user's total cap distinct from the
    # first agent's smaller cap. Each configured agent receives its own link.
    root = issue(user, user.did, scopes, config['purpose'], caveats=caveats,
                 aud=[a.did for a in agents.values()] + [o.did for o in owners.values()],
                 depth=len(agents), ttl=config['duration_seconds'], clock=clock.now,
                 status={'url': authority_url, 'key': authority_key.did,
                         'not_before': 999, 'not_after': 1001 + config['duration_seconds']})
    service.create_root(root[0])
    user_log = AuditLog(user, workdir / 'user.log', clock=clock.now)
    agent_logs = {key: AuditLog(identity, workdir / f'agent-{i}.log', clock=clock.now)
                  for i, (key, identity) in enumerate(agents.items())}
    owner_logs = {key: AuditLog(identity, workdir / f'owner-{i}.log', clock=clock.now)
                  for i, (key, identity) in enumerate(owners.items())}
    chains, parent, issuer = {}, root, user
    for index, spec in enumerate(agent_specs):
        parent_ids = [g.gid for g in parent]
        caveats = parent[-1].caveats
        cap = spec.get('budget', min(c['value'] for c in caveats if c['type'] == 'budget'))
        cap_caveat = {'type': 'budget', 'value': cap, 'currency': 'USD'}
        if cap_caveat not in caveats:
            caveats.append(cap_caveat)
        chain = issue(issuer, agents[spec['id']].did, scopes,
                      spec.get('purpose', parent[-1].purpose), caveats=caveats,
                      aud=[agents[a['id']].did for a in agent_specs[index + 1:]] +
                          [o.did for o in owners.values()],
                      depth=len(agents) - index - 1, parent=parent,
                      ttl=spec.get('duration_seconds', config['duration_seconds']), clock=clock.now)
        async with network.client('https://user.example' if index == 0 else
                                  agent_urls[agent_specs[index - 1]['id']]) as client:
            response = await client.post(authority_url + '/register', json={
                'grant': chain[-1].d, 'parent_chain': parent_ids,
                'proof': proof(issuer, 'register', chain[-1].gid, parent_ids),
            })
            response.raise_for_status()
        issuer_log = user_log if index == 0 else agent_logs[agent_specs[index - 1]['id']]
        issuer_log.append('delegate', recipient=agents[spec['id']].did,
                          chain_ids=[g.gid for g in chain], grant=chain[-1].d)
        chains[spec['id']], parent, issuer = chain, chain, agents[spec['id']]

    transactions = {key: [] for key in owners}
    effects, decisions = [], []
    ledgers = {key: ResourceLedger(workdir / f'owner-{i}.db', identity, clock)
               for i, (key, identity) in enumerate(owners.items())}
    assigned_worker = ContextVar('custom_payment_worker', default='')
    active_request = ContextVar('custom_payment_request')

    async def authority_request(payer, operation, body):
        async with network.client(agent_urls[payer]) as client:
            response = await client.post(authority_url + operation, json=body)
        if response.status_code == 400 and response.json().get('error') in _AUTHORITY_REFUSALS:
            reason = response.json()['error']
            return None, {'decision': 'deny', 'code': _AUTHORITY_REFUSALS[reason],
                          'reason': reason, 'enforced_by': 'authority'}
        response.raise_for_status()
        return response.json(), None

    async with AsyncExitStack() as stack:
        for index, (owner_id, owner) in enumerate(owners.items()):
            async def brain(message, owner_id=owner_id):
                intent = labelled_json(message, 'intent')
                request = active_request.get()
                effect = dict(intent['params'], action=intent['action'],
                              purpose=intent['purpose'], owner=owner_id,
                              payer=request['payer'], step=request['step'], t=clock.now())
                transactions[owner_id].append(effect)
                effects.append(effect)

            app = setup_server(ScriptedAgent(brain))
            await stack.enter_async_context(app.router.lifespan_context(app))
            contexts = ContextStore(workdir / f'owner-{index}-contexts.db', clock)
            worker_for = lambda scope: assigned_worker.get()
            # Each owner recognizes only its own merchants, even if other owners
            # also accept the same action or expense category.
            catalog = {key: value['category'] for key, value in config['merchants'].items()
                       if value['owner'] == owner_id}
            guard = PaymentGuard(app, contexts=contexts, worker_for=worker_for,
                                 ledger=ledgers[owner_id], network=network,
                                 source=owner_urls[owner_id], audit=owner_logs[owner_id],
                                 merchant_categories=catalog)
            pep = InboundPEP(
                guard, verifier=Verifier(owner.did, [TrustAnchor(user.did)], clock=clock.now),
                freshness=FreshnessPolicy({'payment.*': config['freshness_seconds']}),
                policy=Policy.from_dict({'rules': config['local_policy']}),
                contexts=contexts, replay=SQLiteReplayCache(str(workdir / f'owner-{index}-replay.db')),
                audit=owner_logs[owner_id], worker_for=worker_for,
                authorities={root[0].gid: authority_key.did},
            )
            network.mount(owner_urls[owner_id], pep)

        for number, step in enumerate(config['steps'], 1):
            result = {'step': number, 'type': step['type']}
            if step['type'] == 'advance':
                clock.advance(step['seconds'])
                decisions.append({**result, 'decision': 'advanced', 'code': 'CLOCK_ADVANCED',
                                  'reason': 'advanced the simulated clock', 'seconds': step['seconds'],
                                  'time': clock.now()})
                continue
            if step['type'] == 'revoke':
                target = root[0] if step['target'] == 'root' else chains[step['target']][-1]
                request_id = f'revoke-{number}'
                async with network.client('https://user.example') as client:
                    response = await client.post(authority_url + '/revoke', json={
                        'link': target.gid, 'actor': user.did, 'request_id': request_id,
                        'proof': proof(user, 'revoke', target.gid, user.did, request_id),
                    })
                    response.raise_for_status()
                user_log.append('revoke', target=target.gid, committed=response.json()['committed'])
                decisions.append({**result, 'decision': 'revoked', 'code': 'REVOKED',
                                  'reason': 'authority committed revocation', 'target': step['target'],
                                  'time': clock.now()})
                continue

            payer_id, merchant = step['payer'], step['merchant']
            payer, chain = agents[payer_id], chains[payer_id]
            owner_id = config['merchants'][merchant]['owner']
            owner, ids = owners[owner_id], [g.gid for g in chain]
            result.update(payer=payer_id, owner=owner_id, merchant=merchant,
                          amount=step['amount'], effect_id=step['effect_id'], time=clock.now())
            # Check status before reserving, so expired/revoked tasks leave no
            # unused reservation. Both responses are enforced again at ingress.
            live, refusal = await authority_request(payer_id, '/lease/live', {
                'path': ids, 'proof': proof(payer, 'live', ids),
            })
            if refusal is None:
                request_id = f'reserve-{number}'
                budget, refusal = await authority_request(payer_id, '/budget/reserve', {
                    'path': ids, 'audience_key': owner.did, 'unit': 'USD',
                    'amount': step['amount'], 'holder': payer.did, 'request_id': request_id,
                    'proof': proof(payer, 'reserve', ids, owner.did, 'USD',
                                   step['amount'], payer.did, request_id),
                })
            if refusal is not None:
                agent_logs[payer_id].append('decision', chain_ids=ids, effect_id=step['effect_id'], **refusal)
                decisions.append({**result, **refusal})
                continue
            intent = {
                'action': ACTION, 'resource': 'merchant:' + merchant,
                'purpose': step.get('purpose', chain[-1].purpose),
                'params': {'merchant': merchant, 'amount': step['amount'], 'currency': 'USD',
                           'category': step.get('category', config['merchants'][merchant]['category']),
                           'effect_id': step['effect_id'], 'standing': False},
            }
            message = build_message(config['name'], intent=intent, conversation=f'payment-{number}')
            add_token(message, SUB_MANDATE, encode_chain(chain))
            add_token(message, SUB_LEASE, live)
            add_token(message, SUB_BUDGET, budget)
            request_digest = digest_of(message)
            agent_logs[payer_id].append('send', req=request_digest, chain_ids=ids,
                                       recipient=owner.did, effect_id=step['effect_id'])
            sign_message(message, payer, owner.did, log_head=agent_logs[payer_id].head(), clock=clock.now)
            worker_token = assigned_worker.set(f'payment-{number}')
            request_token = active_request.set({'payer': payer_id, 'step': number})
            try:
                async with network.client(agent_urls[payer_id]) as client:
                    response = await client.post(owner_urls[owner_id] + '/nlip/', json=message.to_dict())
                    response.raise_for_status()
            finally:
                active_request.reset(request_token)
                assigned_worker.reset(worker_token)
            returned = NLIP_Message.model_validate(response.json())
            denial = labelled_json(returned, 'authz')
            receipt = single_token(returned, SUB_RECEIPT)
            if receipt is not None:
                if not (verify_receipt(receipt) and receipt['agent'] == owner.did and
                        receipt['req'] == request_digest):
                    raise RuntimeError('payment response has an invalid or unrelated audit receipt')
                agent_logs[payer_id].append('receipt', receipt=receipt, req=request_digest, chain_ids=ids)
            if denial:
                # PaymentGuard reports exceptions through its refusal channel.
                # Only its known duplicate-effect error is an expected budget
                # refusal here: the reservation already covers this exact sum.
                duplicate = denial['code'] == 'BUDGET_EXCEEDED' and denial['reason'] == 'effect already admitted'
                if not duplicate and denial['code'] not in _INGRESS_REFUSALS:
                    raise RuntimeError('payment enforcement failed: ' + denial['reason'])
                # A pre-execution refusal may precede ledger.accept(). The named
                # owner fences this lease and signs its actual nonfailed spend;
                # close() never refunds pending or unknown effects as unused.
                ledgers[owner_id].accept(budget, chain=chain, authority_key=authority_key.did)
                final_receipt = ledgers[owner_id].close(budget['id'])
                async with network.client(owner_urls[owner_id]) as client:
                    response = await client.post(authority_url + '/budget/settle', json={'receipt': final_receipt})
                    response.raise_for_status()
                owner_logs[owner_id].append('settle', lease_ids=[budget['id']], receipt_body=final_receipt)
                decisions.append({**result, 'decision': 'deny', 'code': denial['code'],
                                  'reason': denial['reason'], 'enforced_by': owner_id,
                                  'reservation_released': budget['amount'] - final_receipt['spent']})
            else:
                if receipt is None or not any(e['step'] == number for e in effects):
                    raise RuntimeError('payment returned without a verified receipt and posted effect')
                decisions.append({**result, 'decision': 'allow', 'code': 'PERMIT',
                                  'reason': 'authorized payment posted and settled', 'enforced_by': owner_id})

    logs = {user.did: user_log.entries,
            **{agents[key].did: log.entries for key, log in agent_logs.items()},
            **{owners[key].did: log.entries for key, log in owner_logs.items()}}
    report = cross_verify(logs)
    links = {'root': root[0], **{key: chain[-1] for key, chain in chains.items()}}
    budgets = {}
    for key, grant in links.items():
        committed, reserved, cap = service.budget_state(grant.gid, 'USD')
        budgets[key] = {'grant': grant.gid, 'committed': committed, 'reserved': reserved,
                        'cap': cap, 'available': cap - committed - reserved, 'currency': 'USD'}
    return {
        'decisions': decisions, 'effects': effects, 'transactions': transactions,
        'total_spent': sum(effect['amount'] for effect in effects), 'budgets': budgets,
        'actors': {'user': {'name': config['user'], 'did': user.did},
                   'authority': {'name': 'Root authority', 'did': authority_key.did},
                   'agents': {a['id']: {'name': a['name'], 'did': agents[a['id']].did} for a in agent_specs},
                   'owners': {o['id']: {'name': o['name'], 'did': owners[o['id']].did} for o in config['owners']}},
        'chains': {key: [g.d for g in chain] for key, chain in chains.items()},
        'audit': {'ok': report.ok, 'links_checked': report.links_checked,
                  'unverifiable': report.unverifiable, 'mismatches': report.mismatches,
                  'summary': report.summary()},
        'counters': [{'source': src, 'destination': dst, 'path': path, 'count': count}
                     for (src, dst, path), count in sorted(network.counters.items())],
        'logs': logs,
    }
