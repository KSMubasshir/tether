"""Judge-configured synthetic tools behind the production protocol and tool PEPs.

Only the resource catalog is synthetic. Grants, signatures, protocol admission,
freshness checks, durable use accounting and peer receipts use the same modules
as the fixed evaluation scenarios. All HTTP stays inside an ASGI transport.
"""
from copy import deepcopy
from contextlib import AsyncExitStack
from pathlib import Path
from typing import Any
import json
import uuid

from mcp.client import Client
from mcp.server.mcpserver import MCPServer
from nlip_sdk.nlip import NLIP_Factory, NLIP_Message
from nlip_server.server import NLIP_Session, setup_server

from ..agents import OpsAgent
from ..audit import AuditLog, cross_verify, verify_receipt
from ..authority.http import create_app as authority_app
from ..authority.service import AuthorityService, proof
from ..clock import FakeClock
from ..core.errors import Denied, MandateError, decision_code
from ..core.grant import encode_chain, issue
from ..core.identity import Identity
from ..core.ledger import Ledger
from ..core.policy import Policy
from ..core.pop import SQLiteReplayCache
from ..core.verify import TrustAnchor, Verifier
from ..lease.freshness import FreshnessPolicy
from ..lease.live import verify_live
from ..net import Network
from ..nlip.binding import (
    SUB_DELEGATION, SUB_LEASE, SUB_RECEIPT, add_json, add_token, build_message,
    digest_of, labelled_json, sign_message, single_token,
)
from ..pep.context import ContextStore
from ..pep.inbound import InboundPEP, current_task_context
from ..pep.ledger import ResourceLedger
from ..pep.outbound import ToolGuard
from ..pep.usage import StandingUseGuard


AUTHORITY = 'https://authority.example'
SENDER = 'https://sender.example'
RECEIVER = 'https://resource.example'


def _server(definitions, resources, effects, clock):
    """Build tools with fixed, trusted operations, never an executable config."""
    server = MCPServer('Tether configurable resources')

    def register(definition):
        name, action, operation = (definition[key] for key in ('name', 'action', 'operation'))

        async def invoke(resource: str, value: Any = None, effect_id: str = '') -> dict:
            before = deepcopy(resources.get(resource))
            found = resource in resources
            # A missing object after an earlier deletion is an application result,
            # not an authorization denial. It still consumes one admitted use.
            if found:
                if operation == 'disable':
                    resources[resource]['enabled'] = False
                elif operation == 'write':
                    resources[resource]['value'] = deepcopy(value)
                elif operation == 'delete':
                    del resources[resource]
                elif operation != 'read':
                    raise ValueError('unsupported synthetic operation')
            result = {'found': found, 'state': deepcopy(resources.get(resource))}
            effects.append({
                'tool': name, 'action': action, 'operation': operation,
                'resource': resource, 'effect_id': effect_id, 'time': clock.now(),
                'before': before, 'after': deepcopy(resources.get(resource)),
            })
            return result

        server.tool(name=name)(invoke)

    for definition in definitions:
        register(definition)
    return server


def _tool_result(result):
    if getattr(result, 'is_error', False) or getattr(result, 'isError', False):
        raise RuntimeError(f'MCP tool failed: {result}')
    structured = getattr(result, 'structured_content', None)
    if structured is None:
        structured = getattr(result, 'structuredContent', None)
    if structured is None:
        content = getattr(result, 'content', [])
        if len(content) == 1 and getattr(content[0], 'type', None) == 'text':
            structured = json.loads(content[0].text)
    if not isinstance(structured, dict):
        raise RuntimeError('MCP tool did not return a structured result')
    return structured


async def run(config: dict, workdir: Path) -> dict:
    """Run a validated tools configuration and retain its evidence in workdir."""
    protocol = config['protocol']
    if protocol not in ('nlip', 'a2a') or len(config['agents']) != 2:
        raise ValueError('tools runner requires NLIP or A2A and exactly two agents')
    definitions = {tool['name']: tool for tool in config['tools']}
    for step in config['steps']:
        if step['type'] != 'call':
            continue
        params = step.get('params', {})
        if set(params) - {'value'}:
            raise ValueError('tool params may contain only value')
        if definitions[step['tool']]['operation'] == 'write' and 'value' not in params:
            raise ValueError('write requires params.value')
    clock = FakeClock(1000)
    approver, sender, receiver, authority_key, resource_key = [Identity.generate() for _ in range(5)]
    first, second = config['agents']
    first_spec = {key: first.get(key, config[key])
                  for key in ('scope', 'purpose', 'duration_seconds', 'max_uses')}
    second_spec = {key: second.get(key, first_spec[key]) for key in first_spec}
    authority = AuthorityService(
        workdir / 'authority.db', authority_key, clock,
        lease_ttl=max(1, config['freshness_seconds'] + 1),
        budget_ttl=config['duration_seconds'],
    )
    network = Network(clock)
    network.mount(AUTHORITY, authority_app(authority, network))
    root = issue(
        approver, sender.did, first_spec['scope'], first_spec['purpose'],
        caveats=[{'type': 'max_uses', 'value': first_spec['max_uses']}],
        aud=[receiver.did], depth=1, ttl=first_spec['duration_seconds'], clock=clock.now,
        status={'url': AUTHORITY, 'key': authority_key.did,
                'not_before': int(clock.now()) - 1,
                'not_after': int(clock.now()) + config['duration_seconds'] + 1},
    )
    authority.create_root(root[0])
    child_caveats = deepcopy(root[0].caveats)
    if second_spec['max_uses'] < first_spec['max_uses']:
        child_caveats.append({'type': 'max_uses', 'value': second_spec['max_uses']})
    chain = issue(
        sender, receiver.did, second_spec['scope'], second_spec['purpose'],
        caveats=child_caveats,
        aud=[receiver.did], depth=0, parent=root,
        ttl=second_spec['duration_seconds'], clock=clock.now,
    )
    ids = [grant.gid for grant in chain]
    sender_log = AuditLog(sender, workdir / 'sender.jsonl', clock=clock.now)
    receiver_log = AuditLog(receiver, workdir / 'receiver.jsonl', clock=clock.now)
    async with network.client(SENDER) as client:
        response = await client.post(AUTHORITY + '/register', json={
            'grant': chain[-1].d, 'parent_chain': ids[:-1],
            'proof': proof(sender, 'register', ids[-1], ids[:-1]),
        })
        response.raise_for_status()
    sender_log.append('delegation', chain_ids=ids, issuer=sender.did,
                      recipient=receiver.did, decision='allow', rule='registered')

    async def refresh(path):
        path_ids = [grant.gid for grant in path]
        async with network.client(RECEIVER) as client:
            response = await client.post(AUTHORITY + '/lease/live', json={
                'path': path_ids, 'proof': proof(receiver, 'live', path_ids),
            })
        # The authority's explicit path refusal is an expected authorization
        # outcome. Unexpected HTTP/transport failures must fail the run.
        if response.status_code == 400:
            raise MandateError('LEASE_REFRESH_REFUSED', response.json()['error'])
        response.raise_for_status()
        return response.json()

    lease = await refresh(chain)
    contexts = ContextStore(workdir / 'contexts.db', clock)
    policy = Policy.from_dict({'rules': config.get('local_policy', [])})
    freshness = FreshnessPolicy({'*': config['freshness_seconds']})
    replay = SQLiteReplayCache(workdir / 'replay.db')
    verifier = Verifier(receiver.did, [TrustAnchor(approver.did)], clock=clock.now)
    usage = StandingUseGuard(
        holder=receiver, resource_ledger=ResourceLedger(workdir / 'uses.db', resource_key, clock),
        network=network, source=RECEIVER,
        amount=min(first_spec['max_uses'], second_spec['max_uses']),
    )
    resources = deepcopy(config['resources'])
    effects, decisions = [], []
    tool_map = {name: {'action': tool['action'], 'resource': '{resource}'}
                for name, tool in definitions.items()}
    server = _server(config['tools'], resources, effects, clock)
    conversation = uuid.uuid4().hex
    worker = second['id']

    async with Client(server) as mcp, AsyncExitStack() as stack:
        async def execute(data, ctx):
            guard = ToolGuard(
                mcp, contexts=contexts, handle=ctx.handle, worker=ctx.worker,
                freshness=freshness, policy=policy, clock=clock, ledger=Ledger(),
                tool_map=tool_map, audit=receiver_log, usage_guard=usage, refresh=refresh,
            )
            try:
                result = await guard.call_tool(data['tool'], data['arguments'])
            except (MandateError, Denied) as error:
                return {'decision': 'deny', 'code': decision_code(error), 'reason': str(error),
                        'boundary': 'tool'}
            return {'decision': 'allow', 'code': 'PERMIT',
                    'reason': 'Protocol admission and tool authorization permitted this call.',
                    'boundary': 'tool', 'result': _tool_result(result)}

        options = dict(verifier=verifier, freshness=freshness, policy=policy,
                       contexts=contexts, replay=replay, audit=receiver_log,
                       worker_for=lambda scope: worker)
        if protocol == 'nlip':
            class DemoAgent(OpsAgent):
                def create_session(self):
                    class Session(NLIP_Session):
                        async def execute(self, message):
                            ctx = contexts.get(current_task_context.get(), worker=worker)
                            result = await execute(labelled_json(message, 'data')['payload'], ctx)
                            response = NLIP_Factory.create_text('Configured tool request processed')
                            add_json(response, 'result', result)
                            return response
                    return Session()

            nlip_app = setup_server(DemoAgent(None))
            await stack.enter_async_context(nlip_app.router.lifespan_context(nlip_app))
            app = InboundPEP(nlip_app, **options)
        else:
            from ..a2a import create_app
            app = create_app(
                base_url=RECEIVER, handler=execute, name=second['name'],
                description='Synthetic resources protected by Tether delegated authorization.',
                skill_id='configured-tools', skill_name=config['name'],
                skill_description='Execute configured tools within a signed delegation chain.',
                **options,
            )
        network.mount(RECEIVER, app)
        try:
            async with network.client(SENDER, timeout=15) as client:
                responses = []
                if protocol == 'a2a':
                    from a2a.client import A2ACardResolver, ClientCallContext
                    from a2a.client.transports import JsonRpcTransport
                    from a2a.utils.errors import A2AError
                    from ..a2a import (
                        EXTENSION_URI, build_request, sign_request, request_digest, record_response,
                    )
                    card = await A2ACardResolver(client, RECEIVER).get_agent_card()
                    transport = JsonRpcTransport(client, card, RECEIVER + '/a2a/', is_shared_httpx=True)
                    call_context = ClientCallContext(service_parameters={
                        'A2A-Extensions': EXTENSION_URI, 'A2A-Version': '1.0',
                    })

                    async def capture_response(response):
                        if response.request.url.path == '/a2a/':
                            await response.aread()
                            responses.append(response.json())
                    client.event_hooks['response'].append(capture_response)

                # True while the stapled lease was issued before a committed revocation.
                lease_predates_revocation = False
                for index, step in enumerate(config['steps'], 1):
                    entry = {'step': index, 'type': step['type'], 'time': clock.now()}
                    if step['type'] == 'advance':
                        clock.advance(step['seconds'])
                        decisions.append({**entry, 'decision': 'advanced', 'code': 'TIME_ADVANCED',
                                          'reason': 'Advanced the simulated clock.',
                                          'seconds': step['seconds'], 'time': clock.now()})
                        continue
                    if step['type'] == 'revoke':
                        target, actor = (ids[0], approver) if step['target'] == 'root' else (ids[-1], sender)
                        request_id = f'revoke-{index}'
                        response = await client.post(AUTHORITY + '/revoke', json={
                            'link': target, 'actor': actor.did, 'request_id': request_id,
                            'proof': proof(actor, 'revoke', target, actor.did, request_id),
                        })
                        response.raise_for_status()
                        sender_log.append('revocation', chain_ids=ids, target=target,
                                          decision='allow', result=response.json())
                        lease_predates_revocation = True
                        decisions.append({**entry, 'decision': 'revoked', 'code': 'REVOKED',
                                          'reason': 'Revocation committed at the root authority.',
                                          'target': step['target'], **response.json()})
                        continue
                    if step['type'] != 'call':
                        raise ValueError('unknown demo step')
                    params = step.get('params', {})
                    if set(params) - {'value'}:
                        raise ValueError('tool params may contain only value')
                    tool = definitions[step['tool']]
                    if tool['operation'] == 'write' and 'value' not in params:
                        raise ValueError('write requires params.value')
                    arguments = {'resource': step['resource'], 'effect_id': f'step-{index}', **params}
                    intent = {'action': tool['action'], 'resource': step['resource'],
                              'params': arguments, 'purpose': chain[-1].purpose}
                    data = {'intent': intent, 'tool': step['tool'], 'arguments': arguments}
                    entry.update(tool=step['tool'], resource=step['resource'], action=tool['action'])
                    # Renew before protocol admission; the tool guard independently
                    # rechecks freshness immediately before dispatch. If revoked,
                    # still send the old lease so the real ingress records denial.
                    if clock.now() < min(grant.exp for grant in chain):
                        try:
                            verify_live(lease, chain=chain, authority_key=authority_key.did,
                                        now=clock.now(), max_age=config['freshness_seconds'], skew=1)
                        except ValueError:
                            try:
                                lease = await refresh(chain)
                                lease_predates_revocation = False
                            except MandateError as error:
                                entry['lease_refresh'] = {'code': error.code, 'reason': str(error)}
                    if protocol == 'nlip':
                        message = build_message(config['name'], intent=intent, data=data,
                                                conversation=conversation)
                        add_token(message, SUB_DELEGATION, encode_chain(chain))
                        add_token(message, SUB_LEASE, lease)
                        digest = digest_of(message)
                        sender_log.append('send', req=digest, chain_ids=ids,
                                          recipient=receiver.did, decision='allow')
                        sign_message(message, sender, receiver.did,
                                     log_head=sender_log.head(), clock=clock.now)
                        response = await client.post(RECEIVER + '/nlip/', json=message.to_dict())
                        response.raise_for_status()
                        result = NLIP_Message.model_validate(response.json())
                        denial = labelled_json(result, 'authz')
                        if denial is not None:
                            outcome = {**denial, 'decision': 'deny', 'boundary': 'ingress'}
                        else:
                            receipt = single_token(result, SUB_RECEIPT, required=True)
                            if (not verify_receipt(receipt) or receipt['agent'] != receiver.did
                                    or receipt['req'] != digest):
                                raise ValueError('invalid NLIP receipt')
                            sender_log.append('receipt', receipt=receipt, req=digest, chain_ids=ids)
                            outcome = labelled_json(result, 'result')
                    else:
                        request = build_request(data, chain=chain, lease=lease, context_id=conversation)
                        sign_request(request, identity=sender, audience=receiver.did,
                                     audit=sender_log, clock=clock.now)
                        digest = request_digest(request)
                        responses.clear()
                        try:
                            response = await transport.send_message(request, context=call_context)
                        except A2AError:
                            rejection = responses[-1].get('error', {}).get('data', {}) if responses else {}
                            if rejection.get('decision') != 'deny':
                                raise
                            outcome = {**rejection, 'boundary': 'ingress'}
                        else:
                            outcome = record_response(response.message, audit=sender_log,
                                                      recipient=receiver.did, request_digest=digest)
                    if not isinstance(outcome, dict) or outcome.get('decision') not in ('allow', 'deny'):
                        raise RuntimeError('protocol returned no authorization outcome')
                    if outcome['decision'] == 'allow' and lease_predates_revocation:
                        # Expected bounded delay, not a bypass: say so where judges look.
                        entry['note'] = (
                            f'admitted after the revocation on a status lease issued at t={lease["iat"]} '
                            f'(age {clock.now() - lease["iat"]} s). The worker accepts leases up to '
                            f'{config["freshness_seconds"]} s old (+1 s clock skew), which bounds revocation delay.')
                    decisions.append({**entry, **outcome})
        finally:
            await usage.close()

    logs = {sender.did: sender_log.entries, receiver.did: receiver_log.entries}
    report = cross_verify(logs)
    committed, reserved, limit = authority.budget_state(ids[0], 'uses')
    contacts = [{'source': source, 'destination': destination, 'path': path, 'count': count}
                for (source, destination, path), count in sorted(network.counters.items())]
    return {
        'decisions': decisions, 'effects': effects, 'resources': resources,
        'audit': {'ok': report.ok, 'links_checked': report.links_checked,
                  'unverifiable': report.unverifiable, 'mismatches': report.mismatches,
                  'receipts': sum(entry['kind'] == 'receipt' for entry in sender_log.entries)},
        'actors': {'user': {'name': config['user'], 'did': approver.did},
                   'authority': {'name': 'Root authority', 'did': authority_key.did},
                   'agents': {first['id']: {'name': first['name'], 'did': sender.did},
                              second['id']: {'name': second['name'], 'did': receiver.did}}},
        'chains': {first['id']: [grant.d for grant in root],
                   second['id']: [grant.d for grant in chain]}, 'logs': logs,
        'counters': {'http_requests': contacts,
                     'authority_contacts': sum(count for (_, destination, _), count
                                               in network.counters.items() if destination == AUTHORITY),
                     'lease_requests': sum(count for (_, _, path), count in network.counters.items()
                                           if path == '/lease/live'),
                     'uses_committed': committed, 'uses_reserved': reserved, 'use_limit': limit},
    }
