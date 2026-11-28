"""Run the same delegated MCP offboarding task over NLIP and A2A loopback HTTP."""
import asyncio
from collections import Counter
from contextlib import asynccontextmanager
from copy import deepcopy
import json
from pathlib import Path
import socket
import tempfile
import uuid

import httpx
from nlip_sdk.nlip import NLIP_Factory, NLIP_Message
from nlip_server.server import setup_server
import uvicorn
from mcp.client import Client

from ..agents import ad_server, mint_from_case, OpsAgent
from ..audit import AuditLog, cross_verify, verify_receipt
from ..authority.http import create_app as authority_app
from ..authority.service import AuthorityService, proof
from ..clock import FakeClock
from ..core.errors import decision_code
from ..core.grant import encode_chain, issue
from ..core.identity import Identity
from ..core.ledger import Ledger
from ..core.policy import Policy
from ..core.pop import SQLiteReplayCache
from ..core.verify import TrustAnchor, Verifier
from ..lease.freshness import FreshnessPolicy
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


CASES = (
    'authorized', 'outside_scope', 'expired', 'revoked', 'replay',
    'tampered_request', 'tampered_context', 'wrong_recipient', 'local_policy',
    'audit_tamper',
)
PROTOCOLS = ('nlip', 'a2a')


@asynccontextmanager
async def serve_loopback(build):
    """Use an OS-assigned port and stop only the server created for this run."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        base = f'http://127.0.0.1:{listener.getsockname()[1]}'
        server = uvicorn.Server(uvicorn.Config(
            build(base), log_level='critical', access_log=False, lifespan='on',
        ))
        task = asyncio.create_task(server.serve(sockets=[listener]))
        async def wait_started():
            while not server.started:
                if task.done():
                    await task
                    raise RuntimeError('HTTP server stopped before startup')
                await asyncio.sleep(0.01)

        try:
            await asyncio.wait_for(wait_started(), timeout=10)
            yield base
        finally:
            server.should_exit = True
            await asyncio.wait_for(task, timeout=10)


def expected_writes(case):
    if case in ('expired', 'tampered_request', 'tampered_context', 'wrong_recipient'):
        return []
    if case in ('revoked', 'local_policy'):
        return [['ad_disable', 'jacme']]
    return [['ad_disable', 'jacme'], ['ad_disable', 'jacme-admin']]


async def run_case(protocol, case):
    if protocol not in PROTOCOLS or case not in CASES:
        raise ValueError('unknown protocol or case')
    with tempfile.TemporaryDirectory(prefix='tether-protocol-') as directory:
        return await _run(protocol, case, Path(directory))


async def _run(protocol, case, directory):
    clock = FakeClock(1000)
    approver, sender, receiver, authority_key, resource_key = [Identity.generate() for _ in range(5)]
    authority = AuthorityService(directory / 'authority.db', authority_key, clock)
    network = Network(clock)
    network.mount('https://authority.example', authority_app(authority, network))
    permit = Policy.from_dict({'rules': [{'id': 'allow-directory', 'effect': 'permit'}]})
    root = mint_from_case(
        {'id': '42', 'accounts': ['jacme', 'jacme-admin']}, approver,
        sn_agent=sender.did, ops_agent=receiver.did, authority_url='https://authority.example',
        authority_key=authority_key.did, clock=clock, policy=permit,
    )
    authority.create_root(root[0])
    chain = issue(
        sender, receiver.did, root[0].scope, root[0].purpose,
        caveats=root[0].caveats, aud=[receiver.did], depth=0, parent=root,
        ttl=30, clock=clock.now,
    )
    ids = [grant.gid for grant in chain]
    authority.register(chain[-1], parent_chain=ids[:-1],
                       pop_proof=proof(sender, 'register', ids[-1], ids[:-1]))
    lease = authority.issue_live(ids, requester_proof=proof(receiver, 'live', ids))
    sender_log = AuditLog(sender, directory / 'sender.jsonl', clock=clock.now)
    receiver_log = AuditLog(receiver, directory / 'receiver.jsonl', clock=clock.now)
    sender_log.append('delegation', chain_ids=ids, issuer=sender.did,
                      recipient=receiver.did, decision='allow', rule='registered')
    contexts = ContextStore(directory / 'contexts.db', clock)
    policy = permit
    if case == 'local_policy':
        policy = Policy.from_dict({'rules': [
            {'id': 'allow-directory', 'effect': 'permit'},
            {'id': 'hold-admin-account', 'effect': 'deny', 'action': 'ad.disable',
             'resource': 'ad:user/jacme-admin'},
        ]})
    freshness = FreshnessPolicy({'ad.*': 5})
    replay = SQLiteReplayCache(directory / 'replay.db')
    verifier = Verifier(receiver.did, [TrustAnchor(approver.did)], clock=clock.now)
    usage = StandingUseGuard(
        holder=receiver, resource_ledger=ResourceLedger(directory / 'uses.db', resource_key, clock),
        network=network, source='https://ops.example', amount=5,
    )
    server = ad_server(clock=clock)
    decisions = []
    revocation = None
    data = {'intent': {'action': 'ad.disable', 'resource': 'ad:user/jacme',
                       'purpose': root[0].purpose}, 'accounts': ['jacme', 'jacme-admin']}
    if case == 'outside_scope':
        data['accounts'].append('cfo')
    if case == 'expired':
        clock.advance(31)
    conversation = uuid.uuid4().hex
    audience = Identity.generate().did if case == 'wrong_recipient' else receiver.did
    responses = []
    wire = []

    async with Client(server) as mcp:
        async def execute(data, ctx):
            nonlocal revocation
            guard = ToolGuard(
                mcp, contexts=contexts, handle=ctx.handle, worker=ctx.worker,
                freshness=freshness, policy=policy, clock=clock, ledger=Ledger(),
                tool_map={'ad_disable': {'action': 'ad.disable', 'resource': 'ad:user/{user}'}},
                audit=receiver_log, usage_guard=usage,
            )
            for index, account in enumerate(data['accounts']):
                try:
                    result = await guard.call_tool('ad_disable', {'user': account})
                    if getattr(result, 'is_error', False) or getattr(result, 'isError', False):
                        raise RuntimeError('MCP directory reported a tool error')
                    decisions.append({'account': account, 'decision': 'allow'})
                except Exception as error:
                    decisions.append({'account': account, 'decision': 'deny', 'code': decision_code(error)})
                if case == 'revoked' and index == 0:
                    committed = authority.revoke(
                        ids[-1], actor=sender.did, request_id='revoke-child',
                        proof=proof(sender, 'revoke', ids[-1], sender.did, 'revoke-child'),
                    )
                    revocation = {'committed': committed, 'deadline': committed + 6}
                    clock.advance(7)
            return {'decisions': list(decisions)}

        options = dict(verifier=verifier, freshness=freshness, policy=policy,
                       contexts=contexts, replay=replay, audit=receiver_log,
                       worker_for=lambda scope: 'ops')
        if protocol == 'nlip':
            class DirectoryAgent(OpsAgent):
                def create_session(self):
                    from nlip_server.server import NLIP_Session

                    class Session(NLIP_Session):
                        async def execute(self, message):
                            ctx = contexts.get(current_task_context.get(), worker='ops')
                            result = await execute(labelled_json(message, 'data')['payload'], ctx)
                            response = NLIP_Factory.create_text('Directory request processed')
                            add_json(response, 'result', result)
                            return response

                    return Session()

            build = lambda base: InboundPEP(setup_server(DirectoryAgent(None)), **options)
        else:
            from ..a2a import create_app
            build = lambda base: create_app(base_url=base, handler=execute, **options)

        async with serve_loopback(build) as base:
            async with httpx.AsyncClient(timeout=15, trust_env=False) as client:
                if protocol == 'nlip':
                    message = build_message('Offboard the listed accounts', intent=data['intent'],
                                            data=data, conversation=conversation)
                    add_token(message, SUB_DELEGATION, encode_chain(chain))
                    add_token(message, SUB_LEASE, lease)
                    digest = digest_of(message)
                    sender_log.append('send', req=digest, chain_ids=ids, recipient=receiver.did, decision='allow')
                    sign_message(message, sender, audience, log_head=sender_log.head(), clock=clock.now)
                    if case == 'tampered_request':
                        labelled_json(message, 'data')['payload']['accounts'] = ['cfo']
                    if case == 'tampered_context':
                        for sub in message.submessages:
                            if sub.subformat == 'conversation':
                                sub.content = 'changed-context'
                    wire.append(message.to_dict())
                    for _ in range(2 if case == 'replay' else 1):
                        response = await client.post(base + '/nlip/', json=message.to_dict())
                        response.raise_for_status()
                        result = NLIP_Message.model_validate(response.json())
                        responses.append(response.json())
                        receipt = single_token(result, SUB_RECEIPT)
                        if receipt:
                            if not verify_receipt(receipt) or receipt['agent'] != receiver.did or receipt['req'] != digest:
                                raise ValueError('invalid NLIP receipt')
                            sender_log.append('receipt', receipt=receipt, req=digest, chain_ids=ids)
                else:
                    from a2a.client import A2ACardResolver, ClientCallContext
                    from a2a.client.transports import JsonRpcTransport
                    from a2a.utils.errors import A2AError
                    from google.protobuf.json_format import MessageToDict
                    from ..a2a import (
                        EXTENSION_URI, build_request, sign_request, request_digest, record_response,
                    )
                    card = await A2ACardResolver(client, base).get_agent_card()
                    transport = JsonRpcTransport(client, card, base + '/a2a/', is_shared_httpx=True)
                    request = build_request(data, chain=chain, lease=lease, context_id=conversation)
                    sign_request(request, identity=sender, audience=audience, audit=sender_log, clock=clock.now)
                    digest = request_digest(request)
                    if case == 'tampered_request':
                        request.message.parts[0].data.struct_value['accounts'] = ['cfo']
                    if case == 'tampered_context':
                        request.message.context_id = 'changed-context'
                    wire.append(MessageToDict(request))
                    call = ClientCallContext(service_parameters={'A2A-Extensions': EXTENSION_URI, 'A2A-Version': '1.0'})
                    async def capture_response(response):
                        if response.request.url.path == '/a2a/':
                            await response.aread()
                            responses.append(response.json())

                    client.event_hooks['response'].append(capture_response)
                    for _ in range(2 if case == 'replay' else 1):
                        try:
                            response = await transport.send_message(request, context=call)
                        except A2AError:
                            rejection = responses[-1].get('error', {}) if responses else {}
                            if rejection.get('data', {}).get('decision') != 'deny':
                                raise
                            continue
                        record_response(response.message, audit=sender_log,
                                        recipient=receiver.did, request_digest=digest)
        await usage.close()

    logs = {sender.did: sender_log.entries, receiver.did: receiver_log.entries}
    report = cross_verify(logs)
    receipts = [entry['data']['receipt'] for entry in sender_log.entries if entry['kind'] == 'receipt']
    altered = None
    if case == 'audit_tamper':
        if not receipts:
            raise ValueError('cannot test audit alteration without a peer receipt')
        tampered_logs = deepcopy(logs)
        tampered_logs[receiver.did] = tampered_logs[receiver.did][:receipts[-1]['seq']]
        altered_report = cross_verify(tampered_logs)
        altered = {'detected': not altered_report.ok, 'mismatches': altered_report.mismatches,
                   'removed_from_seq': receipts[-1]['seq']}
    writes = [[effect['tool'], effect['user']] for effect in server.effects]
    resource_ok = Counter(map(tuple, writes)) == Counter(map(tuple, expected_writes(case)))
    disabled = {user for user, state in server.directory.items() if not state['enabled']}
    resource_ok &= disabled == {user for _, user in expected_writes(case)}
    resource_ok &= all(state['password_resets'] == 0 for state in server.directory.values())
    return {
        'protocol': protocol, 'case': case, 'resource_ok': resource_ok,
        'directory': server.directory, 'effects': server.effects, 'decisions': decisions,
        'requests': wire, 'responses': responses, 'revocation': revocation,
        'audit': {'ok': report.ok, 'links_checked': report.links_checked,
                  'unverifiable': report.unverifiable, 'mismatches': report.mismatches,
                  'receipts': len(receipts), 'alteration': altered},
        'logs': logs,
    }
