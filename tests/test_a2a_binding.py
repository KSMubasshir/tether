"""Regression checks for Tether's authenticated A2A wire boundary."""
import asyncio
import json
from types import SimpleNamespace

import httpx
import pytest
from a2a.client import ClientCallContext
from a2a.client.transports.jsonrpc import JsonRpcTransport
from a2a.types import AgentCard, Message
from google.protobuf.json_format import MessageToDict, ParseDict

from focus6.a2a import (
    EXTENSION_URI, build_request, create_app, record_response, request_digest,
    sign_request,
)
from focus6.audit import AuditLog, cross_verify
from focus6.authority.service import AuthorityService, proof
from focus6.clock import FakeClock
from focus6.core.grant import issue
from focus6.core.identity import Identity
from focus6.core.policy import Policy
from focus6.core.pop import SQLiteReplayCache
from focus6.core.verify import TrustAnchor, Verifier
from focus6.lease.freshness import FreshnessPolicy
from focus6.pep.context import ContextStore
from focus6.pep.inbound import current_task_context


@pytest.fixture
def world(tmp_path):
    clock = FakeClock(1000)
    owner, sender, receiver, authority_key = [Identity.generate() for _ in range(4)]
    service = AuthorityService(tmp_path / 'authority.db', authority_key, clock)
    root = issue(owner, sender.did, [('ad.disable', 'ad:user/jacme')], 'hr.offboarding',
                 aud=[receiver.did], depth=1, clock=clock.now,
                 status={'url': 'https://authority.example', 'key': authority_key.did,
                         'not_before': 0, 'not_after': 10000})
    service.create_root(root[0])
    chain = issue(sender, receiver.did, root[-1].scope, root[-1].purpose,
                  parent=root, aud=[receiver.did], clock=clock.now)
    service.register(chain[-1], parent_chain=[root[0].gid],
                     pop_proof=proof(sender, 'register', chain[-1].gid, [root[0].gid]))
    ids = [grant.gid for grant in chain]
    lease = service.issue_live(ids, delegation_issuer=sender.did,
                               requester_proof=proof(sender, 'live-delegation', ids))
    sender_log, receiver_log = AuditLog(sender, clock=clock.now), AuditLog(receiver, clock=clock.now)
    calls = []

    async def handler(data, context):
        before = current_task_context.get()
        await asyncio.sleep(0)
        assert current_task_context.get() == before == context.handle
        calls.append((data, context))
        return {'accepted': data['accounts']}

    app = create_app(
        base_url='http://test', verifier=Verifier(receiver.did, [TrustAnchor(owner.did)], clock=clock.now),
        freshness=FreshnessPolicy({'ad.*': 5}),
        policy=Policy.from_dict({'rules': [{'id': 'allow', 'effect': 'permit'}]}),
        contexts=ContextStore(tmp_path / 'contexts.db', clock),
        replay=SQLiteReplayCache(tmp_path / 'replay.db'), audit=receiver_log, handler=handler,
    )

    def request(context_id='case-1'):
        data = {'accounts': ['jacme'], 'intent': {
            'action': 'ad.disable', 'resource': 'ad:user/jacme', 'purpose': 'hr.offboarding',
        }}
        request = build_request(data, chain=chain, lease=lease, context_id=context_id)
        return sign_request(request, identity=sender, audience=receiver.did,
                            audit=sender_log, clock=clock.now)

    return SimpleNamespace(app=app, request=request, calls=calls, sender=sender, receiver=receiver,
                           sender_log=sender_log, receiver_log=receiver_log, clock=clock)


def rpc(request):
    return {'jsonrpc': '2.0', 'id': 'request-1', 'method': 'SendMessage', 'params': MessageToDict(request)}


async def post(world, payload, *, extension=True):
    headers = {'A2A-Version': '1.0'}
    if extension:
        headers['A2A-Extensions'] = EXTENSION_URI
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=world.app), base_url='http://test') as client:
        response = await client.post('/a2a/', json=payload, headers=headers)
        assert response.status_code == 200
        if 'result' in response.json():
            assert response.headers['A2A-Extensions'] == EXTENSION_URI
        return response.json()


def test_official_sdk_receipt_and_signed_lease_survive_serialization(world):
    request = world.request()

    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=world.app), base_url='http://test',
                                     headers={'A2A-Version': '1.0'}) as client:
            card_response = await client.get('/.well-known/agent-card.json')
            card = ParseDict(card_response.json(), AgentCard())
            assert card.capabilities.extensions[0].required
            assert not card.capabilities.streaming
            transport = JsonRpcTransport(client, card, 'http://test/a2a/', is_shared_httpx=True)
            response = await transport.send_message(request, context=ClientCallContext(
                service_parameters={'A2A-Extensions': EXTENSION_URI}))
            assert response.HasField('message')
            data = record_response(response.message, audit=world.sender_log, recipient=world.receiver.did,
                                   request_digest=request_digest(request))
            assert data == {'accepted': ['jacme']}
    asyncio.run(run())
    assert len(world.calls) == 1
    report = cross_verify({world.sender.did: world.sender_log.entries, world.receiver.did: world.receiver_log.entries})
    assert report.ok and report.links_checked == 2 and report.unverifiable == 0


@pytest.mark.parametrize('field', ['data', 'context', 'message', 'configuration', 'metadata'])
def test_signed_parameters_cannot_change(world, field):
    payload = rpc(world.request())
    params = payload['params']
    if field == 'data':
        params['message']['parts'][0]['data']['accounts'].append('cfo')
    elif field == 'context':
        params['message']['contextId'] = 'another-context'
    elif field == 'message':
        params['message']['messageId'] = 'another-message'
    elif field == 'configuration':
        params['configuration']['acceptedOutputModes'] = ['text/plain']
    else:
        params['metadata']['untrusted'] = 'modified'
    result = asyncio.run(post(world, payload))
    assert result['error']['data']['code'] == 'POP_INVALID'
    assert world.calls == []


def test_wrong_audience_cannot_execute(world):
    request = world.request()
    sign_request(request, identity=world.sender, audience=Identity.generate().did,
                 audit=world.sender_log, clock=world.clock.now)
    result = asyncio.run(post(world, rpc(request)))
    assert result['error']['data']['code'] == 'POP_INVALID'
    assert world.calls == []


def test_duplicate_request_has_one_admission_even_concurrently(world):
    payload = rpc(world.request())

    async def run():
        return await asyncio.gather(post(world, payload), post(world, payload))
    responses = asyncio.run(run())
    assert sum('result' in response for response in responses) == 1
    assert [response['error']['data']['code'] for response in responses if 'error' in response] == ['REPLAY']
    assert len(world.calls) == 1


def test_concurrent_task_contexts_keep_their_own_binding(world):
    requests = [rpc(world.request('case-a')), rpc(world.request('case-b'))]

    async def run():
        return await asyncio.gather(*(post(world, request) for request in requests))
    responses = asyncio.run(run())
    assert all('result' in response for response in responses)
    assert {context.conversation for _, context in world.calls} == {'case-a', 'case-b'}
    assert len({context.handle for _, context in world.calls}) == 2


def test_missing_extension_cannot_execute(world):
    result = asyncio.run(post(world, rpc(world.request()), extension=False))
    assert result['error']['data']['code'] == 'EXTENSION_REQUIRED'
    assert world.calls == []


@pytest.mark.parametrize('change', ['task', 'stream', 'unknown-field'])
def test_unsupported_request_modes_fail_closed(world, change):
    payload = rpc(world.request())
    if change == 'task':
        payload['params']['message']['taskId'] = 'old-task'
    elif change == 'stream':
        payload['method'] = 'SendStreamingMessage'
    else:
        payload['params']['unknownField'] = True
    assert 'error' in asyncio.run(post(world, payload))
    assert world.calls == []


def test_receipt_corruption_is_rejected(world):
    request = world.request()
    response = asyncio.run(post(world, rpc(request)))
    message = ParseDict(response['result']['message'], Message())
    metadata = MessageToDict(message.metadata)
    receipt = json.loads(metadata[EXTENSION_URI]['receipt'])
    receipt['req'] = 'different-request'
    metadata[EXTENSION_URI]['receipt'] = json.dumps(receipt)
    message.metadata.update(metadata)
    with pytest.raises(ValueError, match='invalid A2A receipt'):
        record_response(message, audit=world.sender_log, recipient=world.receiver.did,
                        request_digest=request_digest(request))
