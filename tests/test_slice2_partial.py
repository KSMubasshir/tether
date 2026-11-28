import asyncio
import httpx
import pytest
from fastapi import FastAPI
from nlip_sdk.nlip import NLIP_Factory

from focus6.net import Network
from focus6.nlip.binding import add_token, echo_tokens, single_token, SUB_POP
from focus6.pep.context import ContextStore
from focus6.audit import AuditLog, verify_log
from focus6.core.identity import Identity


def test_network_faults_and_counters():
    async def run():
        app = FastAPI()
        @app.post('/x')
        async def x(): return {'ok': True}
        net = Network(clock=lambda: 10)
        net.mount('https://a.example', app)
        async with net.client('b') as client:
            assert (await client.post('https://a.example/x')).json() == {'ok': True}
            net.drop(lambda r: r.url.path == '/x')
            assert (await client.post('https://a.example/x')).status_code == 204
            net.outage('a.example', 11)
            with pytest.raises(httpx.ConnectError): await client.post('https://a.example/x')
        assert net.counters[('b', 'https://a.example', '/x')] == 3
    asyncio.run(run())


def test_echo_duplicates_and_alias():
    msg, response = NLIP_Factory.create_text('x'), NLIP_Factory.create_text('y')
    add_token(msg, 'authorization_pop', 'a')
    assert single_token(msg, SUB_POP) == 'a'
    add_token(msg, 'authentication_pop', 'b')
    with pytest.raises(ValueError): single_token(msg, SUB_POP)
    echo_tokens(msg, response)
    assert [s.model_dump() for s in response.submessages] == [s.model_dump() for s in msg.submessages]


def test_context_binding(tmp_path):
    store = ContextStore(tmp_path / 'ctx.db', lambda: 10)
    args = dict(root='root', conversation='conv', chain_ids=['a', 'b'], expires=20, worker='worker')
    ctx = store.bind(**args)
    assert store.bind(**args) == ctx
    with pytest.raises(ValueError): store.bind(**{**args, 'chain_ids': ['a', 'c']})
    with pytest.raises(ValueError): store.get(ctx.handle, worker='other')


def test_audit_restart(tmp_path):
    identity = Identity.generate()
    path = tmp_path / 'audit.jsonl'
    a = AuditLog(identity, path, clock=lambda: 10)
    a.append('test')
    b = AuditLog(identity, path, clock=lambda: 11)
    b.append('test')
    assert verify_log(b.entries).ok and len(b.entries) == 2


def test_authority_live_over_http(tmp_path):
    from focus6.authority.http import create_app
    from focus6.authority.service import AuthorityService, proof
    from focus6.clock import FakeClock
    from focus6.core.grant import issue
    from focus6.lease.live import verify_live
    clock = FakeClock(100)
    authority, owner, holder = Identity.generate(), Identity.generate(), Identity.generate()
    service = AuthorityService(tmp_path / 'authority.db', authority, clock)
    chain = issue(owner, holder.did, [('ad.disable', 'ad:user/jacme')], 'hr.offboarding', status={'url':'https://auth.example','key':authority.did,'not_before':0,'not_after':1000}, clock=clock.now)
    service.create_root(chain[0])
    net = Network(clock)
    net.mount('https://auth.example', create_app(service, net))
    async def run():
        async with net.client('pep') as client:
            ids = [g.gid for g in chain]
            result = await client.post('https://auth.example/lease/live', json={'path': ids, 'proof': proof(holder, 'live', ids)})
            assert result.status_code == 200
            verify_live(result.json(), chain=chain, authority_key=authority.did, now=100, max_age=30, skew=1)
    asyncio.run(run())


def test_tool_guard_checks_scope_and_freshness(tmp_path):
    from focus6.authority.service import AuthorityService, proof
    from focus6.clock import FakeClock
    from focus6.core.grant import issue
    from focus6.core.policy import Policy
    from focus6.core.errors import Denied
    from focus6.lease.freshness import FreshnessPolicy
    from focus6.pep.outbound import ToolGuard
    clock = FakeClock(100)
    authority, owner, holder = Identity.generate(), Identity.generate(), Identity.generate()
    service = AuthorityService(tmp_path / 'authority.db', authority, clock)
    chain = issue(owner, holder.did, [('ad.disable', 'ad:user/jacme')], 'hr.offboarding', status={'url':'https://auth.example','key':authority.did,'not_before':0,'not_after':1000}, clock=clock.now)
    service.create_root(chain[0])
    ids = [g.gid for g in chain]
    lease = service.issue_live(ids, requester_proof=proof(holder, 'live', ids))
    contexts = ContextStore(tmp_path / 'context.db', clock)
    ctx = contexts.bind(root=owner.did, conversation='conv', chain_ids=ids, expires=chain[0].exp, worker='w')
    contexts.save_credentials(ctx.handle, worker='w', chain=chain, lease=lease)
    class Client:
        calls = []
        async def call_tool(self, name, args):
            self.calls.append((name, args))
            return 'done'
    client = Client()
    guard = ToolGuard(client, contexts=contexts, handle=ctx.handle, worker='w',
        freshness=FreshnessPolicy({'ad.disable': 5}), policy=Policy.from_dict({'rules':[{'id':'allow','effect':'permit'}]}),
        clock=clock, tool_map={'disable': {'action':'ad.disable','resource':'ad:user/{user}'}}, audit=AuditLog(holder, clock=clock.now))
    async def run():
        assert await guard.call_tool('disable', {'user':'jacme'}) == 'done'
        with pytest.raises(Denied): await guard.call_tool('disable', {'user':'cfo'})
        clock.advance(6)
        with pytest.raises(ValueError): await guard.call_tool('disable', {'user':'jacme'})
        assert client.calls == [('disable', {'user':'jacme'})]
    asyncio.run(run())


def test_inbound_replay_and_context(tmp_path):
    from focus6.authority.service import AuthorityService, proof
    from focus6.clock import FakeClock
    from focus6.core.grant import issue, encode_chain
    from focus6.core.policy import Policy
    from focus6.core.pop import SQLiteReplayCache
    from focus6.core.verify import Verifier, TrustAnchor
    from focus6.lease.freshness import FreshnessPolicy
    from focus6.nlip.binding import add_json, sign_message, SUB_MANDATE, SUB_LEASE
    from focus6.pep.inbound import InboundPEP
    clock = FakeClock(100)
    authority, owner, holder, receiver = [Identity.generate() for _ in range(4)]
    service = AuthorityService(tmp_path / 'authority.db', authority, clock)
    chain = issue(owner, holder.did, [('ad.disable', 'ad:user/jacme')], 'hr.offboarding', aud=[receiver.did], status={'url':'https://auth.example','key':authority.did,'not_before':0,'not_after':1000}, clock=clock.now)
    service.create_root(chain[0])
    ids = [g.gid for g in chain]
    lease = service.issue_live(ids, requester_proof=proof(holder, 'live', ids))
    app = FastAPI()
    calls = []
    @app.post('/nlip/')
    async def handler(request: __import__('fastapi').Request):
        calls.append(request.scope['state']['task_context'])
        return NLIP_Factory.create_text('ok').to_dict()
    pep = InboundPEP(app, verifier=Verifier(receiver.did, [TrustAnchor(owner.did)], clock=clock.now), freshness=FreshnessPolicy({'ad.disable':5}), policy=Policy.from_dict({'rules':[{'id':'allow','effect':'permit'}]}), contexts=ContextStore(tmp_path / 'contexts.db', clock), replay=SQLiteReplayCache(str(tmp_path / 'replay.db')), audit=AuditLog(receiver, clock=clock.now), worker_for=lambda scope:'worker')
    msg = NLIP_Factory.create_text('disable')
    msg.add_conversation_token('conv')
    add_json(msg, 'intent', {'action':'ad.disable','resource':'ad:user/jacme','purpose':'hr.offboarding'})
    add_token(msg, SUB_MANDATE, encode_chain(chain))
    add_token(msg, SUB_LEASE, lease)
    sign_message(msg, holder, receiver.did, clock=clock.now)
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=pep), base_url='https://ops.example') as client:
            ok = await client.post('/nlip/', json=msg.to_dict())
            assert ok.status_code == 200 and ok.json()['content'] == 'ok'
            rejected = await client.post('/nlip/', json=msg.to_dict())
            assert any(sm.get('label') == 'authz' for sm in rejected.json()['submessages'])
            assert len(calls) == 1
    asyncio.run(run())


def test_http_authenticated_reserve_subscribe_and_signed_push(tmp_path):
    from focus6.authority.http import create_app
    from focus6.authority.service import AuthorityService, proof
    from focus6.clock import FakeClock
    from focus6.core.grant import issue
    from focus6.lease.live import verify_object
    clock = FakeClock(100)
    authority, owner, holder, pep = [Identity.generate() for _ in range(4)]
    service = AuthorityService(tmp_path/'authority.db', authority, clock)
    chain = issue(owner, holder.did, [('ad.disable','ad:user/jacme')], 'hr.offboarding', status={'url':'https://auth.example','key':authority.did,'not_before':0,'not_after':1000}, clock=clock.now)
    service.create_root(chain[0])
    received = []
    callback = FastAPI()
    @callback.post('/revocations')
    async def push(data: dict):
        received.append(verify_object(data, authority.did))
        return {'ok':True}
    net = Network(clock)
    net.mount('https://auth.example', create_app(service, net))
    net.mount('https://pep.example', callback)
    async def run():
        async with net.client('test') as c:
            url = 'https://pep.example/revocations'
            bad = await c.post('https://auth.example/subscribe', json={'url':url,'actor':pep.did,'request_id':'1','proof':'wrong'})
            assert bad.status_code == 400
            good = await c.post('https://auth.example/subscribe', json={'url':url,'actor':pep.did,'request_id':'1','proof':proof(pep,'subscribe',url,'1')})
            assert good.status_code == 200
            req = {'path':[chain[0].gid], 'audience_key':pep.did, 'unit':'USD', 'amount':1, 'holder':holder.did, 'request_id':'budget'}
            assert (await c.post('https://auth.example/budget/reserve', json=req | {'proof':'bad'})).status_code == 400
            signed = req | {'proof':proof(holder,'reserve',req['path'],req['audience_key'],req['unit'],req['amount'],req['holder'],req['request_id'])}
            assert (await c.post('https://auth.example/budget/reserve', json=signed)).status_code == 200
            assert (await c.post('https://auth.example/budget/reserve', json=signed | {'amount':2})).status_code == 400
            rev = await c.post('https://auth.example/revoke', json={'link':chain[0].gid,'actor':owner.did,'request_id':'r','proof':proof(owner,'revoke',chain[0].gid,owner.did,'r')})
            assert rev.status_code == 200
            assert received == [{'root':chain[0].gid, 'epoch':1}]
    asyncio.run(run())


def test_control_discovery_and_malformed_postcard(tmp_path):
    from focus6.clock import FakeClock
    from focus6.core.policy import Policy
    from focus6.core.pop import SQLiteReplayCache
    from focus6.core.verify import Verifier
    from focus6.lease.freshness import FreshnessPolicy
    from focus6.nlip.binding import add_json, labelled_json
    from focus6.pep.inbound import InboundPEP
    clock = FakeClock(100)
    identity = Identity.generate()
    log = AuditLog(identity, clock=clock.now)
    pep = InboundPEP(FastAPI(), verifier=Verifier(identity.did, [], clock=clock.now), freshness=FreshnessPolicy({'ad.disable':5}), policy=Policy.from_dict({}), contexts=ContextStore(tmp_path/'ctx.db',clock), replay=SQLiteReplayCache(str(tmp_path/'replay.db')), audit=log, worker_for=lambda s:'worker')
    msg = NLIP_Factory.create_control('requirements')
    add_json(msg,'query',{'query':'mandate.requirements','action':'ad.disable'})
    async def run():
        from nlip_sdk.nlip import NLIP_Message
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=pep),base_url='https://pep.example') as c:
            r = await c.post('/nlip/',json=msg.to_dict())
            assert labelled_json(NLIP_Message.model_validate(r.json()),'mandate.requirements')['max_age'] == 5
            await c.post('/nlip/',content=b'{')
    asyncio.run(run())
    assert [entry['data']['decision'] for entry in log.entries] == ['allow','deny']


def test_epoch_high_water_is_durable_and_monotonic(tmp_path):
    path = tmp_path / 'epochs.db'
    store = ContextStore(path, lambda: 1)
    store.observe_epoch('root', 4)
    store.observe_epoch('root', 2)
    assert ContextStore(path, lambda: 1).epoch('root') == 4
    with pytest.raises(ValueError): store.observe_epoch('root', True)
