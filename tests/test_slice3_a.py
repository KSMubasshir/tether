import asyncio
import httpx
from fastapi import FastAPI
from focus6.agents import mint_from_case, ApprovalEscalation
from focus6.authority.http import create_app
from focus6.authority.service import AuthorityService
from focus6.clock import FakeClock
from focus6.core.errors import MandateError
from focus6.core.grant import issue
from focus6.core.identity import Identity
from focus6.core.policy import Policy
from focus6.net import Network
from focus6.pep.ledger import ResourceLedger
from focus6.pep.usage import EscrowUseGuard


def test_durable_use_cap_across_messages_and_restarts(tmp_path):
    clock = FakeClock(100)
    issuer, holder, auth, resource = [Identity.generate() for _ in range(4)]
    chain = issue(issuer, holder.did, [('ad.disable','ad:user/jacme')], 'hr.offboarding', caveats=[{'type':'max_uses','value':5}], status={'url':'https://auth.example','key':auth.did,'not_before':0,'not_after':1000}, clock=clock.now)
    authority_path, ledger_path = tmp_path/'authority.db', tmp_path/'resource.db'
    service = AuthorityService(authority_path, auth, clock)
    service.create_root(chain[0])
    net = Network(clock)
    net.mount('https://auth.example', create_app(service, net))
    effects = []
    app = FastAPI()
    @app.post('/disable')
    async def disable(body: dict):
        # Reopen both durable databases on each new message.
        service2 = AuthorityService(authority_path, auth, clock)
        net.mount('https://auth.example', create_app(service2, net))
        usage = EscrowUseGuard(holder=holder, resource_ledger=ResourceLedger(ledger_path, resource, clock), network=net, source='https://pep.example')
        async def effect(): effects.append(body['id']); return 'disabled'
        try:
            await usage.execute(chain, effect, effect_id=body['id'])
            return {'decision':'allow'}
        except MandateError as exc:
            return {'decision':'deny', 'code':exc.code}
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url='https://ad.example') as client:
            results = [(await client.post('/disable', json={'id':str(i)})).json() for i in range(6)]
            replay = (await client.post('/disable', json={'id':'0'})).json()
            assert replay == {'decision':'deny', 'code':'REPLAY'}
        assert [r['decision'] for r in results] == ['allow']*5+['deny']
        assert results[-1]['code'] == 'BUDGET_EXCEEDED'
    asyncio.run(run())
    assert effects == ['0','1','2','3','4']
    assert AuthorityService(authority_path,auth,clock).budget_state(chain[0].gid,'uses') == (5,0,5)


def test_m8_escalates_at_approval_with_concrete_witness(monkeypatch):
    import pytest
    bob,sn,ops,auth = [Identity.generate() for _ in range(4)]
    monkeypatch.setattr(bob, 'sign', lambda data: (_ for _ in ()).throw(AssertionError('conflicting root was signed')))
    policy = Policy.from_dict({'rules':[{'id':'permit','effect':'permit'}, {'id':'ciso','effect':'deny','action':'ad.disable','resource':'ad:user/exec-*'}]})
    with pytest.raises(ApprovalEscalation) as exc:
        mint_from_case({'id':'42','accounts':['exec-ceo']}, bob, sn_agent=sn.did, ops_agent=ops.did, authority_url='https://auth.example', authority_key=auth.did, clock=FakeClock(100), policy=policy)
    assert exc.value.code == 'ESCALATE'
    assert exc.value.witness['resource'] == 'ad:user/exec-ceo'


def test_recorded_denials_use_stable_codes_and_reasons():
    from focus6.scenarios.uc1 import run_scenario
    allowed = {'PERMIT','ESCALATE','DENIED','OUT_OF_SCOPE','HOLDER_MISMATCH','EXPIRED',
               'BUDGET_EXCEEDED','LEASE_REFRESH_REFUSED','CONTEXT_MISMATCH','LEASE_STALE',
               'UNREGISTERED','REGISTRATION','REPLAY','DEPTH','AUDIENCE_MISMATCH'}
    for scenario in ('M1','M4','M5','M6','M8','M17'):
        result = run_scenario(scenario)
        for decision in result['decisions']:
            assert decision.get('code') in allowed and decision.get('reason')
        for entries in result['logs'].values():
            for entry in entries:
                data = entry['data']
                if data.get('decision'):
                    assert data.get('code') in allowed and data.get('reason')


def test_use_guard_still_enforces_local_policy(tmp_path):
    import pytest
    from focus6.authority.service import proof
    from focus6.audit import AuditLog
    from focus6.core.errors import MandateError
    from focus6.lease.freshness import FreshnessPolicy
    from focus6.pep.context import ContextStore
    from focus6.pep.outbound import ToolGuard
    clock=FakeClock(100)
    issuer,holder,auth,resource=[Identity.generate() for _ in range(4)]
    service=AuthorityService(tmp_path/'auth.db',auth,clock)
    chain=issue(issuer,holder.did,[('ad.disable','ad:user/jacme')],'hr',caveats=[{'type':'max_uses','value':5}],status={'url':'https://auth.example','key':auth.did,'not_before':0,'not_after':1000},clock=clock.now)
    service.create_root(chain[0]); ids=[chain[0].gid]
    lease=service.issue_live(ids,requester_proof=proof(holder,'live',ids))
    contexts=ContextStore(tmp_path/'ctx.db',clock)
    ctx=contexts.bind(root=issuer.did,conversation='c',chain_ids=ids,expires=900,worker='w')
    contexts.save_credentials(ctx.handle,worker='w',chain=chain,lease=lease)
    net=Network(clock);net.mount('https://auth.example',create_app(service,net))
    usage=EscrowUseGuard(holder=holder,resource_ledger=ResourceLedger(tmp_path/'ledger.db',resource,clock),network=net,source='pep')
    class Client:
        async def call_tool(self,*args): raise AssertionError('tool should not execute')
    guard=ToolGuard(Client(),contexts=contexts,handle=ctx.handle,worker='w',freshness=FreshnessPolicy({'ad.disable':5}),policy=Policy.from_dict({'rules':[]}),clock=clock,tool_map={'disable':{'action':'ad.disable','resource':'ad:user/{user}'}},audit=AuditLog(holder,clock=clock.now),usage_guard=usage)
    with pytest.raises(MandateError) as exc:
        asyncio.run(guard.call_tool('disable',{'user':'jacme'}))
    assert exc.value.code=='POLICY_DENY'


def test_inbound_policy_conflict_still_escalates(tmp_path):
    from nlip_sdk.nlip import NLIP_Factory
    from focus6.audit import AuditLog
    from focus6.authority.service import proof
    from focus6.core.grant import encode_chain
    from focus6.core.pop import SQLiteReplayCache
    from focus6.core.verify import Verifier, TrustAnchor
    from focus6.lease.freshness import FreshnessPolicy
    from focus6.nlip.binding import SUB_MANDATE, SUB_LEASE, add_token, build_message, sign_message
    from focus6.pep.context import ContextStore
    from focus6.pep.inbound import InboundPEP
    clock=FakeClock(100)
    owner,holder,authority,receiver=[Identity.generate() for _ in range(4)]
    service=AuthorityService(tmp_path/'authority.db',authority,clock)
    chain=issue(owner,holder.did,[('ad.disable','ad:user/exec-ceo')],'hr',aud=[receiver.did],status={'url':'https://auth.example','key':authority.did,'not_before':0,'not_after':1000},clock=clock.now)
    service.create_root(chain[0]); ids=[chain[0].gid]
    lease=service.issue_live(ids,requester_proof=proof(holder,'live',ids))
    app=FastAPI()
    @app.post('/nlip/')
    async def handler(): raise AssertionError('must not invoke app')
    policy=Policy.from_dict({'rules':[{'id':'allow','effect':'permit'},{'id':'ciso','effect':'deny','action':'ad.disable','resource':'ad:user/exec-*'}]})
    pep=InboundPEP(app,verifier=Verifier(receiver.did,[TrustAnchor(owner.did)],clock=clock.now),freshness=FreshnessPolicy({'ad.disable':5}),policy=policy,contexts=ContextStore(tmp_path/'contexts.db',clock),replay=SQLiteReplayCache(str(tmp_path/'replay.db')),audit=AuditLog(receiver,clock=clock.now),worker_for=lambda s:'worker')
    msg=build_message('disable',intent={'action':'ad.disable','resource':'ad:user/exec-ceo','purpose':'hr'},conversation='c')
    add_token(msg,SUB_MANDATE,encode_chain(chain));add_token(msg,SUB_LEASE,lease);sign_message(msg,holder,receiver.did,clock=clock.now)
    async def run():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=pep),base_url='https://pep.example') as client:
            response=await client.post('/nlip/',json=msg.to_dict())
            authz=next(s['content'] for s in response.json()['submessages'] if s.get('label')=='authz')
            assert authz['decision']=='escalate' and authz['code']=='ESCALATE' and authz['witness']
    asyncio.run(run())


def test_case_mint_rejects_unstructured_accounts():
    import pytest
    bob,sn,ops,auth=[Identity.generate() for _ in range(4)]
    with pytest.raises(ValueError):
        mint_from_case({'id':'42','accounts':'jacme'},bob,sn_agent=sn.did,ops_agent=ops.did,authority_url='https://auth.example',authority_key=auth.did,clock=FakeClock(100),policy=Policy.from_dict({'default':'permit','rules':[]}))
