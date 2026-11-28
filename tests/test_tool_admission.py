"""Clock-controlled checks at the MCP admission boundary for an authorized lookup."""
import asyncio
from types import SimpleNamespace

import pytest
import httpx
from fastapi import FastAPI
from nlip_sdk.nlip import NLIP_Factory

from focus6.audit import AuditLog
from focus6.audit.__main__ import main as auditor
from focus6.authority.http import create_app
from focus6.authority.service import AuthorityService, proof
from focus6.clock import FakeClock
from focus6.core.errors import MandateError
from focus6.core.grant import encode_chain, issue
from focus6.core.identity import Identity
from focus6.core.policy import Policy
from focus6.core.pop import SQLiteReplayCache
from focus6.core.verify import TrustAnchor, Verifier
from focus6.lease.freshness import FreshnessPolicy
from focus6.net import Network
from focus6.nlip.binding import SUB_LEASE, SUB_MANDATE, add_token, build_message, sign_message
from focus6.pep.context import ContextStore
from focus6.pep.inbound import InboundPEP
from focus6.pep.ledger import ResourceLedger
from focus6.pep.outbound import ToolGuard
from focus6.pep.usage import StandingUseGuard


@pytest.fixture
def lookup(tmp_path):
    clock = FakeClock(100)
    owner, holder, authority, directory = [Identity.generate() for _ in range(4)]
    service = AuthorityService(tmp_path/'authority.db', authority, clock)
    chain = issue(owner, holder.did, [('ad.lookup', 'ad:user/lee')], 'support',
                  caveats=[{'type': 'max_uses', 'value': 2}],
                  status={'url': 'https://auth.example', 'key': authority.did,
                          'not_before': 0, 'not_after': 1000}, clock=clock.now)
    service.create_root(chain[0])
    ids = [chain[0].gid]

    def issue_lease():
        return service.issue_live(ids, requester_proof=proof(holder, 'live', ids))

    contexts = ContextStore(tmp_path/'contexts.db', clock)
    ctx = contexts.bind(root=ids[0], conversation='request', chain_ids=ids, expires=900, worker='ops')
    contexts.save_credentials(ctx.handle, worker='ops', chain=chain, lease=issue_lease())
    net = Network(clock)
    net.mount('https://auth.example', create_app(service, net))
    usage = StandingUseGuard(holder=holder, resource_ledger=ResourceLedger(tmp_path/'uses.db', directory, clock),
                             network=net, source='ops', amount=2)
    log_file = tmp_path/'ops.jsonl'
    log = AuditLog(holder, log_file, clock=clock.now)
    calls = []

    async def read(name, arguments):
        calls.append(clock.now())
        clock.advance(12)
        return 'active'

    guard = ToolGuard(SimpleNamespace(call_tool=read), contexts=contexts, handle=ctx.handle,
                      worker='ops', freshness=FreshnessPolicy({'ad.lookup': 5}),
                      policy=Policy.from_dict({'rules': [{'id': 'read', 'effect': 'permit'}]}),
                      clock=clock, tool_map={'lookup': {'action': 'ad.lookup', 'resource': 'ad:user/{user}'}},
                      audit=log, usage_guard=usage)
    return SimpleNamespace(clock=clock, service=service, root=ids[0], chain=chain, guard=guard, calls=calls,
                           issue_lease=issue_lease, log=log, file=log_file, holder=holder)


@pytest.mark.parametrize('reply', ['current', 'aged', 'superseded'])
def test_renewal_uses_time_and_epoch_at_receipt(lookup, reply):
    lookup.clock.advance(6)

    async def renew(chain):
        if reply == 'current':
            lookup.clock.advance(8)
            return lookup.issue_lease()
        confirmation = lookup.issue_lease()
        if reply == 'aged':
            lookup.clock.advance(8)
        else:
            lookup.guard.contexts.observe_epoch(lookup.root, confirmation['epoch'] + 1)
        return confirmation

    lookup.guard.refresh = renew
    call = lookup.guard.call_tool('lookup', {'user': 'lee'})
    if reply == 'current':
        assert asyncio.run(call) == 'active'
        assert lookup.calls == [114]
    else:
        with pytest.raises(MandateError, match='LEASE_STALE'):
            asyncio.run(call)
        assert lookup.calls == []


@pytest.mark.parametrize('change', ['clock', 'epoch'])
def test_final_admission_checks_after_use_reservation(lookup, monkeypatch, change):
    reserve = lookup.service.reserve_budget

    def delayed_reservation(*args, **kwargs):
        lease = reserve(*args, **kwargs)
        if change == 'clock':
            lookup.clock.advance(6)
        else:
            lookup.guard.contexts.observe_epoch(lookup.root, 1)
        return lease

    monkeypatch.setattr(lookup.service, 'reserve_budget', delayed_reservation)
    with pytest.raises(MandateError, match='LEASE_STALE'):
        asyncio.run(lookup.guard.call_tool('lookup', {'user': 'lee'}))
    assert lookup.calls == []
    asyncio.run(lookup.guard.usage_guard.close())
    assert lookup.service.budget_state(lookup.root, 'uses') == (0, 0, 2)


def test_revocation_auditor_distinguishes_admission_from_completion(lookup, tmp_path):
    assert asyncio.run(lookup.guard.call_tool('lookup', {'user': 'lee'})) == 'active'
    admission, completion = lookup.log.entries
    assert admission['kind'] == 'tool' and admission['data']['admitted_at'] == 100
    assert completion['kind'] == 'tool_result' and completion['ts'] == 112
    assert completion['data']['admission_seq'] == admission['seq']
    inventory = tmp_path/'inventory.yaml'
    inventory.write_text(f'peps:\n  - {lookup.holder.did}\n')
    lookup.log.append('coverage', start=100, end=112)
    command = ['revocation', '--link', lookup.root, '--t-commit', '100', '--max-age', '5',
               '--skew', '1', '--inventory', str(inventory), str(lookup.file)]
    assert auditor(command) == 0
    # Historical versions only wrote down the return time.
    lookup.log.append('tool', decision='allow', chain_ids=[lookup.root])
    assert auditor(command) == 2


@pytest.mark.parametrize('storage_delay', [2.375, 5.375])
def test_inbound_admission_after_context_write(lookup, tmp_path, monkeypatch, storage_delay):
    clock = lookup.clock
    receiver = Identity.generate()
    audit = AuditLog(receiver, clock=clock.now)
    contexts = ContextStore(tmp_path/'inbound.db', clock)
    save = contexts.save_credentials

    def delayed_save(*args, **kwargs):
        save(*args, **kwargs)
        clock.advance(storage_delay)

    monkeypatch.setattr(contexts, 'save_credentials', delayed_save)
    app = FastAPI()
    arrivals = []

    @app.post('/nlip/')
    async def receive_lookup():
        arrivals.append(clock.now())
        return NLIP_Factory.create_text('active').to_dict()

    verifier = Verifier(receiver.did, [TrustAnchor(lookup.chain[0].iss)], clock=clock.now)
    protected = InboundPEP(app, verifier=verifier, freshness=lookup.guard.freshness,
                           policy=lookup.guard.policy, contexts=contexts, worker_for=lambda scope: 'ops',
                           audit=audit, replay=SQLiteReplayCache(str(tmp_path/'replay.db')))
    message = build_message('lookup', conversation='case', intent={
        'action': 'ad.lookup', 'resource': 'ad:user/lee', 'purpose': 'support'})
    add_token(message, SUB_MANDATE, encode_chain(lookup.chain))
    add_token(message, SUB_LEASE, lookup.issue_lease())
    sign_message(message, lookup.holder, receiver.did, clock=clock.now)

    async def submit():
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=protected), base_url='https://ops.example') as client:
            await client.post('/nlip/', json=message.to_dict())

    asyncio.run(submit())
    admissions = [e for e in audit.entries if e['kind'] == 'recv']
    if storage_delay < 5:
        assert arrivals == [102.375]
        assert admissions[0]['data']['admitted_at'] == arrivals[0]
    else:
        assert arrivals == admissions == []
        assert audit.entries[-1]['data']['code'] == 'LEASE_STALE'


@pytest.mark.parametrize('admitted_at, expected', [(None, 2), (106.25, 0), (106.75, 1)])
def test_auditor_resolves_fractional_inbound_deadline(tmp_path, admitted_at, expected):
    agent = Identity.generate()
    clock = FakeClock(106.75)
    path = tmp_path/'log.jsonl'
    log = AuditLog(agent, path, clock=clock.now)
    fields = {'admitted_at': admitted_at} if admitted_at is not None else {}
    log.append('recv', decision='allow', chain_ids=['root'], **fields)
    clock.advance(2)
    log.append('coverage', start=100, end=clock.now())
    inventory = tmp_path/'inventory.yaml'
    inventory.write_text(f'peps:\n  - {agent.did}\n')
    assert auditor(['revocation', '--link', 'root', '--t-commit', '100.5', '--max-age', '5',
                    '--skew', '1', '--inventory', str(inventory), str(path)]) == expected
