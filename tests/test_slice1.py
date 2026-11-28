import concurrent.futures
import pytest
from focus6.clock import FakeClock
from focus6.core.identity import Identity
from focus6.core.grant import issue
from focus6.core.pop import make_pop, message_digest, verify_pop, SQLiteReplayCache
from focus6.core.policy import Policy
from focus6.core.request import Request
from focus6.core.authorize import authorize
from focus6.core.verify import VerifiedChain
from focus6.authority.service import AuthorityService, proof
from focus6.pep.ledger import ResourceLedger
from focus6.lease.live import verify_live, sign_object

@pytest.fixture
def setup(tmp_path):
    clock = FakeClock(1000.0)
    owner, holder, authority, server = [Identity.from_seed(s) for s in ('owner','holder','authority','server')]
    root = issue(owner, holder.did, [('pay.*','account:*')], 'travel', depth=2, nbf=900, exp=2000, clock=clock.now, status={'url':'https://authority','key':authority.did,'not_before':800,'not_after':2000}, caveats=[{'type':'budget','value':100,'currency':'USD'}])
    svc = AuthorityService(tmp_path/'authority.db', authority, clock)
    svc.create_root(root[0])
    return clock, owner, holder, authority, server, root, svc

def test_grant_defensive_copy(setup):
    *_, root, svc = setup
    grant = root[0]; gid = grant.gid
    d = grant.d; d['scope'][0]['action'] = '*'
    assert grant.gid == gid and grant.signature_ok() and grant.scope[0]['action'] == 'pay.*'

def test_live_revocation_and_exact_path(setup):
    clock, owner, holder, authority, server, root, svc = setup
    ids = [root[0].gid]
    lease = svc.issue_live(ids, requester_proof=proof(holder,'live',ids))
    verify_live(lease, chain=root, authority_key=authority.did, now=clock.now(), max_age=5, skew=1)
    bad = sign_object({**{k:v for k,v in lease.items() if k != 'sig'}, 'path':ids+ids}, authority)
    with pytest.raises(ValueError): verify_live(bad, chain=root, authority_key=authority.did, now=clock.now(), max_age=5, skew=1)
    t = svc.revoke(ids[0], actor=owner.did, proof=proof(owner,'revoke',ids[0],owner.did,'r'), request_id='r')
    with pytest.raises(ValueError): svc.issue_live(ids, requester_proof=proof(holder,'live',ids))
    clock.set(t+5.01)
    with pytest.raises(ValueError): verify_live(lease, chain=root, authority_key=authority.did, now=clock.now(), max_age=5, skew=1)

def test_escrow_and_durable_ledger(setup,tmp_path):
    clock, owner, holder, authority, server, root, svc = setup
    ids=[root[0].gid]
    lease=svc.reserve_budget(ids,audience_key=server.did,unit='USD',amount=80,holder=holder.did,request_id='one')
    assert svc.reserve_budget(ids,audience_key=server.did,unit='USD',amount=80,holder=holder.did,request_id='one') == lease
    with pytest.raises(ValueError): svc.reserve_budget(ids,audience_key=server.did,unit='USD',amount=21,holder=holder.did,request_id='two')
    ledger=ResourceLedger(tmp_path/'server.db',server,clock)
    kw=dict(chain=root,authority_key=authority.did,effect_id='effect',amount=50,unit='USD')
    assert ledger.debit(lease,**kw) == ledger.debit(lease,**kw)
    ledger.record_outcome('effect','unknown')
    receipt=ledger.close(lease['id'])
    with pytest.raises(ValueError): ledger.debit(lease,**{**kw,'effect_id':'new'})
    svc.settle(receipt); svc.settle(receipt)
    assert svc.budget_state(ids[0],'USD') == (50,0,100)
    with pytest.raises(ValueError): svc.settle(sign_object({**{k:v for k,v in receipt.items() if k!='sig'},'spent':40},server))

def test_parallel_reservation_cap(setup):
    clock, owner, holder, authority, server, root, svc = setup
    def reserve(i):
        try:
            svc.reserve_budget(root,audience_key=server.did,unit='USD',amount=10,holder=holder.did,request_id=str(i)); return 1
        except ValueError: return 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
        assert sum(pool.map(reserve,range(30))) == 10
    assert svc.budget_state(root[0].gid,'USD') == (0,100,100)
    clock.advance(500)
    assert svc.budget_state(root[0].gid,'USD') == (0,100,100)

def test_policy_and_stateful_fail_closed(setup):
    *_, root, svc = setup
    req=Request('pay.card','account:1',{'amount':1,'currency':'USD'},'travel')
    assert not authorize([VerifiedChain(root)],req).allowed
    policy=Policy.from_dict({'rules':[{'id':'d','effect':'deny','when':{'amount':{'gt':5}}}]})
    assert policy.evaluate(Request('x','x',{'amount':'wrong'})).final == 'deny'
    assert Policy.from_dict({}).evaluate(req).final == 'deny'

def test_pop_exact_and_durable(tmp_path):
    a=Identity.from_seed('a')
    base={'submessages':[{'format':'token','subformat':'authentication_pop_extra','content':'a'}]}
    assert message_digest(base) != message_digest({'submessages':[]})
    with pytest.raises(ValueError): message_digest({'submessages':[{'format':'token','subformat':'authentication_pop'}]*2})
    token=make_pop(a,'aud','digest',clock=lambda:100)
    with pytest.raises(Exception): verify_pop(token,audience='aud',msg_digest='digest',replay=None,clock=lambda:100)
    verify_pop(token,audience='aud',msg_digest='digest',replay=SQLiteReplayCache(tmp_path/'replay.db'),clock=lambda:100)
    with pytest.raises(Exception): verify_pop(token,audience='aud',msg_digest='digest',replay=SQLiteReplayCache(tmp_path/'replay.db'),clock=lambda:100)

def test_registration_depth_audience_and_revocation(setup):
    clock, owner, holder, authority, server, root, svc = setup
    child_holder=Identity.from_seed('child')
    # A root may constrain the next hop; this root is unrestricted.
    child=issue(holder,child_holder.did,[('pay.card','account:1')],'travel',parent=root,depth=1,caveats=root[0].caveats,nbf=900,exp=1900,clock=clock.now)[-1]
    ids=[root[0].gid]
    svc.register(child,parent_chain=root,pop_proof=proof(holder,'register',child.gid,ids))
    path=ids+[child.gid]
    live=svc.issue_live(path,requester_proof=proof(child_holder,'live',path))
    verify_live(live,chain=root+[child],authority_key=authority.did,now=clock.now(),max_age=5,skew=1)
    svc.revoke(child.gid,actor=holder.did,proof=proof(holder,'revoke',child.gid,holder.did,'child-revoke'),request_id='child-revoke')
    with pytest.raises(ValueError): svc.issue_live(path,requester_proof=proof(child_holder,'live',path))
    svc.issue_live(ids,requester_proof=proof(holder,'live',ids))
    bad=issue(holder,child_holder.did,[('*','*')],'travel',parent=root,depth=1,caveats=root[0].caveats,nbf=900,exp=1900,clock=clock.now,check=False)[-1]
    with pytest.raises(ValueError) as exc: svc.register(bad,parent_chain=root,pop_proof=proof(holder,'register',bad.gid,ids))
    assert exc.value.witness

def test_issuance_revoke_race(setup):
    clock, owner, holder, authority, server, root, svc = setup
    ids=[root[0].gid]
    def issue_many(_):
        leases=[]
        for _ in range(20):
            try: leases.append(svc.issue_live(ids,requester_proof=proof(holder,'live',ids)))
            except ValueError: pass
        return leases
    with concurrent.futures.ThreadPoolExecutor(max_workers=5) as pool:
        tasks=[pool.submit(issue_many,i) for i in range(4)]
        t=svc.revoke(ids[0],actor=owner.did,proof=proof(owner,'revoke',ids[0],owner.did,'race'),request_id='race')
        leases=[x for task in tasks for x in task.result()]
    assert all(lease['iat'] <= t for lease in leases)

@pytest.mark.parametrize('amount',[-1,True,1.5])
def test_debit_invalid_amount(setup,tmp_path,amount):
    clock, owner, holder, authority, server, root, svc = setup
    lease=svc.reserve_budget(root,audience_key=server.did,unit='USD',amount=10,holder=holder.did,request_id='l')
    with pytest.raises(ValueError): ResourceLedger(tmp_path/'rs.db',server,clock).debit(lease,chain=root,authority_key=authority.did,effect_id='x',amount=amount,unit='USD')

def test_forged_receipt_and_server_replay(setup,tmp_path):
    clock, owner, holder, authority, server, root, svc = setup
    other=Identity.from_seed('other-server')
    lease=svc.reserve_budget(root,audience_key=server.did,unit='USD',amount=10,holder=holder.did,request_id='l')
    with pytest.raises(ValueError): ResourceLedger(tmp_path/'other.db',other,clock).debit(lease,chain=root,authority_key=authority.did,effect_id='x',amount=1,unit='USD')
    forged=sign_object({'typ':'settle','lease':lease['id'],'spent':0,'amount':10,'unit':'USD','final':True},other)
    with pytest.raises(ValueError): svc.settle(forged)
    assert svc.budget_state(root[0].gid,'USD') == (0,10,100)
