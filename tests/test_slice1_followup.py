"""Regression and fault tests for the authority and resource-server protocols."""
import concurrent.futures
import multiprocessing
import random
import threading

import pytest

from focus6.authority.service import AuthorityService, proof
from focus6.clock import FakeClock
from focus6.core.authorize import authorize
from focus6.core.grant import issue
from focus6.core.identity import Identity
from focus6.core.ledger import Ledger
from focus6.core.patterns import matches
from focus6.core.policy import Policy
from focus6.core.pop import ReplayCache, make_pop
from focus6.core.request import Request
from focus6.core.verify import TrustAnchor, VerifiedChain, Verifier
from focus6.lease.live import sign_object, verify_live
from focus6.pep.ledger import ResourceLedger


def world(tmp_path, *, cap=800):
    clock = FakeClock(1000)
    owner, holder, authority, leaf = [Identity.from_seed(x) for x in
                                      ('owner-f', 'holder-f', 'authority-f', 'leaf-f')]
    caveat = {'type': 'budget', 'value': cap, 'currency': 'USD'}
    root = issue(owner, holder.did, [('pay.*', 'account:*')], 'travel',
                 depth=2, nbf=900, exp=10000, clock=clock.now,
                 status={'url': 'authority', 'key': authority.did, 'not_before': 800, 'not_after': 10000},
                 caveats=[caveat])
    service = AuthorityService(tmp_path / 'authority.db', authority, clock, admins={'admin'})
    service.create_root(root[0])
    subcap = {'type': 'budget', 'value': 600, 'currency': 'USD'}
    child = issue(holder, leaf.did, [('pay.*', 'account:*')], 'travel', parent=root,
                  caveats=[caveat, subcap], depth=1, nbf=900, exp=9000, clock=clock.now)[-1]
    service.register(child, parent_chain=root,
                     pop_proof=proof(holder, 'register', child.gid, [root[0].gid]))
    return clock, owner, holder, authority, leaf, root, child, service


def test_accept_unused_and_budget_clock_skew(tmp_path):
    clock, _, _, authority, leaf, root, child, svc = world(tmp_path)
    server = Identity.from_seed('server-f')
    lease = svc.reserve_budget(root + [child], audience_key=server.did, unit='USD', amount=100,
                               holder=leaf.did, request_id='unused')
    ledger_clock = FakeClock(clock.now() - 0.8)
    ledger = ResourceLedger(tmp_path / 'rs.db', server, ledger_clock)
    assert ledger.accept(lease, chain=root + [child], authority_key=authority.did) == lease['id']
    assert ledger.accept(lease, chain=root + [child], authority_key=authority.did) == lease['id']
    ledger_clock.set(clock.now() - 1.01)
    with pytest.raises(ValueError):
        ledger.accept(lease, chain=root + [child], authority_key=authority.did)
    receipt = ledger.close(lease['id'])
    assert receipt['spent'] == 0
    svc.settle(receipt)
    assert svc.budget_state(child.gid, 'USD') == (0, 0, 600)


def test_uc1_policy_conflict_witness(tmp_path):
    clock = FakeClock(1000)
    owner, holder, authority, child_holder = [Identity.from_seed(s) for s in ('uc-owner','uc-holder','uc-authority','uc-child')]
    root = issue(owner, holder.did, [('ad.disable','ad:user/*')], 'hr', depth=2,
                 nbf=900, exp=2000, clock=clock.now,
                 status={'url':'auth','key':authority.did,'not_before':800,'not_after':2000})
    policy = Policy.from_dict({'default':'permit', 'rules':[
        {'id':'ciso', 'effect':'deny', 'action':'ad.disable', 'resource':'ad:user/exec-*',
         'when':{'approval':{'ne':'ciso'}}}]})
    svc = AuthorityService(tmp_path/'uc.db', authority, clock, policy)
    svc.create_root(root[0])
    child = issue(holder, child_holder.did, [('ad.disable','ad:user/*')], 'hr', parent=root,
                  depth=1, nbf=900, exp=1900, clock=clock.now)[-1]
    with pytest.raises(ValueError) as exc:
        svc.register(child, parent_chain=root, pop_proof=proof(holder,'register',child.gid,[root[0].gid]))
    witness = exc.value.witness
    assert matches('ad:user/exec-*', witness['resource'])
    assert witness['action'] == 'ad.disable'
    assert policy.evaluate(Request(witness['action'], witness['resource'], witness['params'], witness['purpose']),
                           root=owner.did, holder=child_holder.did).final == 'deny'


def test_policy_witness_respects_caveat_and_combining(tmp_path):
    from focus6.core.policy import grant_policy_witness
    clock, owner, holder, authority, leaf, root, child, _ = world(tmp_path)
    restricted = issue(holder, leaf.did, [('pay.card','account:1')], 'travel', parent=root, depth=1,
                       caveats=root[0].caveats + [{'type':'allowed_values','param':'approval','values':['ciso']}],
                       nbf=900, exp=1900, clock=clock.now)[-1]
    p = Policy.from_dict({'default':'permit','rules':[{'id':'deny','effect':'deny',
                          'when':{'approval':{'ne':'ciso'}}}]})
    assert grant_policy_witness(p, root+[restricted]) is None


def test_per_hop_audience_and_required_status(tmp_path):
    clock = FakeClock(1000)
    owner, holder, authority, leaf, server, bad = [Identity.from_seed(s) for s in
                     ('aud-owner','aud-holder','aud-authority','aud-leaf','aud-server','aud-bad')]
    root = issue(owner, holder.did, [('a','r')], 'p', aud=[leaf.did], depth=1, nbf=900,
                 exp=2000, clock=clock.now,
                 status={'url':'auth','key':authority.did,'not_before':800,'not_after':2000})
    child = issue(holder, leaf.did, [('a','r')], 'p', parent=root, aud=[server.did],
                  depth=0, nbf=900, exp=1900, clock=clock.now)[-1]
    svc = AuthorityService(tmp_path/'a.db', authority, clock)
    svc.create_root(root[0])
    svc.register(child,parent_chain=root,pop_proof=proof(holder,'register',child.gid,[root[0].gid]))
    chain=root+[child]; ids=[g.gid for g in chain]
    lease=svc.issue_live(ids,requester_proof=proof(leaf,'live',ids))
    token=make_pop(leaf,server.did,'digest',clock=clock.now)
    v=Verifier(server.did,[TrustAnchor(owner.did)],clock=clock.now)
    assert v.verify(chain,live_lease=lease,max_age=10,pop=token,msg_digest='digest',replay=ReplayCache()).holder == leaf.did
    with pytest.raises(Exception): v.verify(chain,pop=token,msg_digest='digest',replay=ReplayCache())
    wrong=Verifier(bad.did,[TrustAnchor(owner.did)],clock=clock.now)
    with pytest.raises(Exception): wrong.verify(chain,live_lease=lease,max_age=10,pop=token,msg_digest='digest',replay=ReplayCache())


def test_depth_lease_boundaries_and_subtree_revocation(tmp_path):
    clock, owner, holder, authority, leaf, root, child, svc = world(tmp_path)
    grand_holder=Identity.from_seed('grand')
    grand=issue(leaf,grand_holder.did,[('pay.card','account:1')],'travel',parent=root+[child],
                caveats=child.caveats, depth=0, nbf=900,exp=8000,clock=clock.now)[-1]
    ids=[root[0].gid,child.gid]
    svc.register(grand,parent_chain=root+[child],pop_proof=proof(leaf,'register',grand.gid,ids))
    too_deep=issue(grand_holder,holder.did,[('pay.card','account:1')],'travel',parent=root+[child,grand],
                   caveats=grand.caveats,depth=0,nbf=900,exp=7000,clock=clock.now,check=False)[-1]
    with pytest.raises(ValueError) as exc:
        svc.register(too_deep,parent_chain=root+[child,grand],pop_proof=proof(grand_holder,'register',too_deep.gid,ids+[grand.gid]))
    assert exc.value.witness
    chain=root+[child,grand]; path=[g.gid for g in chain]
    lease=svc.issue_live(path,requester_proof=proof(grand_holder,'live',path))
    for changed in ({'path':list(reversed(path))}, {'path':path[:-1]},
                    {'iat':clock.now()+1.1}, {'iat':clock.now()-6}):
        body={k:v for k,v in lease.items() if k!='sig'}; body.update(changed)
        with pytest.raises(ValueError): verify_live(sign_object(body,authority),chain=chain,authority_key=authority.did,now=clock.now(),max_age=5,skew=1)
    svc.revoke(child.gid,actor=holder.did,proof=proof(holder,'revoke',child.gid,holder.did,'sub'),request_id='sub')
    with pytest.raises(ValueError): svc.issue_live(path,requester_proof=proof(grand_holder,'live',path))
    svc.issue_live([root[0].gid],requester_proof=proof(holder,'live',[root[0].gid]))


def test_forfeit_adjusts_once(tmp_path):
    clock, _, _, authority, leaf, root, child, svc=world(tmp_path)
    server=Identity.from_seed('forfeit-server')
    lease=svc.reserve_budget(root+[child],audience_key=server.did,unit='USD',amount=100,holder=leaf.did,request_id='forfeit')
    ledger=ResourceLedger(tmp_path/'forfeit.db',server,clock)
    ledger.accept(lease,chain=root+[child],authority_key=authority.did)
    ledger.debit(lease,chain=root+[child],authority_key=authority.did,effect_id='x',amount=30,unit='USD')
    svc.forfeit(lease['id'],admin='admin')
    assert svc.budget_state(child.gid,'USD') == (100,0,600)
    receipt=ledger.close(lease['id'])
    svc.settle(receipt); svc.settle(receipt)
    assert svc.budget_state(child.gid,'USD') == (30,0,600)
    conflict=sign_object({**{k:v for k,v in receipt.items() if k!='sig'},'spent':20},server)
    with pytest.raises(ValueError): svc.settle(conflict)
    assert svc.budget_state(child.gid,'USD') == (30,0,600)


def test_policy_before_debit_and_legacy_invalid_amounts(tmp_path):
    _, _, _, _, _, root, _, _=world(tmp_path)
    ledger=Ledger()
    req=Request('pay.card','account:1',{'amount':50,'currency':'USD'},'travel')
    denial=Policy.from_dict({})
    assert not authorize([VerifiedChain(root)],req,ledger=ledger,policy=denial).allowed
    assert ledger.spent(root[0].gid) == 0
    for amount in (-1,True,1.5):
        assert not ledger.consume(root,Request('pay.card','account:1',{'amount':amount,'currency':'USD'},'travel')).ok
    assert ledger.spent(root[0].gid) == 0


class CounterClock:
    def __init__(self):
        self.lock = threading.Lock()
        self.value = 1000.0
    def now(self):
        with self.lock:
            self.value += 0.001
            return self.value


def test_advancing_clock_revocation_issuance_race(tmp_path):
    _, owner, holder, authority, _, root, _, _ = world(tmp_path)
    clock=CounterClock()
    svc=AuthorityService(tmp_path/'authority.db',authority,clock)
    path=[root[0].gid]
    authorization=proof(holder,'live',path)
    first=svc.issue_live(path,requester_proof=authorization)
    barrier=threading.Barrier(5)
    def hammer():
        barrier.wait()
        leases=[]
        for _ in range(25):
            try: leases.append(svc.issue_live(path,requester_proof=authorization))
            except ValueError: pass
        return leases
    with concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        futures=[pool.submit(hammer) for _ in range(4)]
        barrier.wait()
        t=svc.revoke(path[0],actor=owner.did,proof=proof(owner,'revoke',path[0],owner.did,'race2'),request_id='race2')
        leases=[first]+[lease for f in futures for lease in f.result()]
    assert leases and all(lease['iat'] <= t for lease in leases)
    for _ in range(5):
        with pytest.raises(ValueError): svc.issue_live(path,requester_proof=authorization)


def _reservation_worker(db_path, gid, holder, server, index, output_path):
    clock=FakeClock(1000)
    svc=AuthorityService(db_path,Identity.from_seed('authority-f'),clock)
    successes=0
    for i in range(30):
        try:
            svc.reserve_budget([gid],audience_key=server,unit='USD',amount=10,
                               holder=holder,request_id=f'process-{index}-{i}')
            successes+=1
        except ValueError:
            pass
    with open(output_path,'w') as f:
        f.write(str(successes))


def test_multiprocess_reservations_never_exceed_cap(tmp_path):
    _, _, holder, _, _, root, _, svc=world(tmp_path)
    ctx=multiprocessing.get_context('spawn')
    server=Identity.from_seed('process-server')
    procs=[]
    for i in range(4):
        proc=ctx.Process(target=_reservation_worker,args=(str(tmp_path/'authority.db'),root[0].gid,
                         holder.did,server.did,i,str(tmp_path/f'result-{i}')))
        proc.start()
        procs.append(proc)
    for proc in procs:
        proc.join(30)
        assert proc.exitcode == 0
    successes=sum(int((tmp_path/f'result-{i}').read_text()) for i in range(4))
    assert successes == 80
    assert svc.budget_state(root[0].gid,'USD') == (0,800,800)


def test_seeded_multiserver_crash_fault_conservation(tmp_path):
    rng=random.Random(72615)
    clock, _, holder, authority, leaf, root, child, svc=world(tmp_path)
    servers=[Identity.from_seed(f'random-server-{i}') for i in range(3)]
    paths=[root,root+[child]]
    def reopen():
        return (AuthorityService(tmp_path/'authority.db',authority,clock,admins={'admin'},budget_ttl=50),
                [ResourceLedger(tmp_path/f'random-{i}.db',server,clock) for i,server in enumerate(servers)])
    svc, ledgers=reopen()
    # A terminal receipt can be lost forever; its full reservation stays open.
    lost = svc.reserve_budget(root, audience_key=servers[0].did, unit='USD',
                              amount=5, holder=holder.did, request_id='lost')
    ledgers[0].accept(lost, chain=root, authority_key=authority.did)
    lost_receipt = ledgers[0].close(lost['id'])
    assert lost_receipt['spent'] == 0
    leases=[]
    effects={}
    receipts=[]
    observed=set()
    for step in range(650):
        action=rng.choice(['reserve']*3+['debit']*3+['outcome']*2+['close','settle','crash','advance','forge','replay','duplicate'])
        try:
            if action == 'reserve':
                pi=rng.randrange(2); si=rng.randrange(3); chain=paths[pi]
                value=rng.randint(1,90)
                lease=svc.reserve_budget(chain,audience_key=servers[si].did,unit='USD',amount=value,
                                         holder=chain[-1].sub,request_id=f'lease-{step}')
                ledgers[si].accept(lease,chain=chain,authority_key=authority.did)
                leases.append((lease,pi,si))
                observed.add('reserve')
            elif action == 'debit' and leases:
                lease,pi,si=rng.choice(leases)
                eid=f'effect-{step}'; amount=rng.randint(1,25)
                ledgers[si].debit(lease,chain=paths[pi],authority_key=authority.did,
                                  effect_id=eid,amount=amount,unit='USD')
                effects[eid]=[pi,amount,'pending',si]
                observed.add('debit')
            elif action == 'outcome' and effects:
                eid=rng.choice(list(effects))
                outcome=rng.choice(['committed','failed','unknown'])
                ledgers[effects[eid][3]].record_outcome(eid,outcome)
                effects[eid][2]=outcome
                observed.add('outcome-'+outcome)
            elif action == 'close' and leases:
                lease,pi,si=rng.choice(leases)
                receipt=ledgers[si].close(lease['id'])
                receipts.append(receipt) # Some are deliberately never delivered.
                observed.add('close')
            elif action == 'settle' and receipts:
                svc.settle(rng.choice(receipts))
                observed.add('settle')
            elif action == 'duplicate' and receipts:
                receipt=rng.choice(receipts)
                svc.settle(receipt); svc.settle(receipt)
                observed.add('duplicate')
            elif action == 'forge' and leases:
                lease,pi,si=rng.choice(leases)
                body={'typ':'settle','lease':lease['id'],'spent':0,'final':True,
                      'amount':lease['amount'],'unit':'USD'}
                with pytest.raises(ValueError): svc.settle(sign_object(body,servers[(si+1)%3]))
                observed.add('forge')
            elif action == 'replay' and leases:
                lease,pi,si=rng.choice(leases)
                with pytest.raises(ValueError):
                    ledgers[(si+1)%3].accept(lease,chain=paths[pi],authority_key=authority.did)
                observed.add('replay')
            elif action == 'crash':
                svc,ledgers=reopen()
                observed.add('crash')
            elif action == 'advance':
                clock.advance(rng.randint(1,15))
                observed.add('advance')
        except ValueError:
            # Expected failures include exhausted budgets, expiry and fencing.
            pass
        for index,grant in enumerate([root[0],child]):
            committed,reserved,cap=svc.budget_state(grant.gid,'USD')
            assert committed+reserved <= cap
            actual=sum(amount for pi,amount,outcome,_ in effects.values()
                       if outcome != 'failed' and (index == 0 or pi == 1))
            assert actual <= cap
    assert {'reserve','debit','close','settle','duplicate','forge','replay','crash','advance'} <= observed
    assert {'outcome-committed', 'outcome-failed', 'outcome-unknown'} <= observed
    assert clock.now() > 1050
    assert svc.budget_state(root[0].gid, 'USD')[1] >= 5


def test_selective_intermediate_revocation_with_siblings(tmp_path):
    clock, owner, holder, authority, leaf, root, child, svc = world(tmp_path)
    sibling_holder=Identity.from_seed('sibling-holder')
    sibling=issue(holder,sibling_holder.did,[('pay.card','account:2')],'travel',
                  parent=root,caveats=root[0].caveats,depth=1,nbf=900,exp=8000,clock=clock.now)[-1]
    svc.register(sibling,parent_chain=root,pop_proof=proof(holder,'register',sibling.gid,[root[0].gid]))
    first=[root[0].gid,child.gid]
    other=[root[0].gid,sibling.gid]
    svc.revoke(child.gid,actor=holder.did,proof=proof(holder,'revoke',child.gid,holder.did,'selective'),request_id='selective')
    with pytest.raises(ValueError): svc.issue_live(first,requester_proof=proof(leaf,'live',first))
    lease=svc.issue_live(other,requester_proof=proof(sibling_holder,'live',other))
    verify_live(lease,chain=root+[sibling],authority_key=authority.did,now=clock.now(),max_age=5,skew=1,min_epoch=1)
    with pytest.raises(ValueError):
        verify_live(lease,chain=root+[sibling],authority_key=authority.did,now=clock.now(),max_age=5,skew=1,min_epoch=2)
    svc.revoke(root[0].gid,actor=owner.did,proof=proof(owner,'revoke',root[0].gid,owner.did,'ancestor'),request_id='ancestor')
    with pytest.raises(ValueError): svc.issue_live(other,requester_proof=proof(sibling_holder,'live',other))


def test_failed_releases_and_unknown_does_not(tmp_path):
    clock, _, _, authority, leaf, root, child, svc=world(tmp_path)
    server=Identity.from_seed('outcomes-server')
    chain=root+[child]
    lease=svc.reserve_budget(chain,audience_key=server.did,unit='USD',amount=40,holder=leaf.did,request_id='outcomes')
    ledger=ResourceLedger(tmp_path/'outcomes.db',server,clock)
    def debit(eid, amount):
        return ledger.debit(lease,chain=chain,authority_key=authority.did,effect_id=eid,amount=amount,unit='USD')
    debit('a',30)
    ledger.record_outcome('a','failed')
    debit('b',30)
    ledger.record_outcome('b','unknown')
    with pytest.raises(ValueError): debit('c',11)
    assert ledger.close(lease['id'])['spent'] == 30


def test_freshness_policy_and_staple_expiry(tmp_path):
    from focus6.lease.freshness import FreshnessPolicy
    clock, owner, holder, authority, _, root, _, svc=world(tmp_path)
    policy=FreshnessPolicy({'pay.*':20, 'pay.card':5})
    assert policy.max_age('pay.card') == 5
    with pytest.raises(ValueError): policy.max_age('other')
    ids=[root[0].gid]
    lease=svc.issue_live(ids,requester_proof=proof(holder,'live',ids))
    commit=svc.revoke(ids[0],actor=owner.did,proof=proof(owner,'revoke',ids[0],owner.did,'staple'),request_id='staple')
    clock.set(commit+5)
    verify_live(lease,chain=root,authority_key=authority.did,now=clock.now(),max_age=5,skew=1)
    clock.advance(1.01)
    with pytest.raises(ValueError):
        verify_live(lease,chain=root,authority_key=authority.did,now=clock.now(),max_age=5,skew=1)


def test_registration_requires_proof_and_request_ids_bind_arguments(tmp_path):
    clock, _, holder, authority, leaf, root, child, svc=world(tmp_path)
    new_holder=Identity.from_seed('new-sub')
    new_child=issue(holder,new_holder.did,[('pay.card','account:3')],'travel',parent=root,depth=1,
                    caveats=root[0].caveats,nbf=900,exp=8000,clock=clock.now)[-1]
    with pytest.raises(ValueError):
        svc.register(new_child,parent_chain=root,pop_proof=proof(new_holder,'register',new_child.gid,[root[0].gid]))
    server=Identity.from_seed('id-server')
    args=dict(audience_key=server.did,unit='USD',amount=10,holder=leaf.did,request_id='same')
    svc.reserve_budget(root+[child],**args)
    with pytest.raises(ValueError): svc.reserve_budget(root+[child],**{**args,'amount':11})


def test_holder_pop_binding_and_root_hop_audience(tmp_path):
    clock, owner, holder, authority, leaf, root, child, svc=world(tmp_path)
    server=Identity.from_seed('holder-server')
    ids=[root[0].gid,child.gid]
    lease=svc.issue_live(ids,requester_proof=proof(leaf,'live',ids))
    verifier=Verifier(server.did,[TrustAnchor(owner.did)],clock=clock.now)
    stolen=make_pop(holder,server.did,'digest',clock=clock.now)
    with pytest.raises(Exception):
        verifier.verify(root+[child],live_lease=lease,max_age=10,pop=stolen,msg_digest='digest',replay=ReplayCache())
    wrong_root=issue(owner,holder.did,[('pay.*','account:*')],'travel',depth=2,nbf=900,exp=9000,
                     aud=[server.did],clock=clock.now,status=root[0].d['status'],caveats=root[0].caveats)
    wrong_child=issue(holder,leaf.did,[('pay.*','account:*')],'travel',parent=wrong_root,depth=1,
                      caveats=child.caveats,nbf=900,exp=8000,clock=clock.now,check=False)[-1]
    with pytest.raises(Exception):
        verifier.verify(wrong_root+[wrong_child],live_lease=lease,max_age=10,
                        pop=make_pop(leaf,server.did,'digest',clock=clock.now),
                        msg_digest='digest',replay=ReplayCache())


def test_configurable_chain_and_open_lease_limits_and_revocation_retry(tmp_path):
    clock, owner, holder, authority, leaf, root, child, _=world(tmp_path)
    svc=AuthorityService(tmp_path/'authority.db',authority,clock,max_open=1,max_chain=1)
    server=Identity.from_seed('limit-server')
    args={'audience_key':server.did,'unit':'USD','amount':1,'holder':holder.did}
    svc.reserve_budget(root,request_id='first',**args)
    with pytest.raises(ValueError): svc.reserve_budget(root,request_id='second',**args)
    with pytest.raises(ValueError):
        svc.reserve_budget(root+[child],request_id='long',**{**args,'holder':leaf.did})
    revproof=proof(owner,'revoke',root[0].gid,owner.did,'retry')
    t=svc.revoke(root[0].gid,actor=owner.did,proof=revproof,request_id='retry')
    clock.advance(1)
    assert svc.revoke(root[0].gid,actor=owner.did,proof=revproof,request_id='retry') == t
