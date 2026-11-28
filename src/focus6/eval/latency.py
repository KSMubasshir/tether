"""In-process NLIP, cryptographic and durable-operation microbenchmarks (E6)."""
import argparse
import asyncio
import csv
import logging
import sqlite3
import tempfile
import time
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import httpx
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
import numpy as np
from nlip_server.server import setup_server
from nlip_sdk.nlip import NLIP_Factory

from ..net import Network, _Transport
from ..authority.http import create_app
from .configs import CONFIGS
from ..agents import ScriptedAgent
from ..audit import AuditLog
from ..authority.service import AuthorityService, proof
from ..clock import FakeClock
from ..core.grant import issue, encode_chain, attenuation_problems
from ..core.identity import Identity
from ..core.policy import Policy
from ..core.pop import SQLiteReplayCache, ReplayCache, make_pop, verify_pop
from ..core.verify import Verifier, TrustAnchor
from ..lease.freshness import FreshnessPolicy
from ..lease.live import verify_live
from ..nlip.binding import SUB_MANDATE, SUB_LEASE, add_token, build_message, sign_message
from ..pep.context import ContextStore
from ..pep.inbound import InboundPEP
from ..pep.ledger import ResourceLedger


def percentiles(values):
    return [float(np.percentile(values,p)) for p in (50,95,99)]


async def _measure(depth, n, path):
    clock=FakeClock(1000)
    owner,authority,receiver=[Identity.from_seed(f'latency-{depth}-{x}') for x in ('owner','authority','receiver')]
    holders=[Identity.from_seed(f'latency-{depth}-holder-{i}') for i in range(depth)]
    service=AuthorityService(path/'authority.db',authority,clock,max_open=1000)
    scope=[('ad.disable','ad:user/x')]
    chain=issue(owner,holders[0].did,scope,'hr',caveats=[{'type':'max_uses','value':100000}],aud=[holders[1].did if depth>1 else receiver.did],depth=depth,ttl=1000,status={'url':'https://authority.example','key':authority.did,'not_before':999,'not_after':2001},clock=clock.now)
    service.create_root(chain[0])
    for i in range(1,depth):
        parent=list(chain);ids=[g.gid for g in parent]
        chain=issue(holders[i-1],holders[i].did,scope,'hr',caveats=[{'type':'max_uses','value':100000}],aud=[holders[i+1].did if i+1<depth else receiver.did],depth=depth-i,parent=parent,clock=clock.now)
        service.register(chain[-1],parent_chain=ids,pop_proof=proof(holders[i-1],'register',chain[-1].gid,ids))
    ids=[g.gid for g in chain]
    lease=service.issue_live(ids,requester_proof=proof(holders[-1],'live',ids))
    async def brain(msg): pass
    app=setup_server(ScriptedAgent(brain))
    context=ContextStore(path/'contexts.db',clock)
    pep=InboundPEP(app,verifier=Verifier(receiver.did,[TrustAnchor(owner.did)],clock=clock.now),freshness=FreshnessPolicy({'ad.disable':5}),policy=Policy.from_dict({'rules':[{'id':'permit','effect':'permit'}]}),contexts=context,replay=SQLiteReplayCache(str(path/'replay.db')),audit=AuditLog(receiver,path/'audit.log',clock=clock.now),worker_for=lambda scope:'worker')
    def message():
        m=build_message('request',intent={'action':'ad.disable','resource':'ad:user/x','purpose':'hr'},conversation='bench')
        add_token(m,SUB_MANDATE,encode_chain(chain));add_token(m,SUB_LEASE,lease)
        sign_message(m,holders[-1],receiver.did,clock=clock.now)
        return m.to_dict()
    rows=[]
    class DelayedTransport(httpx.AsyncBaseTransport):
        def __init__(self, net, source, delay, meter):
            self.inner = _Transport(net, source); self.delay = delay; self.meter = meter
        async def handle_async_request(self, request):
            response = await self.inner.handle_async_request(request)
            self.meter[0] += 2 * self.delay
            return response
    net = Network(clock)
    net.mount('https://authority.example', create_app(service, net, config=CONFIGS['B4']))
    effect_ledger = ResourceLedger(path/'effect-resource.db', receiver, clock)
    effect_db = path/'effect-transactions.db'
    with sqlite3.connect(effect_db) as db: db.execute('CREATE TABLE effects (id TEXT PRIMARY KEY)')
    async with app.router.lifespan_context(app):
        for name,target in [('B0',app),('Ours',pep),('B4',pep)]:
            net.mount('https://resource.example', target)
            for rtt in (0,5,25):
                if name != 'B0':
                    # Each series starts with the same empty authority history.
                    bench_service = AuthorityService(path/f'message-{name}-{rtt}.db', authority, clock, max_open=1000)
                    bench_service.create_root(chain[0])
                    for i in range(1, depth):
                        bench_service.register(chain[i], parent_chain=ids[:i], pop_proof=proof(holders[i-1], 'register', chain[i].gid, ids[:i]))
                    net.mount('https://authority.example', create_app(bench_service, net, config=CONFIGS['B4']))
                values=[]; meter=[0]
                standing = None
                if name == 'Ours':
                    # Tether escrows a standing budget lease once (untimed setup) and debits it locally per message.
                    sid = f'standing-{depth}-{rtt}'
                    args = [ids, receiver.did, 'uses', n, holders[-1].did, sid]
                    async with httpx.AsyncClient(transport=DelayedTransport(net, 'resource', 0, [0])) as authority_client:
                        reserved = await authority_client.post('https://authority.example/budget/reserve', json=dict(
                            path=ids, audience_key=receiver.did, unit='uses', amount=n, holder=holders[-1].did,
                            request_id=sid, proof=proof(holders[-1], 'reserve', *args)))
                    if reserved.status_code != 200: raise ValueError(reserved.text)
                    standing = reserved.json()
                async with httpx.AsyncClient(transport=DelayedTransport(net, 'holder', rtt, meter)) as client:
                    for i in range(n):
                        payload=NLIP_Factory.create_text('request').to_dict() if name=='B0' else message()
                        meter[0] = 0
                        start=time.perf_counter_ns()
                        effect_id = f'{name}-{depth}-{rtt}-{i}'
                        if name == 'Ours':
                            reservation = standing
                            effect_ledger.debit(reservation, chain=chain, authority_key=authority.did,
                                                effect_id=effect_id, amount=1, unit='uses', reject_existing=True)
                        if name == 'B4':
                            args = [ids, receiver.did, 'uses', 1, holders[-1].did, effect_id]
                            data = dict(path=ids, audience_key=receiver.did, unit='uses', amount=1,
                                        holder=holders[-1].did, request_id=effect_id,
                                        proof=proof(holders[-1], 'reserve', *args))
                            endpoint = '/check'
                            async with httpx.AsyncClient(transport=DelayedTransport(net, 'resource', rtt, meter)) as authority_client:
                                checked = await authority_client.post('https://authority.example'+endpoint, json=data)
                            if checked.status_code != 200: raise ValueError(checked.text)
                            reservation = checked.json()['reservation']
                            effect_ledger.debit(reservation, chain=chain, authority_key=authority.did,
                                                effect_id=effect_id, amount=1, unit='uses', reject_existing=True)
                        response=await client.post('https://resource.example/nlip/',json=payload)
                        if response.status_code != 200: raise ValueError(response.text)
                        with sqlite3.connect(effect_db) as db: db.execute('INSERT INTO effects VALUES (?)', (effect_id,))
                        if name == 'Ours':
                            effect_ledger.record_outcome(effect_id, 'committed')
                        if name == 'B4':
                            effect_ledger.record_outcome(effect_id, 'committed')
                            receipt = effect_ledger.close(reservation['id'])
                            async with httpx.AsyncClient(transport=DelayedTransport(net, 'resource', rtt, meter)) as authority_client:
                                settled = await authority_client.post('https://authority.example/budget/settle', json={'receipt': receipt})
                            if settled.status_code != 200: raise ValueError(settled.text)
                        values.append((time.perf_counter_ns()-start)/1e6 + meter[0])
                if standing is not None:
                    receipt = effect_ledger.close(standing['id'])
                    async with httpx.AsyncClient(transport=DelayedTransport(net, 'resource', 0, [0])) as authority_client:
                        settled = await authority_client.post('https://authority.example/budget/settle', json={'receipt': receipt})
                    if settled.status_code != 200: raise ValueError(settled.text)
                p50,p95,p99=percentiles(values)
                rows.append({'kind':'message','config':name,'depth':depth,'rtt_ms':rtt,'n':n,'p50':p50,'p95':p95,'p99':p99,'unit':'ms'})
    def timing(fn):
        samples=[]
        for _ in range(n):
            t=time.perf_counter_ns();fn();samples.append((time.perf_counter_ns()-t)/1000)
        p50,p95,p99=percentiles(samples)
        return p50,p95,p99
    def signatures():
        if not all(g.signature_ok() for g in chain): raise ValueError('bad grant')
        if any(attenuation_problems(chain[i],chain[i-1]) for i in range(1,len(chain))): raise ValueError('bad attenuation')
    def live(): verify_live(lease,chain=chain,authority_key=authority.did,now=clock.now(),max_age=5,skew=1)
    pop_tokens=iter([make_pop(holders[-1],receiver.did,'digest',clock=clock.now) for _ in range(n)])
    pop_replay=ReplayCache()
    def pop():
        verify_pop(next(pop_tokens),audience=receiver.did,msg_digest='digest',replay=pop_replay,clock=clock.now)
    verifier = Verifier(receiver.did, [TrustAnchor(owner.did)], clock=clock.now)
    full_tokens = iter([make_pop(holders[-1], receiver.did, 'digest', clock=clock.now) for _ in range(n)])
    full_replay = ReplayCache()
    def full_verify():
        verifier.verify(chain, expected_holder=holders[-1].did, live_lease=lease, max_age=5,
                        pop=next(full_tokens), msg_digest='digest', replay=full_replay)
    for name,fn in [('full_verifier',full_verify),('grant_signatures_and_attenuation',signatures),('live_lease_verify',live),('pop_verify',pop)]:
        a,b,c=timing(fn);rows.append({'kind':'micro','config':name,'depth':depth,'rtt_ms':0,'n':n,'p50':a,'p95':b,'p99':c,'unit':'us'})
    return rows,service,chain,holders[-1],authority,clock


def _depth_job(job):
    tmp, depth, samples = job
    rows=[]
    path=Path(tmp)/str(depth);path.mkdir()
    measured,service,chain,holder,authority,clock=asyncio.run(_measure(depth,samples,path));rows.extend(measured)
    if depth==1:
        ids=[g.gid for g in chain]
        server=Identity.from_seed('latency-resource')
        budget=service.reserve_budget(ids,audience_key=server.did,unit='uses',amount=samples,holder=holder.did,request_id='micro-budget')
        ledger=ResourceLedger(path/'resource.db',server,clock)
        timings=[]
        for i in range(samples):
            t=time.perf_counter_ns();ledger.debit(budget,chain=chain,authority_key=authority.did,effect_id=str(i),amount=1,unit='uses');timings.append((time.perf_counter_ns()-t)/1000)
        a,b,c=percentiles(timings);rows.append({'kind':'micro','config':'durable_debit','depth':1,'rtt_ms':0,'n':samples,'p50':a,'p95':b,'p99':c,'unit':'us'})
        for name in ('lease','reserve'):
            start=time.perf_counter()
            for i in range(samples):
                if name=='lease': service.issue_live(ids,requester_proof=proof(holder,'live',ids))
                else: service.reserve_budget(ids,audience_key=server.did,unit='USD',amount=1,holder=holder.did,request_id='rate-'+str(i))
            rate=samples/(time.perf_counter()-start)
            rows.append({'kind':'throughput','config':name,'depth':1,'rtt_ms':0,'n':samples,'p50':rate,'p95':'','p99':'','unit':'operations/s'})
    return rows


def run(output='results', *, samples=20, max_depth=8, workers=1):
    out=Path(output);out.mkdir(parents=True,exist_ok=True);rows=[]
    with tempfile.TemporaryDirectory(prefix='latency-eval-') as tmp:
        jobs = [(tmp, depth, samples) for depth in range(1, max_depth+1)]
        if workers == 1:
            for job in jobs: rows.extend(_depth_job(job))
        else:
            with ProcessPoolExecutor(max_workers=min(workers, max_depth)) as pool:
                for measured in pool.map(_depth_job, jobs): rows.extend(measured)
    with (out/'latency.csv').open('w',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=['kind','config','depth','rtt_ms','n','p50','p95','p99','unit']);writer.writeheader();writer.writerows(rows)
    with (out/'fig_latency.csv').open('w', newline='') as f:
        writer=csv.DictWriter(f, fieldnames=['kind','config','depth','rtt_ms','n','p50','p95','p99','unit']); writer.writeheader(); writer.writerows(r for r in rows if r['kind']=='message')
    plt.rcParams.update({'font.size':7,'axes.labelsize':7,'xtick.labelsize':6.5,'ytick.labelsize':6.5,'text.color':'#0b0b0b','axes.labelcolor':'#0b0b0b','xtick.color':'#52514e','ytick.color':'#52514e','axes.spines.top':False,'axes.spines.right':False})
    fig,ax=plt.subplots(figsize=(3.33,2.3))
    for name,color,marker in [('Ours','#2a78d6','o'),('B4','#eb6834','s'),('B0','#8a8984','*')]:
        for rtt,style in ((0,'-'),(5,'--'),(25,':')):
            points=[r for r in rows if r['kind']=='message' and r['config']==name and r['rtt_ms']==rtt]
            ax.plot([r['depth'] for r in points],[r['p50'] for r in points],label=f"{'Tether' if name == 'Ours' else name}, {rtt} ms",color=color,marker=marker,markersize=4,markeredgecolor='white',markeredgewidth=.5,linestyle=style,linewidth=1.5)
    ax.set_xlim(.7,max_depth+.3)
    ax.set_yscale('log')
    from matplotlib.ticker import ScalarFormatter, NullFormatter
    ax.yaxis.set_major_formatter(ScalarFormatter()); ax.yaxis.set_minor_formatter(NullFormatter())
    ax.set_xticks(range(1,max_depth+1))
    ax.set_xlabel('Grant chain depth');ax.set_ylabel('Median request latency (ms)')
    ax.grid(axis='y',color='#e6e6e3',linewidth=.5);ax.set_axisbelow(True)
    for spine in ax.spines.values():spine.set_color('#b0afac');spine.set_linewidth(.5)
    ax.legend(frameon=False,fontsize=6.5,ncol=3,loc='upper center',bbox_to_anchor=(.5,-.30),handlelength=1,columnspacing=.6)
    fig.subplots_adjust(left=.24,right=.97,top=.96,bottom=.43);fig.savefig(out/'fig_latency.pdf');plt.close(fig)
    return rows


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--output',default='results');parser.add_argument('--samples',type=int,default=20);parser.add_argument('--max-depth',type=int,default=8);parser.add_argument('--workers',type=int,default=4);args=parser.parse_args()
    logging.disable(logging.CRITICAL);run(args.output,samples=args.samples,max_depth=args.max_depth,workers=args.workers)


if __name__=='__main__':main()
