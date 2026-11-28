"""Seeded multi-owner conservation and stranded-capacity experiment (E5)."""
import argparse
import asyncio
import csv
import json
import random
import tempfile
import threading
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt

from .configs import CONFIGS
from ..net import Network
from ..authority.http import create_app
from ..authority.service import proof
from ..pep.local_ledger import LocalLedger
from ..authority.service import AuthorityService
from ..clock import FakeClock
from ..core.grant import issue
from ..core.identity import Identity
from ..pep.ledger import ResourceLedger


def run(output='results', *, trials=10, seed=3505, rounds=12, sizes=(50,200,400), faults=None):
    if faults is not None:
        from .conservation_faults import run_matrix
        return run_matrix(output, trials=trials, seed=seed, rounds=rounds, sizes=sizes, faults=faults)
    out=Path(output);out.mkdir(parents=True,exist_ok=True)
    rows=[]; rng=random.Random(seed)
    with tempfile.TemporaryDirectory(prefix='conservation-eval-') as temp:
        temp=Path(temp)
        for trial in range(trials):
            servers=rng.randint(2,4)
            workload=[[(rng.randrange(servers),rng.choice([10,20,40,80]),rng.random()) for _ in range(4)] for _ in range(rounds)]
            for config in ('Ours','B4','B3','A-ledger'):
                for size in sizes:
                    folder=temp/f'{trial}-{config}-{size}';folder.mkdir()
                    clock=FakeClock(100)
                    authority,issuer,holder=[Identity.from_seed(f'{trial}-{config}-{size}-{a}') for a in ('authority','issuer','holder')]
                    service=AuthorityService(folder/'authority.db',authority,clock,budget_ttl=300,max_open=1000)
                    chain=issue(issuer,holder.did,[('pay','merchant:*')],'travel',caveats=[{'type':'budget','value':800,'currency':'USD'}],ttl=1000,status={'url':'https://authority.example','key':authority.did,'not_before':0,'not_after':2000},clock=clock.now)
                    service.create_root(chain[0]);ids=[chain[0].gid]
                    resource_keys=[Identity.from_seed(f'{trial}-{config}-{size}-server-{i}') for i in range(servers)]
                    ledgers=[ResourceLedger(folder/f'resource-{i}.db',resource_keys[i],clock) for i in range(servers)]
                    local=[LocalLedger(folder/f'local-{i}.db') for i in range(servers)]
                    network = Network(clock)
                    network.mount('https://authority.example', create_app(service, network, config=CONFIGS['B4']))
                    async def check(server, amount, effect):
                        args = [ids, resource_keys[server].did, 'USD', amount, holder.did, effect]
                        data = dict(path=ids, audience_key=resource_keys[server].did, unit='USD', amount=amount, holder=holder.did, request_id=effect, proof=proof(holder, 'reserve', *args))
                        async with network.client('resource') as client:
                            response = await client.post('https://authority.example/check', json=data)
                            if response.status_code != 200: raise ValueError(response.text)
                            return response.json()['reservation']
                    effects=[];effects_lock=threading.Lock();stranded=0
                    def attempt(roundno,index,item):
                        server,amount,fault=item;effect=f'{roundno}-{index}'
                        if config in ('B3','A-ledger'):
                            try:
                                local[server].debit(chain, effect, amount, 'USD')
                            except ValueError:
                                return
                            with effects_lock: effects.append(amount)
                            return
                        reserve=amount if config=='B4' else max(size,amount)
                        try:
                            lease=(asyncio.run(check(server, reserve, effect)) if config == 'B4' else
                                   service.reserve_budget(ids,audience_key=resource_keys[server].did,unit='USD',amount=reserve,holder=holder.did,request_id=effect))
                        except ValueError:
                            return
                        # Crash after reservation strands the full reservation.
                        if fault < .08: return
                        try:
                            ledger=ledgers[server]
                            ledger.debit(lease,chain=chain,authority_key=authority.did,effect_id=effect,amount=amount,unit='USD',reject_existing=True)
                            with effects_lock: effects.append(amount)
                            ledger.record_outcome(effect,'committed')
                            receipt=ledger.close(lease['id'])
                            # A forged receipt is rejected; a later class of faults drops it.
                            if fault < .13:
                                forged = {**receipt, 'spent': receipt['spent'] + 1}
                                try:
                                    service.settle(forged)
                                except ValueError:
                                    return
                                raise AssertionError('authority accepted forged receipt')
                            if fault < .18: return
                            service.settle(receipt)
                            if fault > .9:
                                service.settle(receipt)  # duplicate delivery is idempotent
                        except ValueError:
                            return
                    def checked_attempt(roundno, index, item):
                        try:
                            attempt(roundno, index, item)
                        finally:
                            if config in ('Ours', 'B4'):
                                committed, reserved, cap = service.budget_state(ids[0], 'USD')
                                if committed + reserved > cap:
                                    raise AssertionError('authority cap violated')
                    with ThreadPoolExecutor(max_workers=max(4, servers)) as executor:
                        for roundno,batch in enumerate(workload):
                            list(executor.map(lambda x:checked_attempt(roundno,*x),enumerate(batch)))
                            with service.store.connect() as db:
                                open_leases=[json.loads(row['lease']) for row in db.execute("SELECT lease FROM leases WHERE state='OPEN'")]
                            used={}
                            for ledger in ledgers:
                                with ledger.store.connect() as db:
                                    for row in db.execute("SELECT lease_id, COALESCE(SUM(amount),0) AS used FROM effects WHERE outcome!='failed' GROUP BY lease_id"):
                                        used[row['lease_id']]=row['used']
                            # Count only unavailable, unspent capacity, not money
                            # already committed at the resource.
                            stranded += sum(max(0,lease['amount']-used.get(lease['id'],0)) for lease in open_leases)
                            clock.advance(1)
                    # Recover final receipts after the partition. Reservations
                    # with no resource receipt remain conservatively outstanding.
                    for ledger in ledgers:
                        with ledger.store.connect() as db:
                            receipts=[json.loads(row['receipt']) for row in db.execute('SELECT receipt FROM resource_leases WHERE closed=1')]
                        for receipt in receipts: service.settle(receipt)
                    with service.store.connect() as db:
                        remaining=sum(json.loads(row['lease'])['amount'] for row in db.execute("SELECT lease FROM leases WHERE state='OPEN'"))
                    if config in ('B3', 'A-ledger'):
                        import sqlite3
                        spent = 0
                        for ledger in local:
                            with sqlite3.connect(ledger.path) as db:
                                spent += db.execute('SELECT COALESCE(SUM(amount),0) FROM effects').fetchone()[0]
                    else:
                        spent = 0
                        for ledger in ledgers:
                            with ledger.store.connect() as db:
                                spent += db.execute("SELECT COALESCE(SUM(amount),0) FROM effects WHERE outcome='committed'").fetchone()[0]
                        committed, reserved, cap = service.budget_state(ids[0], 'USD')
                        if spent > committed + reserved or committed + reserved > cap:
                            raise AssertionError('ground truth exceeds conserved authority capacity')
                    rows.append({'remaining_open_after_recovery':remaining, 'trial':trial,'config':config,'lease_size':size,'servers':servers,'spent':spent,'overspend':max(spent-800,0),'stranded_amount_seconds':stranded,'rounds':rounds,'seed':seed})
    with (out/'conservation.csv').open('w',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=rows[0].keys());writer.writeheader();writer.writerows(rows)
    with (out/'fig_stranded.csv').open('w', newline='') as f:
        writer=csv.DictWriter(f, fieldnames=['config','lease_size','mean_stranded_amount_seconds']); writer.writeheader()
        for config in ('Ours','B4','B3','A-ledger'):
            for size in sizes:
                values=[r['stranded_amount_seconds'] for r in rows if r['config']==config and r['lease_size']==size]
                writer.writerow(dict(config=config, lease_size=size, mean_stranded_amount_seconds=sum(values)/len(values)))
    colors={'Ours':'#2a78d6','B4':'#eb6834','B3':'#1baf7a','A-ledger':'#008300'}
    marks={'Ours':'o','B4':'s','B3':'^','A-ledger':'P'}
    styles={'Ours':'-','B4':'--','B3':':','A-ledger':'-.'}
    plt.rcParams.update({'font.size':7,'axes.labelsize':7,'xtick.labelsize':6.5,'ytick.labelsize':6.5,'text.color':'#0b0b0b','axes.labelcolor':'#0b0b0b','xtick.color':'#52514e','ytick.color':'#52514e','axes.spines.top':False,'axes.spines.right':False})
    fig,ax=plt.subplots(figsize=(3.33,2.3))
    label_points = []
    for config in colors:
        means=[sum(r['stranded_amount_seconds'] for r in rows if r['config']==config and r['lease_size']==size)/trials for size in sizes]
        ax.plot(sizes,means,label='Tether' if config=='Ours' else config,color=colors[config],marker=marks[config],linestyle=styles[config],linewidth=1.5,markersize=4,markeredgecolor='white',markeredgewidth=.5)
        label_points.append((means[-1], 'Tether' if config=='Ours' else config))
    span = max(1, max(point[0] for point in label_points))
    gap = .10 * span
    label_y = -gap
    for value, config in sorted(label_points):
        label_y = max(value, label_y + gap)
        ax.annotate(config, (sizes[-1], value), xytext=(sizes[-1] + .05 * sizes[-1], label_y),
                    fontsize=6.5, color='#52514e', va='center',
                    arrowprops=dict(arrowstyle='-', color='#b0afac', lw=.5))
    ax.set_xlim(min(sizes)*.8,max(sizes)*1.35)
    ax.set_ylim(-.03*span,max(span*1.12,label_y+gap))
    ax.set_xlabel('Requested lease size (USD)');ax.set_ylabel('Stranded capacity (USD s)')
    ax.grid(axis='y',color='#e6e6e3',linewidth=.5);ax.set_axisbelow(True)
    for spine in ax.spines.values():spine.set_color('#b0afac');spine.set_linewidth(.5)
    ax.legend(frameon=False,fontsize=6.5,ncol=4,loc='upper center',bbox_to_anchor=(.5,-.35),handlelength=1,columnspacing=.6)
    fig.subplots_adjust(left=.18,right=.97,top=.96,bottom=.37);fig.savefig(out/'fig_stranded.pdf');plt.close(fig)
    return rows


def main():
    parser=argparse.ArgumentParser();parser.add_argument('--output',default='results');parser.add_argument('--trials',type=int,default=100);parser.add_argument('--rounds',type=int,default=1);parser.add_argument('--seed',type=int,default=3505);parser.add_argument('--resume',action='store_true');parser.add_argument('--workers',type=int,default=8);args=parser.parse_args()
    from .conservation_faults import run_matrix
    run_matrix(args.output,trials=args.trials,rounds=args.rounds,seed=args.seed,sizes=(50,100,200,400),resume=args.resume,workers=args.workers)


if __name__=='__main__':main()
