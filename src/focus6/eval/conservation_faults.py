"""Operation-level fault trials for conservation evaluation."""
import asyncio
import json
import random
import sqlite3
import threading
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path

import httpx

from ..authority.http import create_app
from ..authority.service import AuthorityService, proof
from ..clock import FakeClock
from ..core.grant import issue
from ..core.identity import Identity
from ..net import Network
from ..pep.ledger import ResourceLedger
from ..pep.local_ledger import LocalLedger
from .configs import CONFIGS

FAULTS = ('crash_before_debit', 'crash_after_debit', 'crash_after_execute_before_close',
          'crash_before_settle', 'authority_restart', 'resource_partition_reserve',
          'holder_partition_reserve', 'resource_partition_settle', 'holder_partition_settle',
          'lost_receipt', 'duplicate_receipt', 'reordered_receipts', 'forged_receipt',
          'early_receipt', 'recovery_resend', 'lease_expiry_forfeit')


def trial(path, *, config, fault, size, seed, rounds=1):
    """Run four independent clients, with a fault injected into one client's path.

    The operation lock couples each durable operation with the measurement
    immediately following it. Clients can interleave at every operation boundary.
    """
    if fault not in FAULTS: raise ValueError(fault)
    rng = random.Random(seed); servers = rng.randint(2, 4); cap = 800
    clock = FakeClock(100); path = Path(path); path.mkdir(parents=True, exist_ok=True)
    authority, owner, delegator, holder = (Identity.from_seed(f'fault-{seed}-{x}') for x in ('authority','owner','delegator','holder'))
    admin = authority.did
    def open_service():
        return AuthorityService(path/'authority.db', authority, clock, budget_ttl=10, max_open=1000, admins=[admin])
    service = open_service()
    scope = [('pay','merchant:*')]
    root_caveat = {'type':'budget','value':cap,'currency':'USD'}
    chain = issue(owner, delegator.did, scope, 'travel', caveats=[root_caveat], depth=1, ttl=1000, status={'url':'https://authority.example','key':authority.did,'not_before':0,'not_after':2000}, clock=clock.now)
    service.create_root(chain[0])
    chain = issue(delegator, holder.did, scope, 'travel', caveats=[root_caveat, {'type':'budget','value':600,'currency':'USD'}], depth=0, parent=chain, clock=clock.now)
    service.register(chain[-1], parent_chain=[chain[0].gid], pop_proof=proof(delegator, 'register', chain[-1].gid, [chain[0].gid]))
    ids = [g.gid for g in chain]
    keys = [Identity.from_seed(f'fault-{seed}-server-{i}') for i in range(servers)]
    ledgers = [ResourceLedger(path/f'resource-{i}.db', keys[i], clock) for i in range(servers)]
    locals_ = [LocalLedger(path/f'local-{i}.db') for i in range(servers)]
    net = Network(clock); net.mount('https://authority.example', create_app(service, net, config=CONFIGS['B4']))
    guard = threading.RLock(); observations = []; receipts = []; lease_ids = []; stranded = 0
    first_reserved = threading.Event()
    amounts = [rng.choice((80,160,240,320)) for _ in range(4 * rounds)]
    effect_logs = [path/f'effect-{i}.db' for i in range(servers)]
    for effect_log in effect_logs:
        with sqlite3.connect(effect_log) as db: db.execute('CREATE TABLE effects (id TEXT PRIMARY KEY, amount INTEGER NOT NULL)')
    effect_readers = [sqlite3.connect(effect_log, check_same_thread=False) for effect_log in effect_logs]
    local_readers = [sqlite3.connect(ledger.path, check_same_thread=False) for ledger in locals_]
    local_mode = config in ('B3', 'A-ledger')
    def ground():
        total = 0
        for db in effect_readers:
            total += db.execute('SELECT COALESCE(SUM(amount),0) FROM effects').fetchone()[0]
        return total
    def observe(label):
        effected = ground()
        with service.store.connect() as db:
            states = [service._state(db, link, 'USD') for link in ids]
        violation = any(committed + reserved > limit or
                        (not local_mode and (effected > committed + reserved or effected > limit))
                        for committed, reserved, limit in states)
        if local_mode:
            local_committed = sum(db.execute('SELECT COALESCE(SUM(amount),0) FROM effects').fetchone()[0] for db in local_readers)
            violation = local_committed > min(state[2] for state in states)
        committed, reserved, _ = states[0]
        observations.append((label, committed, reserved, effected, max(effected-cap,0), violation))
        if not local_mode and violation:
            raise AssertionError(f'{fault}: {label}: conservation violated')
    def op(label, fn):
        with guard:
            try: return fn()
            finally: observe(label)
    async def post(source, endpoint, payload, partition=False):
        if partition:
            isolated = Network(clock); isolated.mount('https://authority.example', net.apps['https://authority.example']); isolated.outage('authority.example', clock.now()+1)
            target = isolated
        else: target = net
        async with target.client(source) as client:
            return await client.post('https://authority.example'+endpoint, json=payload)
    def reserve(server, amount, request_id, partition):
        args = [ids, keys[server].did, 'USD', amount, holder.did, request_id]
        data = dict(path=ids, audience_key=keys[server].did, unit='USD', amount=amount, holder=holder.did, request_id=request_id, proof=proof(holder, 'reserve', *args))
        endpoint = '/check' if config == 'B4' else '/budget/reserve'
        response = asyncio.run(post('resource' if config == 'B4' else 'holder', endpoint, data, partition))
        response.raise_for_status(); body = response.json()
        return body['reservation'] if config == 'B4' else body
    def settle(receipt, partition=False):
        response = asyncio.run(post('resource', '/budget/settle', {'receipt':receipt}, partition))
        response.raise_for_status(); return response.json()
    def worker(index):
        nonlocal service, net
        server = index % servers; amount = amounts[index]; effect = str(index); injected = index == 0
        if local_mode:
            if injected and fault == 'crash_before_debit': return
            try: op('local_debit', lambda: locals_[server].debit(chain, effect, amount, 'USD'))
            except ValueError: return
            if injected: first_reserved.set()
            if injected and fault == 'crash_after_debit': return
            def execute_local():
                with sqlite3.connect(effect_logs[server]) as db:
                    db.execute('INSERT INTO effects VALUES (?,?)', (effect, amount))
            op('local_execute', execute_local)
            return
        if injected and fault == 'resource_partition_reserve' and config == 'Ours':
            try: op('resource_partition_probe', lambda: asyncio.run(post('resource', '/lease/live', {'path':ids, 'proof':proof(holder, 'live', ids)}, True)))
            except httpx.HTTPError: pass
            else: raise AssertionError('partition did not block resource')
        reserve_partition = injected and ((fault == 'resource_partition_reserve' and config == 'B4') or (fault == 'holder_partition_reserve' and config == 'Ours'))
        try: lease = op('reserve', lambda: reserve(server, amount if config == 'B4' else max(size, amount), effect, reserve_partition))
        except (ValueError, httpx.HTTPError): return
        lease_ids.append(lease['id']); ledger = ledgers[server]
        if injected: first_reserved.set()
        if injected and fault == 'holder_partition_reserve' and config == 'B4':
            try: op('holder_partition_probe', lambda: asyncio.run(post('holder', '/lease/live', {'path':ids, 'proof':proof(holder, 'live', ids)}, True)))
            except httpx.HTTPError: pass
            else: raise AssertionError('partition did not block holder')
        if injected and fault == 'crash_before_debit': return
        if injected and fault == 'early_receipt':
            op('accept', lambda: ledger.accept(lease, chain=chain, authority_key=authority.did))
            receipt = op('early_close', lambda: ledger.close(lease['id']))
            op('early_settle', lambda: settle(receipt))
            try: op('debit_closed', lambda: ledger.debit(lease, chain=chain, authority_key=authority.did, effect_id=effect, amount=amount, unit='USD'))
            except ValueError: return
            raise AssertionError('closed lease admitted debit')
        op('debit', lambda: ledger.debit(lease, chain=chain, authority_key=authority.did, effect_id=effect, amount=amount, unit='USD'))
        if injected and fault == 'crash_after_debit': return
        def execute():
            with sqlite3.connect(effect_logs[server]) as db:
                db.execute('INSERT INTO effects VALUES (?,?)', (effect, amount))
        op('execute', execute)
        op('record_outcome', lambda: ledger.record_outcome(effect, 'committed'))
        if injected and fault == 'crash_after_execute_before_close': return
        receipt = op('close', lambda: ledger.close(lease['id'])); receipts.append(receipt)
        if injected and fault == 'authority_restart':
            def restart():
                nonlocal service, net
                service = open_service(); net = Network(clock); net.mount('https://authority.example', create_app(service, net, config=CONFIGS['B4']))
            op('authority_restart', restart)
        if injected and fault == 'forged_receipt':
            try: op('forged_settle', lambda: settle({**receipt, 'spent': receipt['spent']+1}))
            except httpx.HTTPError: pass
            else: raise AssertionError('forged receipt accepted')
        if fault == 'reordered_receipts' or (injected and fault in ('crash_before_settle','lost_receipt','recovery_resend','lease_expiry_forfeit')): return
        if injected and fault == 'holder_partition_settle':
            try: op('holder_partition_probe', lambda: asyncio.run(post('holder', '/budget/settle', {'receipt':receipt}, True)))
            except httpx.HTTPError: pass
            else: raise AssertionError('partition did not block holder')
        if injected and fault == 'resource_partition_settle':
            try: op('partitioned_settle', lambda: settle(receipt, True))
            except httpx.HTTPError: return
            raise AssertionError('partition did not block settlement')
        op('settle', lambda: settle(receipt))
        if injected and fault == 'duplicate_receipt': op('duplicate_settle', lambda: settle(receipt))
    workload = list(range(4 * rounds))
    def dispatch(index):
        if index: first_reserved.wait()
        try: worker(index)
        finally:
            if index == 0: first_reserved.set()
    with ThreadPoolExecutor(max_workers=4) as executor: list(executor.map(dispatch, workload))
    # Reverse delivery is explicitly reordered against the completion order.
    if fault == 'reordered_receipts':
        for receipt in reversed(receipts): op('reordered_settle', lambda r=receipt: settle(r))
    # Integrate unspent open reservations over the recovery delay.
    with service.store.connect() as db:
        open_leases = [json.loads(row['lease']) for row in db.execute("SELECT lease FROM leases WHERE state='OPEN'")]
    used = {}
    for ledger in ledgers:
        with ledger.store.connect() as db:
            for row in db.execute("SELECT lease_id, SUM(amount) AS used FROM effects WHERE outcome != 'failed' GROUP BY lease_id"):
                used[row['lease_id']] = row['used']
    delay = 11 if fault == 'lease_expiry_forfeit' else 1
    stranded = sum(max(0, lease['amount'] - used.get(lease['id'], 0)) * delay for lease in open_leases)
    op('recovery_delay', lambda: clock.advance(delay))
    if fault == 'lease_expiry_forfeit' and lease_ids:
        with service.store.connect() as db: open_ids = [r['id'] for r in db.execute("SELECT id FROM leases WHERE state='OPEN'")]
        for lease_id in open_ids: op('forfeit', lambda x=lease_id: service.forfeit(x, admin=admin))
    else:
        # Resource restart reopens durable receipt state and retransmits final receipts.
        for i, key in enumerate(keys):
            ledger = op('resource_restart', lambda i=i,key=key: ResourceLedger(path/f'resource-{i}.db', key, clock))
            with ledger.store.connect() as db:
                saved = [json.loads(r['receipt']) for r in db.execute('SELECT receipt FROM resource_leases WHERE closed=1')]
                unclosed = [r['id'] for r in db.execute('SELECT id FROM resource_leases WHERE closed=0')]
            for lease_id in unclosed:
                saved.append(op('recovery_close', lambda lease_id=lease_id: ledger.close(lease_id)))
            for receipt in saved: op('recovery_settle', lambda r=receipt: settle(r))
    spent = ground(); violations = sum(o[5] for o in observations)
    for db in effect_readers + local_readers: db.close()
    return dict(config=config, fault=fault, fault_applicable=not local_mode or fault in ('crash_before_debit','crash_after_debit','crash_after_execute_before_close'), lease_size=size, servers=servers, spent=spent, overspend=max(spent-cap,0), invariant_violations=violations, max_observed_overspend=max(o[4] for o in observations), operations_checked=len(observations), stranded_amount_seconds=stranded)


def _matrix_job(job):
    import tempfile
    config, fault, index, size, seed, rounds = job
    with tempfile.TemporaryDirectory(prefix='conservation-trial-') as tmp:
        result = trial(tmp, config=config, fault=fault, size=size, seed=seed, rounds=rounds)
    result.update(trial=index, seed=seed, rounds=rounds)
    return result


def run_matrix(output, *, trials=100, seed=3505, rounds=1, sizes=(50,100,200,400), faults=FAULTS, configs=('Ours','B4','B3','A-ledger'), resume=False, workers=8):
    import csv
    import tempfile
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt
    if trials < 1 or rounds < 1 or workers < 1 or not sizes or not faults or not configs:
        raise ValueError('trials, rounds, workers, sizes, faults, and configs must be positive/nonempty')
    directory = Path(output); directory.mkdir(parents=True, exist_ok=True)
    rows = []
    jobs = [(config, fault, index, sizes[index % len(sizes)], seed+index, rounds)
            for config in configs for fault in faults for index in range(trials)]
    partial_path = directory/'conservation.partial.csv'
    job_set = set(jobs)
    completed = set()
    if resume and partial_path.exists():
        numeric = {'lease_size','servers','spent','overspend','invariant_violations',
                   'max_observed_overspend','operations_checked','stranded_amount_seconds',
                   'trial','seed','rounds'}
        with partial_path.open(newline='') as previous:
            for row in csv.DictReader(previous):
                for name in numeric: row[name] = int(row[name])
                row['fault_applicable'] = row['fault_applicable'] == 'True'
                key = (row['config'], row['fault'], row['trial'], row['lease_size'], row['seed'], row['rounds'])
                if key not in job_set or key in completed:
                    raise ValueError('checkpoint does not match the requested experiment')
                if row['config'] in ('Ours','B4') and (row['overspend'] or row['invariant_violations']):
                    raise AssertionError(f'checkpoint contains a conservation failure: {row}')
                completed.add(key); rows.append(row)
    jobs = [job for job in jobs if job not in completed]
    # Keep completed trials inspectable and resume only the exact matching run.
    with partial_path.open('a' if rows else 'w', newline='') as partial:
        writer = csv.DictWriter(partial, fieldnames=rows[0]) if rows else None
        if jobs:
            with ProcessPoolExecutor(max_workers=min(workers, len(jobs))) as pool:
                for result in pool.map(_matrix_job, jobs, chunksize=1):
                    if writer is None:
                        writer = csv.DictWriter(partial, fieldnames=result); writer.writeheader()
                    writer.writerow(result); partial.flush()
                    rows.append(result)
                    if result['config'] in ('Ours','B4') and (result['overspend'] or result['invariant_violations']):
                        raise AssertionError(f'conservation failed: {result}')
    with (directory/'conservation.csv').open('w', newline='') as f:
        w=csv.DictWriter(f, fieldnames=rows[0]); w.writeheader(); w.writerows(rows)
    plot = []
    for config in configs:
        for size in sizes:
            values = [r['stranded_amount_seconds'] for r in rows if r['config']==config and r['lease_size']==size]
            if values: plot.append(dict(config=config, lease_size=size, mean_stranded_amount_seconds=sum(values)/len(values), n=len(values)))
    with (directory/'fig_stranded.csv').open('w', newline='') as f:
        w=csv.DictWriter(f,fieldnames=plot[0]);w.writeheader();w.writerows(plot)
    plt.rcParams.update({'font.size':7,'axes.labelsize':7,'xtick.labelsize':6.5,'ytick.labelsize':6.5,'axes.spines.top':False,'axes.spines.right':False})
    fig,ax=plt.subplots(figsize=(3.33,2.3))
    labels = []
    for name,color,marker,style in [('Ours','#2a78d6','o','-'),('B4','#eb6834','s','--'),('B3','#1baf7a','^',':'),('A-ledger','#008300','P','-.')]:
        points=[r for r in plot if r['config']==name]
        if points:
            ax.plot([r['lease_size'] for r in points],[r['mean_stranded_amount_seconds'] for r in points],label=name,color=color,marker=marker,linestyle=style,linewidth=1.5,markersize=4,markeredgecolor='white',markeredgewidth=.5)
            labels.append((points[-1]['mean_stranded_amount_seconds'], points[-1]['lease_size'], name))
    span = max(1, max(y for y, _, _ in labels)); gap = span * .10; label_y = -gap
    for y,x,name in sorted(labels):
        label_y = max(y, label_y+gap)
        ax.annotate(name, (x,y), xytext=(x*1.05,label_y), fontsize=6.5, color='#52514e', va='center', arrowprops=dict(arrowstyle='-',color='#b0afac',lw=.5))
    ax.set_xlim(min(sizes)*.8, max(sizes)*1.35); ax.set_ylim(-.03*span, max(span*1.12,label_y+gap))
    ax.set_xlabel('Requested lease size (USD)');ax.set_ylabel('Stranded capacity (USD s)');ax.grid(axis='y',color='#e6e6e3',linewidth=.5);ax.set_axisbelow(True)
    for spine in ax.spines.values(): spine.set_color('#b0afac');spine.set_linewidth(.5)
    ax.legend(frameon=False,fontsize=6.5,ncol=4,loc='upper center',bbox_to_anchor=(.5,-.35),handlelength=1,columnspacing=.6)
    fig.subplots_adjust(left=.2,right=.97,top=.96,bottom=.37);fig.savefig(directory/'fig_stranded.pdf');plt.close(fig)
    return rows
