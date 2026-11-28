"""Signed audit overhead, tamper detection, and revocation-verdict experiments."""
import argparse
import contextlib
import csv
import io
import json
import math
import random
import tempfile
import time
from pathlib import Path

from ..audit import AuditLog, cross_verify
from ..audit.__main__ import main as audit_cli
from ..core.identity import Identity


def wilson(successes, n):
    z = 1.959963984540054
    p = successes / n
    d = 1 + z*z/n
    center = (p + z*z/(2*n))/d
    half = z*math.sqrt(p*(1-p)/n + z*z/(4*n*n))/d
    return (0. if successes == 0 else max(0., center-half)), (1. if successes == n else min(1., center+half))


def write(path, rows):
    with path.open('w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=rows[0].keys()); w.writeheader(); w.writerows(rows)


def _verdict_case(path, index, seed):
    """Compare an offline verdict to the directory's own record of the admitted effects."""
    import logging
    from ..scenarios import uc1

    path.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed + index)
    scenario = ('M5', 'M15', 'M_lax')[index % 3]
    evidence = ('intact', 'missing_log', 'short_coverage')[(index // 3) % 3]
    delay = rng.randint(7, 24)
    old_disable = logging.root.manager.disable
    logging.disable(logging.CRITICAL)
    try:
        result = uc1.run_scenario(scenario, params={'post_commit_delay': delay})
    finally:
        logging.disable(old_disable)

    deadline = result['deadline']
    commit = deadline - 6
    until = commit + delay
    logs = dict(result['logs'])
    # In this synchronous directory, dispatch and the recorded effect share a clock.
    late = any(deadline < e['t'] <= until for e in result['ad_effects'])
    if evidence == 'missing_log':
        del logs[rng.choice(result['inventory']['peps'])]
    elif evidence == 'short_coverage':
        until += rng.randint(1, 10)
    expected = 'violated' if late else ('complete' if evidence == 'intact' else 'indeterminate')

    inventory = path / 'inventory.json'
    inventory.write_text(json.dumps(result['inventory']))
    checkpoints = path / 'checkpoints.json'
    checkpoints.write_text(json.dumps(result['checkpoints']))
    args = ['revocation', '--link=' + result['root'], '--t-commit', str(commit),
            '--max-age', '5', '--skew', '1', '--until', str(until),
            '--inventory', str(inventory), '--inventory-key', result['authority_key'],
            '--checkpoints', str(checkpoints)]
    for i, entries in enumerate(logs.values()):
        filename = path / f'{i}.jsonl'
        filename.write_text(''.join(json.dumps(e, sort_keys=True) + chr(10) for e in entries))
        args.append(str(filename))
    with contextlib.redirect_stdout(io.StringIO()):
        code = audit_cli(args)
    return dict(case=index, scenario=scenario, perturbation=evidence, ground_truth=expected,
                verdict={0:'complete', 1:'violated', 2:'indeterminate'}[code],
                seed=seed + index, post_commit_delay=delay, observation_end=until)



def run(output='results', *, sizes=(10, 100, 1000, 10000), tamper_trials=3, verdict_cases=4, seed=3707):
    if tamper_trials < 1 or verdict_cases < 1 or not sizes or min(sizes) < 2:
        raise ValueError('positive trials and log sizes of at least two are required')
    directory = Path(output); directory.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed); rows = []
    owner, peer = (Identity.from_seed('audit-'+x) for x in ('owner', 'peer'))
    def add(experiment, n, variant, metric, value):
        rows.append(dict(experiment=experiment, n=n, variant=variant, metric=metric, value=value))
    for n in sizes:
        log = AuditLog(owner, clock=lambda: 100)
        start = time.perf_counter_ns()
        for i in range(n): log.append('recv', req='request', decision='allow', effect_id=str(i))
        add('postcards', n, 'signed', 'us_per_entry', (time.perf_counter_ns()-start)/1000/n)
        add('postcards', n, 'signed', 'bytes_per_entry', sum(len(json.dumps(e, sort_keys=True).encode())+1 for e in log.entries)/n)
        start = time.perf_counter_ns()
        for _ in range(min(n, 100)): receipt = log.receipt(log.entries[-1], 'request')
        add('receipts', n, 'signed', 'us_per_receipt', (time.perf_counter_ns()-start)/1000/min(n, 100))
        add('receipts', n, 'signed', 'bytes_per_receipt', len(json.dumps(receipt, sort_keys=True).encode()))
        other = AuditLog(peer, clock=lambda: 100); other.append('receipt', receipt=receipt)
        start = time.perf_counter_ns(); report = cross_verify({owner.did: log.entries, peer.did: other.entries})
        add('verification', n, 'with-receipt', 'us', (time.perf_counter_ns()-start)/1000)
        if not report.ok: raise ValueError('valid audit trace rejected')
    # A ten-entry history gives each sampled position equal probability. A fork is
    # a fully re-signed suffix, modelling an owner who can rewrite its own log.
    log = AuditLog(owner, clock=lambda: 100)
    for i in range(10): log.append('recv', req='request', effect_id=str(i))
    entries = log.entries
    other = AuditLog(peer, clock=lambda: 100); other.append('receipt', receipt=log.receipt(entries[-1], 'request'))
    checkpoint = log.checkpoint()
    counts = {(kind, variant): 0 for kind in ('delete', 'modify', 'reorder', 'fork') for variant in ('no_receipts', 'peer_receipts', 'receipts_checkpoints')}
    for _ in range(tamper_trials):
        idx = rng.randrange(len(entries)); adjacent = min(idx, len(entries)-2)
        fork = AuditLog(owner, clock=lambda: 100); fork.entries = list(entries[:idx]); fork.append('recv', req='request', effect_id='fork')
        for old in entries[idx+1:]: fork.append(old['kind'], **old['data'])
        variants = {'delete': entries[:idx]+entries[idx+1:], 'modify': entries[:idx]+[{**entries[idx], 'kind':'modified'}]+entries[idx+1:], 'reorder': entries[:adjacent]+[entries[adjacent+1], entries[adjacent]]+entries[adjacent+2:], 'fork': fork.entries}
        for kind, changed in variants.items():
            for variant in ('no_receipts', 'peer_receipts', 'receipts_checkpoints'):
                logs = {owner.did: changed}
                if variant != 'no_receipts': logs[peer.did] = other.entries
                counts[kind, variant] += not cross_verify(logs, [checkpoint] if variant == 'receipts_checkpoints' else None).ok
    tamper = []
    for (kind, variant), count in counts.items():
        lo, hi = wilson(count, tamper_trials)
        tamper.append(dict(tamper=kind, variant=variant, trials=tamper_trials, detected=count, rate=count/tamper_trials, ci_low=lo, ci_high=hi, seed=seed))
        legacy = {'no_receipts':'isolated', 'peer_receipts':'receipt', 'receipts_checkpoints':'checkpoint'}[variant]
        add('tamper', 10, kind+'-'+legacy, 'detected', count/tamper_trials)
    verdicts = []
    with tempfile.TemporaryDirectory(prefix='audit-verdict-') as tmp:
        for i in range(verdict_cases):
            verdicts.append(_verdict_case(Path(tmp)/str(i), i, seed))
    matrix = []
    for truth in ('complete', 'violated', 'indeterminate'):
        for verdict in ('complete', 'violated', 'indeterminate'):
            matrix.append(dict(ground_truth=truth, verdict=verdict,
                               count=sum(r['ground_truth']==truth and r['verdict']==verdict for r in verdicts)))
    write(directory/'audit_confusion.csv', matrix)
    write(directory/'audit.csv', rows); write(directory/'audit_tamper.csv', tamper); write(directory/'audit_verdicts.csv', verdicts)
    return rows


def main():
    parser = argparse.ArgumentParser(); parser.add_argument('--output', default='results'); parser.add_argument('--quick', action='store_true'); parser.add_argument('--seed', type=int, default=3707); parser.add_argument('--tamper-trials', type=int); parser.add_argument('--verdict-cases', type=int); args = parser.parse_args()
    run(args.output, sizes=(10, 100) if args.quick else (10, 100, 1000, 10000), tamper_trials=args.tamper_trials or (2 if args.quick else 1000), verdict_cases=args.verdict_cases or (4 if args.quick else 210), seed=args.seed)

if __name__ == '__main__': main()
