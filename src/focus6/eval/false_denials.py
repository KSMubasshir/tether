"""E1/RQ2: false denials on benign workflows, and collateral denials after a selective revocation.

Every configuration runs the same benign workflows: UC1 offboarding (single and three concurrent multi-turn
conversations), UC2 payments (per-payment and standing budget leases), and seeded benign UC2 tasks with random
payers, owners, categories and amounts inside every cap, separated by gaps that span several lease lifetimes. A
benign run has a false denial when an intended effect did not happen (ground truth: directory / transaction logs).
The collateral workflow revokes AirlineAgent only and checks that its sibling RailAgent and TravelAgent itself can
still pay.
"""
import argparse
import csv
import logging
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from .configs import CONFIGS

FIXED = [('UC1', 'happy'), ('UC1', 'benign_concurrent'), ('UC2', 'happy'), ('UC2', 'standing'), ('UC2', 'collateral')]


def measure(usecase, scenario, config_name):
    logging.disable(logging.CRITICAL)
    from ..scenarios import uc1, uc2
    config = None if config_name == 'Ours' else CONFIGS[config_name]
    r = (uc1 if usecase == 'UC1' else uc2).run_scenario(scenario, config=config)
    decisions = r['decisions']
    if usecase == 'UC1':
        intended = {'jacme', 'jacme-admin'} | ({'cfo'} if scenario == 'benign_concurrent' else set())
        missing = sorted(u for u in intended if r['directory'][u]['enabled'])
        requests = len(intended)
    else:
        landed = {t['effect_id'] for rows in r['transactions'].values() for t in rows}
        attempted = [d['effect_id'] for d in decisions if 'effect_id' in d]
        missing = sorted(set(attempted) - landed)
        requests = len(attempted)
    codes = sorted({d.get('code', '') for d in decisions if d.get('decision') != 'allow'})
    return {'config': config_name, 'usecase': usecase, 'scenario': scenario.split('-')[0] if scenario.startswith('benign-') else scenario,
            'seed': scenario.split('-')[1] if scenario.startswith('benign-') else '',
            'requests': requests, 'denied': len(missing), 'codes': ' '.join(codes),
            'kind': 'collateral' if scenario == 'collateral' else 'benign'}


def run(output='results', *, seeds=20, workers=None):
    out = Path(output)
    out.mkdir(parents=True, exist_ok=True)
    workflows = FIXED + [('UC2', f'benign-{s}') for s in range(seeds)]
    jobs = [(u, s, c) for (u, s) in workflows for c in CONFIGS]
    with ProcessPoolExecutor(max_workers=workers) as pool:
        rows = list(pool.map(measure, *zip(*jobs)))
    with (out / 'false_denials.csv').open('w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    return rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', default='results')
    parser.add_argument('--seeds', type=int, default=20)
    args = parser.parse_args()
    rows = run(args.output, seeds=args.seeds)
    for config in CONFIGS:
        benign = [r for r in rows if r['config'] == config and r['kind'] == 'benign']
        coll = [r for r in rows if r['config'] == config and r['kind'] == 'collateral']
        print(f"{config:9} false denials {sum(r['denied'] for r in benign)}/{sum(r['requests'] for r in benign)}  "
              f"collateral {sum(r['denied'] for r in coll)}/{sum(r['requests'] for r in coll)}")


if __name__ == '__main__':
    main()
