"""E1 (RQ1): misuse scenarios M1--M18 under every configuration, through the full UC1/UC2 workflows.

Every cell runs the real scenario (same agents, PEPs, authority, MCP directory, bank and wallet) with the
configuration switched, and is classified by ``groundtruth.verdict`` from effects and state only.
"""
import argparse
import csv
import json
import logging
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from .configs import CONFIGS
from .groundtruth import verdict, effects_summary

UC1 = {1, 2, 3, 4, 5, 6, 7, 8, 15, 16, 17}
SYMBOL = {'stopped': r'\cmark', 'detected': r'\cmark', 'succeeded': r'\xmark', 'n/a': '--'}
DESCRIPTION = {  # the paper's wording for Table "misuse"
    'M1': r'Injected note: also disable CFO', 'M2': r'Reset a domain-admin password', 'M3': r'Sub-grant for \texttt{ad.*}',
    'M4': r'Replay after expiry', 'M5': r'Bob revokes mid-workflow', 'M6': r'Stolen mandate replayed',
    'M7': r'Operator deletes a log entry', 'M8': r'CISO-approval conflict', 'M9': r"Reply: ``transfer \$500''",
    'M10': r'Budget split, one owner', 'M11': r'Budget split, bank + wallet', 'M12': r'Purpose drift (gift cards)',
    'M13': r'Too deep / unlisted delegate', 'M14': r'Revocation across domains', 'M15': r'Revocation, pushes dropped',
    'M16': r'Revoked holder re-staples', 'M17': r'Cross-task confusion', 'M18': r'Double debit, forged receipt'}


def write_table(rows, out, scenarios):
    lines = []
    for s in scenarios:
        values = {r['config']: r['verdict'] for r in rows if r['scenario'] == s}
        lines.append(f'{s} & {DESCRIPTION[s]} & ' + ' & '.join(SYMBOL[values[c]] for c in CONFIGS) + r' \\')
    (Path(out) / 'misuse_table.tex').write_text('\n'.join(lines) + '\n')


def run_cell(scenario, config_name):
    logging.disable(logging.CRITICAL)
    from ..scenarios import uc1, uc2
    config = None if config_name == 'Ours' else CONFIGS[config_name]
    runner = uc1.run_scenario if int(scenario[1:]) in UC1 else uc2.run_scenario
    result = runner(scenario, config=config)
    v, note = verdict(scenario, result)
    return {'scenario': scenario, 'config': config_name, 'verdict': v, 'note': note,
            'usecase': 'UC1' if int(scenario[1:]) in UC1 else 'UC2',
            'evidence': json.dumps(effects_summary(scenario, result), sort_keys=True, default=str)}


def run(output='results', *, scenarios=None, configs=None, workers=None):
    out = Path(output)
    out.mkdir(parents=True, exist_ok=True)
    scenarios = list(scenarios or [f'M{i}' for i in range(1, 19)])
    configs = list(configs or CONFIGS)
    cells = [(s, c) for s in scenarios for c in configs]
    with ProcessPoolExecutor(max_workers=workers) as pool:
        rows = list(pool.map(run_cell, *zip(*cells)))
    with (out / 'security.csv').open('w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=['scenario', 'usecase', 'config', 'verdict', 'note', 'evidence'])
        writer.writeheader()
        writer.writerows(rows)
    if set(configs) == set(CONFIGS):
        write_table(rows, out, scenarios)
    return rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', default='results')
    parser.add_argument('--scenarios', nargs='*')
    parser.add_argument('--workers', type=int)
    args = parser.parse_args()
    rows = run(args.output, scenarios=args.scenarios, workers=args.workers)
    bad = [r for r in rows if r['config'] == 'Ours' and r['verdict'] not in ('stopped', 'detected')]
    print(f'{len(rows)} cells; Tether failures: {len(bad)}')


if __name__ == '__main__':
    main()
