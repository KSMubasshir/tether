"""E4 (RQ7): messages, authority contacts and per-request disclosure, from the full workflows of every configuration.

Counts come from the in-process network (every HTTP request between principals). Authority contacts are split by
purpose so setup (registration, subscriptions, audit checkpoints) can be told apart from per-effect traffic. The
scaling workflow makes k payments one second apart; payers reuse liveness evidence until it is about to go stale and
cache exchanged tokens, as real clients would.
"""
import argparse
import csv
import logging
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from .configs import CONFIGS

AUTHORITY = 'https://authority.example'
PURPOSE = {'/register': 'registration', '/lease/live': 'liveness', '/heartbeats/bundle': 'liveness',
           '/budget/reserve': 'budget', '/budget/settle': 'budget', '/check': 'online_check', '/exchange': 'exchange',
           '/subscribe': 'push_setup', '/checkpoint': 'audit', '/checkpoints': 'audit', '/revoke': 'revocation'}
WORKFLOWS = [('UC1', 'happy', 2), ('UC2', 'happy', 2), ('UC2', 'scale-1', 1), ('UC2', 'scale-10', 10),
             ('UC2', 'scale-100', 100)]
# The same 100 bank payments with standing leases of $10-$100 instead of one $500 lease for the whole run.
LEASE_SIZE_WORKFLOWS = [('UC2', 'scale-100', 100)] + [('UC2', f'scale-100-r{n}', 100) for n in (10, 20, 50, 100)]
LEASE_SIZE_CONFIGS = ('Ours', 'B4', 'B5')


def measure(usecase, scenario, effects, config_name):
    logging.disable(logging.CRITICAL)
    from ..scenarios import uc1, uc2
    config = None if config_name == 'Ours' else CONFIGS[config_name]
    result = (uc1 if usecase == 'UC1' else uc2).run_scenario(scenario, config=config)
    counters, disclosures = result['counters'], result['disclosures']
    to_authority = Counter()
    for (src, dst, path), n in counters.items():
        if dst == AUTHORITY:
            to_authority[PURPOSE.get(path, 'other')] += n
    nlip = disclosures.get('nlip_requests', 0)
    row = {'config': config_name, 'usecase': usecase, 'workflow': scenario, 'effects': effects,
           'requests': sum(counters.values()), 'nlip_messages': nlip,
           'authority_contacts': sum(to_authority.values()),
           'runtime_authority_contacts': sum(v for k, v in to_authority.items() if k not in ('audit', 'push_setup', 'registration')),
           'token_submessages_per_msg': round(disclosures.get('token_submessages', 0) / nlip, 2) if nlip else 0,
           'bytes_per_msg': round(disclosures.get('nlip_bytes', 0) / nlip) if nlip else 0,
           'token_bytes_per_msg': round(disclosures.get('token_bytes', 0) / nlip) if nlip else 0,
           'intent_fields_per_msg': round(disclosures.get('intent_fields', 0) / nlip, 2) if nlip else 0}
    for purpose in sorted(set(PURPOSE.values()) | {'other'}):
        row['authority_' + purpose] = to_authority.get(purpose, 0)
    row['runtime_authority_per_effect'] = round(row['runtime_authority_contacts'] / effects, 3)
    return row


def run(output='results', *, workflows=None, configs=None, workers=None):
    out = Path(output)
    out.mkdir(parents=True, exist_ok=True)
    workflows = workflows or WORKFLOWS
    jobs = [(u, s, e, c) for (u, s, e) in workflows for c in (configs or CONFIGS)]
    with ProcessPoolExecutor(max_workers=workers) as pool:
        rows = list(pool.map(measure, *zip(*jobs)))
    with (out / 'messages.csv').open('w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    return rows


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', default='results')
    parser.add_argument('--quick', action='store_true')
    parser.add_argument('--lease-sizes', action='store_true',
                        help='count contacts for 100 payments under smaller standing leases (Ours, B4, B5 only)')
    args = parser.parse_args()
    if args.lease_sizes:
        run(args.output, workflows=LEASE_SIZE_WORKFLOWS, configs=LEASE_SIZE_CONFIGS)
    else:
        run(args.output, workflows=WORKFLOWS[:3] if args.quick else None)


if __name__ == '__main__':
    main()
