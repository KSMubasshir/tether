"""Offline audit commands (§5.9). Coverage must be explicitly recorded."""
import argparse
import json
import math
import sys

import yaml

from . import cross_verify, load_log
from ..lease.live import verify_object


def covered_through(entries, start):
    """End of the contiguous, signed coverage interval starting at start."""
    intervals = []
    for entry in entries:
        if entry['kind'] != 'coverage':
            continue
        begin, end = entry['data'].get('start'), entry['data'].get('end')
        if any(type(t) not in (float, int) or not math.isfinite(t) for t in (begin, end)):
            raise ValueError('invalid coverage time')
        if begin > end or end >= entry['ts'] + 1:
            raise ValueError('invalid coverage interval')
        intervals.append((begin, end))
    through = start
    for begin, end in sorted(intervals):
        if begin > through:
            break
        through = max(through, end)
    return through


def main(argv=None):
    parser = argparse.ArgumentParser(prog='python -m focus6.audit')
    subs = parser.add_subparsers(dest='command', required=True)
    verify = subs.add_parser('verify')
    verify.add_argument('--checkpoints')
    verify.add_argument('--authority', help='authority base URL from which to retrieve checkpoints')
    verify.add_argument('logs', nargs='+')
    history = subs.add_parser('history')
    history.add_argument('effect_id')
    history.add_argument('logs', nargs='+')
    rev = subs.add_parser('revocation')
    rev.add_argument('--link', required=True)
    rev.add_argument('--t-commit', type=float, required=True)
    rev.add_argument('--max-age', type=float, required=True)
    rev.add_argument('--skew', type=float, required=True)
    rev.add_argument('--inventory', required=True)
    rev.add_argument('--inventory-key', help='pinned authority DID for a signed, link-specific inventory')
    rev.add_argument('--until', type=float, help='last time to assess, in the same timebase as the commit')
    rev.add_argument('--checkpoints', help='externally retained signed log heads')
    rev.add_argument('logs', nargs='*')
    args = parser.parse_args(argv)
    try:
        logs = [load_log(p) for p in args.logs]
        by_agent = {es[0]['agent']: es for es in logs if es}
        if len(by_agent) != len(logs):
            raise ValueError('empty or duplicate agent log')
        witness = []
        if args.command in ('verify', 'revocation') and args.checkpoints:
            with open(args.checkpoints) as f:
                witness.extend(json.load(f))
        if args.command == 'verify' and args.authority:
            import urllib.request
            with urllib.request.urlopen(args.authority.rstrip('/') + '/checkpoints', timeout=10) as response:
                witness.extend(json.load(response))
        report = cross_verify(by_agent, witness)
        if not report.ok:
            print(report.summary(), *report.mismatches, sep='\n')
            for r in report.logs.values():
                for problem in r.problems:
                    print(problem)
            if args.command == 'revocation':
                print('indeterminate: inconsistent audit evidence')
                return 2
            return 1
        if args.command == 'verify':
            print(report.summary())
            return 2 if report.unverifiable else 0
        if args.command == 'history':
            effects = [e for log in logs for e in log if e.get('data', {}).get('effect_id') == args.effect_id]
            if not effects:
                return 2
            ids = {gid for e in effects for gid in e['data'].get('chain_ids', [])}
            entries = [e for log in logs for e in log if e.get('kind') in ('send', 'recv', 'delegation', 'receipt', 'respond', 'tool', 'tool_result') and ids.intersection(e.get('data', {}).get('chain_ids', []))]
            # Parent chains precede child chains; sends precede receives within a hop.
            order = {'delegation': 0, 'send': 1, 'recv': 2, 'tool': 3, 'tool_result': 4, 'respond': 5, 'receipt': 6}
            entries.sort(key=lambda e: (len(e['data'].get('chain_ids', [])), order.get(e['kind'], 9), e['ts'], e['seq']))
            for entry in entries:
                print(json.dumps(entry, sort_keys=True))
            return 0
        with open(args.inventory) as source:
            inventory = yaml.safe_load(source)
        if args.inventory_key:
            inventory = verify_object(inventory, args.inventory_key)
            if inventory.get('typ') != 'audit-inventory' or inventory.get('link') != args.link:
                raise ValueError('inventory does not cover the requested link')
        elif not isinstance(inventory, dict) or set(inventory) != {'peps'}:
            raise ValueError('signed inventory requires a pinned --inventory-key')
        expected = inventory['peps']
        if not isinstance(expected, list) or not expected or not all(isinstance(i, str) and i for i in expected) or len(set(expected)) != len(expected):
            raise ValueError('inventory must list PEP identities')
        if not all(math.isfinite(t) for t in (args.t_commit, args.max_age, args.skew)) or min(args.max_age, args.skew) < 0:
            raise ValueError('invalid commit time or freshness bound')
        deadline = args.t_commit + args.max_age + args.skew
        if args.until is not None and (not math.isfinite(args.until) or args.until <= deadline):
            raise ValueError('observation must extend beyond the revocation deadline')
        missing_admission_time = False
        for agent in expected:
            for e in by_agent.get(agent, []):
                d = e.get('data', {})
                if e['kind'] not in ('recv', 'tool') or d.get('decision') not in ('allow', 'permit') or args.link not in d.get('chain_ids', []):
                    continue
                admitted_at = d.get('admitted_at')
                if admitted_at is None:
                    # Old timestamps are truncated to seconds. A historical recv
                    # records admission, whereas a historical tool records return.
                    first, end = e['ts'], e['ts'] + 1
                    if end <= deadline:
                        continue
                    if e['kind'] == 'tool':
                        missing_admission_time = True
                        continue
                    if args.until is not None and first > args.until:
                        continue
                    if first <= deadline or (args.until is not None and end > args.until):
                        missing_admission_time = True
                        continue
                    admitted_at = first
                if type(admitted_at) not in (int, float) or not math.isfinite(admitted_at):
                    missing_admission_time = True
                    continue
                if admitted_at > deadline and (args.until is None or admitted_at <= args.until):
                    print('violated', agent, json.dumps(e, sort_keys=True))
                    return 1
        if missing_admission_time:
            print('indeterminate: missing precise admission timestamp')
            return 2
        if report.unverifiable:
            print('indeterminate: missing peer log or checkpoint')
            return 2
        through = min(covered_through(by_agent.get(agent, []), args.t_commit) for agent in expected)
        if through <= deadline or (args.until is not None and through < args.until):
            print('indeterminate: missing coverage after the deadline')
            return 2
        print('complete through', args.until if args.until is not None else through)
        return 0
    except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
        print(f'indeterminate: {exc}', file=sys.stderr)
        return 2


if __name__ == '__main__':
    sys.exit(main())
