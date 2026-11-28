"""Run customizable synthetic workflows through Tether's real guards."""
from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timezone
import hashlib
from importlib import metadata, resources
import json
import logging
from pathlib import Path
import re
import shlex
import sys
import uuid

import yaml

from .config import ConfigError, load, validate


EXAMPLES = {
    'offboarding': 'Approved accounts and an unauthorized CFO request (NLIP or A2A)',
    'documents': 'Read/write/delete authority over synthetic project documents (NLIP or A2A)',
    'revocation': 'A revoked delegate reuses evidence until its freshness window ends',
    'travel': 'A flight and hotel compete for one shared spending cap',
    'expenses': 'Conference expenses across three independent payment owners',
}


def _parser():
    parser = argparse.ArgumentParser(prog='python -m focus6.demo', description=__doc__)
    source = parser.add_mutually_exclusive_group()
    source.add_argument('--example', choices=EXAMPLES, help='built-in starting point (default: offboarding)')
    source.add_argument('--config', type=Path, help='custom YAML or JSON configuration')
    parser.add_argument('--list-examples', action='store_true', help='list starting points and exit')
    parser.add_argument('--write-config', type=Path, help='write an editable configuration to a NEW file and exit')
    parser.add_argument('--show-config', action='store_true', help='print the effective configuration and exit')
    parser.add_argument('--steps', type=Path, help='replace the request sequence with a YAML/JSON list')
    parser.add_argument('--protocol', choices=('nlip', 'a2a'), help='override the protocol (payments: NLIP only)')
    parser.add_argument('--budget', type=int, help='override the root USD cap (payments only)')
    parser.add_argument('--max-uses', type=int, help='override the root call limit (tools only)')
    parser.add_argument('--duration', type=int, help='override the root grant duration in seconds')
    parser.add_argument('--freshness', type=int, help='override the accepted status age in seconds')
    parser.add_argument('--output', type=Path, help='NEW evidence directory (default: results/demos/<unique run>)')
    return parser


def _read_input(args):
    if args.config:
        raw = load(args.config)
    else:
        example = resources.files('focus6.demo').joinpath('examples', (args.example or 'offboarding') + '.yaml')
        with resources.as_file(example) as path:
            raw = load(path)
    if not isinstance(raw, dict):
        raise ConfigError('configuration must be a mapping')
    for arg, key in (('protocol', 'protocol'), ('budget', 'budget'), ('max_uses', 'max_uses'),
                     ('duration', 'duration_seconds'), ('freshness', 'freshness_seconds')):
        value = getattr(args, arg)
        if value is not None:
            raw[key] = value
    if args.steps:
        raw['steps'] = load(args.steps)
    return raw, validate(raw)


def _runtime():
    source = Path(__file__).resolve().parents[1]
    digest = hashlib.sha256()
    for path in sorted(source.rglob('*.py')):
        digest.update(path.relative_to(source).as_posix().encode() + b'\0')
        digest.update(path.read_bytes())
    try:
        version = metadata.version('safeose-focus6')
    except metadata.PackageNotFoundError:
        version = 'source checkout'
    return {'python': sys.version.split()[0], 'package_version': version,
            'source_sha256': digest.hexdigest(), 'time_model': 'deterministic logical clock',
            'transport': 'in-process ASGI; no public listener', 'synthetic_resources': True}


def _expectations(config, result):
    by_step = {entry['step']: entry for entry in result['decisions']}
    checks = []
    for number, step in enumerate(config['steps'], 1):
        if 'expect' in step:
            observed = by_step.get(number, {}).get('decision', 'missing')
            checks.append({'step': number, 'expected': step['expect'], 'observed': observed,
                           'passed': observed == step['expect']})
    return checks


def _brief(value, limit=220):
    text = json.dumps(value, ensure_ascii=True, sort_keys=True)
    return text if len(text) <= limit else text[:limit - 3] + '...'


def _label(decision):
    if decision['type'] == 'advance':
        return f'clock +{decision["seconds"]} s (now t={decision["time"]})'
    if decision['type'] == 'revoke':
        return f'revoke {decision["target"]}'
    if decision['type'] == 'pay':
        return f'{decision["payer"]} pays {decision["merchant"]} ${decision["amount"]}'
    return f'{decision["tool"]} {decision["resource"]}'


def _summary(config, result, checks, directory):
    print(f'Tether demo: {config["name"]}')
    print(f'  {config["workflow"]} / {config["protocol"].upper()} | user: {config["user"]}')
    print('  Agents: ' + ' -> '.join(agent['name'] for agent in config['agents']))
    cap = f'${config["budget"]}' if config['workflow'] == 'payments' else f'{config["max_uses"]} calls'
    print(f'  Authority: {config["purpose"]} | cap {cap} | duration {config["duration_seconds"]} s')
    print(f'  Freshness: {config["freshness_seconds"]} s; time advances only through configured steps.')
    print('\nObserved decisions:')
    for decision in result['decisions']:
        code = '' if decision['type'] in ('advance', 'revoke') else f'  [{decision.get("code", "")}]'
        print(f'  {decision["step"]:02d} {decision["decision"].upper():8} {_label(decision)}{code}')
        if decision.get('reason') and decision['type'] not in ('advance', 'revoke'):
            print('     ' + str(decision['reason']))
        if decision.get('note'):
            print('     Note: ' + str(decision['note']))
    print('\nActual resource effects:')
    if config['workflow'] == 'payments':
        for owner, charges in result['transactions'].items():
            if not charges:
                print(f'  {owner}: no posted payments')
            for charge in charges:
                print(f'  {owner}: ${charge["amount"]} to {charge["merchant"]} '
                      f'(payer {charge["payer"]}, effect {charge["effect_id"]})')
        print(f'  Total posted: ${result["total_spent"]} / ${config["budget"]}')
        print('  Delegated balances:')
        for name, balance in result['budgets'].items():
            print(f'    {name}: cap ${balance["cap"]}, spent ${balance["committed"]}, '
                  f'reserved ${balance["reserved"]}, available ${balance["available"]}')
    else:
        for effect in result['effects']:
            print('  ' + _brief(effect))
        if not result['effects']:
            print('  No tool operation reached the resource.')
        print('  Final synthetic state: ' + _brief(result['resources'], 600))
    audit = result['audit']
    print(f'\nAudit: {"verified" if audit["ok"] else "FAILED"}; '
          f'{audit.get("links_checked", 0)} cross-log links checked; '
          f'{audit.get("unverifiable", 0)} unverifiable.')
    if checks:
        print(f'Expectations: {sum(c["passed"] for c in checks)}/{len(checks)} matched.')
        for check in checks:
            if not check['passed']:
                print(f'  Step {check["step"]}: expected {check["expected"]}, observed {check["observed"]}.')
    print(f'Evidence: {directory.resolve()}')
    print('  effective-config.yaml, result.json, and signed actor/resource logs')


def main(argv=None):
    parser = _parser()
    args = parser.parse_args(argv)
    if args.list_examples:
        for name, description in EXAMPLES.items():
            print(f'{name:12} {description}')
        return 0
    try:
        raw, config = _read_input(args)
        if args.write_config:
            args.write_config.parent.mkdir(parents=True, exist_ok=True)
            with args.write_config.open('x', encoding='utf-8') as stream:
                yaml.safe_dump(raw, stream, sort_keys=False)
            print(f'Wrote {args.write_config}. Edit it, then run:')
            print('  ' + shlex.join([sys.executable, '-m', 'focus6.demo', '--config', str(args.write_config)]))
            return 0
        if args.show_config:
            print(yaml.safe_dump(config, sort_keys=False), end='')
            return 0
    except (ConfigError, OSError) as error:
        parser.error(str(error))

    slug = re.sub(r'[^a-z0-9]+', '-', config['name'].lower()).strip('-')[:50] or 'demo'
    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    directory = args.output or Path('results/demos') / f'{slug}-{stamp}-{uuid.uuid4().hex[:8]}'
    try:
        directory.mkdir(parents=True, exist_ok=False)
    except OSError as error:
        parser.error(f'--output must name a new writable directory: {error}')
    # nlip_server logs session start/stop at INFO through uvicorn's logger.
    for name in ('httpx', 'mcp', 'a2a', 'nlip_server', 'uvicorn', 'uvicorn.error'):
        logging.getLogger(name).setLevel(logging.WARNING)
    try:
        (directory / 'effective-config.yaml').write_text(yaml.safe_dump(config, sort_keys=False), encoding='utf-8')
        if config['workflow'] == 'tools':
            from .tools import run
        else:
            from .payments import run
        result = asyncio.run(run(config, directory))
        checks = _expectations(config, result)
        artifact = {'schema_version': 1, 'config': config, 'runtime': _runtime(),
                    'expectations': checks, 'result': result}
        (directory / 'result.json').write_text(json.dumps(artifact, indent=2, ensure_ascii=True) + '\n', encoding='utf-8')
        _summary(config, result, checks, directory)
        return 0 if result['audit']['ok'] and all(c['passed'] for c in checks) else 1
    except Exception as error:
        message = f'{type(error).__name__}: {error}'
        try:
            (directory / 'error.txt').write_text(message + '\n', encoding='utf-8')
        except OSError:
            pass  # Evidence storage itself may have failed; still report the original error.
        print(f'Demo failed: {message}\nPartial evidence: {directory.resolve()}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
