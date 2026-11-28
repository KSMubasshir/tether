"""Show the cross-owner budget and HR workflows using the in-process prototype."""
import argparse
import json
import logging
import re
import shlex
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from focus6.eval.configs import CONFIGS
from focus6.scenarios import uc1, uc2
from focus6.audit.__main__ import main as audit

logging.disable(logging.CRITICAL)


def verify_revocation(result, folder, *, show_command=False):
    """Export the same evidence a reviewer can pass back to the offline CLI."""
    folder.mkdir(parents=True, exist_ok=True)
    paths = []
    for actor, identity in result['identities'].items():
        path = folder / f'{actor}.jsonl'
        path.write_text(''.join(json.dumps(event) + '\n' for event in result['logs'][identity]))
        paths.append(str(path))
    inventory, checkpoints = folder / 'inventory.json', folder / 'checkpoints.json'
    inventory.write_text(json.dumps(result['inventory']))
    checkpoints.write_text(json.dumps(result['checkpoints']))
    args = ['revocation', '--link=' + result['root'], '--t-commit', str(result['deadline'] - 6),
            '--max-age', '5', '--skew', '1', '--until', str(result['deadline'] + 1),
            '--inventory', str(inventory), '--inventory-key', result['authority_key'],
            '--checkpoints', str(checkpoints), *paths]
    print('  Offline revocation verdict:', end=' ')
    if audit(args):
        raise RuntimeError('offline verification of the monitored interval failed')
    if show_command:
        print('  Replay offline:', shlex.join([sys.executable, '-m', 'focus6.audit', *args]))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--audit-dir', type=Path, help='save the signed offboarding evidence in a new directory')
    args = parser.parse_args()
    if args.audit_dir and args.audit_dir.exists():
        parser.error('--audit-dir must name a new directory')
    print("Carol authorized one $800 trip across her bank and wallet.")
    for title, scenario, config in (
        ("Booked trip ($450 flight, $300 hotel)", "happy", None),
        ("Higher hotel quote ($450 flight, $400 hotel), independent ledgers", "M11", CONFIGS["A-ledger"]),
        ("Same higher quote, Tether shared budget", "M11", None),
    ):
        result = uc2.run_scenario(scenario, config=config)
        print(f"\n{title}")
        for owner, transactions in result["transactions"].items():
            charges = [f"${t['amount']}" for t in transactions]
            print(f"  {owner}: {', '.join(charges) if charges else 'no posted charge'}")
        print(f"  Total posted: ${result['spent']} / $800")
        for decision in result["decisions"]:
            if decision.get("decision") == "deny":
                print(f"  Refused: {decision['code']}")

    for name, title in [('happy', 'Approved offboarding'), ('M1', 'Injected request to disable CFO'), ('M15', 'Revocation with every push dropped'), ('M7', 'Operator deletes audit entries')]:
        result = uc1.run_scenario(name)
        print(f'\n{title}')
        for decision in result['decisions']:
            line = f"  {decision['decision']:<5}  {decision['target']:<12}  {decision['code']}"
            if decision['decision'] in ('deny', 'escalate'):
                reason = decision['reason'].removeprefix(f"{decision['code']}: ")
                reason = re.sub(r'^link \d+: ', '', reason)
                line += f'  {reason}'
            print(line)
        changed = [e['user'] for e in result['effects']]
        print('  Directory accounts changed:', ', '.join(changed) or 'none')
        if result['deadline'] is not None:
            print('  Revocation deadline:', result['deadline'])
        print('  Auditor verification:', 'clean' if result['audit_ok'] else 'tampering detected')
        if name == 'M15':
            with tempfile.TemporaryDirectory() as tmp:
                verify_revocation(result, args.audit_dir or Path(tmp), show_command=bool(args.audit_dir))
            if args.audit_dir:
                print('  Evidence directory:', args.audit_dir)


if __name__ == '__main__':
    main()
