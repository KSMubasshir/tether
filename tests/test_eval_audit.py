import csv
import json

from focus6.audit.__main__ import main as audit_cli
from focus6.eval.audit import run, wilson
from focus6.scenarios.uc1 import run_scenario


def test_audit_trials(tmp_path):
    run(tmp_path, sizes=(10,), tamper_trials=3, verdict_cases=8, seed=4)
    with (tmp_path / 'audit_tamper.csv').open() as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == 12
    assert all(int(r['trials']) == 3 and float(r['ci_low']) <= float(r['rate']) <= float(r['ci_high']) for r in rows)
    with (tmp_path / 'audit_verdicts.csv').open() as f:
        verdicts = list(csv.DictReader(f))
    assert {r['ground_truth'] for r in verdicts} == {'complete', 'violated', 'indeterminate'}
    assert {r['scenario'] for r in verdicts} == {'M5', 'M15', 'M_lax'}
    assert {r['perturbation'] for r in verdicts} == {'intact', 'missing_log', 'short_coverage'}
    assert all(r['verdict'] != 'complete' or r['ground_truth'] == 'complete' for r in verdicts)
    assert (tmp_path / 'audit_confusion.csv').exists()
    assert wilson(0, 3)[0] < 1e-10


def test_signed_inventory_and_runtime_coverage(tmp_path):
    result = run_scenario('M15')
    inventory = tmp_path / 'inventory.json'
    inventory.write_text(json.dumps(result['inventory']))
    checkpoints = tmp_path / 'checkpoints.json'
    checkpoints.write_text(json.dumps(result['checkpoints']))
    paths = []
    for index, entries in enumerate(result['logs'].values()):
        path = tmp_path / f'{index}.jsonl'
        path.write_text(''.join(json.dumps(e) + '\n' for e in entries))
        paths.append(str(path))
    args = ['revocation', '--link=' + result['root'], '--t-commit', str(result['deadline'] - 6),
            '--max-age', '5', '--skew', '1', '--inventory', str(inventory),
            '--checkpoints', str(checkpoints)]
    pinned = ['--inventory-key', result['authority_key']]
    assert audit_cli(args + pinned + ['--until', str(result['deadline'] + 1)] + paths) == 0
    assert audit_cli(args + pinned + ['--until', str(result['deadline'] + 2)] + paths) == 2
    assert audit_cli(args + ['--inventory-key', result['identities']['bob']] + paths) == 2
    assert audit_cli(args + paths) == 2
