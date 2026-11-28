from focus6.eval.conservation import run


def test_conservation_smoke(tmp_path):
    rows = run(tmp_path, trials=1, rounds=1, sizes=(50, 100))
    assert {r['config'] for r in rows} == {'Ours', 'B4', 'B3', 'A-ledger'}
    assert all(r['overspend'] == 0 for r in rows if r['config'] in ('Ours', 'B4'))


def test_fault_matrix_checks_each_operation(tmp_path):
    from focus6.eval.conservation_faults import FAULTS, run_matrix, trial
    rows = run_matrix(tmp_path / 'matrix', trials=1, rounds=1, sizes=(50,), faults=FAULTS, configs=('B4',))
    assert {row['fault'] for row in rows} == set(FAULTS)
    for fault in ('authority_restart', 'lease_expiry_forfeit'):
        rows.append(trial(tmp_path / fault, config='Ours', fault=fault, size=50, seed=2))
    assert all(row['operations_checked'] >= 4 and row['invariant_violations'] == row['overspend'] == 0 for row in rows)


def test_delegated_cap_detects_local_overuse(tmp_path):
    from focus6.eval.conservation_faults import trial
    row = trial(tmp_path, config='B3', fault='early_receipt', size=100, seed=3)
    assert row['spent'] > 600
    assert row['invariant_violations'] > 0


def test_matrix_writes_fault_and_progress(tmp_path):
    import csv
    from focus6.eval.conservation_faults import run_matrix
    rows = run_matrix(tmp_path, trials=1, rounds=1, sizes=(50,), faults=('reordered_receipts',), configs=('Ours', 'B4'), workers=2)
    with (tmp_path / 'conservation.partial.csv').open() as f:
        saved = list(csv.DictReader(f))
    assert len(rows) == len(saved) == 2
    assert all(row['fault'] == 'reordered_receipts' for row in saved)
    assert (tmp_path / 'conservation.csv').exists()
    # Simulate interruption after the first row and retain that exact trial.
    with (tmp_path / 'conservation.partial.csv').open('w', newline='') as f:
        writer = csv.DictWriter(f, fieldnames=rows[0]); writer.writeheader(); writer.writerow(rows[0])
    resumed = run_matrix(tmp_path, trials=1, rounds=1, sizes=(50,), faults=('reordered_receipts',), configs=('Ours', 'B4'), resume=True, workers=2)
    assert resumed[0] == rows[0]
    assert {row['config'] for row in resumed} == {'Ours', 'B4'}
    with (tmp_path / 'conservation.partial.csv').open() as f:
        assert len(list(csv.DictReader(f))) == 2
