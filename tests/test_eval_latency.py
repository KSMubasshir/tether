from focus6.eval.latency import run


def test_full_verifier_and_network_measurements(tmp_path):
    rows = run(tmp_path, samples=1, max_depth=1)
    assert any(r['config'] == 'full_verifier' and r['n'] == 1 for r in rows)
    assert {(r['config'], r['rtt_ms']) for r in rows if r['kind'] == 'message'} == {(config, delay) for config in ('B0', 'Ours', 'B4') for delay in (0, 5, 25)}
    assert (tmp_path / 'fig_latency.csv').exists()
    # Per message: B0 and Tether (standing budget lease) cross one hop; B4 adds its check and settlement.
    for row in rows:
        if row['kind'] == 'message' and row['rtt_ms']:
            assert row['p50'] >= 2 * row['rtt_ms'] * (3 if row['config'] == 'B4' else 1)
    p50 = {(r['config'], r['rtt_ms']): r['p50'] for r in rows if r['kind'] == 'message'}
    assert p50[('Ours', 25)] < p50[('B4', 25)]


def test_effects_are_debited_and_settled(tmp_path, monkeypatch):
    from focus6.pep.ledger import ResourceLedger
    from focus6.authority.service import AuthorityService
    debits, settlements = [], []
    original_debit, original_settle = ResourceLedger.debit, AuthorityService.settle
    def debit(self, lease, **kwargs):
        debits.append(kwargs['effect_id'])
        return original_debit(self, lease, **kwargs)
    def settle(self, receipt):
        settlements.append(receipt)
        return original_settle(self, receipt)
    monkeypatch.setattr(ResourceLedger, 'debit', debit)
    monkeypatch.setattr(AuthorityService, 'settle', settle)
    run(tmp_path, samples=1, max_depth=1)
    assert len([x for x in debits if x.startswith('B4-')]) == 3
    assert len([x for x in debits if x.startswith('Ours-')]) == 3
    assert len(settlements) == 6


def test_full_effect_transactions_are_committed(tmp_path):
    import asyncio
    import sqlite3
    from focus6.eval.latency import _measure
    _, service, _, _, _, _ = asyncio.run(_measure(1, 1, tmp_path))
    with sqlite3.connect(tmp_path / 'effect-transactions.db') as db:
        effects = [row[0] for row in db.execute('SELECT id FROM effects')]
    assert len(effects) == 9
    assert sum(effect.startswith('B0-') for effect in effects) == 3
    assert sum(effect.startswith('B4-') for effect in effects) == 3
    assert sum(effect.startswith('Ours-') for effect in effects) == 3
    for config in ('Ours', 'B4'):
        for delay in (0, 5, 25):
            with sqlite3.connect(tmp_path / f'message-{config}-{delay}.db') as db:
                assert db.execute("SELECT COUNT(*) FROM leases WHERE state='CLOSED'").fetchone()[0] == 1
