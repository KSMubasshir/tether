from focus6.eval.messages import run


def test_message_counts_smoke(tmp_path):
    rows = run(tmp_path, workflows=[('UC1', 'happy', 2), ('UC2', 'scale-10', 10)], configs=['B3', 'B4', 'Ours'])
    by = {(r['config'], r['workflow']): r for r in rows}
    assert all(r['nlip_messages'] == 2 for r in rows if r['workflow'] == 'happy')
    assert by[('B3', 'scale-10')]['runtime_authority_contacts'] == 0
    assert by[('B4', 'scale-10')]['authority_online_check'] == 10
    assert by[('Ours', 'scale-10')]['runtime_authority_contacts'] < by[('B4', 'scale-10')]['runtime_authority_contacts']
    assert (tmp_path/'messages.csv').exists()


def test_audit_evaluation_smoke(tmp_path):
    from focus6.eval.audit import run
    rows=run(tmp_path,sizes=(10,))
    assert any(r['experiment']=='tamper' and r['variant']=='fork-receipt' and r['value']==1 for r in rows)
    assert any(r['experiment']=='tamper' and r['variant']=='fork-isolated' and r['value']==0 for r in rows)
    assert (tmp_path/'audit.csv').exists()


def test_revocation_experiment_smoke(tmp_path):
    from focus6.eval.revocation import run, SERIES, BEYOND
    rows = run(tmp_path, trials=1, seed=1)
    assert len(rows) == len(SERIES) + len(BEYOND)
    within = [r for r in rows if not r['beyond_delta']]
    assert not any(r['violates_bound'] for r in within)  # G3 holds within the clock-skew bound
    assert next(r for r in rows if r['series'] == 'B3 expiry')['censored']
    assert (tmp_path/'fig_revocation.pdf').exists() and (tmp_path/'revocation_summary.csv').exists()


def test_availability_experiment_smoke(tmp_path):
    from focus6.eval.availability import run, SETTINGS, OUTAGES
    rows = run(tmp_path, trials=1, seed=1)
    assert len(rows) == len(SETTINGS) * len(OUTAGES)
    b3 = [r for r in rows if r['config'] == 'B3']
    assert all(r['completed_in_outage'] == r['scheduled_in_outage'] for r in b3)
    assert (tmp_path/'fig_tradeoff.pdf').exists()


def test_false_denials_smoke(tmp_path):
    from focus6.eval.false_denials import run
    rows = run(tmp_path, seeds=1)
    assert all(r['denied'] == 0 for r in rows if r['kind'] == 'benign')
    collateral = {r['config']: r['denied'] for r in rows if r['kind'] == 'collateral'}
    assert collateral['Ours'] == collateral['B4'] == collateral['B5'] == 0


def test_conservation_experiment_smoke(tmp_path):
    from focus6.eval.conservation import run
    rows=run(tmp_path,trials=1,rounds=2,seed=4)
    assert len(rows)==12
    assert all(r['overspend']==0 for r in rows if r['config'] in ('Ours','B4'))
    assert (tmp_path/'fig_stranded.pdf').exists()


def test_latency_experiment_smoke(tmp_path):
    from focus6.eval.latency import run
    rows=run(tmp_path,samples=2,max_depth=2)
    assert any(r['kind']=='message' and r['config']=='Ours' and r['depth']==2 for r in rows)
    assert any(r['kind']=='micro' and r['config']=='durable_debit' for r in rows)
    assert (tmp_path/'fig_latency.pdf').exists()


def test_security_matrix_from_workflows(tmp_path):
    from focus6.eval.security import run
    rows = run(tmp_path, scenarios=['M11', 'M17'])
    assert len(rows) == 18
    verdicts = {(r['scenario'], r['config']): r['verdict'] for r in rows}
    assert verdicts[('M11', 'B3')] == verdicts[('M11', 'A-ledger')] == 'succeeded'
    assert verdicts[('M11', 'Ours')] == verdicts[('M11', 'B4')] == 'stopped'
    assert (tmp_path/"misuse_table.tex").read_text().startswith("M11 & Budget split")
