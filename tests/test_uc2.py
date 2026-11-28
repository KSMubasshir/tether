"""UC2 cross-owner tests assert the resource owners' transaction ground truth."""
import pytest
from focus6.scenarios.uc2 import run_scenario


def test_uc2_happy():
    r = run_scenario('happy')
    assert [x['amount'] for x in r['transactions']['bank']] == [450]
    assert [x['amount'] for x in r['transactions']['wallet']] == [300]
    assert r['spent'] == 750


@pytest.mark.parametrize('scenario,expected,spent', [
    ('M9','OUT_OF_SCOPE',0), ('M10','BUDGET_EXCEEDED',450),
    ('M11','BUDGET_EXCEEDED',450), ('M12','CAVEAT_VIOLATION',0),
    ('airline_cap','BUDGET_EXCEEDED',0),
])
def test_denials(scenario, expected, spent):
    r = run_scenario(scenario)
    assert r['spent'] == spent
    assert any(d['code'] == expected and d['decision'] == 'deny' for d in r['decisions'])


def test_registration_depth_and_unlisted():
    r = run_scenario('M13')
    registrations = [d['code'] for d in r['decisions'] if d['code'] in ('DEPTH', 'AUDIENCE_MISMATCH')]
    assert registrations == ['DEPTH', 'AUDIENCE_MISMATCH']
    assert r['spent'] == 0 and all(d['decision'] == 'deny' for d in r['decisions'])  # the rogue's payments fail too
    assert all(d['decision'] == 'deny' for d in r['decisions'])


def test_revocation_both_owners():
    r = run_scenario('M14')
    assert r['spent'] == 0
    assert [d['code'] for d in r['decisions']] == ['LEASE_REVOKED','LEASE_REVOKED']


def test_replay_cross_server_and_receipts():
    r = run_scenario('M18')
    assert r['spent'] == 100 and len(r['transactions']['bank']) == 1
    assert len(r['transactions']['wallet']) == 0
    assert sum(d['decision']=='deny' for d in r['decisions']) == 4


def test_standing_lease_multiple_debits():
    r = run_scenario('standing')
    assert [x['amount'] for x in r['transactions']['bank']] == [450,300]
