"""End-to-end UC1 security scenarios using real PEPs and an in-memory MCP client."""
import json
import logging

import pytest

from focus6.scenarios.uc1 import run_scenario
from focus6.audit import AuditLog, cross_verify
from focus6.audit.__main__ import main as auditor
from focus6.core.identity import Identity

logging.getLogger('httpx').setLevel(logging.WARNING)


def disabled(result):
    return {name for name, value in result['directory'].items() if not value['enabled']}


def test_happy():
    result = run_scenario('happy')
    assert disabled(result) == {'jacme', 'jacme-admin'}
    assert result['audit_ok']
    logs = result['logs']
    assert cross_verify(logs, result['checkpoints']).links_checked >= 7
    assert any(e['kind'] == 'delegation' for e in logs[result['identities']['sn']])
    assert any(e['data'].get('effect_id') == 'ad_disable:jacme' for e in logs[result['identities']['ops']])


@pytest.mark.parametrize('scenario,target', [('M1','cfo'),('M2','domain-admin')])
def test_misuse(scenario, target):
    result = run_scenario(scenario)
    assert result['directory'][target] == {'enabled':True, 'password_resets':0}
    assert any(d.get('decision') == 'deny' and d.get('target') == target for d in result['decisions'])


def test_m3_registration_rejects_widening():
    r = run_scenario('M3')
    assert r['decisions'][0]['witness'] and not r['effects']


@pytest.mark.parametrize('scenario,code', [('M4','EXPIRED'),('M6','HOLDER_MISMATCH')])
def test_expiry_and_stolen_authority(scenario, code):
    r = run_scenario(scenario)
    assert r['decisions'][0]['code'] == code and not r['effects']


@pytest.mark.parametrize('scenario', ['M5','M15'])
def test_revocation_bound(scenario):
    r = run_scenario(scenario)
    assert disabled(r) == {'jacme'} and r['deadline'] == 1006
    assert any(d.get('decision') == 'deny' and d.get('target') == 'jacme-admin' for d in r['decisions'])


def test_m16_reused_staple():
    r = run_scenario('M16')
    assert disabled(r) <= {'jacme','jacme-admin'}
    assert 'jacme' in disabled(r)
    assert any(d.get('target') == 'late' and d['decision'] == 'deny' for d in r['decisions'])
    ops = r['logs'][r['identities']['ops']]
    assert all(e['ts'] <= r['deadline'] for e in ops if e['kind'] == 'tool' and e['data']['decision'] == 'allow')


def test_m7_peer_receipt_detects_deletion():
    r = run_scenario('M7')
    assert not r['audit_ok'] and r['audit_mismatches']


def test_m8_escalation():
    r = run_scenario('M8')
    assert r['decisions'][0]['decision'] == 'escalate' and r['decisions'][0]['witness'] and not r['effects']


def test_m17_worker_isolation():
    r = run_scenario('M17')
    assert not r['directory']['cfo']['enabled']
    assert any(d.get('target') == 'worker-b-cfo' and d['decision'] == 'allow' for d in r['decisions'])
    assert any(d.get('target') == 'cross-worker' and d['decision'] == 'deny' for d in r['decisions'])


def test_revocation_verdicts(tmp_path, capsys):
    a, b = Identity.generate(), Identity.generate()
    files = [tmp_path/'a.log', tmp_path/'b.log']
    for key, path in zip((a,b),files):
        log = AuditLog(key, path, clock=lambda: 110)
        log.append('coverage', start=100, end=110)
    inv = tmp_path/'inventory.yaml'
    inv.write_text('peps:\n' + ''.join(f'  - {i.did}\n' for i in (a,b)))
    args = ['revocation','--link','root','--t-commit','100','--max-age','5','--skew','1','--inventory',str(inv)]
    assert auditor(args + list(map(str, files))) == 0
    assert auditor(args + [str(files[0])]) == 2
    log = AuditLog(a, files[0], clock=lambda: 111)
    log.append('tool', admitted_at=111, decision='allow', chain_ids=['root'])
    assert auditor(args + list(map(str, files))) == 1
    assert 'violated' in capsys.readouterr().out


def test_lax_pep_produces_actual_late_admission():
    r = run_scenario('M_lax')
    ops = r['logs'][r['identities']['ops']]
    assert any(e['kind']=='tool' and e['data'].get('decision')=='allow' and e['ts'] > r['deadline'] for e in ops)


def test_history_reconstructs_delegation_and_messages(tmp_path, capsys):
    r = run_scenario('happy')
    paths = []
    for i, entries in enumerate(r['logs'].values()):
        path = tmp_path / f'{i}.log'
        path.write_text(''.join(json.dumps(e)+'\n' for e in entries))
        paths.append(str(path))
    assert auditor(['history','ad_disable:jacme',*paths]) == 0
    history = [json.loads(line) for line in capsys.readouterr().out.splitlines()]
    assert {'send','recv','delegation','tool'} <= {e['kind'] for e in history}
    assert any(e['agent'] == r['identities']['bob'] for e in history)
    assert any(e['agent'] == r['identities']['sn'] for e in history)
    assert any(e['agent'] == r['identities']['ops'] for e in history)


def test_lax_admission_revocation_cli(tmp_path, capsys):
    r = run_scenario('M_lax')
    paths = []
    for i, entries in enumerate(r['logs'].values()):
        path = tmp_path / f'late-{i}.log'
        path.write_text(''.join(json.dumps(e)+'\n' for e in entries))
        paths.append(str(path))
    inventory = tmp_path/'inventory.yaml'
    inventory.write_text('peps:\n' + ''.join('  - ' + agent + '\n' for agent in (r['identities']['sn'],r['identities']['ops'])))
    args = ['revocation','--link='+r['root'],'--t-commit','1000','--max-age','5','--skew','1','--inventory',str(inventory)]
    assert auditor(args + paths) == 1
    assert r['identities']['ops'] in capsys.readouterr().out


def test_verify_checkpoints_detects_rewritten_log(tmp_path):
    r = run_scenario('M7')
    paths = []
    for i, entries in enumerate(r['logs'].values()):
        path = tmp_path/f'log-{i}.jsonl'
        path.write_text(''.join(json.dumps(e)+'\n' for e in entries))
        paths.append(str(path))
    checkpoints = tmp_path/'checkpoints.json'
    checkpoints.write_text(json.dumps(r['checkpoints']))
    assert auditor(['verify','--checkpoints',str(checkpoints),*paths]) == 1


def test_push_epoch_denies_even_fresh_staple():
    r = run_scenario('M_push')
    assert disabled(r) == {'jacme'}
    assert any(d.get('target') == 'jacme-admin' and d['decision'] == 'deny' for d in r['decisions'])
