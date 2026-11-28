"""Regression coverage for baseline configurations on the full UC1/UC2 workflows."""
import logging

import pytest

from focus6.eval.configs import CONFIGS
from focus6.scenarios.uc1 import run_scenario
from focus6.scenarios.uc2 import run_scenario as run_uc2


def test_b3_uc1_uses_offline_delegation_and_local_accounting():
    logging.disable(logging.CRITICAL)
    try:
        happy = run_scenario('happy', config=CONFIGS['B3'])
        revoked = run_scenario('M5', config=CONFIGS['B3'])
    finally:
        logging.disable(logging.NOTSET)
    assert len(happy['effects']) == 2
    assert len(revoked['effects']) == 2
    assert not any(path == '/register' for _, _, path in happy['counters'])
    assert not any(path == '/budget/reserve' for _, _, path in happy['counters'])
    tool_events = [entry for entry in revoked['logs'][revoked['identities']['ops']]
                   if entry['kind'] == 'tool' and entry['data']['decision'] == 'allow']
    assert any(entry['ts'] > revoked['deadline'] for entry in tool_events)


@pytest.mark.parametrize('scenario', ['happy', 'M5'])
def test_explicit_ours_preserves_default_workflow_effects(scenario):
    logging.disable(logging.CRITICAL)
    try:
        default = run_scenario(scenario)
        explicit = run_scenario(scenario, config=CONFIGS['Ours'])
    finally:
        logging.disable(logging.NOTSET)
    assert default['effects'] == explicit['effects']
    assert default['decisions'] == explicit['decisions']
    assert default['counters'] == explicit['counters']


@pytest.mark.parametrize('scenario', ['happy', 'M11'])
def test_explicit_ours_preserves_uc2_workflow_effects(scenario):
    logging.disable(logging.CRITICAL)
    try:
        default = run_uc2(scenario)
        explicit = run_uc2(scenario, config=CONFIGS['Ours'])
    finally:
        logging.disable(logging.NOTSET)
    assert default['transactions'] == explicit['transactions']
    assert default['decisions'] == explicit['decisions']
    assert default['counters'] == explicit['counters']


@pytest.mark.parametrize('config', ['B3', 'A-ledger'])
def test_uc2_local_ledgers_measure_cross_owner_split(config):
    logging.disable(logging.CRITICAL)
    try:
        same_owner = run_uc2('M10', config=CONFIGS[config])
        cross_owner = run_uc2('M11', config=CONFIGS[config])
        happy = run_uc2('happy', config=CONFIGS[config])
    finally:
        logging.disable(logging.NOTSET)
    assert happy['spent'] == 750
    assert same_owner['spent'] == 450
    assert cross_owner['spent'] == 850
    assert not any(path == '/budget/reserve' for _, _, path in cross_owner['counters'])


def test_b4_workflows_use_online_check_for_effects():
    logging.disable(logging.CRITICAL)
    try:
        offboarding = run_scenario('M15', config=CONFIGS['B4'])
        payments = run_uc2('M11', config=CONFIGS['B4'])
        replay = run_uc2('M18', config=CONFIGS['B4'])
    finally:
        logging.disable(logging.NOTSET)
    assert len(offboarding['effects']) == 1
    assert payments['spent'] == 450
    assert replay['spent'] == 100
    assert any(path == '/check' for _, _, path in offboarding['counters'])
    assert sum(count for (_, _, path), count in payments['counters'].items() if path == '/check') == 2


def test_baseline_audit_is_unsigned_without_receipts_or_checkpoints():
    logging.disable(logging.CRITICAL)
    try:
        result = run_scenario('M7', config=CONFIGS['B3'])
    finally:
        logging.disable(logging.NOTSET)
    assert result['audit_ok'] is None
    assert not result['checkpoints']
    assert all('sig' not in e and 'h' not in e and e['kind'] != 'receipt'
               for log in result['logs'].values() for e in log)


@pytest.mark.parametrize('config,transfer_spent', [('B0', 500), ('B1', 0)])
def test_uc2_ambient_and_static_bearer_paths(config, transfer_spent):
    logging.disable(logging.CRITICAL)
    try:
        transfer = run_uc2('M9', config=CONFIGS[config])
        split = run_uc2('M11', config=CONFIGS[config])
    finally:
        logging.disable(logging.NOTSET)
    assert transfer['spent'] == transfer_spent
    assert split['spent'] == 850


def test_uc1_push_cache_and_dropped_push():
    logging.disable(logging.CRITICAL)
    try:
        delivered = run_scenario('M5', config=CONFIGS['A-push'])
        dropped = run_scenario('M15', config=CONFIGS['A-push'])
    finally:
        logging.disable(logging.NOTSET)
    assert len(delivered['effects']) == 1
    assert len(dropped['effects']) == 2
    assert any(e['ts'] > dropped['deadline'] and e['kind'] == 'tool' and e['data']['decision'] == 'allow'
               for e in dropped['logs'][dropped['identities']['ops']])


def test_uc2_push_reaches_both_resource_caches():
    logging.disable(logging.CRITICAL)
    try:
        result = run_uc2('M14', config=CONFIGS['A-push'])
    finally:
        logging.disable(logging.NOTSET)
    assert result['spent'] == 0
    assert len(result['decisions']) == 2
    assert all(decision['code'] == 'LEASE_REVOKED' for decision in result['decisions'])
