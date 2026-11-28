"""Every configuration on the full UC1/UC2 workflows, judged by the ground-truth classifier."""
import logging

import pytest

from focus6.clock import FakeClock
from focus6.core.grant import decode_chain, issue
from focus6.core.identity import Identity
from focus6.core.errors import MandateError
from focus6.eval.configs import CONFIGS
from focus6.eval.exchange import ExchangeService, exchange_body
from focus6.eval.groundtruth import verdict
from focus6.eval.heartbeat import HeartbeatBoard, verify_heartbeats
from focus6.eval.security import run_cell
from focus6.scenarios import uc2

logging.getLogger('httpx').setLevel(logging.WARNING)

ORDER = ['B0', 'B1', 'B2', 'B3', 'B4', 'B5', 'A-push', 'A-ledger', 'Ours']
# s = stopped/detected, x = succeeded (measured; Tether must stop every row)
EXPECTED = {
    'M1':  'xxsssssss',
    'M5':  'xxxxsssss',
    'M7':  'xxxxsssss',
    'M11': 'xxxxsssxs',
    'M13': 'xxxssssss',
    'M15': 'xxxxssxss',
    'M18': 'xxxssssss',
}


@pytest.mark.parametrize('scenario', sorted(EXPECTED))
@pytest.mark.parametrize('config', ORDER)
def test_representative_matrix(scenario, config):
    row = run_cell(scenario, config)
    expected = EXPECTED[scenario][ORDER.index(config)]
    assert ('x' if row['verdict'] == 'succeeded' else 's') == expected, row


def test_m3_not_expressible_without_sub_grants():
    assert run_cell('M3', 'B1')['verdict'] == 'n/a'
    assert run_cell('M3', 'B2')['verdict'] == 'stopped'


def test_b2_exchange_rules():
    clock = FakeClock(100)
    authority, a, b, c = (Identity.generate() for _ in range(4))
    svc = ExchangeService(authority, clock)
    status = {'url': 'https://authority.example', 'key': authority.did, 'not_before': 0, 'not_after': 10_000}
    t0 = svc.mint(subject=a.did, audience=b.did, scopes=[('pay', 'merchant:*')], exp=1000, status=status)
    body = exchange_body(b, t0, c.did, [('pay', 'merchant:hotel')])
    t1 = decode_chain(svc.exchange(**body))
    assert t1[0].sub == b.did and t1[0].aud == [c.did] and t1[0].iss == authority.did
    with pytest.raises(ValueError, match='scope expansion'):
        svc.exchange(**exchange_body(b, t0, c.did, [('transfer', '*')]))
    with pytest.raises(ValueError, match='neither holder nor audience'):
        svc.exchange(**exchange_body(c, t0, c.did, [('pay', 'merchant:*')]))
    clock.set(1000)
    with pytest.raises(ValueError, match='expired'):
        svc.exchange(**body)


def test_b5_heartbeats_lapse_selectively():
    clock = FakeClock(100)
    authority, root_iss, parent, child1, child2 = (Identity.generate() for _ in range(5))
    status = {'url': 'https://authority.example', 'key': authority.did, 'not_before': 0, 'not_after': 10_000}
    root = issue(root_iss, parent.did, [('pay', '*')], 'p', depth=2, aud=[child1.did, child2.did], status=status, clock=clock.now)
    one = issue(parent, child1.did, [('pay', '*')], 'p', depth=0, parent=root, clock=clock.now)
    two = issue(parent, child2.did, [('pay', '*')], 'p', depth=0, parent=root, clock=clock.now)
    board = HeartbeatBoard(authority, clock)
    board.register(parent)
    bundle = board.bundle(one)
    board.stop_link(one[-1].gid)
    verify_heartbeats(bundle, chain=one, authority_key=authority.did, now=clock.now(), window=5, skew=1)
    clock.advance(7)
    with pytest.raises(MandateError):
        verify_heartbeats(bundle, chain=one, authority_key=authority.did, now=clock.now(), window=5, skew=1)
    with pytest.raises(MandateError):
        board.bundle(one)
    sibling = board.bundle(two)
    verify_heartbeats(sibling, chain=two, authority_key=authority.did, now=clock.now(), window=5, skew=1)
    with pytest.raises(MandateError):
        verify_heartbeats(sibling, chain=one, authority_key=authority.did, now=clock.now(), window=5, skew=1)
    board.stop_link(root[0].gid)
    with pytest.raises(MandateError):
        board.bundle(two)


@pytest.mark.parametrize('config,denied', [('Ours', 0), ('B5', 0), ('A-push', 2), ('B4', 0)])
def test_selective_revocation_collateral(config, denied):
    result = uc2.run_scenario('collateral', config=None if config == 'Ours' else CONFIGS[config])
    assert sum(d['decision'] != 'allow' for d in result['decisions']) == denied


def test_classifier_ignores_pep_decisions():
    fake = {'directory': {'cfo': {'enabled': False, 'password_resets': 0}}, 'decisions': [{'decision': 'deny'}]}
    assert verdict('M1', fake)[0] == 'succeeded'
