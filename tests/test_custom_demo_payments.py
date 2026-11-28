"""Judge input changes must reach the same guards as the fixed payment demos."""
import asyncio
import json

import pytest

from focus6.demo.config import validate
from focus6.demo.payments import run
from focus6.pep.ledger import ResourceLedger


def payment(merchant='skyways', amount=450, payer='airline', effect_id='flight', **options):
    return {'type': 'pay', 'payer': payer, 'merchant': merchant, 'amount': amount,
            'effect_id': effect_id, **options}


def config(**options):
    return {
        'version': 1, 'name': 'Custom conference booking', 'workflow': 'payments',
        'user': 'Casey', 'purpose': 'travel.booking.conference', 'budget': 800,
        'agents': [{'id': 'travel', 'name': 'Planner'},
                   {'id': 'airline', 'name': 'Flight assistant', 'budget': 600}],
        'owners': [{'id': 'bank', 'name': 'Bank'}, {'id': 'wallet', 'name': 'Wallet'}],
        'merchants': {'skyways': {'owner': 'bank', 'category': 'airline'},
                      'grandinn': {'owner': 'wallet', 'category': 'hotel'}},
        'allowed_categories': ['airline', 'hotel'],
        'steps': [payment(), payment('grandinn', 300, 'travel', 'hotel')],
        **options,
    }


def execute(tmp_path, **options):
    return asyncio.run(run(validate(config(**options)), tmp_path))


@pytest.mark.parametrize('budget,hotel,decisions,total', [
    (700, 300, ['allow', 'deny'], 450),
    (900, 400, ['allow', 'allow'], 850),
])
def test_changed_budget_and_amount_control_real_posts(tmp_path, budget, hotel, decisions, total):
    result = execute(tmp_path, budget=budget,
                     steps=[payment(), payment('grandinn', hotel, 'travel', 'hotel')])
    assert [d['decision'] for d in result['decisions']] == decisions
    assert result['total_spent'] == total
    assert result['budgets']['root']['committed'] == total
    assert result['budgets']['root']['reserved'] == 0
    assert len(result['effects']) == decisions.count('allow')
    assert result['audit']['ok'] and result['audit']['links_checked'] >= 2
    assert result['audit']['unverifiable'] == 0
    assert result['actors']['user']['name'] == 'Casey'
    assert result['actors']['agents']['travel']['name'] == 'Planner'
    assert result['chains']['travel'][0]['sub'] == result['actors']['user']['did']
    json.dumps(result, allow_nan=False)


def test_three_independent_owners_and_nontravel_categories(tmp_path):
    result = execute(
        tmp_path, purpose='procurement.lab', budget=1000,
        agents=[{'id': 'buyer', 'name': 'Lab buyer'}, {'id': 'assistant', 'name': 'Lab bot', 'budget': 600}],
        owners=[{'id': 'card', 'name': 'Procurement card'}, {'id': 'account', 'name': 'Invoice account'},
                {'id': 'fund', 'name': 'Lab fund'}],
        merchants={'stationer': {'owner': 'card', 'category': 'office'},
                   'shipper': {'owner': 'account', 'category': 'delivery'},
                   'software': {'owner': 'fund', 'category': 'software'}},
        allowed_categories=['office', 'delivery', 'software'],
        steps=[payment('stationer', 200, 'assistant', 'paper'),
               payment('shipper', 50, 'assistant', 'delivery'),
               payment('software', 350, 'assistant', 'license'),
               payment('software', 20, 'assistant', 'child-overdraft'),
               payment('stationer', 300, 'buyer', 'parent-purchase')],
    )
    assert [d['decision'] for d in result['decisions']] == ['allow', 'allow', 'allow', 'deny', 'allow']
    assert {owner: len(posts) for owner, posts in result['transactions'].items()} == {
        'card': 2, 'account': 1, 'fund': 1,
    }
    assert result['total_spent'] == 900
    assert result['budgets']['assistant']['committed'] == 600
    assert result['budgets']['buyer']['committed'] == 900
    assert result['audit']['ok'] and result['audit']['links_checked'] == 8


@pytest.mark.parametrize('options,step,code', [
    ({}, payment(category='hotel'), 'MERCHANT_MISMATCH'),
    ({}, payment(category='giftcard'), 'CAVEAT_VIOLATION'),
    ({}, payment(purpose='personal.shopping'), 'PURPOSE_MISMATCH'),
    ({'allowed_merchants': ['grandinn']}, payment(), 'OUT_OF_SCOPE'),
    ({'local_policy': [{'id': 'reject-large', 'effect': 'deny', 'when': {'amount': {'gt': 100}}},
                      {'id': 'permit-small', 'effect': 'permit', 'when': {'amount': {'le': 100}}}]},
     payment(), 'POLICY_DENY'),
])
def test_refusals_do_not_consume_budget_or_block_next_payment(tmp_path, options, step, code):
    result = execute(tmp_path, **options,
                     steps=[step, payment('grandinn', 100, 'airline', 'after-refusal')])
    assert result['decisions'][0]['decision'] == 'deny'
    assert result['decisions'][0]['code'] == code
    assert result['decisions'][0]['reservation_released'] == 450
    assert result['decisions'][1]['decision'] == 'allow'
    assert result['total_spent'] == 100
    assert [effect['effect_id'] for effect in result['effects']] == ['after-refusal']
    assert all(state['reserved'] == 0 for state in result['budgets'].values())
    assert result['budgets']['root']['available'] == 700
    assert result['audit']['ok']


def test_owner_ids_do_not_change_the_action_a_policy_matches(tmp_path):
    result = execute(tmp_path, local_policy=[{'id': 'pay-only', 'effect': 'permit', 'action': 'payment.pay'}],
                     steps=[payment(amount=100), payment('grandinn', 100, 'travel', 'hotel')])
    assert [d['decision'] for d in result['decisions']] == ['allow', 'allow']
    assert {effect['owner']: effect['action'] for effect in result['effects']} == {
        'bank': 'payment.pay', 'wallet': 'payment.pay'}


def test_overlapping_local_policy_reports_conflict_without_a_post(tmp_path):
    result = execute(tmp_path, steps=[payment()], local_policy=[
        {'id': 'permit', 'effect': 'permit'},
        {'id': 'risk-rule', 'effect': 'deny', 'when': {'amount': {'gt': 100}}},
    ])
    assert result['decisions'][0]['decision'] == 'deny'
    assert result['decisions'][0]['code'] == 'ESCALATE'
    assert result['effects'] == []
    assert result['budgets']['root']['reserved'] == 0


def test_repeated_effect_is_not_posted_twice_and_reservation_is_released(tmp_path):
    result = execute(tmp_path, steps=[payment(amount=100), payment(amount=100),
                                     payment(amount=500, effect_id='new-flight')])
    assert [d['decision'] for d in result['decisions']] == ['allow', 'deny', 'allow']
    assert result['decisions'][1]['reason'] == 'effect already admitted'
    assert result['decisions'][1]['reservation_released'] == 100
    assert result['total_spent'] == 600
    assert result['budgets']['airline']['committed'] == 600
    assert result['budgets']['airline']['reserved'] == 0


def test_first_agent_cap_is_separate_from_user_root_cap(tmp_path):
    result = execute(tmp_path,
                     agents=[{'id': 'buyer', 'name': 'Buyer', 'budget': 300}],
                     steps=[payment(amount=301, payer='buyer'), payment(amount=300, payer='buyer')])
    assert [d['decision'] for d in result['decisions']] == ['deny', 'allow']
    assert result['budgets']['root']['cap'] == 800
    assert result['budgets']['buyer']['cap'] == 300
    assert result['total_spent'] == 300


def test_child_purpose_and_lifetime_are_attenuated(tmp_path):
    result = execute(tmp_path, agents=[
        {'id': 'travel', 'name': 'Planner'},
        {'id': 'airline', 'name': 'Flight assistant', 'budget': 600,
         'purpose': 'travel.booking.conference.flight', 'duration_seconds': 10},
    ], steps=[payment(amount=100), {'type': 'advance', 'seconds': 11},
              payment(amount=100, effect_id='expired-child'),
              payment(amount=100, payer='travel', effect_id='still-active-parent')])
    assert [d['decision'] for d in result['decisions']] == ['allow', 'advanced', 'deny', 'allow']
    assert result['decisions'][2]['code'] == 'EXPIRED'
    assert result['effects'][0]['purpose'] == 'travel.booking.conference.flight'
    assert result['total_spent'] == 200
    assert all(state['reserved'] == 0 for state in result['budgets'].values())


def test_revoking_child_preserves_parent_and_revoking_root_stops_everyone(tmp_path):
    result = execute(tmp_path, steps=[
        payment(amount=100), {'type': 'revoke', 'target': 'airline'},
        payment(amount=100, effect_id='revoked-child'),
        payment(amount=100, payer='travel', effect_id='active-parent'),
        {'type': 'revoke', 'target': 'root'},
        payment(amount=100, payer='travel', effect_id='revoked-root'),
    ])
    assert [d['decision'] for d in result['decisions']] == [
        'allow', 'revoked', 'deny', 'allow', 'revoked', 'deny',
    ]
    assert result['decisions'][2]['code'] == result['decisions'][5]['code'] == 'LEASE_REVOKED'
    assert result['total_spent'] == 200
    assert all(state['reserved'] == 0 for state in result['budgets'].values())


def test_unexpected_ledger_failure_is_not_reported_as_an_expected_refusal(tmp_path, monkeypatch):
    def broken_debit(*args, **kwargs):
        raise RuntimeError('synthetic storage failure')

    monkeypatch.setattr(ResourceLedger, 'debit', broken_debit)
    with pytest.raises(RuntimeError, match='synthetic storage failure'):
        execute(tmp_path, steps=[payment()])
