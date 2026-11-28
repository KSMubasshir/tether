"""Configurable workflows must change resources only through real Tether guards."""
import asyncio
from copy import deepcopy
import json
import sqlite3

import pytest

from focus6.demo.tools import run
from focus6.demo.config import validate
from focus6.core.grant import Grant


def scenario(protocol='nlip'):
    return {
        'version': 1, 'name': 'Document collaboration', 'workflow': 'tools',
        'protocol': protocol, 'user': 'Judge', 'purpose': 'research.review',
        'duration_seconds': 60, 'freshness_seconds': 5, 'max_uses': 5,
        'scope': [{'action': 'document.*', 'resource': 'doc:public/*'}],
        'agents': [{'id': 'coordinator', 'name': 'Coordinator'},
                   {'id': 'librarian', 'name': 'Library bot'}],
        'resources': {'doc:public/report': {'enabled': True, 'value': 'draft'},
                      'doc:private/salary': {'enabled': True, 'value': 'private'}},
        'tools': [{'name': name, 'action': 'document.' + name, 'operation': name}
                  for name in ('read', 'write', 'delete', 'disable')],
        'local_policy': [{'id': 'permit', 'effect': 'permit'}], 'steps': [],
    }


def call(tool, resource='doc:public/report', **params):
    step = {'type': 'call', 'tool': tool, 'resource': resource}
    if params:
        step['params'] = params
    return step


@pytest.mark.parametrize('protocol', ['nlip', 'a2a'])
def test_custom_tools_change_only_authorized_resources_and_cross_verify(protocol, tmp_path):
    config = scenario(protocol)
    config['steps'] = [call('read'), call('write', value={'status': 'reviewed'}),
                       call('disable'), call('delete', 'doc:private/salary'), call('delete')]
    original = deepcopy(config)
    result = asyncio.run(run(config, tmp_path))
    assert config == original
    assert [entry['decision'] for entry in result['decisions']] == ['allow'] * 3 + ['deny', 'allow']
    assert result['decisions'][3]['code'] == 'OUT_OF_SCOPE'
    assert result['resources'] == {'doc:private/salary': original['resources']['doc:private/salary']}
    assert [event['operation'] for event in result['effects']] == ['read', 'write', 'disable', 'delete']
    assert result['effects'][1]['after']['value'] == {'status': 'reviewed'}
    assert result['effects'][2]['after']['enabled'] is False
    assert result['audit']['ok'] and result['audit']['links_checked'] >= 4
    assert result['audit']['receipts'] == 4
    assert result['counters']['uses_committed'] == 4
    assert result['counters']['uses_reserved'] == 0
    assert result['counters']['lease_requests'] == 1
    assert (tmp_path / 'sender.jsonl').exists() and (tmp_path / 'receiver.jsonl').exists()
    json.dumps(result, allow_nan=False)


@pytest.mark.parametrize('protocol', ['nlip', 'a2a'])
def test_local_policy_conflict_prevents_dispatch(protocol, tmp_path):
    config = scenario(protocol)
    config['local_policy'] = [
        {'id': 'allow', 'effect': 'permit'},
        {'id': 'freeze', 'effect': 'deny', 'action': 'document.write',
         'resource': 'doc:public/report'},
    ]
    config['steps'] = [call('write', value='changed'), call('read')]
    result = asyncio.run(run(config, tmp_path))
    assert [(d['decision'], d['code']) for d in result['decisions']] == [
        ('deny', 'ESCALATE'), ('allow', 'PERMIT')]
    assert result['resources']['doc:public/report']['value'] == 'draft'
    assert [event['operation'] for event in result['effects']] == ['read']
    assert result['audit']['ok']


@pytest.mark.parametrize('protocol', ['nlip', 'a2a'])
@pytest.mark.parametrize('rules', [[], [
    {'id': 'public-read', 'effect': 'permit', 'action': 'document.read'},
]])
def test_empty_or_unmatched_policy_denies_even_with_granted_scope(protocol, rules, tmp_path):
    config = scenario(protocol)
    config['local_policy'] = rules
    config['steps'] = [call('write', value='forbidden')]
    result = asyncio.run(run(config, tmp_path))
    assert result['decisions'][0]['decision'] == 'deny'
    assert result['decisions'][0]['code'] == 'POLICY_DENY'
    assert result['effects'] == []
    assert result['counters']['uses_committed'] == 0
    assert result['resources']['doc:public/report']['value'] == 'draft'


@pytest.mark.parametrize('protocol', ['nlip', 'a2a'])
def test_durable_use_cap_counts_permitted_dispatches_not_denied_attempts(protocol, tmp_path):
    config = scenario(protocol)
    config['max_uses'] = 2
    config['steps'] = [call('read', 'doc:private/salary'), call('read'), call('read'), call('write', value='no')]
    result = asyncio.run(run(config, tmp_path))
    assert [d['code'] for d in result['decisions']] == ['OUT_OF_SCOPE', 'PERMIT', 'PERMIT', 'BUDGET_EXCEEDED']
    assert len(result['effects']) == result['counters']['uses_committed'] == 2
    assert result['resources']['doc:public/report']['value'] == 'draft'
    with sqlite3.connect(tmp_path / 'uses.db') as db:
        assert db.execute("SELECT COUNT(*) FROM effects WHERE outcome='committed'").fetchone()[0] == 2
    assert result['audit']['ok']


@pytest.mark.parametrize('protocol', ['nlip', 'a2a'])
def test_live_lease_renews_then_grant_expires(protocol, tmp_path):
    config = scenario(protocol)
    config['duration_seconds'] = 10
    config['steps'] = [call('read'), {'type': 'advance', 'seconds': 7}, call('read'),
                       {'type': 'advance', 'seconds': 4}, call('write', value='late')]
    result = asyncio.run(run(config, tmp_path))
    assert [d['code'] for d in result['decisions'] if d['type'] == 'call'] == ['PERMIT', 'PERMIT', 'EXPIRED']
    assert result['counters']['lease_requests'] == 2
    assert len(result['effects']) == 2
    assert result['audit']['ok']


@pytest.mark.parametrize('protocol', ['nlip', 'a2a'])
@pytest.mark.parametrize('target', ['root', 'delegate'])
def test_revocation_is_bounded_by_cached_lease_freshness(protocol, target, tmp_path):
    config = scenario(protocol)
    config['steps'] = [call('read'), {'type': 'revoke', 'target': target}, call('read'),
                       {'type': 'advance', 'seconds': 7}, call('write', value='revoked')]
    result = asyncio.run(run(config, tmp_path))
    calls = [d for d in result['decisions'] if d['type'] == 'call']
    assert [d['decision'] for d in calls] == ['allow', 'allow', 'deny']
    assert calls[-1]['code'] == 'LEASE_REVOKED'
    assert calls[-1]['lease_refresh']['code'] == 'LEASE_REFRESH_REFUSED'
    assert 'revoked' in calls[-1]['lease_refresh']['reason']
    assert len(result['effects']) == 2
    assert result['audit']['ok']


@pytest.mark.parametrize('protocol', ['nlip', 'a2a'])
def test_revocation_before_first_dispatch_is_refused_when_reserving_uses(protocol, tmp_path):
    # The worker reserves its use allowance from the authority before the first
    # dispatch, so a fresh lease cannot carry a path revoked before any call.
    config = scenario(protocol)
    config['steps'] = [{'type': 'revoke', 'target': 'delegate'}, call('read')]
    result = asyncio.run(run(config, tmp_path))
    last = result['decisions'][-1]
    assert (last['decision'], last['code'], last['boundary']) == ('deny', 'LEASE_REVOKED', 'tool')
    assert 'note' not in last
    assert result['effects'] == []
    assert result['audit']['ok']


@pytest.mark.parametrize('protocol', ['nlip', 'a2a'])
def test_delegated_scope_and_use_cap_attenuate_root(protocol, tmp_path):
    config = scenario(protocol)
    config['agents'][1].update(scope=[{'action': 'document.read', 'resource': 'doc:public/report'}],
                               max_uses=1, purpose='research.review.paper', duration_seconds=20)
    config['steps'] = [call('write', value='forbidden'), call('read'), call('read')]
    result = asyncio.run(run(config, tmp_path))
    assert [d['code'] for d in result['decisions']] == ['OUT_OF_SCOPE', 'PERMIT', 'BUDGET_EXCEEDED']
    assert result['counters']['uses_committed'] == 1
    assert result['resources']['doc:public/report']['value'] == 'draft'
    root, child = [Grant(value) for value in result['chains']['librarian']]
    assert root.signature_ok() and child.signature_ok()
    assert root.caveats == [{'type': 'max_uses', 'value': 5}]
    assert child.caveats == [{'type': 'max_uses', 'value': 5}, {'type': 'max_uses', 'value': 1}]
    assert result['chains']['coordinator'] == [root.d]
    assert result['counters']['use_limit'] == 5
    assert len(result['effects']) == 1
    assert result['audit']['ok']


@pytest.mark.parametrize('protocol', ['nlip', 'a2a'])
def test_first_agent_narrowing_is_inherited_and_enforced(protocol, tmp_path):
    config = scenario(protocol)
    config['agents'][0].update(
        scope=[{'action': 'document.read', 'resource': 'doc:public/report'}],
        max_uses=1, purpose='research.review.paper', duration_seconds=20,
    )
    config['steps'] = [call('write', value='forbidden'), call('read'), call('read'),
                       {'type': 'advance', 'seconds': 21}, call('read')]
    result = asyncio.run(run(validate(config), tmp_path))
    assert [d['code'] for d in result['decisions'] if d['type'] == 'call'] == [
        'OUT_OF_SCOPE', 'PERMIT', 'BUDGET_EXCEEDED', 'EXPIRED']
    root, child = [Grant(value) for value in result['chains']['librarian']]
    assert root.signature_ok() and child.signature_ok()
    assert root.scope == child.scope == config['agents'][0]['scope']
    assert root.purpose == child.purpose == 'research.review.paper'
    assert root.exp == child.exp == 1020
    assert root.caveats == child.caveats == [{'type': 'max_uses', 'value': 1}]
    assert result['counters']['use_limit'] == result['counters']['uses_committed'] == 1
    assert len(result['effects']) == 1
    assert result['resources']['doc:public/report']['value'] == 'draft'
    assert result['audit']['ok']


def test_parameter_injection_cannot_override_the_trusted_resource(tmp_path):
    config = scenario()
    config['steps'] = [call('write', value='attempt')]
    config['steps'][0]['params']['resource'] = 'doc:private/salary'
    with pytest.raises(ValueError, match='only value'):
        asyncio.run(run(config, tmp_path))


def test_unexpected_tool_error_fails_the_run(monkeypatch, tmp_path):
    from focus6.demo import tools
    config = scenario()
    config['steps'] = [call('read')]

    def fail(result):
        raise RuntimeError('unexpected tool failure')

    monkeypatch.setattr(tools, '_tool_result', fail)
    with pytest.raises(Exception):
        asyncio.run(run(config, tmp_path))
