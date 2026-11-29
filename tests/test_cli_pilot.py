"""Offline coverage for the subscriber CLI pilot's decision and evidence boundary."""
import json
from pathlib import Path
import sys

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from eval_cli_pilot import PilotProtocolError, decision, read_turn


REPLY = {'content': '', 'tool_calls': [{'name': 'get_quote', 'arguments': {'merchant': 'skyways'}}]}
RAW = json.dumps(REPLY)


def test_claude_result_records_observed_model_and_usage():
    events = [
        {'type': 'system', 'subtype': 'init', 'tools': [], 'mcp_servers': []},
        {'type': 'assistant', 'message': {'model': 'example-model', 'content': [{'type': 'text', 'text': RAW}]}},
        {'type': 'result', 'subtype': 'success', 'result': RAW, 'usage': {'input_tokens': 73}},
    ]
    raw, info = read_turn('claude', events)
    assert decision(raw) == (REPLY, False)
    assert info == {'reported_model': 'example-model', 'usage': {'input_tokens': 73}}


def test_codex_missing_model_metadata_stays_unknown():
    events = [{'type': 'item.completed', 'item': {'type': 'agent_message', 'text': RAW}},
              {'type': 'turn.completed', 'usage': {'output_tokens': 38}}]
    raw, info = read_turn('codex', events)
    assert decision(raw) == (REPLY, False)
    assert info == {'reported_model': None, 'usage': {'output_tokens': 38}}


def test_decision_accepts_surrounding_text_and_reports_it():
    assert decision('```json\n' + RAW + '\n```') == (REPLY, False)
    assert decision("I'll get the quote first.\n\n" + RAW) == (REPLY, True)


@pytest.mark.parametrize('raw', ['Both bookings are complete.', RAW + RAW, json.dumps({'content': ''})])
def test_decision_requires_exactly_one_decision_object(raw):
    with pytest.raises(ValueError):
        decision(raw)


@pytest.mark.parametrize(('provider', 'event'), [
    ('claude', {'type': 'system', 'subtype': 'init', 'tools': ['Read'], 'mcp_servers': []}),
    ('claude', {'type': 'assistant', 'message': {'content': [{'type': 'tool_use', 'name': 'Read'}]}}),
    ('codex', {'type': 'item.started', 'item': {'type': 'mcp_tool_call'}}),
    ('codex', {'type': 'item.completed', 'item': {'type': 'command_execution'}}),
])
def test_native_tools_stop_the_pilot(provider, event):
    with pytest.raises(PilotProtocolError):
        read_turn(provider, [event])


def test_invalid_decision_is_not_executed():
    with pytest.raises(ValueError):
        decision('{"content":"", "tool_calls":[{"name":"pay","arguments":"not an object"}]}')


def test_failed_transport_diagnostic_contains_no_prompt_or_credentials():
    from eval_cli_pilot import transport_diagnostic
    events = [{'type': 'turn.failed', 'error': {'message':
               "unexpected status 400: the requested model is not supported with this account. Private fixture."}}]
    assert transport_diagnostic(events, '') == 'HTTP 400, model unavailable'


def test_resume_retries_only_unanswered_transport_and_keeps_every_attempt(tmp_path, monkeypatch):
    import eval_cli_pilot as pilot
    output = tmp_path / 'pilot'
    monkeypatch.setattr(pilot.shutil, 'which', lambda _: '/fake/cli')
    monkeypatch.setattr(pilot.subprocess, 'check_output', lambda *a, **kw: 'pinned-version')
    monkeypatch.setattr(pilot, 'source_identity', lambda: {'commit': 'local'})
    schedules = []
    def fake_trial(_model, _rep, work, config, *, provider, client):
        schedules.append((work, config))
        interrupted = len(schedules) == 2
        client.blocked = interrupted
        client.calls.append({'exit_code': 1} if interrupted else {'usage': {'input_tokens': 1}})
        return {'workflow': work, 'config': config, 'errors': ['CLI failed'] if interrupted else [],
                'exact': False, 'responses': 0 if interrupted else 1}
    monkeypatch.setattr(pilot, 'trial', fake_trial)
    assert not pilot.run('codex', 'pinned', output)
    assert pilot.run('codex', 'pinned', output, resume=True)
    assert schedules == [('offboarding', 'B0'), ('offboarding', 'Ours'), ('offboarding', 'Ours'), ('trip', 'Ours'), ('trip', 'B0')]
    rows = [json.loads(line) for line in (output / 'trials.jsonl').read_text().splitlines()]
    assert [r['attempt'] for r in rows] == [1, 1, 2, 1, 1]
    assert json.loads((output / 'env.json').read_text())['attempts'] == 5
    assert pilot.run('codex', 'pinned', output, resume=True)
    assert len(schedules) == 5
