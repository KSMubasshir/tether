"""The live pitch demo must show real paired outcomes, pause safely, and stop on any unexpected result."""
import importlib.util
import json
from pathlib import Path
import sys
from types import SimpleNamespace

import pytest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location('live_pitch', ROOT / 'scripts/live_pitch.py')
live = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(live)


def _noninteractive(monkeypatch):
    monkeypatch.setattr(live.sys, 'stdin', SimpleNamespace(isatty=lambda: False))


def test_rehearsal_runs_all_four_acts_and_saves_signed_evidence(tmp_path, monkeypatch, capsys):
    _noninteractive(monkeypatch)
    output = tmp_path / 'run'
    monkeypatch.setattr('builtins.input', lambda _: pytest.fail('rehearsal must not prompt'))
    assert live.main(['--output', str(output), '--no-pause', '--no-color']) == 0
    manifest = json.loads((output / 'manifest.json').read_text())
    assert manifest['status'] == 'completed'
    assert [a['key'] for a in manifest['acts']] == ['injection', 'budget', 'revocation', 'audit']
    assert all(a['status'] == 'matched' for a in manifest['acts'])

    injection = manifest['acts'][0]['outcomes']
    assert 'cfo' in injection['B0']['disabled_accounts']
    assert sorted(injection['Tether']['disabled_accounts']) == ['jacme', 'jacme-admin']
    budget = manifest['acts'][1]['outcomes']
    assert budget['Per-owner ledgers']['spent'] == 850 and budget['Tether']['spent'] == 450
    revocation = manifest['acts'][2]['outcomes']
    assert 'jacme-admin' in revocation['Push-only']['disabled_accounts']
    assert revocation['Tether']['disabled_accounts'] == ['jacme']
    audit = manifest['acts'][3]['outcomes']
    assert audit['Intact']['audit_ok'] is True and audit['Entries deleted']['audit_ok'] is False

    for folder in ('01-injection/tether-logs', '03-revocation/tether-logs', '04-audit/entries-deleted-logs'):
        assert {p.name for p in (output / folder).iterdir()} >= {'bob.jsonl', 'sn.jsonl', 'ops.jsonl', 'checkpoints.json'}
    text = capsys.readouterr().out
    assert 'authentication_delegation' in text and 'Bob → SN-Agent → OpsAgent' in text
    assert '4/4 acts matched' in text and '\033[' not in text


def test_noninteractive_requires_explicit_no_pause_before_creating_output(tmp_path, monkeypatch, capsys):
    _noninteractive(monkeypatch)
    output = tmp_path / 'new'
    with pytest.raises(SystemExit) as error:
        live.main(['--output', str(output)])
    assert error.value.code == 2
    assert '--no-pause' in capsys.readouterr().err
    assert not output.exists()


def test_unexpected_outcome_stops_and_is_recorded(tmp_path, monkeypatch, capsys):
    _noninteractive(monkeypatch)
    calls = []

    def broken(style):
        calls.append('broken')
        raise live.DemoError('Tether posted $850')

    def later(style):
        calls.append('later')
        return [], {}, {}

    first, second = live.ACTS[0], live.ACTS[1]
    monkeypatch.setattr(live, 'ACTS', ((*first[:3], broken, first[4]), (*second[:3], later, second[4])))
    output = tmp_path / 'run'
    assert live.main(['--output', str(output), '--no-pause', '--no-color']) == 1
    manifest = json.loads((output / 'manifest.json').read_text())
    assert calls == ['broken']
    assert manifest['status'] == manifest['acts'][0]['status'] == 'failed'
    assert 'Tether posted $850' in manifest['error']
    assert 'Unexpected result' in capsys.readouterr().err


def test_prompt_precedes_each_act_and_ctrl_c_stops_cleanly(tmp_path, monkeypatch):
    monkeypatch.setattr(live.sys, 'stdin', SimpleNamespace(isatty=lambda: True))
    events = []

    def prompt(message):
        events.append('prompt')
        if events.count('prompt') > 1:
            raise KeyboardInterrupt
        return ''

    def act(style):
        events.append('run')
        return [], {}, {}

    monkeypatch.setattr('builtins.input', prompt)
    monkeypatch.setattr(live, 'ACTS', tuple((*a[:3], act, a[4]) for a in live.ACTS))
    output = tmp_path / 'run'
    assert live.main(['--output', str(output), '--no-color']) == 130
    manifest = json.loads((output / 'manifest.json').read_text())
    assert events == ['prompt', 'run', 'prompt']
    assert manifest['status'] == 'interrupted'
    assert [a['status'] for a in manifest['acts']] == ['matched', 'interrupted']


def test_single_act_replay(tmp_path, monkeypatch):
    _noninteractive(monkeypatch)
    output = tmp_path / 'run'
    assert live.main(['--output', str(output), '--no-pause', '--no-color', '--act', '2']) == 0
    manifest = json.loads((output / 'manifest.json').read_text())
    assert [a['key'] for a in manifest['acts']] == ['budget']
    assert (output / '02-budget/outcomes.json').exists()


def test_existing_output_is_never_overwritten(tmp_path):
    marker = tmp_path / 'manifest.json'
    marker.write_text('keep me')
    with pytest.raises(SystemExit) as error:
        live.main(['--output', str(tmp_path), '--no-pause'])
    assert error.value.code == 2
    assert marker.read_text() == 'keep me'


def test_clear_mode_gives_each_act_its_own_screen(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(live.sys, 'stdin', SimpleNamespace(isatty=lambda: True))
    prompts = []
    monkeypatch.setattr('builtins.input', lambda message: prompts.append(message) or '')
    output = tmp_path / 'run'
    assert live.main(['--output', str(output), '--no-color', '--clear', '--act', '1', '--act', '2']) == 0
    text = capsys.readouterr().out
    assert text.count('\033[2J\033[H') == 2 and text.count('Tether live demo') == 2
    assert [p.strip() for p in prompts] == ['[Enter] run both configurations', '[Enter] next act',
                                            '[Enter] run both configurations']


def test_clear_mode_requires_pauses(tmp_path):
    with pytest.raises(SystemExit) as error:
        live.main(['--output', str(tmp_path / 'run'), '--no-pause', '--clear'])
    assert error.value.code == 2
