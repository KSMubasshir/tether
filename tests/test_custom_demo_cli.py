"""Validate the judge-facing boundary and exported outcomes, not just decisions."""
from copy import deepcopy
from importlib import resources
import json
from pathlib import Path
import subprocess
import sys

import pytest
import yaml

from focus6.demo.__main__ import EXAMPLES, main
from focus6.demo.config import ConfigError, load, validate


def example(name='offboarding'):
    with resources.as_file(resources.files('focus6.demo').joinpath('examples', name + '.yaml')) as path:
        return load(path)


@pytest.mark.parametrize('name', EXAMPLES)
def test_packaged_examples_validate_without_mutating_inputs(name):
    raw = example(name)
    original = deepcopy(raw)
    config = validate(raw)
    assert raw == original
    assert config['agents'][-1]['duration_seconds'] <= config['duration_seconds']


@pytest.mark.parametrize('change,match', [
    ({'max_uses': True}, 'integer'),
    ({'max_use': 7}, 'unknown field'),
    ({'budget': 800}, 'does not support'),
    ({'protocol': 'http'}, 'protocol'),
    ({'agents': [{'id': '../escape', 'name': 'A'}, {'id': 'worker', 'name': 'B'}]}, 'identifier'),
    ({'agents': [{'id': 'same', 'name': 'A'}, {'id': 'same', 'name': 'B'}]}, 'duplicate'),
    ({'agents': [{'id': 'planner', 'name': 'A'}, {'id': 'worker', 'name': 'B', 'max_uses': 99}]},
     'max_uses is 99 but its parent allows at most 5'),
    ({'agents': [{'id': 'planner', 'name': 'A'}, {'id': 'worker', 'name': 'B', 'purpose': 'personal'}]}, 'parent purpose'),
    ({'agents': [{'id': 'planner', 'name': 'A'}, {'id': 'worker', 'name': 'B',
                 'scope': [{'action': '*', 'resource': '*'}]}]}, 'parent scope'),
])
def test_invalid_authority_rejected_before_execution(change, match):
    with pytest.raises(ConfigError, match=match):
        validate({**example(), **change})


def test_catalog_is_separate_from_authorized_scope_and_params_cannot_override_target():
    raw = example()
    config = validate(raw)
    # A declared but unauthorized target must remain a runnable misuse scenario.
    assert config['steps'][1]['resource'] in config['resources']
    raw['steps'][0]['params'] = {'resource': raw['steps'][1]['resource']}
    with pytest.raises(ConfigError, match='unknown field'):
        validate(raw)


def test_write_value_is_required_and_payment_inputs_are_typed():
    raw = example('documents')
    del raw['steps'][2]['params']
    with pytest.raises(ConfigError, match='params.value'):
        validate(raw)
    raw = example('travel')
    raw['steps'][0]['amount'] = 1.5
    with pytest.raises(ConfigError, match='integer'):
        validate(raw)
    raw = example('travel')
    raw['protocol'] = 'a2a'
    with pytest.raises(ConfigError, match='payments support nlip only'):
        validate(raw)


@pytest.mark.parametrize('source,match', [
    ('version: 1\nversion: 2\n', 'duplicate'),
    ('a: !!python/object:builtins.object {}', 'cannot read'),
    ('a: .nan', 'finite JSON'),
    ('a: 9007199254740993', '53 bits'),
    ('a: ' + '9' * 5000, 'cannot read|53 bits'),
    ('a: &loop [*loop]', 'aliases'),
    ('a: &a [' + ', '.join(['0'] * 100) + ']\nb: [' + ', '.join(['*a'] * 100) + ']', 'aliases'),
    ('a: ' + 'é' * 66000, '128 KiB'),
])
def test_yaml_does_not_silently_reinterpret_or_expand_inputs(tmp_path, source, match):
    path = tmp_path / 'input.yaml'
    path.write_text(source, encoding='utf-8')
    with pytest.raises(ConfigError, match=match):
        load(path)


def test_copy_edit_run_from_another_directory_and_export_actual_effects(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    path = tmp_path / 'custom.yaml'
    assert main(['--example', 'travel', '--write-config', str(path)]) == 0
    raw = load(path)
    raw['user'] = 'Judge Casey'
    raw['steps'][0]['amount'] = 500
    raw['steps'][0]['expect'] = 'allow'
    raw['steps'][1]['expect'] = 'allow'
    path.write_text(yaml.safe_dump(raw), encoding='utf-8')
    output = tmp_path / 'evidence'
    # Explicit budget override turns the default hotel refusal into a real post.
    assert main(['--config', str(path), '--budget', '1000', '--output', str(output)]) == 0
    artifact = json.loads((output / 'result.json').read_text())
    assert artifact['config']['user'] == 'Judge Casey'
    assert artifact['config']['agents'][0]['budget'] == 1000
    assert artifact['result']['total_spent'] == 900
    assert artifact['result']['audit']['ok']
    assert all(check['passed'] for check in artifact['expectations'])
    assert len(artifact['runtime']['source_sha256']) == 64
    assert load(output / 'effective-config.yaml') == artifact['config']
    assert 'Total posted: $900 / $1000' in capsys.readouterr().out
    with pytest.raises(SystemExit) as exists:
        main(['--write-config', str(path)])
    assert exists.value.code == 2
    with pytest.raises(SystemExit) as exists:
        main(['--config', str(path), '--output', str(output)])
    assert exists.value.code == 2
    assert json.loads((output / 'result.json').read_text()) == artifact


def test_step_override_and_failed_expectation_preserve_observed_state(tmp_path):
    steps = [dict(example()['steps'][1], expect='allow')]
    sequence = tmp_path / 'steps.json'
    sequence.write_text(json.dumps(steps))
    output = tmp_path / 'evidence'
    assert main(['--example', 'offboarding', '--protocol', 'a2a', '--steps', str(sequence),
                 '--output', str(output)]) == 1
    artifact = json.loads((output / 'result.json').read_text())
    assert artifact['expectations'] == [{'step': 1, 'expected': 'allow', 'observed': 'deny', 'passed': False}]
    assert artifact['result']['effects'] == []
    assert all(state['enabled'] for state in artifact['result']['resources'].values())
    assert artifact['result']['audit']['ok']


def test_lowering_root_cap_below_explicit_child_cap_names_both_limits(tmp_path, capsys):
    with pytest.raises(SystemExit) as invalid:
        main(['--example', 'travel', '--budget', '500', '--output', str(tmp_path / 'evidence')])
    assert invalid.value.code == 2
    assert 'agents[1].budget is 600 but its parent allows at most 500' in capsys.readouterr().err
    with pytest.raises(ConfigError, match='use max_uses'):
        validate({**example(), 'budget': 10})


def test_revocation_output_is_quiet_and_explains_bounded_admission(tmp_path, capfd):
    output = tmp_path / 'evidence'
    assert main(['--example', 'revocation', '--output', str(output)]) == 0
    printed = capfd.readouterr()
    # Library session logs must not bury the decisions judges read.
    assert 'Session started' not in printed.out + printed.err
    assert '02 REVOKED  revoke delegate\n' in printed.out
    assert 'clock +7 s (now t=1007)' in printed.out
    artifact = json.loads((output / 'result.json').read_text())
    calls = [d for d in artifact['result']['decisions'] if d['type'] == 'call']
    assert [d['decision'] for d in calls] == ['allow', 'allow', 'deny']
    # Only the admission that relied on a pre-revocation lease carries the note.
    assert 'note' not in calls[0] and 'note' not in calls[2]
    assert 'age 0 s' in calls[1]['note'] and '5 s old' in calls[1]['note']
    assert 'Note: admitted after the revocation' in printed.out


def test_payment_labels_name_payer_merchant_and_amount(tmp_path, capsys):
    assert main(['--example', 'travel', '--output', str(tmp_path / 'evidence')]) == 0
    printed = capsys.readouterr().out
    assert '01 ALLOW    airline pays skyways $450  [PERMIT]' in printed
    assert '02 DENY     travel pays grandinn $400  [BUDGET_EXCEEDED]' in printed


def test_invalid_config_does_not_create_evidence_directory(tmp_path):
    output = tmp_path / 'evidence'
    with pytest.raises(SystemExit) as invalid:
        main(['--example', 'travel', '--protocol', 'a2a', '--output', str(output)])
    assert invalid.value.code == 2
    assert not output.exists()


def test_engine_exception_is_a_failure_not_a_policy_refusal(tmp_path, monkeypatch, capsys):
    from focus6.demo import payments

    async def broken(config, output):
        raise RuntimeError('storage unavailable')

    monkeypatch.setattr(payments, 'run', broken)
    output = tmp_path / 'evidence'
    assert main(['--example', 'travel', '--output', str(output)]) == 1
    assert 'storage unavailable' in (output / 'error.txt').read_text()
    assert not (output / 'result.json').exists()
    assert 'Demo failed' in capsys.readouterr().err


def test_module_entrypoint_outside_repository(tmp_path):
    result = subprocess.run([sys.executable, '-m', 'focus6.demo', '--example', 'expenses', '--show-config'],
                            cwd=tmp_path, capture_output=True, text=True, check=True)
    assert yaml.safe_load(result.stdout)['workflow'] == 'payments'


def test_storage_failure_still_returns_failure_and_reports_original_error(tmp_path, monkeypatch, capsys):
    def full_disk(*args, **kwargs):
        raise OSError('disk is full')

    monkeypatch.setattr(Path, 'write_text', full_disk)
    assert main(['--example', 'travel', '--output', str(tmp_path / 'evidence')]) == 1
    assert 'Demo failed: OSError: disk is full' in capsys.readouterr().err
