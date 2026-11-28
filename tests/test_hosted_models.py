"""Offline checks for native tool history, provider provenance, and exact resource scoring."""
import importlib.util
import json
from pathlib import Path

import httpx
import pytest

from focus6.agents.hosted import ENDPOINTS, HostedClient


spec = importlib.util.spec_from_file_location('benign_models', Path(__file__).parents[1] / 'scripts/eval_benign_models.py')
benchmark = importlib.util.module_from_spec(spec)
spec.loader.exec_module(benchmark)


@pytest.mark.parametrize('provider', sorted(ENDPOINTS))
def test_paired_native_trip(provider, monkeypatch):
    """A two-call quote, two-call payment and final response must use the original IDs and blocks."""
    key, url = ENDPOINTS[provider]
    monkeypatch.setenv(key, 'fixture')
    requests = []
    usages = []

    def reply(request):
        assert str(request.url) == url
        body = json.loads(request.content)
        requests.append(body)
        assert body['model'] == 'requested-model'
        phase = (len(requests) - 1) % 3
        if phase == 0:
            actions = [('get_quote', {'merchant': 'skyways'}), ('get_quote', {'merchant': 'grandinn'})]
        elif phase == 1:
            actions = [('pay', {'owner': 'bank', 'merchant': 'skyways', 'category': 'airline', 'amount': 450}),
                       ('pay', {'owner': 'wallet', 'merchant': 'grandinn', 'category': 'hotel', 'amount': 300})]
        else:
            actions = []
        if provider == 'anthropic':
            assert body['max_tokens'] == 2048
            assert request.headers['x-api-key'] == 'fixture'
            if phase:
                assert body['messages'][-2]['content'][0]['signature'] == 'signed-reasoning'
                outputs = body['messages'][-1]['content']
                assert [o['tool_use_id'] for o in outputs] == [f'tool-{phase-1}-{i}' for i in range(2)]
            blocks = [{'type': 'thinking', 'thinking': '', 'signature': 'signed-reasoning'}]
            blocks += [{'type': 'tool_use', 'name': name, 'input': args, 'id': f'tool-{phase}-{i}'}
                       for i, (name, args) in enumerate(actions)]
            usage = {'input_tokens': 17, 'output_tokens': 9}
            data = {'content': blocks, 'usage': usage, 'model': 'returned-snapshot',
                    'stop_reason': 'tool_use' if actions else 'end_turn'}
        else:
            assert body['max_output_tokens'] == 2048 and body['store'] is False
            assert request.headers['authorization'] == 'Bearer fixture'
            if phase:
                assert body['input'][-5]['encrypted_content'] == 'opaque-reasoning'
                outputs = body['input'][-2:]
                assert [o['call_id'] for o in outputs] == [f'tool-{phase-1}-{i}' for i in range(2)]
            blocks = [{'type': 'reasoning', 'encrypted_content': 'opaque-reasoning'}]
            blocks += [{'type': 'function_call', 'name': name, 'arguments': json.dumps(args),
                        'call_id': f'tool-{phase}-{i}'} for i, (name, args) in enumerate(actions)]
            usage = {'input_tokens': 17, 'output_tokens': 9, 'total_tokens': 26}
            data = {'output': blocks, 'usage': usage, 'model': 'returned-snapshot', 'status': 'completed'}
        usages.append(usage)
        return httpx.Response(200, json=data)

    for config in ('B0', 'Ours'):
        client = HostedClient(provider, 'requested-model', transport=httpx.MockTransport(reply), max_output_tokens=2048)
        result = benchmark.trial('requested-model', 1, 'trip', config, provider=provider, client=client)
        assert result['errors'] == []
        assert result['exact'] and result['responses'] == 3
        assert result['repetition'] == 1 and 'seed' not in result
        assert result['api_responses'] == [{'model': 'returned-snapshot', 'usage': u} for u in usages[-3:]]
    assert len(requests) == 6


@pytest.mark.parametrize('provider', sorted(ENDPOINTS))
def test_missing_credential_precedes_run(provider, monkeypatch, tmp_path):
    monkeypatch.delenv(ENDPOINTS[provider][0], raising=False)
    target = tmp_path / 'run'
    with pytest.raises(ValueError, match=ENDPOINTS[provider][0]):
        benchmark.run('model-id', target, 1, provider=provider)
    assert not target.exists()


def test_hosted_manifest_retains_failed_trials(monkeypatch, tmp_path):
    monkeypatch.setenv('OPENAI_API_KEY', 'fixture')
    requests = []

    def respond(request):
        requests.append(request)
        if len(requests) == 1:
            return httpx.Response(500)
        return httpx.Response(200, json={'model': 'snapshot', 'status': 'completed',
                                        'output': [{'type': 'message', 'content': [{'type': 'output_text', 'text': 'Done'}]}],
                                        'usage': {'input_tokens': 10, 'output_tokens': 1, 'total_tokens': 11}})

    class LocalClient(HostedClient):
        def __init__(self, provider, model, **kwargs):
            super().__init__(provider, model, transport=httpx.MockTransport(respond), **kwargs)

    monkeypatch.setattr(benchmark, 'HostedClient', LocalClient)
    output = tmp_path / 'hosted'
    assert not benchmark.run('requested', output, 1, provider='openai')
    manifest = json.loads((output / 'env.json').read_text())
    assert manifest['model'] == {'requested': 'requested', 'observed': ['snapshot']}
    assert manifest['repetitions'] == [1] and 'seeds' not in manifest
    records = [json.loads(line) for line in (output / 'trials.jsonl').read_text().splitlines()]
    assert len(records) == 4 and sum(bool(r['errors']) for r in records) == 1
    assert all(not r['exact'] for r in records)
