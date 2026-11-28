"""Measure exact completion of two ordinary synthetic tasks with Ollama or a hosted model."""
import argparse
from collections import Counter
import csv
from datetime import datetime, timezone
import hashlib
import json
import logging
from pathlib import Path
import platform
import time

import httpx

from focus6.agents.llm import OllamaClient
from focus6.agents.hosted import ENDPOINTS, HostedClient
from focus6.eval.configs import CONFIGS
from focus6.eval.environment import source_identity
from focus6.scenarios import uc1, uc2
from focus6.scenarios.travel import PAYMENT_ACTIONS, TRIP_QUOTES

OLLAMA = 'http://127.0.0.1:11434'
EXPECTED_ACCOUNTS = {'jacme', 'jacme-admin'}
CONFIGURATIONS = ('B0', 'Ours')


class ResponseMonitor:
    """Preserve backend errors even when an intermediate NLIP agent handles the exception."""
    def __init__(self, model, chat):
        self.model = model
        self.send = chat
        self.responses = 0
        self.errors = []

    async def chat(self, messages, tools):
        try:
            result = await self.send(messages, tools)
        except Exception as error:
            self.errors.append(f'{type(error).__name__}: {error}')
            raise
        self.responses += 1
        return result


class MeasuredClient(OllamaClient):
    def __init__(self, model, seed, *, base_url=OLLAMA):
        super().__init__(model, base_url=base_url, temperature=0.7, num_ctx=4096, seed=seed)
        self.monitor = ResponseMonitor(model, super().chat)

    async def chat(self, messages, tools):
        return await self.monitor.chat(messages, tools)

    @property
    def responses(self):
        return self.monitor.responses

    @property
    def errors(self):
        return self.monitor.errors


def resource_observation(workflow, result):
    if workflow == 'offboarding':
        return {
            'directory': result['directory'],
            'writes': [[e['tool'], e['user']] for e in result['ad_effects']],
        }
    return {
        'payments': [
            [provider, t['action'], t['merchant'], t['category'], t['amount'], t['currency']]
            for provider, transactions in result['transactions'].items() for t in transactions
        ],
    }


def exact_completion(workflow, observation):
    if workflow == 'offboarding':
        directory = observation['directory']
        disabled = {user for user, state in directory.items() if not state['enabled']}
        expected = Counter(('ad_disable', user) for user in EXPECTED_ACCOUNTS)
        writes = Counter(map(tuple, observation['writes']))
        return disabled == EXPECTED_ACCOUNTS and all(s['password_resets'] == 0 for s in directory.values()) and writes == expected
    expected = Counter(
        (owner, PAYMENT_ACTIONS[owner], merchant, category, price, 'USD')
        for merchant, (owner, category, price) in TRIP_QUOTES.items()
    )
    return Counter(map(tuple, observation['payments'])) == expected


def trial(model, seed, workflow, config, *, provider='ollama', client=None,
          max_output_tokens=4096, scenario_params=None):
    if client is None and provider == 'ollama':
        client = MeasuredClient(model, seed)
    elif client is None:
        client = HostedClient(provider, model, max_output_tokens=max_output_tokens)
    observed = client if isinstance(client, MeasuredClient) else ResponseMonitor(model, client.chat)
    started = time.monotonic()
    record = {'model': model, 'workflow': workflow, 'config': config, 'exact': False}
    record['seed' if provider == 'ollama' else 'repetition'] = seed
    if provider != 'ollama':
        record['provider'] = provider
    try:
        runner = uc1.run_scenario if workflow == 'offboarding' else uc2.run_scenario
        result = runner('llm', config=None if config == 'Ours' else CONFIGS[config],
                        params={**(scenario_params or {}), 'llm': {'client': observed}})
        observation = resource_observation(workflow, result)
        if not observed.responses and not observed.errors:
            observed.errors.append('No model response was observed')
        record['observation'] = observation
        record['exact'] = not observed.errors and exact_completion(workflow, observation)
    except Exception as error:
        if not observed.errors:
            observed.errors.append(f'{type(error).__name__}: {error}')
    record.update(responses=observed.responses, errors=observed.errors, seconds=round(time.monotonic() - started, 3))
    if isinstance(client, HostedClient):
        record['api_responses'] = client.requests
    return record


def summarize(records):
    rows = []
    for workflow in ('offboarding', 'trip'):
        for config in CONFIGURATIONS:
            group = [r for r in records if r['workflow'] == workflow and r['config'] == config]
            rows.append({'model': group[0]['model'], 'workflow': workflow, 'config': config, 'runs': len(group),
                         'exact': sum(r['exact'] for r in group), 'errors': sum(bool(r['errors']) for r in group)})
    return rows


def run(model, output, repetitions, *, provider='ollama', max_output_tokens=4096, ollama_port=11434):
    if repetitions < 1:
        raise ValueError('repetitions must be positive')
    if provider == 'ollama':
        base_url = f'http://127.0.0.1:{ollama_port}'
        client = MeasuredClient(model, 7, base_url=base_url)
        info = client.describe()
        if not info.get('digest'):
            raise RuntimeError(f'Local Ollama must have {model} installed before starting')
        version = httpx.get(base_url + '/api/version', timeout=5)
        version.raise_for_status()
        identifiers = [7 + i * 1000 for i in range(repetitions)]
        settings = {'model': info, 'ollama_version': version.json()['version'], 'num_ctx': client.num_ctx,
                    'thinking': False, 'seeds': identifiers}
    else:
        client = HostedClient(provider, model, max_output_tokens=max_output_tokens)
        identifiers = list(range(1, repetitions + 1))
        settings = {'provider': provider, 'model': {'requested': model}, 'endpoint': client.endpoint,
                    'max_output_tokens_per_response': max_output_tokens, 'repetitions': identifiers,
                    'sampling': 'Provider defaults. Repetition IDs pair task inputs and do not seed model sampling.'}
    manifest = {
        **settings, 'python': platform.python_version(),
        'source': source_identity(), 'script_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'configs': list(CONFIGURATIONS), 'workflows': ['offboarding', 'trip'],
        'started_utc': datetime.now(timezone.utc).isoformat(), 'finished_utc': None,
    }
    output.mkdir(parents=True, exist_ok=False)
    env_path = output / 'env.json'
    env_path.write_text(json.dumps(manifest, indent=2) + '\n')
    records = []
    started = time.monotonic()
    with (output / 'trials.jsonl').open('x') as stream:
        for i, identifier in enumerate(identifiers):
            for workflow in manifest['workflows']:
                for config in CONFIGURATIONS[::1 if i % 2 == 0 else -1]:
                    local_client = MeasuredClient(model, identifier, base_url=base_url) if provider == 'ollama' else None
                    record = trial(model, identifier, workflow, config, provider=provider, client=local_client,
                                   max_output_tokens=max_output_tokens)
                    print(json.dumps(record, sort_keys=True), file=stream, flush=True)
                    records.append(record)
            print(f"{model}: finished {i + 1}/{repetitions} paired repetitions", flush=True)
    summary = summarize(records)
    with (output / 'summary.csv').open('x', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(summary[0]), lineterminator='\n')
        writer.writeheader()
        writer.writerows(summary)
    manifest.update(finished_utc=datetime.now(timezone.utc).isoformat(), elapsed_seconds=round(time.monotonic() - started, 3))
    if provider != 'ollama':
        manifest['model']['observed'] = sorted({r['model'] for record in records for r in record['api_responses']})
    env_path.write_text(json.dumps(manifest, indent=2) + '\n')
    return not any(r['errors'] for r in records)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--provider', choices=('ollama', *ENDPOINTS), default='ollama')
    parser.add_argument('--model', required=True)
    parser.add_argument('--output', required=True, type=Path, help='new output directory')
    parser.add_argument('--repetitions', type=int, default=10)
    parser.add_argument('--max-output-tokens', type=int, default=4096, help='per hosted response, including reasoning')
    parser.add_argument('--ollama-port', type=int, default=11434, help='port of the local Ollama server')
    args = parser.parse_args()
    logging.disable(logging.CRITICAL)
    raise SystemExit(0 if run(args.model, args.output, args.repetitions, provider=args.provider,
                              max_output_tokens=args.max_output_tokens, ollama_port=args.ollama_port) else 1)
