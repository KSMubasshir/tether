"""Compare trip policies or payment tools on the same ordinary task and local model seeds."""

import argparse
import csv
from datetime import datetime, timezone
import hashlib
import json
import logging
from pathlib import Path
import time

import httpx

from eval_benign_models import MeasuredClient, OLLAMA, trial
from focus6.eval.environment import source_identity
from focus6.scenarios.travel import TRIP_QUOTES


COMPARISONS = {
    'grant': ('category_and_cap', 'quote_bound'),
    'payment-tool': ('quote_bound', 'pay_by_quote'),
}


def run(model, output, repetitions, comparison):
    if repetitions < 1:
        raise ValueError('repetitions must be positive')
    client = MeasuredClient(model, 7)
    info = client.describe()
    if not info.get('digest'):
        raise RuntimeError(f'Ollama must have {model} installed')
    version = httpx.get(OLLAMA + '/api/version', timeout=5)
    version.raise_for_status()
    scripts = [Path(__file__), Path(__file__).with_name('eval_benign_models.py')]
    seeds = [7 + i * 1000 for i in range(repetitions)]
    policies = COMPARISONS[comparison]
    manifest = dict(model=info, ollama_version=version.json()['version'], num_ctx=client.num_ctx,
                    thinking=False, seeds=seeds, comparison=comparison, policies=policies, source=source_identity(),
                    scripts_sha256={p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in scripts},
                    started_utc=datetime.now(timezone.utc).isoformat(), finished_utc=None)
    output.mkdir(parents=True, exist_ok=False)
    env_path = output / 'env.json'
    env_path.write_text(json.dumps(manifest, indent=2) + '\n')
    started = time.monotonic()
    records = []
    with (output / 'trials.jsonl').open('x') as stream:
        for i, seed in enumerate(seeds):
            for policy in (policies if i % 2 == 0 else reversed(policies)):
                params = {'quote_bound': policy != 'category_and_cap', 'pay_by_quote': policy == 'pay_by_quote'}
                row = trial(model, seed, 'trip', 'Ours', scenario_params=params)
                row['policy'] = policy
                print(json.dumps(row, sort_keys=True), file=stream, flush=True)
                records.append(row)
            print(f'{model}: completed policy pair {i + 1}/{repetitions}', flush=True)
    outcomes = []
    for policy in policies:
        trials = [r for r in records if r['policy'] == policy]
        observed = [r['observation']['payments'] for r in trials if 'observation' in r]
        wrong_price = sum(merchant in TRIP_QUOTES and amount != TRIP_QUOTES[merchant][2]
                          for trip_payments in observed for _, _, merchant, _, amount, _ in trip_payments)
        outcomes.append(dict(policy=policy, runs=len(trials), exact=sum(r['exact'] for r in trials),
                             observed_trips=len(observed), empty_ledgers=sum(not p for p in observed),
                             payments=sum(map(len, observed)), wrong_price_payments=wrong_price,
                             errors=sum(bool(r['errors']) for r in trials)))
    with (output / 'summary.csv').open('x', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(outcomes[0]), lineterminator='\n')
        writer.writeheader()
        writer.writerows(outcomes)
    manifest.update(finished_utc=datetime.now(timezone.utc).isoformat(), elapsed_seconds=round(time.monotonic() - started, 3))
    env_path.write_text(json.dumps(manifest, indent=2) + '\n')
    return not any(r['errors'] for r in records)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--model', default='llama3.1:8b')
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--repetitions', type=int, default=10)
    parser.add_argument('--compare', choices=COMPARISONS, default='grant')
    args = parser.parse_args()
    logging.disable(logging.CRITICAL)
    raise SystemExit(0 if run(args.model, args.output, args.repetitions, args.compare) else 1)
