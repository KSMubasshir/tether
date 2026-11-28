"""Write provenance for the evaluation output: machine, versions, seeds, and the sample sizes actually present."""
import argparse
import csv
import hashlib
import importlib.metadata
import json
import os
import platform
import subprocess
from collections import Counter
from pathlib import Path

SEEDS = {'revocation': 3202, 'availability': 3303, 'conservation': 3505, 'audit': 3707}
README = """# Evaluation results

Use `env.json` to identify the run mode, package versions, source fingerprint, seeds, and sample counts.
Each configuration runs the same offboarding and payment workflows. The misuse scorer reads their
resource-side state. See `src/focus6/eval/groundtruth.py` and `docs/slice3-notes.md` in the source tree.

| File | Paper | Script |
| --- | --- | --- |
| `security.csv`, `misuse_table.tex` | Scenario verdicts (RQ1) | `focus6.eval.security` |
| `false_denials.csv` | RQ2 text (benign and collateral denials) | `focus6.eval.false_denials` |
| `revocation.csv`, `revocation_summary.csv`, `fig_revocation.{pdf,csv}` | Last admissions after revocation (RQ3) | `focus6.eval.revocation` |
| `availability.csv`, `fig_tradeoff.{pdf,csv}` | Availability during outages (RQ4) | `focus6.eval.availability` |
| `conservation.csv`, `fig_stranded.{pdf,csv}` | RQ5 text | `focus6.eval.conservation` |
| `audit.csv`, `audit_tamper.csv`, `audit_verdicts.csv`, `audit_confusion.csv` | RQ6 text | `focus6.eval.audit` |
| `messages.csv` | RQ7 text (authority contacts, token bytes) | `focus6.eval.messages` |
| `latency.csv`, `fig_latency.{pdf,csv}` | RQ7 text (latency, verifier cost, throughput) | `focus6.eval.latency` |
| `llm_agents.csv`, `llm_summary.csv`, `llm_env.json` | RQ8 text | `focus6.eval.llm_agents` |
| `env.json` | Appendix A | `focus6.eval.environment` |
"""


def source_identity():
    """Identify the installed benchmark code and input corpus, including local changes."""
    package = Path(__file__).resolve().parents[1]
    digest = hashlib.sha256()
    sources = sorted(p for p in package.rglob('*') if p.suffix in ('.py', '.yaml'))
    for path in sources:
        name = path.relative_to(package).as_posix().encode()
        digest.update(name + b'\0' + hashlib.sha256(path.read_bytes()).digest())
    identity = {'focus6_sha256': digest.hexdigest()}
    repo = package.parent.parent
    if (repo / '.git').exists():
        try:
            head = subprocess.check_output(
                ['git', 'rev-parse', 'HEAD'], cwd=repo, stderr=subprocess.DEVNULL, text=True,
            )
        except (OSError, subprocess.CalledProcessError):
            pass
        else:
            identity['checkout_head'] = head.strip()
    return identity


def _rows(path):
    if not path.exists():
        return []
    with path.open() as f:
        return list(csv.DictReader(f))


def write(output='results', *, quick=True):
    out = Path(output)
    out.mkdir(parents=True, exist_ok=True)
    model = 'unknown'
    try:
        for line in Path('/proc/cpuinfo').read_text().splitlines():
            if line.startswith('model name'):
                model = line.split(':', 1)[1].strip()
                break
    except OSError:
        pass
    versions = {}
    for package in ('httpx', 'fastapi', 'nlip_sdk', 'nlip_server', 'mcp', 'cryptography', 'numpy', 'matplotlib'):
        try:
            versions[package] = importlib.metadata.version(package)
        except importlib.metadata.PackageNotFoundError:
            versions[package] = None
    samples = {
        'security_cells': len(_rows(out / 'security.csv')),
        'false_denial_runs': len(_rows(out / 'false_denials.csv')),
        'message_workflows': len(_rows(out / 'messages.csv')),
        'revocation_trials_per_series': dict(Counter(r['series'] for r in _rows(out / 'revocation.csv'))),
        'availability_trials_per_setting_and_outage': dict(Counter(f"{r['setting']}|{r['outage_s']}" for r in _rows(out / 'availability.csv'))),
        'conservation_trials': len(_rows(out / 'conservation.csv')),
        'latency_rows': len(_rows(out / 'latency.csv')),
        'audit_tamper_rows': len(_rows(out / 'audit_tamper.csv')),
        'audit_verdict_cases': len(_rows(out / 'audit_verdicts.csv')),
        'llm_trials': len(_rows(out / 'llm_agents.csv')),
    }
    data = {'mode': 'quick' if quick else 'full', 'cpu_model': model, 'logical_cores': os.cpu_count(),
            'os': platform.platform(), 'python': platform.python_version(), 'packages': versions, 'seeds': SEEDS,
            'sample_sizes': samples, 'source': source_identity(),
            'notes': 'Ours denotes Tether. See the README alongside this manifest for the results files.'}
    (out / 'env.json').write_text(json.dumps(data, indent=2) + '\n')
    (out / 'README.md').write_text(README)
    return data


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output', default='results')
    parser.add_argument('--full', action='store_true')
    args = parser.parse_args()
    write(args.output, quick=not args.full)


if __name__ == '__main__':
    main()
