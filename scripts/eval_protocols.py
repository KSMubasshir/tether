"""Archive paired NLIP/A2A offboarding checks over loopback HTTP and MCP."""
import argparse
import asyncio
import csv
from datetime import datetime, timezone
import hashlib
import importlib.metadata
import json
import logging
from pathlib import Path

from focus6.eval.environment import source_identity
from focus6.scenarios.protocols import CASES, PROTOCOLS, run_case


EXPECTED_DENIAL = {
    'outside_scope': 'OUT_OF_SCOPE', 'expired': 'EXPIRED', 'revoked': 'LEASE_STALE',
    'replay': 'REPLAY', 'tampered_request': 'POP_INVALID',
    'tampered_context': 'POP_INVALID', 'wrong_recipient': 'POP_INVALID',
    'local_policy': 'ESCALATE',
}


def summarize(record):
    audit = record['audit']
    codes = sorted({
        entry['data'].get('code')
        for entries in record['logs'].values() for entry in entries
        if entry['data'].get('decision') in ('deny', 'escalate') and entry['data'].get('code')
    })
    case = record['case']
    denial_ok = case not in EXPECTED_DENIAL or EXPECTED_DENIAL[case] in codes
    needs_receipt = case in ('authorized', 'outside_scope', 'revoked', 'replay', 'local_policy', 'audit_tamper')
    audit_ok = audit['ok'] and not audit['unverifiable'] and (not needs_receipt or audit['links_checked'] >= 2)
    alteration_ok = case != 'audit_tamper' or audit['alteration']['detected']
    return {
        'protocol': record['protocol'], 'case': case,
        'writes': len(record['effects']), 'resource_ok': record['resource_ok'],
        'denial_codes': '|'.join(codes), 'audit_links': audit['links_checked'],
        'audit_ok': audit_ok, 'alteration_detected': bool(audit['alteration'] and audit['alteration']['detected']),
        'passed': record['resource_ok'] and denial_ok and audit_ok and alteration_ok,
    }


async def run(output, protocols, cases):
    output.mkdir(parents=True, exist_ok=False)
    manifest = {
        'started_utc': datetime.now(timezone.utc).isoformat(), 'finished_utc': None,
        'source': source_identity(),
        'script_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        'packages': {name: importlib.metadata.version(name) for name in ('a2a-sdk', 'nlip-sdk', 'nlip-server', 'mcp')},
        'protocols': protocols, 'cases': cases, 'repetitions': 1,
        'agent_transport': 'Real loopback HTTP, NLIP and official A2A JSON-RPC SDK',
        'tool_transport': 'MCP in-memory client and server',
        'authority_transport': 'In-process HTTP ASGI transport',
        'clock': 'Shared logical clock starts at 1000; revocation advances 7 seconds after first write',
        'sampling': 'Scripted conformance cases, fresh identities and state for each protocol and condition',
    }
    manifest_path = output / 'env.json'
    manifest_path.write_text(json.dumps(manifest, indent=2) + '\n')
    rows = []
    observations = {}
    with (output / 'trials.jsonl').open('x') as stream:
        for case in cases:
            for protocol in protocols:
                record = await run_case(protocol, case)
                print(json.dumps(record, sort_keys=True), file=stream, flush=True)
                row = summarize(record)
                rows.append(row)
                observations[case, protocol] = (record['directory'], [(r['tool'], r['user']) for r in record['effects']])
                print(f"{protocol:4} {case:18} {'PASS' if row['passed'] else 'FAIL'} "
                      f"writes={row['writes']} denied={row['denial_codes'] or '-'} "
                      f"audit-links={row['audit_links']}", flush=True)
    with (output / 'summary.csv').open('x', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]), lineterminator='\n')
        writer.writeheader()
        writer.writerows(rows)
    paired = []
    if set(protocols) == set(PROTOCOLS):
        for case in cases:
            paired.append({'case': case, 'same_resource_outcomes': observations[case, 'nlip'] == observations[case, 'a2a']})
    (output / 'pairs.json').write_text(json.dumps(paired, indent=2) + '\n')
    passed = all(row['passed'] for row in rows) and all(pair['same_resource_outcomes'] for pair in paired)
    manifest.update(finished_utc=datetime.now(timezone.utc).isoformat(), passed=passed)
    manifest_path.write_text(json.dumps(manifest, indent=2) + '\n')
    return passed


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--output', type=Path, required=True, help='new directory for raw trials and signed logs')
    parser.add_argument('--protocol', nargs='+', choices=PROTOCOLS, default=list(PROTOCOLS))
    parser.add_argument('--case', nargs='+', choices=CASES, default=list(CASES))
    args = parser.parse_args()
    logging.disable(logging.CRITICAL)
    raise SystemExit(0 if asyncio.run(run(args.output, args.protocol, args.case)) else 1)
