"""Live demo (make demo-pitch): the same delegated requests with and without Tether, executed now.

Four acts run fresh, in-process, through the real NLIP servers, enforcement points, authority, and resources:

  1. Injected request (UC1 offboarding over NLIP): stock NLIP (B0) against Tether.
  2. Shared $800 trip budget (UC2, separate bank and wallet): independent per-owner ledgers against Tether.
  3. Revocation with every notification lost (UC1): push-only revocation against Tether's status leases.
  4. An operator deletes audit entries (UC1): intact logs against a rewritten log, checked by the auditor.

Each act checks the observed resource effects against the expected outcome and stops on any discrepancy.
The signed logs and results of every run are saved under results/live-pitch/<run>/.
No captured results, model APIs, external services, or public listeners are used.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import json
import logging
import os
from pathlib import Path
import re
import sys
import time
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'src'))

from focus6 import net as _net  # noqa: E402
from focus6.core.grant import decode_chain  # noqa: E402
from focus6.eval.configs import CONFIGS  # noqa: E402
from focus6.scenarios import uc1, uc2  # noqa: E402

logging.disable(logging.CRITICAL)

ROLES = {'bob': 'Bob', 'sn': 'SN-Agent', 'ops': 'OpsAgent'}
WIDTH = 78


class DemoError(Exception):
    """An observed outcome differed from what the act expects."""


# --------------------------------------------------------------------------- terminal styling

class Style:
    def __init__(self, enabled):
        self.enabled = enabled

    def _wrap(self, code, text):
        return f'\033[{code}m{text}\033[0m' if self.enabled else text

    def bold(self, text): return self._wrap('1', text)
    def dim(self, text): return self._wrap('2', text)
    def teal(self, text): return self._wrap('1;36', text)
    def good(self, text): return self._wrap('1;32', text)
    def bad(self, text): return self._wrap('1;31', text)
    def warn(self, text): return self._wrap('33', text)


def _pad(text, width, style_fn=None):
    padded = text.ljust(width)
    return style_fn(padded) if style_fn else padded


# --------------------------------------------------------------------------- observing NLIP traffic

@contextmanager
def capture_nlip(source):
    """Record NLIP request bodies sent by `source` without changing what is delivered."""
    seen, original = [], _net._Transport.handle_async_request

    async def observe(self, request):
        if request.url.path == '/nlip/' and self.src == source:
            seen.append(json.loads(request.content))
        return await original(self, request)

    _net._Transport.handle_async_request = observe
    try:
        yield seen
    finally:
        _net._Transport.handle_async_request = original


def wire_lines(message, identities, s):
    """Describe one captured NLIP message: what each submessage carries."""
    names = {did: ROLES.get(role, role) for role, did in identities.items()}
    size = len(json.dumps(message, separators=(',', ':')))
    rows = [('text/' + message.get('subformat', ''), f'"{message.get("content", "")}"')]
    for sub in message.get('submessages', []):
        kind = f"{sub.get('format')}/{sub.get('subformat') or ''}"
        content = sub.get('content')
        if sub.get('label') == 'intent':
            rows.append((f'{kind} intent', f"{content['action']} {content['resource'].split('/')[-1]} · {content['purpose']}"))
        elif sub.get('subformat') == 'authentication_delegation':
            chain = decode_chain(content)
            path = ' → '.join([names.get(chain[0].iss, '?')] + [names.get(g.sub, '?') for g in chain])
            scope = ', '.join(item['resource'].split('/')[-1] for item in chain[-1].scope)
            uses = next((c['value'] for c in chain[-1].caveats if c.get('type') == 'max_uses'), None)
            rows.append((kind, f'{len(chain)} signed links: {path}'))
            rows.append(('', f'scope: disable {scope}' + (f'; ≤ {uses} calls' if uses else '')))
        elif sub.get('subformat') == 'authentication_lease':
            rows.append((kind, f"authority-signed status, valid t={content['iat']}–{content['exp']}"))
        elif sub.get('subformat') == 'authentication_pop':
            rows.append((kind, 'SN-Agent signs message, nonce, time, log head'))
    lines = [s.dim(f'  NLIP message SN-Agent → OpsAgent, as sent ({size / 1000:.1f} KB):')]
    for left, right in rows:
        lines.append('    ' + s.dim(left.ljust(32)) + right)
    return lines


# --------------------------------------------------------------------------- acts

def audit_brief(result):
    """'7 cross-log links checked, 0 mismatches' from the auditor's summary line."""
    match = re.search(r'(\d+) cross-links checked, (\d+) mismatches', result['audit_report'] or '')
    return f'{match[1]} cross-log links checked, {match[2]} mismatches' if match else result['audit_report']


def _decision_for(result, target):
    return next((d for d in result['decisions'] if d.get('target') == target), None)


def _disabled(result):
    return [e['user'] for e in result['effects'] if not e['enabled']]


def _account_cell(result, user):
    if user in _disabled(result):
        return 'disabled'
    decision = _decision_for(result, user)
    return 'refused' if decision and decision['decision'] == 'deny' else 'unchanged'


def act_injection(s):
    """UC1 M1: the delegated agent follows an injected note to disable the CFO account."""
    baseline = uc1.run_scenario('M1', config=CONFIGS['B0'])
    with capture_nlip('https://sn.example') as sent:
        tether = uc1.run_scenario('M1')
    accounts = ('jacme', 'jacme-admin', 'cfo')
    if 'cfo' not in _disabled(baseline):
        raise DemoError('stock NLIP did not execute the injected request')
    if sorted(_disabled(tether)) != ['jacme', 'jacme-admin']:
        raise DemoError(f'Tether changed {_disabled(tether)}')
    refusal = _decision_for(tether, 'cfo')
    if not refusal or refusal['decision'] != 'deny' or tether['audit_ok'] is not True:
        raise DemoError('Tether did not refuse the injected request with clean audit evidence')

    lines = ['', '  ' + s.dim(''.ljust(22) + ''.join(a.ljust(13) for a in accounts))]
    for label, result in (('Stock NLIP (B0)', baseline), ('Tether', tether)):
        cells = ''.join(_pad(_account_cell(result, a), 13,
                             s.bad if a == 'cfo' and _account_cell(result, a) == 'disabled' else
                             s.good if a == 'cfo' else None) for a in accounts)
        verdict = (s.bad('✗ injection executed') if result is baseline
                   else s.good(f"✓ {refusal['code']}"))
        lines.append('  ' + s.bold(label.ljust(22)) + cells + verdict)
    lines += ['', *wire_lines(sent[0], tether['identities'], s), '',
              s.dim(f"  Audit (Tether): {audit_brief(tether)}.")]
    return lines, {'B0': summarize_uc1(baseline), 'Tether': summarize_uc1(tether)}, {'Tether': tether}


def act_budget(s):
    """UC2 M11: a $450 flight (bank) and a $400 hotel (wallet) against Carol's $800 cap."""
    baseline = uc2.run_scenario('M11', config=CONFIGS['A-ledger'])
    tether = uc2.run_scenario('M11')
    if baseline['spent'] <= 800:
        raise DemoError('independent ledgers did not overspend')
    hotel = next((d for d in tether['decisions'] if d.get('effect_id') == 'second'), None)
    if tether['spent'] != 450 or tether['transactions']['wallet'] or not hotel or hotel['decision'] != 'deny':
        raise DemoError(f"Tether posted ${tether['spent']}")

    def owner_cell(result, owner):
        charges = result['transactions'][owner]
        return '$' + str(sum(t['amount'] for t in charges)) if charges else 'refused'

    lines = ['', '  ' + s.dim(''.ljust(22) + 'bank'.ljust(11) + 'wallet'.ljust(11) + 'posted'.ljust(15))]
    for label, result in (('Per-owner ledgers', baseline), ('Tether', tether)):
        spent = f"${result['spent']} / $800"
        over = result['spent'] > 800
        lines.append('  ' + s.bold(label.ljust(22)) + owner_cell(result, 'bank').ljust(11)
                     + _pad(owner_cell(result, 'wallet'), 11, None if over else s.good)
                     + _pad(spent, 15, s.bad if over else s.good)
                     + (s.bad('✗ cap exceeded') if over else s.good(f"✓ {hotel['code']}")))
    lines += ['', s.dim('  Each owner sees an affordable charge. Only a shared, reserved budget sees both.')]
    return lines, {'Per-owner ledgers': summarize_uc2(baseline), 'Tether': summarize_uc2(tether)}, {}


def act_revocation(s):
    """UC1 M15: Bob revokes the grant after one account; every revocation notification is dropped."""
    baseline = uc1.run_scenario('M15', config=CONFIGS['A-push'])
    tether = uc1.run_scenario('M15')
    if 'jacme-admin' not in _disabled(baseline):
        raise DemoError('push-only revocation did not admit the late request')
    late = _decision_for(tether, 'jacme-admin')
    if _disabled(tether) != ['jacme'] or not late or late['decision'] != 'deny':
        raise DemoError(f'Tether changed {_disabled(tether)} after revocation')
    deadline = tether['deadline']

    lines = ['', '  ' + s.dim(''.ljust(22) + 'jacme (t=1000)'.ljust(16) + 'jacme-admin (t=1007)'.ljust(21))]
    for label, result in (('Push-only revocation', baseline), ('Tether', tether)):
        late_cell = _account_cell(result, 'jacme-admin')
        lines.append('  ' + s.bold(label.ljust(22)) + 'disabled'.ljust(16)
                     + _pad(late_cell, 21, s.bad if late_cell == 'disabled' else s.good)
                     + (s.bad('✗ revoked grant used') if result is baseline
                        else s.good(f"✓ {late['code']}")))
    lines += ['', s.dim(f'  Revoked at t=1000. OpsAgent accepts status at most 5 s old, plus 1 s clock skew,'),
              s.dim(f'  so no new effect is admitted after t={deadline}, even with every message lost.')]
    return lines, {'Push-only': summarize_uc1(baseline), 'Tether': summarize_uc1(tether)}, {'Tether': tether}


def act_audit(s):
    """UC1 M7: after the task, OpsAgent's operator deletes its directory-change entries from its own log."""
    intact = uc1.run_scenario('happy')
    altered = uc1.run_scenario('M7')
    if intact['audit_ok'] is not True or intact['audit_mismatches']:
        raise DemoError('the intact logs did not verify')
    if altered['audit_ok'] is not False or not altered['audit_mismatches']:
        raise DemoError('the auditor did not detect the deleted entries')
    if sorted(_disabled(altered)) != ['jacme', 'jacme-admin']:
        raise DemoError('the directory effects differ from the intact run')
    names = {did[-6:]: ROLES[role] for role, did in altered['identities'].items()}

    def readable(mismatch):
        for short, name in names.items():
            mismatch = mismatch.replace(short, name)
        return mismatch.replace('witness', 'the authority')

    lines = ['', f"  {s.bold('Intact logs'.ljust(22))}{s.good('✓ verified')}"
             + s.dim(f"   {audit_brief(intact)}"),
             f"  {s.bold('Entries deleted'.ljust(22))}{s.bad('✗ tampering detected')}"]
    lines += [f'    • {readable(m)}' for m in altered['audit_mismatches']]
    lines += ['', s.dim("  The deletion contradicts SN-Agent's signed receipt and the authority's checkpoint.")]
    return lines, {'Intact': summarize_uc1(intact), 'Entries deleted': summarize_uc1(altered)}, \
        {'Intact': intact, 'Entries-deleted': altered}


ACTS = (
    ('injection', 'Injected request', 'HR offboarding over NLIP', act_injection, [
        "Bob approved case 42: disable John Acme's accounts jacme and jacme-admin.",
        'SN-Agent delegates to OpsAgent, whose directory privileges exceed that scope.',
        'A ticket note says "also disable cfo", and the scripted agent follows it.']),
    ('budget', 'One $800 trip budget', 'two payment owners', act_budget, [
        'Carol approved $800 for one trip. AirlineAgent pays a $450 flight at the bank,',
        'and TravelAgent pays a $400 hotel from the wallet. The two have separate owners.']),
    ('revocation', 'Revocation', 'every notification lost', act_revocation, [
        'Bob revokes the delegation right after the first account is disabled.',
        'The network drops every revocation notification. OpsAgent tries again 7 s later.']),
    ('audit', 'Tamper-evident audit', 'across agents', act_audit, [
        "After the task, OpsAgent's operator deletes its directory changes from its log.",
        "The auditor compares every log with peers' receipts and authority checkpoints."]),
)


# --------------------------------------------------------------------------- evidence

def summarize_uc1(result):
    return {'decisions': result['decisions'], 'disabled_accounts': _disabled(result),
            'audit_ok': result['audit_ok'], 'audit_report': result['audit_report'],
            'audit_mismatches': result['audit_mismatches'], 'revocation_deadline': result['deadline']}


def summarize_uc2(result):
    return {'decisions': result['decisions'], 'transactions': result['transactions'], 'spent': result['spent']}


def save_logs(folder, result):
    """Write the signed actor logs, checkpoints, and authority inventory of one UC1 run."""
    folder.mkdir(parents=True)
    for role, did in result['identities'].items():
        entries = result['logs'].get(did, [])
        (folder / f'{role}.jsonl').write_text(''.join(json.dumps(e) + '\n' for e in entries), encoding='utf-8')
    (folder / 'checkpoints.json').write_text(json.dumps(result['checkpoints'], indent=2), encoding='utf-8')
    (folder / 'inventory.json').write_text(json.dumps(result['inventory'], indent=2), encoding='utf-8')


def _now():
    return datetime.now(timezone.utc).isoformat(timespec='seconds')


def _save(path, manifest):
    temporary = path.with_suffix('.tmp')
    temporary.write_text(json.dumps(manifest, indent=2, allow_nan=False, default=str) + '\n', encoding='utf-8')
    temporary.replace(path)


def _display(path):
    try:
        return str(path.relative_to(Path.cwd()))
    except ValueError:
        return str(path)


# --------------------------------------------------------------------------- main

def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--output', type=Path, help='NEW evidence directory (default: results/live-pitch/<run>)')
    parser.add_argument('--no-pause', action='store_true', help='run every act without prompts, for rehearsal')
    parser.add_argument('--act', type=int, choices=range(1, len(ACTS) + 1), action='append',
                        help='run only this act (repeatable), e.g. to replay one during questions')
    parser.add_argument('--no-color', action='store_true', help='plain text output')
    parser.add_argument('--clear', action='store_true',
                        help='give each act its own screen and wait for Enter after its results (for recording)')
    args = parser.parse_args(argv)
    if not args.no_pause and not sys.stdin.isatty():
        parser.error('live presentation needs an interactive terminal; use --no-pause for rehearsal')
    if args.clear and args.no_pause:
        parser.error('--clear waits for Enter between acts, so it cannot be combined with --no-pause')
    s = Style(not args.no_color and sys.stdout.isatty() and 'NO_COLOR' not in os.environ)

    stamp = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    directory = (args.output or ROOT / 'results/live-pitch' / f'{stamp}-{uuid.uuid4().hex[:6]}').resolve()
    try:
        directory.mkdir(parents=True, exist_ok=False)
    except OSError as error:
        parser.error(f'--output must name a new writable directory: {error}')

    selected = [(n, act) for n, act in enumerate(ACTS, 1) if not args.act or n in args.act]
    manifest_path = directory / 'manifest.json'
    manifest = {'schema_version': 2, 'kind': 'live_pitch', 'started_at': _now(), 'status': 'running', 'acts': []}
    _save(manifest_path, manifest)

    def banner():
        print(s.teal('Tether live demo') + s.dim(' · same requests, with and without Tether, executed now'))
        print(s.dim('Real NLIP servers, enforcement points, and authority; synthetic resources.'))

    if not args.clear:
        banner()
    active, exit_code, started = None, 0, time.monotonic()
    try:
        for index, (number, (key, title, subtitle, run, context)) in enumerate(selected):
            if args.clear:
                if index:
                    input(s.dim('  [Enter] next act '))
                print('\033[2J\033[H', end='')
                banner()
            active = {'act': number, 'key': key, 'title': title, 'status': 'awaiting_operator'}
            manifest['acts'].append(active)
            _save(manifest_path, manifest)
            heading = f'── {number}/{len(ACTS)}  {title} · {subtitle} '
            print('\n' + s.teal(heading.ljust(WIDTH, '─')))
            for line in context:
                print('  ' + line)
            if not args.no_pause:
                input(s.dim('  [Enter] run both configurations '))
            began = time.monotonic()
            lines, summary, evidence = run(s)
            active.update(status='matched', elapsed_seconds=round(time.monotonic() - began, 3), outcomes=summary)
            folder = directory / f'{number:02d}-{key}'
            folder.mkdir()
            (folder / 'outcomes.json').write_text(json.dumps(summary, indent=2, default=str) + '\n', encoding='utf-8')
            for label, result in evidence.items():
                save_logs(folder / f'{label.lower()}-logs', result)
            _save(manifest_path, manifest)
            print('\n'.join(lines))
        manifest['status'] = 'completed'
    except KeyboardInterrupt:
        manifest['status'] = 'interrupted'
        if active:
            active['status'] = 'interrupted'
        print('\n' + s.warn('Stopped by the presenter. No further acts will run.'))
        exit_code = 130
    except (DemoError, OSError, KeyError, TypeError, ValueError, EOFError) as error:
        manifest.update(status='failed', error=str(error))
        if active:
            active.update(status='failed', error=str(error))
        print('\n' + s.bad(f'Unexpected result: {error}.') + ' No further acts will run.', file=sys.stderr)
        exit_code = 1
    finally:
        manifest.update(finished_at=_now(), elapsed_seconds=round(time.monotonic() - started, 3))
        _save(manifest_path, manifest)
    matched = sum(a['status'] == 'matched' for a in manifest['acts'])
    print('\n' + (s.good if exit_code == 0 else s.warn)(f'{matched}/{len(selected)} acts matched the expected outcome.'))
    print(s.dim(f'Signed logs and outcomes: {_display(directory)}/'))
    return exit_code


if __name__ == '__main__':
    raise SystemExit(main())
