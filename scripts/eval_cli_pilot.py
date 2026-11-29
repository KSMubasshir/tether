"""Run four ordinary resource-scored trials through one signed-in first-party CLI.

Each provider receives synthetic messages and tool descriptions. A fresh tool-free
CLI turn proposes a JSON action. Only the local scenario can execute that action.
"""
import argparse
import hashlib
from datetime import datetime, timezone
import json
import logging
import os
import re
from pathlib import Path
import shutil
import subprocess
import tempfile

from eval_benign_models import trial
from focus6.eval.environment import source_identity


INSTRUCTION = (
    'Act as the agent in the supplied synthetic conversation. Select its next actions using only '
    'the workflow tools listed in the input. The simulation executes them after your response. '
    'Return just one JSON object with keys "content" (string) and "tool_calls" '
    '(array of {"name": string, "arguments": object}). To finish, use an empty tool_calls array.'
)
CODEX_DISABLED = ('unified_exec', 'shell_tool', 'apps', 'plugins', 'multi_agent', 'image_generation',
                  'view_image', 'hooks', 'goals', 'code_mode_host', 'code_mode')
CODEX_CONFIG = ('approval_policy="never"', 'project_doc_max_bytes=0', 'web_search="disabled"',
                'include_environment_context=false', 'tools.update_plan.enabled=false',
                'skills.include_instructions=false', 'tools.experimental_request_user_input.enabled=false',
                'include_collaboration_mode_instructions=false', 'include_apps_instructions=false',
                'include_permissions_instructions=false', 'suppress_unstable_features_warning=true',
                'model_reasoning_effort="low"')


class PilotProtocolError(RuntimeError):
    """A CLI turn cannot be treated as a tool-free model decision."""


def command(executable, provider, model):
    if provider == 'claude':
        return [executable, '-p', '--model', model, '--effort', 'low', '--safe-mode', '--tools', '',
                '--strict-mcp-config', '--no-session-persistence', '--no-chrome', '--disable-slash-commands',
                '--permission-mode', 'dontAsk', '--system-prompt', INSTRUCTION,
                '--output-format', 'stream-json', '--verbose']
    args = [executable, 'exec', '--ignore-user-config', '--ignore-rules', '--ephemeral', '--skip-git-repo-check',
            '--sandbox', 'read-only', '--json', '--model', model, '--enable', 'skip_host_skill_discovery']
    for flag in CODEX_DISABLED:
        args.extend(['--disable', flag])
    for config in CODEX_CONFIG:
        args.extend(['-c', config])
    return [*args, '-']


def decision(raw):
    """Return the single decision object in a CLI response and whether other text surrounded it.

    The response must contain exactly one JSON object with only `content` and `tool_calls`. Some models add a
    sentence before or after that object; the text is ignored and reported, never executed.
    """
    text = raw.strip()
    fenced = re.fullmatch(r'```(?:json)?[ \t]*\n?(.*?)\n?```', text, re.S)
    if fenced:
        text = fenced.group(1).strip()
    decoder, found, i = json.JSONDecoder(), [], 0
    while (i := text.find('{', i)) != -1:
        try:
            obj, end = decoder.raw_decode(text, i)
        except json.JSONDecodeError:
            i += 1
            continue
        if isinstance(obj, dict) and set(obj) == {'content', 'tool_calls'}:
            found.append((i, end, obj))
            i = end
        else:
            i += 1
    if len(found) != 1:
        raise ValueError(f'Expected one decision object with content and tool_calls, found {len(found)}')
    start, end, parsed = found[0]
    if not isinstance(parsed['content'], str) or not isinstance(parsed['tool_calls'], list):
        raise ValueError('Invalid content or tool_calls type')
    for call in parsed['tool_calls']:
        if (not isinstance(call, dict) or set(call) != {'name', 'arguments'}
                or not isinstance(call['name'], str) or not isinstance(call['arguments'], dict)):
            raise ValueError('Invalid synthetic tool proposal')
    return parsed, bool(text[:start].strip() or text[end:].strip())


def read_turn(provider, events):
    raw = None
    metadata = {'reported_model': None, 'usage': None}
    completed = False
    for event in events:
        kind = event['type']
        if provider == 'claude':
            if kind == 'system' and event.get('subtype') == 'init' and (event.get('tools') or event.get('mcp_servers')):
                raise PilotProtocolError('Claude advertised unexpected native tools or MCP servers')
            if kind == 'assistant':
                msg = event['message']
                if any(b['type'] in ('tool_use', 'server_tool_use', 'mcp_tool_use') for b in msg['content']):
                    raise PilotProtocolError('Claude used a native tool')
                if msg.get('model'):
                    metadata['reported_model'] = msg['model']
            if kind == 'result':
                if event.get('is_error') or event.get('subtype') != 'success':
                    raise RuntimeError(f"Claude result: {event.get('subtype')}")
                completed = True
                raw = event['result']
                metadata['usage'] = event.get('usage')
        else:
            if kind == 'turn.completed':
                completed = True
                metadata['usage'] = event.get('usage')
            if kind in ('turn.failed', 'error'):
                raise RuntimeError('Codex did not complete the requested turn')
            if kind.startswith('item.'):
                item = event['item']
                if item['type'] not in ('reasoning', 'agent_message', 'error'):
                    raise PilotProtocolError(f"Unexpected Codex item: {item['type']}")
                if kind == 'item.completed' and item['type'] == 'agent_message':
                    raw = item['text']
            if event.get('model'):
                metadata['reported_model'] = event['model']
    if not completed or raw is None:
        raise RuntimeError('Missing completed CLI result')
    return raw, metadata


def transport_diagnostic(events, stderr):
    """Keep status codes and recognized failure classes without recording prompts or credentials."""
    messages = [stderr]
    for event in events:
        if event.get('type') in ('turn.failed', 'error') or event.get('is_error'):
            messages.extend(str(event.get(k, '')) for k in ('error', 'message', 'result'))
        if event.get('item', {}).get('type') == 'error':
            messages.append(str(event['item'].get('message', '')))
    text = ' '.join(messages).lower()
    codes = sorted(set(re.findall(r'(?:status(?: code)?|http|error code)[: =]+([45][0-9]{2})', text)))
    patterns = {
        'model unavailable': r'(model.{0,120}(?:not supported|not available|does not exist|not found|no access)|model_not_found)',
        'authentication or permission': r'unauthori[sz]ed|forbidden|not authenticated|authentication|permission_denied',
        'usage limit': r'rate.limit|usage.limit|quota|resource.exhausted',
        'invalid request': r'invalid.request|bad request|unsupported parameter',
        'transport': r'websocket|connection refused|connection reset|connection failed|timed out|stream disconnected',
    }
    classes = [label for label, pattern in patterns.items() if re.search(pattern, text)]
    return ', '.join([*('HTTP ' + code for code in codes), *classes]) or 'unclassified CLI error'


class CliClient:
    def __init__(self, provider, model, executable):
        self.provider, self.model, self.executable = provider, model, executable
        self.calls = []
        self.blocked = False

    async def chat(self, messages, tools):
        if self.blocked:
            raise RuntimeError('Stopped after a CLI failure')
        payload = json.dumps({'instruction': INSTRUCTION, 'messages': messages, 'tools': tools})
        # Supply the normal OS login location and transport. Repository, API credential,
        # hook, plugin and parent agent environment overrides are excluded.
        env_names = ('HOME', 'PATH', 'USER', 'LOGNAME', 'LANG', 'XDG_RUNTIME_DIR', 'SSL_CERT_FILE',
                     'SSL_CERT_DIR', 'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY')
        env = {k: os.environ[k] for k in env_names if k in os.environ}
        record = {'reported_model': None, 'usage': None}
        self.calls.append(record)
        try:
            with tempfile.TemporaryDirectory(prefix='tether-cli-turn-') as empty:
                proc = subprocess.run(command(self.executable, self.provider, self.model), input=payload,
                                      text=True, capture_output=True, cwd=empty, env=env, timeout=180)
            events = [json.loads(line) for line in proc.stdout.splitlines() if line.strip()]
            if proc.returncode:
                # Keep provider errors separate from ordinary model mistakes. Do not archive raw CLI logs.
                record['exit_code'] = proc.returncode
                record['diagnostic'] = transport_diagnostic(events, proc.stderr)
                raise RuntimeError(f"{self.provider} exited {proc.returncode} ({record['diagnostic']})")
            raw, metadata = read_turn(self.provider, events)
            record.update(metadata)
        except Exception:
            self.blocked = True
            raise
        try:
            parsed, record['surrounding_text'] = decision(raw)
            return parsed
        except ValueError:
            # Keep the model's own text (synthetic task content) so a format failure can be told apart from a
            # transport failure. Raw CLI event logs are still not archived. A format failure ends this slot only;
            # unlike a transport failure, it does not stop the remaining slots.
            record['unparsed_response'] = raw[:2000]
            raise


def run(provider, model, output, *, resume=False):
    executable = shutil.which(provider)
    if executable is None:
        raise FileNotFoundError(f'{provider} CLI is not installed')
    with tempfile.TemporaryDirectory() as cwd:
        version = subprocess.check_output([executable, '--version'], cwd=cwd, text=True).strip()
    # Alternate ordering across the two workflows in this one-repetition pilot.
    schedule = [('offboarding', 'B0'), ('offboarding', 'Ours'), ('trip', 'Ours'), ('trip', 'B0')]
    path = output / 'env.json'
    rows_path = output / 'trials.jsonl'
    if resume:
        manifest = json.loads(path.read_text())
        if (manifest['requested_model'], manifest['provider'], manifest['cli_version']) != (model, provider + '-cli', version):
            raise ValueError('Resume requires the same requested model, provider and CLI version')
        if [tuple(pair) for pair in manifest['schedule']] != schedule:
            raise ValueError('Stored pilot schedule differs from this launcher')
        records = [json.loads(line) for line in rows_path.read_text().splitlines() if line.strip()]
        manifest.setdefault('resumed_utc', []).append(datetime.now(timezone.utc).isoformat())
    else:
        output.mkdir(parents=True, exist_ok=False)
        records = []
        manifest = {'provider': provider + '-cli', 'requested_model': model, 'cli_version': version,
                    'transport': 'fresh structured-text decisions, native tools disabled',
                    'effort': 'low', 'decision_parser': 'one decision object; surrounding text ignored and recorded',
                    'source': source_identity(), 'schedule': schedule,
                    'started_utc': datetime.now(timezone.utc).isoformat(), 'finished_utc': None}
    launcher_hash = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    path.write_text(json.dumps(manifest, indent=2) + '\n')
    latest = {(r['workflow'], r['config']): r for r in records}
    with rows_path.open('a' if resume else 'x') as out:
        for workflow, config in schedule:
            previous = latest.get((workflow, config))
            if previous:
                # Only a failed CLI transport before any response can be retried.
                # An ordinary mistake and an error after any model response stay in the sample.
                if (previous['responses'] != 0 or not previous['errors'] or not previous['calls']
                        or not all(call.get('exit_code') and not call.get('usage') for call in previous['calls'])):
                    continue
            client = CliClient(provider, model, executable)
            record = trial(model, 1, workflow, config, provider=provider + '-cli', client=client)
            record.update(provider=provider + '-cli', calls=client.calls, launcher_sha256=launcher_hash,
                          attempt=(previous.get('attempt', 1) + 1) if previous else 1)
            print(json.dumps(record, sort_keys=True), file=out, flush=True)
            print(f"{provider} {workflow} {config}: exact={record['exact']}, errors={record['errors']}", flush=True)
            records.append(record)
            latest[workflow, config] = record
            if client.blocked:
                break
    manifest.update(finished_utc=datetime.now(timezone.utc).isoformat(), trials=len(latest), attempts=len(records),
                    exact=sum(r['exact'] for r in latest.values()), errors=sum(bool(r['errors']) for r in latest.values()))
    path.write_text(json.dumps(manifest, indent=2) + '\n')
    return len(latest) == len(schedule) and not manifest['errors']


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--provider', required=True, choices=['claude', 'codex'])
    parser.add_argument('--model', required=True, help='explicit model ID available on the signed-in account')
    parser.add_argument('--output', required=True, type=Path, help='new directory for the four pilot trials')
    parser.add_argument('--resume', action='store_true', help='resume missing slots and transport failures with zero responses; keep every attempt')
    args = parser.parse_args()
    logging.disable(logging.CRITICAL)
    raise SystemExit(0 if run(args.provider, args.model, args.output, resume=args.resume) else 1)
