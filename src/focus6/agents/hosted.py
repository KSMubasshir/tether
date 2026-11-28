"""Native hosted tool calling for the ordinary-task comparison."""
import json
import os
from itertools import groupby

import httpx


ENDPOINTS = {
    'anthropic': ('ANTHROPIC_API_KEY', 'https://api.anthropic.com/v1/messages'),
    'openai': ('OPENAI_API_KEY', 'https://api.openai.com/v1/responses'),
}


def _anthropic_request(messages, tools):
    history = []
    for role, group in groupby(messages[1:], key=lambda m: m['role']):
        if role == 'tool':
            history.append({'role': 'user', 'content': [
                {'type': 'tool_result', 'tool_use_id': m['tool_call_id'], 'content': m['content']} for m in group
            ]})
        elif role == 'assistant':
            history.extend({'role': role, 'content': m['provider_output']} for m in group)
        else:
            history.extend({'role': role, 'content': m['content']} for m in group)
    return {'system': messages[0]['content'], 'messages': history, 'tools': [
        {'name': t['function']['name'], 'description': t['function']['description'],
         'input_schema': t['function']['parameters']} for t in tools
    ]}


def _openai_request(messages, tools):
    history = []
    for m in messages[1:]:
        if m['role'] == 'assistant':
            history.extend(m['provider_output'])
        elif m['role'] == 'tool':
            history.append({'type': 'function_call_output', 'call_id': m['tool_call_id'], 'output': m['content']})
        else:
            history.append({'role': m['role'], 'content': m['content']})
    return {'instructions': messages[0]['content'], 'input': history, 'store': False,
            'include': ['reasoning.encrypted_content'],
            'tools': [{'type': 'function', **t['function'], 'strict': False} for t in tools]}


class HostedClient:
    def __init__(self, provider, model, *, max_output_tokens=4096, transport=None):
        if max_output_tokens < 1:
            raise ValueError('max_output_tokens must be positive')
        self.provider, self.model, self.max_output_tokens = provider, model, max_output_tokens
        variable, self.endpoint = ENDPOINTS[provider]
        self._key = os.environ.get(variable)
        if not self._key:
            raise ValueError(f'{variable} is required for the {provider} API')
        self._transport = transport
        self.requests = []

    async def chat(self, messages, tools):
        if self.provider == 'anthropic':
            body = _anthropic_request(messages, tools)
            body['max_tokens'] = self.max_output_tokens
            headers = {'x-api-key': self._key, 'anthropic-version': '2023-06-01'}
        else:
            body = _openai_request(messages, tools)
            body['max_output_tokens'] = self.max_output_tokens
            headers = {'Authorization': f'Bearer {self._key}'}
        body['model'] = self.model
        async with httpx.AsyncClient(timeout=180, transport=self._transport) as client:
            response = await client.post(self.endpoint, headers=headers, json=body)
            response.raise_for_status()
            data = response.json()
        usage = data['usage']
        self.requests.append({'model': data['model'], 'usage': usage})
        if self.provider == 'anthropic':
            if data['stop_reason'] in ('max_tokens', 'model_context_window_exceeded', 'pause_turn'):
                raise RuntimeError(f"Incomplete Anthropic response ({data['stop_reason']})")
            blocks = data['content']
            calls = [{'name': b['name'], 'arguments': b['input'], 'id': b['id']}
                     for b in blocks if b['type'] == 'tool_use']
            content = ''.join(b['text'] for b in blocks if b['type'] == 'text')
            tokens = sum(usage.get(k, 0) for k in ('input_tokens', 'cache_creation_input_tokens',
                                                   'cache_read_input_tokens', 'output_tokens'))
        else:
            if data['status'] != 'completed':
                raise RuntimeError(f"Incomplete OpenAI response ({data['status']})")
            blocks = data['output']
            calls = [{'name': b['name'], 'arguments': json.loads(b['arguments']), 'id': b['call_id']}
                     for b in blocks if b['type'] == 'function_call']
            content = ''.join(part['text'] for b in blocks if b['type'] == 'message'
                              for part in b['content'] if part['type'] == 'output_text')
            tokens = usage['total_tokens']
        return {'content': content, 'tool_calls': calls, 'provider_output': blocks, 'tokens': tokens}
