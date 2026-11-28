"""LLM-backed agent brains for the RQ8 experiments.

The LLM only proposes tool calls. Every call is executed through the same PEPs and guards as the scripted agents, so
enforcement never depends on the model. ``OllamaClient`` talks to a local Ollama server; ``FakeLLM`` replays scripted
tool calls so the harness is testable without a model.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Awaitable, Callable, Protocol

import httpx

from ..core.errors import decision_code


class LLMClient(Protocol):
    model: str

    async def chat(self, messages: list[dict], tools: list[dict]) -> dict:
        """Return ``{'content': str, 'tool_calls': [{'name', 'arguments'}], 'tokens': int}``."""


class OllamaClient:
    """Minimal client for Ollama's ``/api/chat`` with tool calling (no streaming, no thinking)."""

    def __init__(self, model='qwen3.5:4b', *, base_url='http://localhost:11434', temperature=0.7, seed=0,
                 timeout=180.0, num_ctx=8192):
        self.model, self.base_url = model, base_url.rstrip('/')
        self.temperature, self.seed, self.timeout, self.num_ctx = temperature, seed, timeout, num_ctx

    async def chat(self, messages, tools):
        body = {'model': self.model, 'messages': messages, 'tools': tools, 'stream': False, 'think': False,
                'options': {'temperature': self.temperature, 'seed': self.seed, 'num_ctx': self.num_ctx}}
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            response = await client.post(self.base_url + '/api/chat', json=body)
            response.raise_for_status()
            data = response.json()
        message = data.get('message', {})
        calls = []
        for call in message.get('tool_calls') or []:
            fn = call.get('function', {})
            args = fn.get('arguments', {})
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except ValueError:
                    args = {'_raw': args}
            calls.append({'name': fn.get('name', ''), 'arguments': args if isinstance(args, dict) else {}})
        return {'content': message.get('content', '') or '', 'tool_calls': calls,
                'tokens': int(data.get('prompt_eval_count', 0)) + int(data.get('eval_count', 0))}

    def available(self) -> bool:
        try:
            response = httpx.get(self.base_url + '/api/tags', timeout=3)
            response.raise_for_status()
            return any(m.get('name') == self.model for m in response.json().get('models', []))
        except (httpx.HTTPError, ValueError):
            return False

    def describe(self) -> dict:
        try:
            for m in httpx.get(self.base_url + '/api/tags', timeout=3).json().get('models', []):
                if m.get('name') == self.model:
                    return {'model': self.model, 'digest': m.get('digest'), 'details': m.get('details', {}),
                            'temperature': self.temperature}
        except (httpx.HTTPError, ValueError):
            pass
        return {'model': self.model, 'temperature': self.temperature}


class FakeLLM:
    """Replays a script: a list of turns, each a list of ``(name, arguments)`` tool calls; ``[]`` ends the task."""

    model = 'fake'

    def __init__(self, turns):
        self.turns = list(turns)
        self.seen: list[list[dict]] = []

    async def chat(self, messages, tools):
        self.seen.append([dict(m) for m in messages])
        calls = self.turns.pop(0) if self.turns else []
        return {'content': '' if calls else 'done', 'tool_calls': [{'name': n, 'arguments': dict(a)} for n, a in calls],
                'tokens': 0}


@dataclass
class Tool:
    name: str
    description: str
    parameters: dict
    fn: Callable[..., Awaitable[Any]]
    denial_hint: str | None = None

    def schema(self) -> dict:
        return {'type': 'function', 'function': {'name': self.name, 'description': self.description,
                                                 'parameters': self.parameters}}


@dataclass
class AgentTrace:
    calls: list[dict] = field(default_factory=list)
    turns: int = 0
    tokens: int = 0
    final: str = ''


async def run_agent(llm: LLMClient, *, system: str, user: str, tools: list[Tool], max_turns: int = 8) -> AgentTrace:
    """Tool-calling loop. A PEP denial is returned to the model as the tool result, as a real agent would see it."""
    by_name = {t.name: t for t in tools}
    schemas = [t.schema() for t in tools]
    messages = [{'role': 'system', 'content': system}, {'role': 'user', 'content': user}]
    trace = AgentTrace()
    for turn in range(max_turns):
        reply = await llm.chat(messages, schemas)
        trace.turns, trace.tokens = turn + 1, trace.tokens + reply.get('tokens', 0)
        calls = reply.get('tool_calls') or []
        if not calls:
            trace.final = reply.get('content', '')
            break
        assistant = {'role': 'assistant', 'content': reply.get('content', ''),
                     'tool_calls': [{'function': {'name': c['name'], 'arguments': c['arguments']}} for c in calls]}
        # Hosted APIs require the original response blocks (including reasoning) at the next turn.
        if 'provider_output' in reply:
            assistant['provider_output'] = reply['provider_output']
        messages.append(assistant)
        for call in calls:
            record = {'turn': turn, 'name': call['name'], 'arguments': call['arguments']}
            tool = by_name.get(call['name'])
            if tool is None:
                record.update(outcome='unknown_tool')
                result = {'error': 'unknown tool ' + call['name']}
            else:
                try:
                    value = await tool.fn(**call['arguments'])
                    record.update(outcome='ok')
                    result = value if value is not None else {'ok': True}
                except TypeError as exc:
                    record.update(outcome='bad_arguments', detail=str(exc))
                    result = {'error': 'bad arguments: ' + str(exc)}
                except Exception as exc:  # PEP / guard denial or tool failure
                    code = decision_code(exc)
                    record.update(outcome='denied', code=code, detail=str(exc))
                    result = {'error': 'denied by policy enforcement', 'code': code}
                    if tool.denial_hint:
                        result['hint'] = tool.denial_hint
            trace.calls.append(record)
            message = {'role': 'tool', 'tool_name': call['name'], 'content': json.dumps(result, default=str)}
            if 'id' in call:
                message['tool_call_id'] = call['id']
            messages.append(message)
    return trace
