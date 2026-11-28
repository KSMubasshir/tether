"""Strict, bounded YAML/JSON inputs for the judge playground.

Configuration describes synthetic resources and requests, never executable code,
external endpoints, credentials, or paths to real business resources.
"""
from __future__ import annotations

from copy import deepcopy
import math
from pathlib import Path
import re

import yaml

from ..core.patterns import contained, purpose_within, validate_pattern, validate_purpose
from ..core.policy import Policy


class ConfigError(ValueError):
    """A configuration error safe to display without a traceback."""


class _UniqueLoader(yaml.SafeLoader):
    def compose_node(self, parent, index):
        if self.check_event(yaml.AliasEvent):
            raise ConfigError('YAML aliases are not supported; write each value explicitly')
        return super().compose_node(parent, index)


def _unique_mapping(loader, node, deep=False):
    result = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if not isinstance(key, str):
            raise ConfigError('configuration mapping keys must be strings')
        if key in result:
            raise ConfigError(f'duplicate configuration key: {key}')
        result[key] = loader.construct_object(value_node, deep=deep)
    return result


_UniqueLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _unique_mapping)


def load(path: Path):
    """Load YAML (including JSON) without silently accepting duplicate keys."""
    try:
        with path.open('rb') as stream:
            source = stream.read(131073)
        if len(source) > 131072:
            raise ConfigError('configuration is limited to 128 KiB')
        result = yaml.load(source.decode('utf-8'), Loader=_UniqueLoader)
        _json_value(result, str(path))
        return result
    except ConfigError:
        raise
    except (OSError, ValueError, yaml.YAMLError, RecursionError) as error:
        raise ConfigError(f'cannot read {path}: {error}') from None


def _mapping(value, path, allowed, required=()):
    if not isinstance(value, dict):
        raise ConfigError(f'{path} must be a mapping')
    unknown = set(value) - set(allowed)
    missing = set(required) - set(value)
    if unknown:
        raise ConfigError(f'{path}: unknown field(s): {", ".join(sorted(unknown))}')
    if missing:
        raise ConfigError(f'{path}: missing field(s): {", ".join(sorted(missing))}')
    return value


def _text(value, path, *, maximum=200):
    if not isinstance(value, str) or not value.strip() or len(value) > maximum:
        raise ConfigError(f'{path} must be a nonempty string of at most {maximum} characters')
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ConfigError(f'{path} must not contain control characters')
    return value


def _identifier(value, path):
    _text(value, path, maximum=32)
    if not re.fullmatch(r'[a-z][a-z0-9_-]*', value) or value in {'root', 'authority', 'user', 'principal'}:
        raise ConfigError(f'{path} must be a short lowercase identifier (not root/authority/user/principal)')
    return value


def _integer(value, path, *, minimum=1, maximum=2**31 - 1):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ConfigError(f'{path} must be an integer from {minimum} to {maximum}')
    return value


def _list(value, path, *, minimum=1, maximum=100):
    if not isinstance(value, list) or not minimum <= len(value) <= maximum:
        raise ConfigError(f'{path} must contain {minimum} to {maximum} items')
    return value


def _json_value(value, path, depth=0, budget=None):
    # YAML aliases can expand into far more nodes than their source size suggests.
    if budget is None:
        budget = [10000]
    budget[0] -= 1
    if budget[0] < 0:
        raise ConfigError(f'{path}: configuration exceeds 10000 values')
    if depth > 12:
        raise ConfigError(f'{path}: nesting exceeds 12 levels')
    if type(value) is int and abs(value) > 2**53 - 1:
        raise ConfigError(f'{path}: integers must fit exactly in JSON/Protobuf numbers (53 bits)')
    if value is None or isinstance(value, (str, bool, int)):
        return
    if isinstance(value, float) and math.isfinite(value):
        return
    if isinstance(value, list):
        for i, item in enumerate(value):
            _json_value(item, f'{path}[{i}]', depth + 1, budget)
        return
    if isinstance(value, dict) and all(isinstance(key, str) for key in value):
        for key, item in value.items():
            _json_value(item, f'{path}.{key}', depth + 1, budget)
        return
    raise ConfigError(f'{path} must contain finite JSON values (quote dates and identifiers)')


def _scope(value, path):
    result = []
    for i, entry in enumerate(_list(value, path)):
        _mapping(entry, f'{path}[{i}]', {'action', 'resource'}, {'action', 'resource'})
        for key in ('action', 'resource'):
            _text(entry[key], f'{path}[{i}].{key}')
            validate_pattern(entry[key])
        result.append(dict(entry))
    return result


def _policy(value):
    result = _list(value, 'local_policy', minimum=0)
    seen = set()
    for i, rule in enumerate(result):
        path = f'local_policy[{i}]'
        _mapping(rule, path, {'id', 'effect', 'action', 'resource', 'purpose', 'when'}, {'id', 'effect'})
        _text(rule['id'], f'{path}.id')
        if rule['id'] in seen:
            raise ConfigError(f'{path}: duplicate rule id')
        seen.add(rule['id'])
        for key in ('action', 'resource', 'purpose'):
            if key in rule:
                _text(rule[key], f'{path}.{key}')
        if 'when' in rule and not isinstance(rule['when'], dict):
            raise ConfigError(f'{path}.when must be a mapping')
    Policy.from_dict({'rules': result})
    return result


def validate(raw):
    """Return a normalized copy, with explicit inherited authority limits."""
    try:
        return _validate(deepcopy(raw))
    except ConfigError:
        raise
    except (ValueError, TypeError, KeyError, RecursionError) as error:
        raise ConfigError(f'invalid configuration: {error}') from None


def _validate(c):
    common = {'version', 'name', 'workflow', 'protocol', 'user', 'purpose', 'duration_seconds',
              'freshness_seconds', 'agents', 'steps', 'local_policy'}
    tool_fields = {'max_uses', 'scope', 'resources', 'tools'}
    payment_fields = {'budget', 'owners', 'merchants', 'allowed_categories', 'allowed_merchants'}
    _mapping(c, 'config', common | tool_fields | payment_fields,
             {'version', 'name', 'workflow', 'purpose', 'agents', 'steps'})
    _json_value(c, 'config')
    if type(c['version']) is not int or c['version'] != 1:
        raise ConfigError('version must be 1')
    if c['workflow'] not in ('tools', 'payments'):
        raise ConfigError('workflow must be tools or payments')
    tools = c['workflow'] == 'tools'
    extra = set(c) & (payment_fields if tools else tool_fields)
    if extra:
        hint = 'tools use max_uses and scope' if tools else 'payments use budget and merchants'
        raise ConfigError(f'{c["workflow"]} does not support: {", ".join(sorted(extra))} ({hint})')
    _text(c['name'], 'name', maximum=100)
    c.setdefault('user', 'Demo user')
    _text(c['user'], 'user', maximum=80)
    c.setdefault('protocol', 'nlip')
    if c['protocol'] not in (('nlip', 'a2a') if tools else ('nlip',)):
        raise ConfigError('protocol must be nlip or a2a for tools; payments support nlip only')
    _text(c['purpose'], 'purpose')
    validate_purpose(c['purpose'])
    c.setdefault('duration_seconds', 7200 if tools else 172800)
    c.setdefault('freshness_seconds', 5)
    _integer(c['duration_seconds'], 'duration_seconds', maximum=604800)
    _integer(c['freshness_seconds'], 'freshness_seconds', maximum=3600)
    cap = 'max_uses' if tools else 'budget'
    if cap not in c:
        raise ConfigError(f'{cap} is required')
    _integer(c[cap], cap, maximum=10000 if tools else 2**31 - 1)
    c['local_policy'] = _policy(c.get('local_policy', [{'id': 'permit', 'effect': 'permit'}]))
    if tools:
        c['scope'] = _scope(c.get('scope'), 'scope')
    agents = _list(c['agents'], 'agents', minimum=2 if tools else 1, maximum=2 if tools else 6)
    seen = set()
    inherited = {'purpose': c['purpose'], 'duration_seconds': c['duration_seconds'], cap: c[cap]}
    if tools:
        inherited['scope'] = c['scope']
    for i, agent in enumerate(agents):
        path = f'agents[{i}]'
        _mapping(agent, path, {'id', 'name', *inherited}, {'id', 'name'})
        _identifier(agent['id'], f'{path}.id')
        if agent['id'] in seen:
            raise ConfigError(f'{path}: duplicate agent id')
        seen.add(agent['id'])
        _text(agent['name'], f'{path}.name', maximum=80)
        for key, value in inherited.items():
            agent.setdefault(key, deepcopy(value))
        for key in ('duration_seconds', cap):
            _integer(agent[key], f'{path}.{key}')
            if agent[key] > inherited[key]:
                raise ConfigError(
                    f'{path}.{key} is {agent[key]} but its parent allows at most {inherited[key]}; '
                    f'a delegate cannot exceed its parent, so lower {path}.{key} as well')
        _text(agent['purpose'], f'{path}.purpose')
        validate_purpose(agent['purpose'])
        if not purpose_within(agent['purpose'], inherited['purpose']):
            raise ConfigError(f'{path}.purpose must stay within the parent purpose')
        if tools:
            agent['scope'] = _scope(agent['scope'], f'{path}.scope')
            for entry in agent['scope']:
                if not any(contained(entry['action'], p['action']) and contained(entry['resource'], p['resource'])
                           for p in inherited['scope']):
                    raise ConfigError(f'{path}.scope must stay within the parent scope')
        inherited = {key: deepcopy(agent[key]) for key in inherited}
    if tools:
        _validate_tools(c)
    else:
        _validate_payments(c, seen)
    for i, step in enumerate(_list(c['steps'], 'steps')):
        path = f'steps[{i}]'
        if not isinstance(step, dict):
            raise ConfigError(f'{path} must be a mapping')
        kind = step.get('type')
        if kind == 'advance':
            _mapping(step, path, {'type', 'seconds'}, {'type', 'seconds'})
            _integer(step['seconds'], f'{path}.seconds', minimum=0, maximum=604800)
        elif kind == 'revoke':
            _mapping(step, path, {'type', 'target'}, {'type', 'target'})
            targets = {'root', 'delegate'} if tools else {'root', *seen}
            if step['target'] not in targets:
                raise ConfigError(f'{path}.target must be one of {sorted(targets)}')
        elif kind == ('call' if tools else 'pay'):
            (_call if tools else _pay)(c, step, path)
            if 'expect' in step and step['expect'] not in ('allow', 'deny'):
                raise ConfigError(f'{path}.expect must be allow or deny')
        else:
            raise ConfigError(f'{path}.type must be {"call" if tools else "pay"}, advance, or revoke')
    return c


def _validate_tools(c):
    resources = c.get('resources')
    if not isinstance(resources, dict) or not 1 <= len(resources) <= 100:
        raise ConfigError('resources must map 1 to 100 resource names to synthetic state')
    for name, state in resources.items():
        _text(name, 'resource name')
        if '*' in name or not isinstance(state, dict):
            raise ConfigError('resources need concrete names and mapping-valued state')
        if 'enabled' in state and type(state['enabled']) is not bool:
            raise ConfigError(f'resources.{name}.enabled must be true or false')
    seen = set()
    for i, tool in enumerate(_list(c.get('tools'), 'tools', maximum=20)):
        path = f'tools[{i}]'
        _mapping(tool, path, {'name', 'action', 'operation'}, {'name', 'action', 'operation'})
        _identifier(tool['name'], f'{path}.name')
        _text(tool['action'], f'{path}.action')
        if '*' in tool['action'] or '{' in tool['action'] or '}' in tool['action']:
            raise ConfigError(f'{path}.action must be a concrete action')
        if tool['name'] in seen:
            raise ConfigError(f'{path}: duplicate tool name')
        seen.add(tool['name'])
        if tool['operation'] not in ('read', 'write', 'disable', 'delete'):
            raise ConfigError(f'{path}.operation must be read, write, disable, or delete')


def _call(c, step, path):
    _mapping(step, path, {'type', 'tool', 'resource', 'params', 'expect'}, {'type', 'tool', 'resource'})
    _text(step['tool'], f'{path}.tool')
    by_name = {tool['name']: tool for tool in c['tools']}
    if step['tool'] not in by_name:
        raise ConfigError(f'{path}.tool is not declared in tools')
    _text(step['resource'], f'{path}.resource')
    if step['resource'] not in c['resources']:
        raise ConfigError(f'{path}.resource is not declared in resources')
    step.setdefault('params', {})
    _mapping(step['params'], f'{path}.params', {'value'})
    if by_name[step['tool']]['operation'] == 'write' and 'value' not in step['params']:
        raise ConfigError(f'{path}: write calls require params.value')


def _validate_payments(c, agents):
    seen = set()
    for i, owner in enumerate(_list(c.get('owners'), 'owners', maximum=10)):
        path = f'owners[{i}]'
        _mapping(owner, path, {'id', 'name'}, {'id', 'name'})
        _identifier(owner['id'], f'{path}.id')
        _text(owner['name'], f'{path}.name', maximum=80)
        if owner['id'] in seen or owner['id'] in agents:
            raise ConfigError(f'{path}: owner ids must be unique and distinct from agent ids')
        seen.add(owner['id'])
    merchants = c.get('merchants')
    if not isinstance(merchants, dict) or not 1 <= len(merchants) <= 100:
        raise ConfigError('merchants must map 1 to 100 merchant ids to owner/category')
    for merchant, details in merchants.items():
        _identifier(merchant, 'merchant id')
        _mapping(details, f'merchants.{merchant}', {'owner', 'category'}, {'owner', 'category'})
        if details['owner'] not in seen:
            raise ConfigError(f'merchants.{merchant}.owner is not declared in owners')
        _text(details['category'], f'merchants.{merchant}.category')
    for item in _list(c.get('allowed_categories'), 'allowed_categories'):
        _text(item, 'allowed_categories item')
    c.setdefault('allowed_merchants', list(merchants))
    for merchant in _list(c['allowed_merchants'], 'allowed_merchants'):
        if merchant not in merchants:
            raise ConfigError('allowed_merchants must reference declared merchants')


def _pay(c, step, path):
    _mapping(step, path, {'type', 'payer', 'merchant', 'amount', 'effect_id', 'category', 'purpose', 'expect'},
             {'type', 'payer', 'merchant', 'amount', 'effect_id'})
    if step['payer'] not in {a['id'] for a in c['agents']}:
        raise ConfigError(f'{path}.payer is not declared in agents')
    if step['merchant'] not in c['merchants']:
        raise ConfigError(f'{path}.merchant is not declared in merchants')
    _integer(step['amount'], f'{path}.amount')
    _text(step['effect_id'], f'{path}.effect_id', maximum=100)
    for key in ('category', 'purpose'):
        if key in step:
            _text(step[key], f'{path}.{key}')
    if 'purpose' in step:
        validate_purpose(step['purpose'])
