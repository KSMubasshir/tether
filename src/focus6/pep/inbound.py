"""NLIP admission middleware for a PEP (§5.3 and §5.10)."""
import json
from contextvars import ContextVar

current_task_context = ContextVar("focus6_task_context", default=None)

from nlip_sdk.nlip import NLIP_Message
from starlette.responses import JSONResponse

from ..core.authorize import check_chain, EvalOptions
from ..core.errors import MandateError, decision_code
from ..core.grant import decode_chain
from ..core.canonical import decode_compact
from ..core.pop import SQLiteReplayCache, POP_PREFIX
from ..core.request import Request
from ..core.verify import VerifiedChain
from ..core.patterns import matches
from ..lease.live import verify_live, verify_object
from ..eval.heartbeat import verify_heartbeats
from ..nlip.binding import (SUB_MANDATE, SUB_DELEGATION, SUB_POP, SUB_LEASE, SUB_RECEIPT,
    add_token, control_response, denial_message, digest_of, echo_tokens,
    labelled_json, single_token, validate_single_tokens)


def uses_leases(config):
    """Configurations whose verifiers require a stapled liveness lease (Tether, A-ledger)."""
    return config is None or config.name in ('Ours', 'A-ledger')


def uses_heartbeats(config):
    return config is not None and config.name == 'B5'


class AdmissionTimeError(MandateError, ValueError):
    """A protocol-coded validity error, also catchable as a credential ValueError."""


def check_admission_time(config, ctx, chain, lease, *, contexts, clock, max_age, skew, check_grants=True):
    """Sample validity and any observed revocation at the admission boundary."""
    push_only = config is not None and config.name == 'A-push'
    epoch = contexts.epoch(chain[0].gid) if uses_leases(config) or push_only else None
    now = clock() if callable(clock) else clock.now()
    if now >= ctx.expires or (check_grants and any(now >= g.exp or now + skew < g.nbf for g in chain)):
        raise AdmissionTimeError('EXPIRED', 'task or grant outside its validity interval')
    if uses_leases(config):
        try:
            verify_live(lease, chain=chain, authority_key=chain[0].d['status']['key'],
                        now=now, max_age=max_age, skew=skew, min_epoch=epoch)
        except (ValueError, KeyError, TypeError) as exc:
            raise AdmissionTimeError('LEASE_STALE', 'missing, stale or invalid path lease') from exc
    elif uses_heartbeats(config):
        verify_heartbeats(lease, chain=chain, authority_key=chain[0].d['status']['key'],
                          now=now, window=max_age, skew=skew)
    elif push_only and epoch:
        raise MandateError('LEASE_REVOKED', 'revocation push observed')
    return now


class InboundPEP:
    """Authenticate and bind incoming authority before invoking the application.

    ``worker_for`` is trusted scheduler state; ``authorities`` maps root grant
    hashes to trusted authority public keys for revocation notifications.
    """
    def __init__(self, app, *, verifier, freshness, policy, contexts, replay, audit, worker_for, ledger=None, authorities=None, config=None):
        if not isinstance(replay, SQLiteReplayCache):
            raise ValueError('durable replay cache required')
        self.app, self.verifier, self.freshness, self.policy = app, verifier, freshness, policy
        self.contexts, self.replay, self.audit, self.worker_for, self.ledger = contexts, replay, audit, worker_for, ledger
        self.authorities = authorities if authorities is not None else {}
        self.config = config

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http' or scope['method'] != 'POST' or scope['path'] not in ('/nlip/', '/revocations'):
            return await self.app(scope, receive, send)
        chunks = []
        while True:
            part = await receive()
            if part['type'] != 'http.request':
                self.audit.append('decision', decision='deny', rule='disconnected')
                return
            chunks.append(part.get('body', b''))
            if not part.get('more_body'):
                break
        raw, msg, digest = b''.join(chunks), None, None
        try:
            data = json.loads(raw)
            if scope['path'] == '/revocations':
                root = data['root']
                body = verify_object(data, self.authorities[root])
                if set(body) != {'root', 'epoch'}:
                    raise ValueError('invalid notification')
                self.contexts.observe_epoch(root, body['epoch'])
                self.audit.append('push', decision='allow', root=root, epoch=body['epoch'])
                return await JSONResponse({'ok': True})(scope, receive, send)
            data = {k.lower(): v for k, v in data.items()}
            if 'submessages' in data:
                data['submessages'] = [{k.lower(): v for k, v in sm.items()} for sm in data['submessages']]
            msg = NLIP_Message.model_validate(data)
            validate_single_tokens(msg)
            intent, query = labelled_json(msg, 'intent'), labelled_json(msg, 'query')
            if str(data.get('messagetype', '')).lower() == 'control' and query:
                operation = query.get('query')
                if operation == 'mandate.requirements':
                    action = query['action']
                    response = control_response({'action': action, 'max_age': self.freshness.max_age(action)})
                elif operation == 'mandate.step_up':
                    action = query.get('action', '')
                    response = control_response({'action': action, 'decision': 'escalate', 'reason': 'additional approval required'})
                else:
                    raise ValueError('unsupported control request')
                self.audit.append('control', decision='allow', action=action)
                echo_tokens(msg, response)
                return await JSONResponse(response.to_dict())(scope, receive, send)
            if not isinstance(intent, dict) or self.policy is None:
                raise ValueError('intent and local policy required')
            req = Request(intent['action'], intent['resource'], intent.get('params', {}), intent['purpose'])
            delegation = single_token(msg, SUB_DELEGATION)
            mandate = single_token(msg, SUB_MANDATE)
            if bool(delegation) == bool(mandate):
                raise ValueError('exactly one mandate or delegation required')
            token = delegation or mandate
            pop = single_token(msg, SUB_POP, required=True)
            cfg = self.config
            lease = single_token(msg, SUB_LEASE, required=uses_leases(cfg) or uses_heartbeats(cfg))
            if isinstance(lease, str):
                lease = json.loads(lease)
            digest = digest_of(msg)
            chain = decode_chain(token)
            ambient = self.config is not None and self.config.name in ('B0', 'B1')
            max_age = None if ambient else self.freshness.max_age(req.action)
            if ambient:
                root = chain[0]
                if self.config.name == 'B1':
                    if (not root.signature_ok() or self.verifier.clock() >= root.exp or
                        not all(any(a.covers(root.iss, s['action'], s['resource']) for a in self.verifier.anchors) for s in root.scope)):
                        raise ValueError('invalid bearer root')
                    if not any(matches(s['action'], req.action) and matches(s['resource'], req.resource) for s in root.scope):
                        raise MandateError('OUT_OF_SCOPE', 'bearer root scope denied')
                chain = [root]
                vc = VerifiedChain(chain)
            else:
                vc = self.verifier.verify(chain, live_lease=lease if uses_leases(cfg) else None, max_age=max_age, pop=pop, msg_digest=digest, replay=self.replay, proof_by_issuer=bool(delegation), min_epoch=self.contexts.epoch(chain[0].gid), require_live=uses_leases(cfg))
                if uses_heartbeats(cfg):
                    verify_heartbeats(lease, chain=chain, authority_key=chain[0].d['status']['key'], now=self.verifier.clock(), window=max_age, skew=self.verifier.options.clock_skew)
                if cfg is not None and cfg.name == 'A-push' and self.contexts.epoch(chain[0].gid):
                    # Pushes carry only (root, epoch): any observed revocation lapses the whole root.
                    raise MandateError('LEASE_REVOKED', 'revocation push observed')
            pop_body = decode_compact(POP_PREFIX, pop)
            if not ambient:
                code, reasons = check_chain(vc, req, EvalOptions())
                if code != 'PERMIT':
                    raise MandateError(code, '; '.join(reasons))
            if not (ambient and self.config.name == 'B0'):
                local = self.policy.evaluate(req, root=vc.root, holder=vc.holder)
                if local.conflict:
                    raise Escalate('local policy conflict', local.matched)
                if local.final != 'permit':
                    raise MandateError('LOCAL_POLICY_DENY', 'local policy denied')
            expires = min(g.exp for g in vc.grants)
            if ambient and self.config.name == 'B0':
                expires = max(expires, self.verifier.clock() + 3600)
            ctx = self.contexts.bind(root=vc.root, conversation=msg.extract_conversation_token(), chain_ids=vc.gids, expires=expires, worker=self.worker_for(scope))
            self.contexts.save_credentials(ctx.handle, worker=ctx.worker, chain=chain, lease=lease)
            admitted_at = check_admission_time(cfg, ctx, chain, lease, contexts=self.contexts,
                clock=self.verifier.clock, max_age=max_age, skew=self.verifier.options.clock_skew,
                check_grants=not ambient and self.verifier.options.check_time)
            scope.setdefault('state', {})['task_context'] = ctx.handle
            entry = self.audit.append('recv', req=digest, admitted_at=admitted_at, task_context=ctx.handle, chain_id=vc.gids[-1], chain_ids=vc.gids, epoch=lease.get('epoch') if isinstance(lease, dict) else None, decision='allow', rule='PERMIT', **{'from': pop_body['kid'], 'client_head': pop_body['lh']})
        except Exception as exc:
            is_escalation = isinstance(exc, Escalate)
            verdict = 'escalate' if is_escalation else 'deny'
            code = 'ESCALATE' if is_escalation else decision_code(exc)
            self.audit.append('decision', req=digest, decision=verdict, rule=code, code=code, reason=str(exc))
            result = {'decision': verdict, 'code': code, 'reason': str(exc)}
            if is_escalation:
                result['witness'] = exc.witness
            response = denial_message(result)
            if msg is not None:
                echo_tokens(msg, response)
            return await JSONResponse(response.to_dict())(scope, receive, send)

        messages = []
        async def buffered_send(message):
            messages.append(message)
        delivered = False
        async def replay_receive():
            nonlocal delivered
            if not delivered:
                delivered = True
                return {'type': 'http.request', 'body': raw, 'more_body': False}
            return {'type': 'http.disconnect'}
        try:
            binding = current_task_context.set(ctx.handle)
            try:
                await self.app(scope, replay_receive, buffered_send)
            finally:
                current_task_context.reset(binding)
            start = next(m for m in messages if m['type'] == 'http.response.start')
            body = b''.join(m.get('body', b'') for m in messages if m['type'] == 'http.response.body')
            response = NLIP_Message.model_validate_json(body)
            echo_tokens(msg, response)
            entry = self.audit.append('respond', req=digest, task_context=ctx.handle, chain_id=vc.gids[-1], chain_ids=vc.gids, decision='allow', rule='response')
            if self.audit.enabled:
                add_token(response, SUB_RECEIPT, self.audit.receipt(entry, digest))
            await JSONResponse(response.to_dict(), status_code=start['status'])(scope, receive, send)
        except Exception:
            self.audit.append('decision', req=digest, decision='deny', rule='application_error')
            await JSONResponse({'error': 'invalid upstream response'}, status_code=502)(scope, receive, send)


class Escalate(Exception):
    def __init__(self, reason, witness):
        super().__init__(reason)
        self.witness = witness
