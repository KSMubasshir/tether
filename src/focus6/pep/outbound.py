"""Guarded tool dispatch and delegated outbound messages (§5.3–5.5)."""
from ..authority.service import proof
from ..audit import verify_receipt
from ..core.authorize import authorize, check_chain, EvalOptions, Decision
from ..core.errors import Denied, MandateError, decision_code
from ..core.grant import issue, encode_chain
from ..core.request import Request
from ..core.verify import VerifiedChain
from ..core.grant import decode_chain
from .inbound import check_admission_time, uses_leases, uses_heartbeats
from ..nlip.binding import (SUB_DELEGATION, SUB_MANDATE, SUB_LEASE, SUB_RECEIPT, add_token,
                            build_message, digest_of, sign_message, tokens, labelled_json)
from nlip_sdk.nlip import NLIP_Message


class ToolGuard:
    """One worker's guarded client; credentials come exclusively from the PEP store."""
    def __init__(self, client, *, contexts, handle, worker, freshness, policy, clock, tool_map, audit, refresh=None, ledger=None, usage_guard=None, skew=1, config=None, exchange=None):
        self.client, self.contexts, self.handle, self.worker = client, contexts, handle, worker
        self.freshness, self.policy = freshness, policy
        self.clock, self.tool_map, self.audit, self.refresh, self.ledger, self.skew = clock, tool_map, audit, refresh, ledger, skew
        self.usage_guard = usage_guard
        self.config = config
        self.exchange = exchange  # B2: async (chain) -> token for the resource's audience
        self._resource_chain = None

    async def _invoke(self, name, arguments, admission):
        fields = {k: admission['data'][k] for k in ('effect_id', 'task_context', 'chain_ids')}
        fields['admission_seq'] = admission['seq']
        try:
            result = await self.client.call_tool(name, arguments)
        except BaseException:
            self.audit.append('tool_result', outcome='unknown', **fields)
            raise
        self.audit.append('tool_result', outcome='returned', **fields)
        return result

    async def call_tool(self, name, arguments):
        chain = []
        admission = None
        try:
            if self.config is not None and self.config.name in ('B0','B1'):
                now = self.clock() if callable(self.clock) else self.clock.now()
                admission = self.audit.append('tool', task_context=self.handle, admitted_at=now,
                    chain_ids=[], decision='allow', reason='baseline ambient tool privilege',
                    rule='PERMIT', effect_id=name + ':' + str(arguments.get('user', '')))
                return await self._invoke(name, arguments, admission)
            ctx = self.contexts.get(self.handle, worker=self.worker)
            chain, lease = self.contexts.credentials(self.handle, worker=self.worker)
            b2 = self.config is not None and self.config.name == 'B2'
            if b2:
                # B2: the session token names this PEP as audience; exchange it per hop for the resource.
                if self.audit.identity.did not in (chain[-1].aud or []) and chain[-1].sub != self.audit.identity.did:
                    raise ValueError('PEP is not the audience of the session token')
                if self._resource_chain is None:
                    if self.exchange is None:
                        raise ValueError('B2 requires a token exchange for the resource')
                    try:
                        self._resource_chain = decode_chain(await self.exchange(chain))
                    except Exception as exc:
                        raise MandateError('LEASE_REFRESH_REFUSED', 'token exchange refused') from exc
                chain = self._resource_chain
            elif chain[-1].sub != self.audit.identity.did:
                raise ValueError('PEP does not hold the context authority')
            spec = self.tool_map[name]
            req = Request(spec['action'], spec['resource'].format_map(arguments), dict(arguments), chain[-1].purpose)
            age = self.freshness.max_age(req.action)
            def check_time():
                return check_admission_time(self.config, ctx, chain, lease, contexts=self.contexts,
                                            clock=self.clock, max_age=age, skew=self.skew)
            try:
                check_time()
            except MandateError as stale:
                if stale.code != 'LEASE_STALE' or self.refresh is None:
                    raise
                try:
                    lease = await self.refresh(chain)
                except Exception as exc:
                    raise MandateError('LEASE_REFRESH_REFUSED', 'authority refused or could not refresh the path lease') from exc
                check_time()
                self.contexts.save_credentials(self.handle, worker=self.worker, chain=chain, lease=lease)
            if self.policy is None:
                raise ValueError('local policy required')
            policy_result = self.policy.evaluate(req, root=chain[0].iss, holder=chain[-1].sub)
            if policy_result.conflict:
                raise MandateError('ESCALATE', 'local policy conflict')
            if policy_result.final != 'permit':
                raise MandateError('POLICY_DENY', 'local policy denied the effect')
            has_uses = any(c['type'] == 'max_uses' for g in chain for c in g.caveats)
            if has_uses and self.usage_guard is None:
                raise MandateError('BUDGET_EXCEEDED', 'durable use guard required')
            if has_uses:
                if any(c['type'] == 'budget' for g in chain for c in g.caveats):
                    raise MandateError('BUDGET_EXCEEDED', 'budget escrow required')
                code, reasons = check_chain(VerifiedChain(chain), req, EvalOptions())
                dec = Decision(code == 'PERMIT', code, reasons)
            else:
                dec = authorize([VerifiedChain(chain)], req, ledger=self.ledger, policy=self.policy)
            if not dec.allowed:
                raise Denied(dec)
            def admit():
                # Accounting may have waited for a remote reservation. This is the
                # admission point, after the durable debit and just before dispatch.
                nonlocal admission
                admitted_at = check_time()
                admission = self.audit.append('tool', admitted_at=admitted_at, task_context=ctx.handle,
                    chain_id=ctx.chain_ids[-1], chain_ids=list(ctx.chain_ids),
                    epoch=lease.get('epoch') if isinstance(lease, dict) else None,
                    decision='allow', rule=dec.code, action=req.action, resource=req.resource,
                    effect_id=arguments.get('effect_id', name + ':' + str(arguments.get('user', ''))))

            async def dispatch():
                return await self._invoke(name, arguments, admission)

            if has_uses:
                return await self.usage_guard.execute(chain, dispatch, before_dispatch=admit)
            admit()
            return await dispatch()
        except Exception as exc:
            if admission is None:
                self.audit.append('tool', task_context=self.handle, chain_id=chain[-1].gid if chain else None, chain_ids=[g.gid for g in chain], decision='deny', rule=decision_code(exc), code=decision_code(exc), reason=str(exc), effect_id=arguments.get('effect_id', name) if isinstance(arguments, dict) else name)
            raise


class Delegator:
    """Register an attenuated child and send it with a sender-bound PoP."""
    def __init__(self, *, contexts, handle, worker, identity, network, audit, clock, source, config=None):
        self.contexts, self.handle, self.worker = contexts, handle, worker
        self.identity, self.network, self.audit, self.clock, self.source = identity, network, audit, clock, source
        self.config = config

    async def send(self, *, receiver, url, scope, intent, conversation, text='Delegated request'):
        chain = []
        try:
            chain, parent_lease = self.contexts.credentials(self.handle, worker=self.worker)
            cfg = self.config
            ambient = cfg is not None and cfg.name in ('B0', 'B1')
            b2 = cfg is not None and cfg.name == 'B2'
            if b2:
                if self.identity.did not in (chain[-1].aud or []) and chain[-1].sub != self.identity.did:
                    raise ValueError('PEP is neither holder nor audience of the session token')
            elif not ambient and chain[-1].sub != self.identity.did:
                raise ValueError('PEP is not the holder')
            authority = chain[0].d['status']['url'].rstrip('/')
            async with self.network.client(self.source) as client:
                lease, kind = None, SUB_DELEGATION
                if b2:
                    from ..eval.exchange import exchange_body
                    response = await client.post(authority + '/exchange', json=exchange_body(self.identity, encode_chain(chain), receiver, scope))
                    if response.status_code != 200:
                        raise ValueError('token exchange failed: ' + response.text)
                    child, kind = decode_chain(response.json()['token']), SUB_MANDATE
                    child_ids = [g.gid for g in child]
                    self.audit.append('delegation', chain_ids=child_ids, chain_id=child_ids[-1], issuer=self.identity.did, recipient=receiver, decision='allow', rule='exchanged')
                elif ambient:
                    child = chain[:1]  # B0/B1 forward the root token unchanged.
                    child_ids = [g.gid for g in child]
                    self.audit.append('delegation', chain_ids=child_ids, chain_id=child_ids[-1], issuer=self.identity.did, recipient=receiver, decision='allow', rule='forwarded')
                else:
                    child = issue(self.identity, receiver, scope, chain[-1].purpose, caveats=chain[-1].caveats, deny=chain[-1].deny, aud=[receiver], depth=chain[-1].depth - 1, parent=chain, clock=self.clock.now if hasattr(self.clock, 'now') else self.clock)
                    ids, child_ids = [g.gid for g in chain], [g.gid for g in child]
                    if cfg is not None and cfg.name == 'B3':
                        self.audit.append('delegation', chain_ids=child_ids, chain_id=child_ids[-1], issuer=self.identity.did, recipient=receiver, decision='allow', rule='offline')
                    else:
                        response = await client.post(authority + '/register', json={'grant': child[-1].d, 'parent_chain': ids, 'proof': proof(self.identity, 'register', child[-1].gid, ids)})
                        if response.status_code != 200:
                            raise ValueError('registration failed: ' + response.text)
                        self.audit.append('delegation', chain_ids=child_ids, chain_id=child_ids[-1], issuer=self.identity.did, recipient=receiver, decision='allow', rule='registered')
                    if uses_leases(cfg):
                        response = await client.post(authority + '/lease/live', json={'path': child_ids, 'delegation_issuer':self.identity.did, 'proof':proof(self.identity, 'live-delegation', child_ids)})
                        response.raise_for_status()
                        lease = response.json()
                    elif uses_heartbeats(cfg):
                        response = await client.post(authority + '/heartbeats/bundle', json={'chain': encode_chain(child)})
                        response.raise_for_status()
                        lease = response.json()
                msg = build_message(text, intent=intent, conversation=conversation)
                add_token(msg, kind, encode_chain(child))
                if lease is not None:
                    add_token(msg, SUB_LEASE, lease)
                digest = digest_of(msg)
                self.audit.append('send', req=digest, chain_ids=child_ids, chain_id=child_ids[-1], decision='allow', recipient=receiver)
                sign_message(msg, self.identity, receiver, log_head=self.audit.head(), clock=self.clock.now if hasattr(self.clock, 'now') else self.clock)
                response = await client.post(url, json=msg.to_dict())
                response.raise_for_status()
                result = NLIP_Message.model_validate(response.json())
                refusal = labelled_json(result, 'authz')
                if refusal and refusal.get('decision') in ('deny', 'escalate'):
                    self.audit.append('decision', req=digest, chain_ids=child_ids, decision=refusal['decision'], rule=refusal.get('code'), code=refusal.get('code', 'DENIED'), reason=refusal.get('reason', 'request refused'))
                    return result
                receipts = tokens(result, SUB_RECEIPT)
                if self.audit.enabled:
                    if len(receipts) != 1 or not verify_receipt(receipts[0]) or receipts[0]['agent'] != receiver or receipts[0]['req'] != digest:
                        raise ValueError('missing or invalid receipt')
                    self.audit.append('receipt', receipt=receipts[0], chain_ids=child_ids, req=digest)
                return result
        except Exception as exc:
            self.audit.append('delegation', task_context=self.handle, chain_ids=[g.gid for g in chain], decision='deny', rule=decision_code(exc), code=decision_code(exc), reason=str(exc))
            raise
