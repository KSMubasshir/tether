"""Resource-side escrow enforcement for NLIP payment effects (§5.6)."""
import json

from nlip_sdk.nlip import NLIP_Message, NLIP_Factory
from starlette.responses import JSONResponse

from ..core.errors import MandateError
from ..nlip.binding import SUB_BUDGET, single_token, labelled_json, denial_message


class PaymentGuard:
    """Debit a server-bound budget lease before invoking the payment resource."""
    def __init__(self, app, *, contexts, worker_for, ledger, network, source, audit, config=None, local_ledger=None,
                 merchant_categories=None):
        self.app, self.contexts, self.worker_for = app, contexts, worker_for
        self.ledger, self.network, self.source, self.audit = ledger, network, source, audit
        self.config, self.local_ledger = config, local_ledger
        self.merchant_categories = (dict(merchant_categories) if merchant_categories is not None
                                    else {'airline': 'airline', 'hotel': 'hotel', 'giftcard': 'giftcard'})

    async def __call__(self, scope, receive, send):
        if scope['type'] != 'http' or scope['method'] != 'POST' or scope['path'] != '/nlip/':
            return await self.app(scope, receive, send)
        chunks = []
        while True:
            part = await receive()
            chunks.append(part.get('body', b''))
            if not part.get('more_body'):
                break
        raw = b''.join(chunks)
        delivered = False
        async def reread():
            nonlocal delivered
            if delivered:
                return {'type':'http.disconnect'}
            delivered = True
            return {'type':'http.request','body':raw,'more_body':False}

        params = {}
        try:
            msg = NLIP_Message.model_validate_json(raw)
            intent = labelled_json(msg, 'intent')
            params = intent['params']
            merchant = params['merchant']
            if merchant not in self.merchant_categories or self.merchant_categories[merchant] != params['category']:
                raise MandateError('MERCHANT_MISMATCH', 'merchant category mismatch')
            if intent['resource'] != 'merchant:' + merchant:
                raise MandateError('MERCHANT_MISMATCH', 'payment resource and merchant mismatch')
            if self.config is not None and self.config.name in ('B0', 'B1', 'B2'):
                return await self.app(scope, reread, send)  # the payment interface is shared across configurations
            budget = single_token(msg, SUB_BUDGET, required=True)
            if isinstance(budget, str):
                budget = json.loads(budget)
            chain, _ = self.contexts.credentials(scope['state']['task_context'], worker=self.worker_for(scope))
            offline = self.config is not None and self.config.name in ('B3', 'A-ledger')
            if offline:
                self.local_ledger.debit(chain, params['effect_id'], params['amount'], params['currency'])
            else:
                if self.config is not None and self.config.name == 'B4':
                    expected = {'path':[g.gid for g in chain], 'audience_key':self.ledger.key.did,
                                'unit':params['currency'], 'amount':params['amount'], 'holder':chain[-1].sub}
                    if any(budget.get(k) != v for k, v in expected.items()):
                        raise ValueError('online reservation request mismatch')
                    async with self.network.client(self.source) as client:
                        checked = await client.post(chain[0].d['status']['url'].rstrip('/')+'/check', json=budget)
                        checked.raise_for_status()
                        budget = checked.json()['reservation']
                debit = self.ledger.debit(budget, chain=chain, authority_key=chain[0].d['status']['key'], effect_id=params['effect_id'], amount=params['amount'], unit=params['currency'], reject_existing=True)
                if debit['outcome'] != 'pending':
                    return await JSONResponse(NLIP_Factory.create_text('Already processed').to_dict())(scope, receive, send)
            # Pending may represent a crashed earlier request. Never execute it twice.
            # A newly inserted debit is claimed in this process before dispatch.
            # ResourceLedger's exclusive debit path is selected by the caller below.
            messages = []
            async def buffered(message): messages.append(message)
            try:
                await self.app(scope, reread, buffered)
                start = next(m for m in messages if m['type']=='http.response.start')
                outcome = 'committed' if start['status'] < 400 else 'unknown'
            except BaseException:
                if not offline:
                    self.ledger.record_outcome(params['effect_id'], 'unknown')
                raise
            else:
                if not offline:
                    self.ledger.record_outcome(params['effect_id'], outcome)
            if not offline and (not params.get('standing', False) or (self.config is not None and self.config.name == 'B4')):
                receipt = self.ledger.close(budget['id'])
                async with self.network.client(self.source) as client:
                    result = await client.post(chain[0].d['status']['url'].rstrip('/')+'/budget/settle', json={'receipt':receipt})
                    result.raise_for_status()
            self.audit.append('payment', decision='allow' if outcome == 'committed' else 'deny', code='PERMIT' if outcome == 'committed' else 'DENIED', reason='resource response', effect_id=params['effect_id'], chain_ids=[g.gid for g in chain])
            for message in messages:
                await send(message)
        except Exception as exc:
            code = exc.code if isinstance(exc, MandateError) else 'BUDGET_EXCEEDED'
            self.audit.append('payment', decision='deny', code=code, reason=str(exc), effect_id=params.get('effect_id'))
            response = denial_message({'decision':'deny','code':code,'reason':str(exc)})
            await JSONResponse(response.to_dict())(scope, receive, send)
