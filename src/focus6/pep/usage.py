"""Escrowed use-count enforcement at a resource boundary (§5.6)."""
import uuid
import sqlite3

from ..authority.service import proof
from ..core.errors import MandateError


async def _dispatch_debited(ledger, effect_id, before_dispatch, operation):
    if before_dispatch is not None:
        try:
            before_dispatch()
        except BaseException:
            # The tool was never invoked. This debit can safely be released.
            ledger.record_outcome(effect_id, 'failed')
            raise
    try:
        result = await operation()
    except BaseException:
        ledger.record_outcome(effect_id, 'unknown')
        raise
    ledger.record_outcome(effect_id, 'committed')
    return result


class LocalUseGuard:
    """B3's deliberately independent, durable per-resource use ledger."""
    def __init__(self, path):
        self.path = str(path)
        with sqlite3.connect(self.path) as db:
            db.executescript('CREATE TABLE IF NOT EXISTS local_uses (id TEXT PRIMARY KEY);'
                             'CREATE TABLE IF NOT EXISTS local_use_links (id TEXT NOT NULL, link TEXT NOT NULL);')

    async def execute(self, chain, operation, *, effect_id=None, before_dispatch=None):
        effect_id = effect_id or uuid.uuid4().hex
        with sqlite3.connect(self.path) as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT 1 FROM local_uses WHERE id=?', (effect_id,)).fetchone():
                raise MandateError('REPLAY', 'effect already admitted')
            for grant in chain:
                caps = [c['value'] for c in grant.caveats if c['type'] == 'max_uses']
                used = db.execute('SELECT COUNT(*) FROM local_use_links WHERE link=?', (grant.gid,)).fetchone()[0]
                if caps and used >= min(caps):
                    raise MandateError('BUDGET_EXCEEDED', 'local use cap exhausted')
            db.execute('INSERT INTO local_uses VALUES (?)', (effect_id,))
            db.executemany('INSERT INTO local_use_links VALUES (?,?)', [(effect_id, g.gid) for g in chain])
        if before_dispatch is not None:
            try:
                before_dispatch()
            except BaseException:
                with sqlite3.connect(self.path) as db:
                    db.execute('DELETE FROM local_use_links WHERE id=?', (effect_id,))
                    db.execute('DELETE FROM local_uses WHERE id=?', (effect_id,))
                raise
        return await operation()


class EscrowUseGuard:
    """Reserve, debit, execute, fence and settle one durable use per effect."""
    def __init__(self, *, holder, resource_ledger, network, source, config=None):
        self.holder, self.ledger, self.network, self.source = holder, resource_ledger, network, source
        self.config = config

    async def execute(self, chain, operation, *, effect_id=None, before_dispatch=None):
        if not chain or chain[-1].sub != self.holder.did:
            raise MandateError('HOLDER_MISMATCH', 'usage lease requester is not the chain holder')
        ids = [g.gid for g in chain]
        request_id = effect_id or uuid.uuid4().hex
        body = {'path':ids, 'audience_key':self.ledger.key.did, 'unit':'uses', 'amount':1,
                'holder':self.holder.did, 'request_id':request_id}
        body['proof'] = proof(self.holder, 'reserve', ids, body['audience_key'], 'uses', 1, self.holder.did, request_id)
        base = chain[0].d['status']['url'].rstrip('/')
        async with self.network.client(self.source) as client:
            try:
                online = self.config is not None and self.config.name == 'B4'
                response = await client.post(base + ('/check' if online else '/budget/reserve'), json=body)
                if response.status_code != 200:
                    detail = response.json().get('error', 'authority refused use reservation')
                    code = 'LEASE_REVOKED' if 'revoked' in detail else 'BUDGET_EXCEEDED'
                    raise MandateError(code, detail)
                lease = response.json()['reservation'] if online else response.json()
                debit = self.ledger.debit(lease, chain=chain, authority_key=chain[0].d['status']['key'], effect_id=request_id, amount=1, unit='uses', reject_existing=True)
                if debit['outcome'] != 'pending':
                    raise MandateError('REPLAY', 'effect was already processed')
                try:
                    return await _dispatch_debited(self.ledger, request_id, before_dispatch, operation)
                finally:
                    receipt = self.ledger.close(lease['id'])
                    settled = await client.post(base + '/budget/settle', json={'receipt':receipt})
                    settled.raise_for_status()
            except MandateError:
                raise
            except Exception as exc:
                if 'effect already admitted' in str(exc):
                    raise MandateError('REPLAY', 'effect was already admitted') from exc
                raise MandateError('BUDGET_EXCEEDED', 'durable use enforcement failed') from exc


class StandingUseGuard(EscrowUseGuard):
    """Standing budget leases, one per delegation path: reserve once, debit locally per effect, settle on close.

    Revocation is not checked here: callers must enforce liveness (leases or heartbeats) before every effect.
    """
    def __init__(self, *, amount, **kwargs):
        super().__init__(**kwargs)
        self.amount = amount
        self.leases = {}   # path -> (lease, chain)

    async def execute(self, chain, operation, *, effect_id=None, before_dispatch=None):
        if not chain or chain[-1].sub != self.holder.did:
            raise MandateError('HOLDER_MISMATCH', 'usage lease requester is not the chain holder')
        ids = tuple(g.gid for g in chain)
        base = chain[0].d['status']['url'].rstrip('/')
        if ids not in self.leases:
            request_id = uuid.uuid4().hex
            body = {'path':list(ids), 'audience_key':self.ledger.key.did, 'unit':'uses', 'amount':self.amount, 'holder':self.holder.did, 'request_id':request_id}
            body['proof'] = proof(self.holder, 'reserve', list(ids), self.ledger.key.did, 'uses', self.amount, self.holder.did, request_id)
            async with self.network.client(self.source) as client:
                response = await client.post(base+'/budget/reserve', json=body)
            if response.status_code != 200:
                detail = response.json().get('error', 'standing reservation refused')
                raise MandateError('LEASE_REVOKED' if 'revoked' in detail else 'BUDGET_EXCEEDED', detail)
            self.leases[ids] = (response.json(), list(chain))
        lease, _ = self.leases[ids]
        eid = effect_id or uuid.uuid4().hex
        try:
            self.ledger.debit(lease, chain=chain, authority_key=chain[0].d['status']['key'], effect_id=eid, amount=1, unit='uses', reject_existing=True)
        except Exception as exc:
            raise MandateError('BUDGET_EXCEEDED' if any(w in str(exc).lower() for w in ('exhaust', 'exceed')) else 'REPLAY', str(exc)) from exc
        return await _dispatch_debited(self.ledger, eid, before_dispatch, operation)

    @property
    def lease(self):  # backwards compatibility for single-path callers
        return next(iter(self.leases.values()))[0] if self.leases else None

    async def close(self):
        for ids, (lease, chain) in list(self.leases.items()):
            receipt = self.ledger.close(lease['id'])
            async with self.network.client(self.source) as client:
                response = await client.post(chain[0].d['status']['url'].rstrip('/')+'/budget/settle', json={'receipt':receipt})
                response.raise_for_status()
            del self.leases[ids]
