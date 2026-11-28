"""Uvicorn applications for independently provisioned authority, bank and wallet roles."""
import os
import socket
import sqlite3
import uuid

import httpx
from fastapi import FastAPI, HTTPException
from fastapi.responses import JSONResponse
from nlip_server.server import setup_server

from ..agents import BankAgent, WalletAgent
from ..audit import AuditLog
from ..authority.http import create_app
from ..authority.service import AuthorityService
from ..clock import SystemClock
from ..core.grant import Grant, decode_chain
from ..core.policy import Policy
from ..core.pop import SQLiteReplayCache
from ..core.verify import TrustAnchor, Verifier
from ..lease.freshness import FreshnessPolicy
from ..lease.live import sign_object, verify_object
from ..nlip.binding import SUB_MANDATE, labelled_json, single_token
from ..pep.context import ContextStore
from ..pep.inbound import InboundPEP
from ..pep.ledger import ResourceLedger
from ..pep.payment import PaymentGuard
from ..scenarios.travel import TRIP_QUOTES, PAYMENT_ACTIONS
from . import PURPOSE, tls_context


class HttpNetwork:
    """Transport for mounted services. Only pinned peer origins may receive requests."""
    def __init__(self, peers, ca):
        self.origins = {self.origin(httpx.URL(url)) for url in peers}
        self.ssl = tls_context(ca)

    @staticmethod
    def origin(url):
        return url.scheme, url.host, url.port

    async def check_peer(self, request):
        if self.origin(request.url) not in self.origins:
            raise ValueError('destination is outside the configured deployment')

    def client(self, source):
        return httpx.AsyncClient(verify=self.ssl, trust_env=False, timeout=15,
                                 event_hooks={'request': [self.check_peer]})


def observation_routes(app, role, key, issuer, read_state):
    @app.get('/deployment/health')
    @app.get('/health')
    async def health():
        return {'status': 'healthy', 'role': role, 'did': key.did, 'hostname': socket.gethostname(), 'pid': os.getpid()}

    @app.post('/observations')
    async def observe(request: dict):
        try:
            body = verify_object(request, issuer)
            if (set(body) != {'type', 'role', 'root', 'nonce'} or body['type'] != 'read-trip'
                    or body['role'] != role or not isinstance(body['root'], str)
                    or not isinstance(body['nonce'], str)):
                raise ValueError('wrong observation request')
        except ValueError as exc:
            raise HTTPException(status_code=403, detail='invalid issuer request') from exc
        return sign_object({**body, 'type': 'trip-observation', 'did': key.did,
                            **read_state(body['root'])}, key)


class BudgetRefused(ValueError):
    def __init__(self, statement):
        super().__init__('budget exceeded')
        self.statement = statement


class ObservedAuthority(AuthorityService):
    """Attach a signed witness only when the real escrow transaction refuses a reservation."""

    def reserve_budget(self, path, **request):
        try:
            return super().reserve_budget(path, **request)
        except ValueError as exc:
            if str(exc) != 'budget exceeded':
                raise
            statement = sign_object({'type': 'budget-refusal', 'root': path[0],
                                     'audience': request['audience_key'], 'effect_id': request['request_id'],
                                     'unit': request['unit'], 'amount': request['amount']}, self.key)
            raise BudgetRefused(statement) from exc


def authority_app(state, key, manifest, ca):
    clock = SystemClock()
    service = ObservedAuthority(state / 'authority.db', key, clock)
    peers = [manifest[role]['url'] for role in ('bank', 'wallet')]
    app = create_app(service, HttpNetwork(peers, ca), base_url=manifest['authority']['url'])

    @app.exception_handler(BudgetRefused)
    async def report_refusal(request, exc):
        return JSONResponse({'error': str(exc), 'statement': exc.statement}, status_code=400)

    @app.post('/roots')
    async def register_root(document: dict):
        grant = Grant(document)
        status = grant.d.get('status') or {}
        if grant.iss != manifest['issuer'] or status.get('url') != manifest['authority']['url']:
            raise HTTPException(status_code=403, detail='root issuer or authority origin outside manifest')
        return {'root': service.create_root(grant)}

    def read_state(root):
        committed, reserved, cap = service.budget_state(root, 'USD')
        return {'committed': committed, 'reserved': reserved, 'cap': cap}

    observation_routes(app, 'authority', key, manifest['issuer'], read_state)
    return app


def owner_app(role, state, key, manifest, ca):
    clock = SystemClock()
    contexts = ContextStore(state / 'contexts.db', clock)
    audit = AuditLog(key, state / 'audit.jsonl', clock=clock.now)
    ledger = ResourceLedger(state / 'leases.db', key, clock)
    journal = state / 'payments.db'
    with sqlite3.connect(journal) as db:
        db.execute('''CREATE TABLE IF NOT EXISTS postings(
            effect_id TEXT PRIMARY KEY, root TEXT NOT NULL, action TEXT NOT NULL,
            merchant TEXT NOT NULL, currency TEXT NOT NULL, amount INTEGER NOT NULL)''')

    def worker_for(scope):
        # Assign locally to this one ASGI request. No caller-supplied worker ID.
        return scope.setdefault('state', {}).setdefault('payment_worker', uuid.uuid4().hex)

    async def post_payment(message):
        root = decode_chain(single_token(message, SUB_MANDATE, required=True))[0].gid
        intent = labelled_json(message, 'intent')
        params = intent['params']
        with sqlite3.connect(journal) as db:
            db.execute('INSERT INTO postings VALUES (?,?,?,?,?,?)',
                       (params['effect_id'], root, intent['action'], params['merchant'],
                        params['currency'], params['amount']))

    app = setup_server((BankAgent if role == 'bank' else WalletAgent)(post_payment))

    def read_state(root):
        with sqlite3.connect(journal) as db:
            db.row_factory = sqlite3.Row
            rows = db.execute('SELECT effect_id, action, merchant, currency, amount FROM postings '
                              'WHERE root=? ORDER BY effect_id', (root,))
            return {'postings': [dict(row) for row in rows]}

    control = FastAPI(lifespan=lambda _: app.router.lifespan_context(app))
    observation_routes(control, role, key, manifest['issuer'], read_state)
    merchant, category = next((m, q[1]) for m, q in TRIP_QUOTES.items() if q[0] == role)
    action = PAYMENT_ACTIONS[role]
    policy = Policy.from_dict({'rules': [{'id': 'approved-trip', 'effect': 'permit', 'purpose': PURPOSE,
                                          'action': action, 'resource': 'merchant:' + merchant}]})
    payment = PaymentGuard(app, contexts=contexts, worker_for=worker_for, ledger=ledger,
                           network=HttpNetwork([manifest['authority']['url']], ca),
                           source=manifest[role]['url'], audit=audit, merchant_categories={merchant: category})
    ingress = InboundPEP(payment, verifier=Verifier(key.did, [TrustAnchor(manifest['issuer'])], clock=clock.now),
                      freshness=FreshnessPolicy({action: 30}), policy=policy, contexts=contexts,
                      replay=SQLiteReplayCache(str(state / 'replay.db')), audit=audit, worker_for=worker_for)
    control.mount('/', ingress)
    return control
