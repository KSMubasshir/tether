"""HTTP interface to the serialized root authority (§5.4)."""
import json
import sqlite3

import httpx
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from ..core.grant import Grant
from ..audit import verify_checkpoint
from ..authority.service import _prove
from ..lease.live import sign_object


def create_app(service, network, *, base_url='authority', config=None, heartbeats=None):
    app = FastAPI()
    if config is not None and config.name == 'B2':
        from ..eval.exchange import ExchangeService
        exchanger = ExchangeService(service.key, service.clock)
        app.state.exchanger = exchanger

        @app.post('/exchange')
        async def exchange(data: dict):
            return {'token': exchanger.exchange(subject_token=data['subject_token'], actor=data['actor'],
                                                audience=data['audience'], scopes=data['scopes'], proof=data['proof'])}
    if config is not None and config.name == 'B5':
        if heartbeats is None:
            raise ValueError('B5 requires a heartbeat board')
        from ..core.errors import MandateError
        from ..core.grant import decode_chain

        @app.post('/heartbeats/bundle')
        async def heartbeat_bundle(data: dict):
            try:
                return heartbeats.bundle(decode_chain(data['chain']))
            except MandateError as exc:
                return JSONResponse({'error': str(exc)}, status_code=403)
    with service.store.connect() as db:
        db.executescript('''CREATE TABLE IF NOT EXISTS subscriptions (url TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS checkpoints (agent TEXT NOT NULL, seq INTEGER NOT NULL, checkpoint TEXT NOT NULL, PRIMARY KEY(agent,seq));''')

    @app.exception_handler(ValueError)
    async def invalid(request, exc):
        result = {'error': str(exc)}
        if hasattr(exc, 'witness'):
            result['witness'] = exc.witness
        return JSONResponse(result, status_code=400)

    @app.post('/register')
    async def register(data: dict):
        return {'id': service.register(Grant(data['grant']), parent_chain=data['parent_chain'], pop_proof=data['proof'])}

    @app.post('/revoke')
    async def revoke(data: dict):
        committed = service.revoke(data['link'], actor=data['actor'], proof=data['proof'], request_id=data['request_id'])
        with service.store.connect() as db:
            row = db.execute('SELECT root FROM links WHERE hash=?', (data['link'],)).fetchone()
            root = row['root']
        if heartbeats is not None:
            heartbeats.stop_link(data['link'])
        with service.store.connect() as db:
            epoch = db.execute('SELECT epoch FROM links WHERE hash=?', (root,)).fetchone()['epoch']
            callbacks = [r['url'] for r in db.execute('SELECT url FROM subscriptions')]
        async with network.client(base_url) as client:
            for url in callbacks:
                try:
                    await client.post(url, json=sign_object({'root': root, 'epoch': epoch}, service.key))
                except httpx.HTTPError:
                    pass
        return {'committed': committed, 'root': root, 'epoch': epoch}

    @app.post('/lease/live')
    async def live(data: dict):
        return service.issue_live(data['path'], requester_proof=data['proof'], delegation_issuer=data.get('delegation_issuer'))

    if config is not None and config.name == 'B4':
        @app.post('/check')
        async def check(data: dict):
            # Per-effect online check; reservations are serialized with revoke.
            if 'amount' not in data:
                service.issue_live(data['path'], requester_proof=data['proof'])
                return {'active':True}
            args = [data['path'], data['audience_key'], data['unit'], data['amount'], data['holder'], data['request_id']]
            _prove(data['holder'], data.get('proof'), 'reserve', *args)
            reservation = service.reserve_budget(data['path'], audience_key=data['audience_key'], unit=data['unit'], amount=data['amount'], holder=data['holder'], request_id=data['request_id'])
            return {'active':True, 'reservation':reservation}

    @app.post('/budget/reserve')
    async def reserve(data: dict):
        args = [data['path'], data['audience_key'], data['unit'], data['amount'], data['holder'], data['request_id']]
        _prove(data['holder'], data.get('proof'), 'reserve', *args)
        return service.reserve_budget(data['path'], audience_key=data['audience_key'], unit=data['unit'], amount=data['amount'], holder=data['holder'], request_id=data['request_id'])

    @app.post('/budget/settle')
    async def settle(data: dict):
        return service.settle(data['receipt'])

    @app.post('/subscribe')
    async def subscribe(data: dict):
        url = data['url']
        _prove(data['actor'], data.get('proof'), 'subscribe', url, data['request_id'])
        if not isinstance(url, str) or not url.startswith('https://'):
            raise ValueError('invalid callback')
        with service.store.connect() as db:
            db.execute('INSERT OR IGNORE INTO subscriptions VALUES (?)', (url,))
        return {'ok': True}

    @app.post('/checkpoint')
    async def checkpoint(data: dict):
        if not verify_checkpoint(data):
            raise ValueError('invalid checkpoint')
        value = json.dumps(data, sort_keys=True)
        with service.store.connect() as db:
            old = db.execute('SELECT checkpoint FROM checkpoints WHERE agent=? AND seq=?', (data['agent'], data['seq'])).fetchone()
            if old and old['checkpoint'] != value:
                raise ValueError('conflicting checkpoint')
            db.execute('INSERT OR IGNORE INTO checkpoints VALUES (?,?,?)', (data['agent'], data['seq'], value))
        return {'ok': True}

    @app.get('/checkpoints')
    async def checkpoints():
        with service.store.connect() as db:
            return [json.loads(r['checkpoint']) for r in db.execute('SELECT checkpoint FROM checkpoints ORDER BY agent, seq')]

    return app
