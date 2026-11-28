"""Persistent PEP-owned worker and conversation bindings (§5.3)."""
import json
import secrets
import sqlite3
from dataclasses import dataclass


@dataclass(frozen=True)
class TaskContext:
    handle: str
    root: str
    conversation: str
    chain_ids: tuple[str, ...]
    created: float
    expires: float
    worker: str


class ContextStore:
    def __init__(self, path, clock):
        self.path, self.clock = str(path), clock
        with sqlite3.connect(self.path) as db:
            db.execute('CREATE TABLE IF NOT EXISTS contexts (handle TEXT PRIMARY KEY, root TEXT NOT NULL, conversation TEXT NOT NULL UNIQUE, chain_ids TEXT NOT NULL, created REAL NOT NULL, expires REAL NOT NULL, worker TEXT NOT NULL UNIQUE)')
            db.execute('CREATE TABLE IF NOT EXISTS credentials (handle TEXT PRIMARY KEY, chain TEXT NOT NULL, lease TEXT NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS epochs (root TEXT PRIMARY KEY, epoch INTEGER NOT NULL)')

    def _now(self):
        return self.clock() if callable(self.clock) else self.clock.now()

    @staticmethod
    def _context(row):
        return TaskContext(row[0], row[1], row[2], tuple(json.loads(row[3])), row[4], row[5], row[6])

    def bind(self, *, root, conversation, chain_ids, expires, worker):
        if not root or not conversation or not worker or not chain_ids or expires <= self._now():
            raise ValueError('invalid task context')
        chain = json.dumps(list(chain_ids), separators=(',', ':'))
        with sqlite3.connect(self.path, timeout=30) as db:
            db.execute('BEGIN IMMEDIATE')
            rows = db.execute('SELECT * FROM contexts WHERE conversation=? OR worker=?', (conversation, worker)).fetchall()
            if rows:
                if len(rows) != 1:
                    raise ValueError('ambiguous context')
                ctx = self._context(rows[0])
                if (ctx.root, ctx.conversation, ctx.chain_ids, ctx.worker) != (root, conversation, tuple(chain_ids), worker) or ctx.expires <= self._now():
                    raise ValueError('context mismatch or expiry')
                return ctx
            handle = secrets.token_urlsafe(32)
            db.execute('INSERT INTO contexts VALUES (?,?,?,?,?,?,?)', (handle, root, conversation, chain, self._now(), expires, worker))
            return self._context(db.execute('SELECT * FROM contexts WHERE handle=?', (handle,)).fetchone())

    def get(self, handle, *, worker):
        if not handle or not worker:
            raise ValueError('context and worker required')
        with sqlite3.connect(self.path) as db:
            row = db.execute('SELECT * FROM contexts WHERE handle=? AND worker=?', (handle, worker)).fetchone()
        if not row:
            raise ValueError('unknown context or worker')
        ctx = self._context(row)
        if ctx.expires <= self._now():
            raise ValueError('context expired')
        return ctx

    def save_credentials(self, handle, *, worker, chain, lease):
        from ..core.grant import encode_chain
        ctx = self.get(handle, worker=worker)
        if tuple(g.gid for g in chain) != ctx.chain_ids:
            raise ValueError('context chain mismatch')
        with sqlite3.connect(self.path) as db:
            db.execute('INSERT OR REPLACE INTO credentials VALUES (?,?,?)',
                       (handle, encode_chain(chain), json.dumps(lease, sort_keys=True)))

    def credentials(self, handle, *, worker):
        from ..core.grant import decode_chain
        ctx = self.get(handle, worker=worker)
        with sqlite3.connect(self.path) as db:
            row = db.execute('SELECT chain, lease FROM credentials WHERE handle=?', (handle,)).fetchone()
        if not row:
            raise ValueError('context credentials unavailable')
        chain = decode_chain(row[0])
        if tuple(g.gid for g in chain) != ctx.chain_ids:
            raise ValueError('context chain mismatch')
        return chain, json.loads(row[1])

    def observe_epoch(self, root, epoch):
        if not isinstance(root, str) or not root or type(epoch) is not int or epoch < 0:
            raise ValueError('invalid epoch')
        with sqlite3.connect(self.path) as db:
            db.execute('INSERT INTO epochs VALUES (?,?) ON CONFLICT(root) DO UPDATE SET epoch=max(epoch,excluded.epoch)', (root, epoch))

    def epoch(self, root):
        with sqlite3.connect(self.path) as db:
            row = db.execute('SELECT epoch FROM epochs WHERE root=?', (root,)).fetchone()
        return row[0] if row else None
