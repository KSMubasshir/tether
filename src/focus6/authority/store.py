"""SQLite single-writer transaction helper (§5.4–5.6)."""
import sqlite3
from contextlib import contextmanager

class Store:
    def __init__(self, path):
        self.path = str(path)
        with self.connect() as db:
            db.execute('PRAGMA journal_mode=WAL')
            db.executescript('''
            CREATE TABLE IF NOT EXISTS links (hash TEXT PRIMARY KEY, parent TEXT, root TEXT NOT NULL, grant_json TEXT NOT NULL, revoked INTEGER NOT NULL DEFAULT 0, epoch INTEGER NOT NULL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS revocations (request_id TEXT PRIMARY KEY, args TEXT NOT NULL, committed REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS leases (id TEXT PRIMARY KEY, request_id TEXT UNIQUE NOT NULL, args TEXT NOT NULL, lease TEXT NOT NULL, state TEXT NOT NULL, receipt TEXT);
            CREATE TABLE IF NOT EXISTS conflicts (lease_id TEXT NOT NULL, receipt TEXT NOT NULL);
            ''')
    def connect(self):
        db = sqlite3.connect(self.path, timeout=30)
        db.row_factory = sqlite3.Row
        return db
    @contextmanager
    def transaction(self):
        db = self.connect()
        try:
            db.execute('BEGIN IMMEDIATE')
            yield db
            db.commit()
        except BaseException:
            db.rollback()
            raise
        finally:
            db.close()
