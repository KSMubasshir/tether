"""SQLite accounting for representative offline and online baselines (§7)."""
import sqlite3


class BaselineLedger:
    """An effect ledger; one instance per owner or one shared online store."""
    def __init__(self, path):
        self.path = str(path)
        with sqlite3.connect(self.path) as db:
            db.execute('CREATE TABLE IF NOT EXISTS effects (effect_id TEXT PRIMARY KEY, root TEXT NOT NULL, child TEXT NOT NULL, amount INTEGER NOT NULL)')

    def debit(self, *, effect_id, root, child, amount, root_cap, child_cap=None):
        if type(amount) is not int or amount < 0:
            raise ValueError('invalid amount')
        with sqlite3.connect(self.path, timeout=30) as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT 1 FROM effects WHERE effect_id=?',(effect_id,)).fetchone():
                return False
            root_used = db.execute('SELECT COALESCE(SUM(amount),0) FROM effects WHERE root=?',(root,)).fetchone()[0]
            child_used = db.execute('SELECT COALESCE(SUM(amount),0) FROM effects WHERE child=?',(child,)).fetchone()[0]
            if root_used+amount > root_cap or (child_cap is not None and child_used+amount > child_cap):
                return False
            db.execute('INSERT INTO effects VALUES (?,?,?,?)',(effect_id,root,child,amount))
            return True

    def debit_path(self, *, effect_id, caps, amount):
        """Atomic local ancestor accounting for an entire signed chain."""
        if type(amount) is not int or amount < 0 or not caps:
            raise ValueError('invalid debit')
        with sqlite3.connect(self.path, timeout=30) as db:
            db.execute('CREATE TABLE IF NOT EXISTS path_effects (id TEXT PRIMARY KEY, amount INTEGER NOT NULL)')
            db.execute('CREATE TABLE IF NOT EXISTS path_links (effect_id TEXT NOT NULL, link TEXT NOT NULL)')
            db.commit()
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT 1 FROM path_effects WHERE id=?',(effect_id,)).fetchone():
                return False
            for link, cap in caps:
                spent=db.execute('SELECT COALESCE(SUM(e.amount),0) FROM path_effects e JOIN path_links l ON l.effect_id=e.id WHERE l.link=?',(link,)).fetchone()[0]
                if cap is not None and spent+amount>cap:
                    return False
            db.execute('INSERT INTO path_effects VALUES (?,?)',(effect_id,amount))
            db.executemany('INSERT INTO path_links VALUES (?,?)',[(effect_id,link) for link,_ in caps])
            return True
