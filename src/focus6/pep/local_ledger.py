"""Independent resource-side accounting for the offline-chain baseline."""
import sqlite3


class LocalLedger:
    def __init__(self, path):
        self.path = str(path)
        with sqlite3.connect(self.path) as db:
            db.executescript('CREATE TABLE IF NOT EXISTS effects (id TEXT PRIMARY KEY, amount INTEGER NOT NULL);'
                             'CREATE TABLE IF NOT EXISTS links (id TEXT NOT NULL, link TEXT NOT NULL);')

    def debit(self, chain, effect_id, amount, unit):
        if type(amount) is not int or amount <= 0:
            raise ValueError('invalid amount')
        with sqlite3.connect(self.path, timeout=30) as db:
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT 1 FROM effects WHERE id=?', (effect_id,)).fetchone():
                raise ValueError('effect already admitted')
            for grant in chain:
                caps = [c['value'] for c in grant.caveats if
                        (c['type'] == 'budget' and c['currency'] == unit) or
                        (c['type'] == 'max_uses' and unit == 'uses')]
                used = db.execute('SELECT COALESCE(SUM(e.amount),0) FROM effects e JOIN links l ON e.id=l.id WHERE l.link=?', (grant.gid,)).fetchone()[0]
                if caps and used + amount > min(caps):
                    raise ValueError('local cap exhausted')
            db.execute('INSERT INTO effects VALUES (?,?)', (effect_id, amount))
            db.executemany('INSERT INTO links VALUES (?,?)', [(effect_id, grant.gid) for grant in chain])
