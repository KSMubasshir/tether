"""Durable per-resource debit ledger and terminal receipts (§5.6)."""
import json
from ..authority.store import Store
from ..core.canonical import canonical_json
from ..lease.live import sign_object
from ..lease.budget import verify_budget

class ResourceLedger:
    def __init__(self, db_path, signing_key, clock, *, skew=1.0):
        self.store, self.key, self.clock, self.skew = Store(db_path), signing_key, clock, skew
        with self.store.connect() as db:
            db.executescript('''
            CREATE TABLE IF NOT EXISTS resource_leases (id TEXT PRIMARY KEY, lease TEXT NOT NULL, closed INTEGER NOT NULL DEFAULT 0, receipt TEXT);
            CREATE TABLE IF NOT EXISTS effects (id TEXT PRIMARY KEY, lease_id TEXT NOT NULL, args TEXT NOT NULL, amount INTEGER NOT NULL, outcome TEXT NOT NULL);
            ''')

    def accept(self, lease, *, chain, authority_key):
        """Persist a verified lease, allowing unused reservations to be closed."""
        body = verify_budget(lease, chain=chain, authority_key=authority_key,
                             audience=self.key.did, now=self.clock.now(), skew=self.skew)
        encoded = canonical_json(lease).decode()
        with self.store.transaction() as db:
            row = db.execute('SELECT lease FROM resource_leases WHERE id=?', (body['id'],)).fetchone()
            if row and row['lease'] != encoded:
                raise ValueError('conflicting lease')
            if not row:
                db.execute('INSERT INTO resource_leases(id,lease) VALUES (?,?)', (body['id'], encoded))
        return body['id']

    def debit(self, lease, *, chain, authority_key, effect_id, amount, unit, reject_existing=False):
        if type(amount) is not int or amount < 0 or not isinstance(effect_id, str) or not effect_id:
            raise ValueError('invalid debit')
        b = verify_budget(lease, chain=chain, authority_key=authority_key, audience=self.key.did, now=self.clock.now(), skew=self.skew)
        if unit != b['unit']: raise ValueError('unit mismatch')
        encoded = canonical_json(lease).decode()
        args = canonical_json([b['id'], amount, unit, encoded]).decode()
        with self.store.transaction() as db:
            old = db.execute('SELECT * FROM effects WHERE id=?', (effect_id,)).fetchone()
            if old:
                if reject_existing: raise ValueError('effect already admitted')
                if old['args'] != args: raise ValueError('effect id reused')
                return {'effect_id':effect_id,'lease':old['lease_id'],'amount':old['amount'],'outcome':old['outcome']}
            row = db.execute('SELECT * FROM resource_leases WHERE id=?', (b['id'],)).fetchone()
            if row and (row['closed'] or row['lease'] != encoded): raise ValueError('closed or conflicting lease')
            if not row: db.execute('INSERT INTO resource_leases(id,lease) VALUES (?,?)', (b['id'],encoded))
            spent = db.execute("SELECT COALESCE(SUM(amount),0) FROM effects WHERE lease_id=? AND outcome != 'failed'", (b['id'],)).fetchone()[0]
            if spent + amount > b['amount']: raise ValueError('lease exhausted')
            db.execute("INSERT INTO effects VALUES (?,?,?,?, 'pending')", (effect_id,b['id'],args,amount))
            return {'effect_id':effect_id,'lease':b['id'],'amount':amount,'outcome':'pending'}

    def record_outcome(self, effect_id, outcome):
        if outcome not in {'committed','failed','unknown'}: raise ValueError('invalid outcome')
        with self.store.transaction() as db:
            row = db.execute('SELECT e.*, l.closed FROM effects e JOIN resource_leases l ON e.lease_id=l.id WHERE e.id=?', (effect_id,)).fetchone()
            if not row or row['closed']: raise ValueError('unknown or closed effect')
            if row['outcome'] != 'pending' and row['outcome'] != outcome: raise ValueError('outcome already recorded')
            db.execute('UPDATE effects SET outcome=? WHERE id=?', (outcome,effect_id))

    def close(self, lease_id):
        with self.store.transaction() as db:
            row = db.execute('SELECT * FROM resource_leases WHERE id=?', (lease_id,)).fetchone()
            if not row: raise ValueError('unknown lease')
            if row['closed']: return json.loads(row['receipt'])
            lease = json.loads(row['lease'])
            spent = db.execute("SELECT COALESCE(SUM(amount),0) FROM effects WHERE lease_id=? AND outcome != 'failed'", (lease_id,)).fetchone()[0]
            receipt = sign_object({'typ':'settle','lease':lease_id,'spent':spent,'final':True,'amount':lease['amount'],'unit':lease['unit']}, self.key)
            db.execute('UPDATE resource_leases SET closed=1, receipt=? WHERE id=?', (canonical_json(receipt).decode(),lease_id))
            return receipt
