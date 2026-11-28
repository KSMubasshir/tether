"""Root authority, serialized status and escrow (§5.4–5.6)."""
import json
import uuid
from .store import Store
from ..core.canonical import canonical_json, b64u_encode, b64u_decode
from ..core.identity import verify_signature
from ..core.grant import Grant, attenuation_problems, MAX_CHAIN
from ..core.policy import grant_policy_witness
from ..lease.live import sign_object, verify_object


def challenge(kind, *args):
    """Canonical, domain-separated bytes to sign for an authority operation."""
    return canonical_json({'operation': kind, 'args': list(args)})

def proof(identity, kind, *args):
    return b64u_encode(identity.sign(challenge(kind, *args)))

def _prove(actor, signature, kind, *args):
    try:
        ok = verify_signature(actor, challenge(kind, *args), b64u_decode(signature))
    except (ValueError, TypeError):
        ok = False
    if not ok:
        raise ValueError('invalid proof')

def _json(x):
    return canonical_json(x).decode()

class AuthorityService:
    def __init__(self, db_path, signing_key, clock, policy=None, *, max_open=100, max_chain=MAX_CHAIN, lease_ttl=30, budget_ttl=300, admins=()):
        self.store, self.key, self.clock, self.policy = Store(db_path), signing_key, clock, policy
        self.max_open, self.max_chain, self.lease_ttl, self.budget_ttl = max_open, max_chain, lease_ttl, budget_ttl
        self.admins = set(admins)

    def create_root(self, grant):
        status = grant.d.get('status')
        if grant.parent is not None or not grant.signature_ok() or not isinstance(status, dict) or set(status) != {'url','key','not_before','not_after'} or status['key'] != self.key.did or status['not_before'] >= status['not_after']:
            raise ValueError('invalid root or authority')
        with self.store.transaction() as db:
            db.execute('INSERT INTO links(hash,parent,root,grant_json) VALUES (?,NULL,?,?)', (grant.gid, grant.gid, _json(grant.d)))
        return grant.gid

    def _path(self, db, path):
        ids = [g.gid if isinstance(g, Grant) else g for g in path]
        if not ids or len(ids) > self.max_chain:
            raise ValueError('invalid path length')
        rows = []
        for i, gid in enumerate(ids):
            row = db.execute('SELECT * FROM links WHERE hash=?', (gid,)).fetchone()
            if row is None or row['revoked'] or row['parent'] != (ids[i-1] if i else None) or row['root'] != ids[0]:
                raise ValueError('unregistered or revoked path')
            rows.append(row)
        now = self.clock.now()
        grants = [Grant(json.loads(row['grant_json'])) for row in rows]
        if any(now < g.nbf or now >= g.exp for g in grants):
            raise ValueError('grant outside validity')
        status = grants[0].d['status']
        if not status['not_before'] <= now < status['not_after']:
            raise ValueError('authority key outside validity')
        return ids, grants

    def register(self, child_grant, *, parent_chain, pop_proof):
        with self.store.transaction() as db:
            ids, grants = self._path(db, parent_chain)
            parent = grants[-1]
            _prove(parent.sub, pop_proof, 'register', child_grant.gid, ids)
            if len(ids) >= self.max_chain or child_grant.parent != parent.gid or child_grant.iss != parent.sub or not child_grant.signature_ok() or child_grant.d.get('status') is not None:
                raise ValueError('invalid child linkage')
            problems = attenuation_problems(child_grant, parent)
            if problems:
                e = ValueError('attenuation failed: ' + problems[0][1]); e.witness = problems[0]; raise e
            if self.policy is not None:
                witness = grant_policy_witness(self.policy, grants + [child_grant])
                if witness is not None:
                    e = ValueError('policy conflict')
                    e.witness = witness
                    raise e
            db.execute('INSERT INTO links(hash,parent,root,grant_json) VALUES (?,?,?,?)', (child_grant.gid, parent.gid, ids[0], _json(child_grant.d)))
        return child_grant.gid

    def revoke(self, link_hash, *, actor, proof, request_id):
        args = _json([link_hash, actor])
        _prove(actor, proof, 'revoke', link_hash, actor, request_id)
        with self.store.transaction() as db:
            prior = db.execute('SELECT * FROM revocations WHERE request_id=?', (request_id,)).fetchone()
            if prior:
                if prior['args'] != args: raise ValueError('request id reused')
                return prior['committed']
            row = db.execute('SELECT * FROM links WHERE hash=?', (link_hash,)).fetchone()
            if not row: raise ValueError('unknown link')
            g = Grant(json.loads(row['grant_json']))
            entitled = {g.sub}
            cursor = row
            while cursor:
                entitled.add(Grant(json.loads(cursor['grant_json'])).iss)
                cursor = db.execute('SELECT * FROM links WHERE hash=?', (cursor['parent'],)).fetchone() if cursor['parent'] else None
            if actor not in entitled: raise ValueError('unauthorized revoker')
            now = self.clock.now()
            db.execute('UPDATE links SET revoked=1 WHERE hash=?', (link_hash,))
            db.execute('UPDATE links SET epoch=epoch+1 WHERE hash=?', (row['root'],))
            db.execute('INSERT INTO revocations VALUES (?,?,?)', (request_id, args, now))
            return now

    def issue_live(self, path, *, requester_proof, delegation_issuer=None):
        with self.store.transaction() as db:
            ids, grants = self._path(db, path)
            if delegation_issuer is not None:
                if len(grants) < 2 or grants[-1].iss != delegation_issuer:
                    raise ValueError('invalid delegation issuer')
                _prove(delegation_issuer, requester_proof, 'live-delegation', ids)
            else:
                _prove(grants[-1].sub, requester_proof, 'live', ids)
            now = self.clock.now()
            epoch = db.execute('SELECT epoch FROM links WHERE hash=?', (ids[0],)).fetchone()[0]
            exp = min(now+self.lease_ttl, *(g.exp for g in grants), grants[0].d['status']['not_after'])
            return sign_object({'typ':'live','root':ids[0],'path':ids,'epoch':epoch,'iat':now,'exp':exp}, self.key)

    def reserve_budget(self, path, *, audience_key, unit, amount, holder, request_id):
        if type(amount) is not int or amount < 0 or not isinstance(unit, str) or not unit:
            raise ValueError('invalid amount or unit')
        ids = [g.gid if isinstance(g, Grant) else g for g in path]
        args = _json([ids,audience_key,unit,amount,holder])
        with self.store.transaction() as db:
            old = db.execute('SELECT * FROM leases WHERE request_id=?', (request_id,)).fetchone()
            if old:
                if old['args'] != args: raise ValueError('request id reused')
                return json.loads(old['lease'])
            ids, grants = self._path(db, ids)
            if holder != grants[-1].sub: raise ValueError('holder mismatch')
            count = db.execute("SELECT COUNT(*) FROM leases WHERE state='OPEN' AND json_extract(lease,'$.root')=? AND json_extract(lease,'$.holder')=?", (ids[0],holder)).fetchone()[0]
            if count >= self.max_open: raise ValueError('too many open leases')
            for g in grants:
                committed, reserved, cap = self._state(db, g.gid, unit)
                if cap is not None and committed + reserved + amount > cap: raise ValueError('budget exceeded')
            now = self.clock.now()
            body = {'typ':'budget','id':uuid.uuid4().hex,'root':ids[0], 'path':ids,'aud':audience_key,'unit':unit,'amount':amount,'holder':holder,'iat':now,'exp':min(now+self.budget_ttl, *(g.exp for g in grants), grants[0].d['status']['not_after'])}
            lease = sign_object(body, self.key)
            db.execute('INSERT INTO leases VALUES (?,?,?,?,?,NULL)', (body['id'],request_id,args,_json(lease),'OPEN'))
            return lease

    def _state(self, db, gid, unit):
        row = db.execute('SELECT grant_json FROM links WHERE hash=?', (gid,)).fetchone()
        if not row: raise ValueError('unknown link')
        grant = Grant(json.loads(row[0]))
        caps = [c['value'] for c in grant.caveats if (c['type'] == 'budget' and c['currency'] == unit) or (unit == 'uses' and c['type'] == 'max_uses')]
        committed = reserved = 0
        for row in db.execute('SELECT * FROM leases'):
            lease = json.loads(row['lease'])
            if gid not in lease['path'] or lease['unit'] != unit: continue
            if row['state'] == 'OPEN': reserved += lease['amount']
            elif row['state'] == 'FORFEITED': committed += lease['amount']
            elif row['state'] == 'CLOSED': committed += json.loads(row['receipt'])['spent']
        return committed, reserved, min(caps) if caps else None

    def budget_state(self, link_hash, unit):
        with self.store.transaction() as db: return self._state(db, link_hash, unit)

    def settle(self, final_receipt):
        conflict = False
        with self.store.transaction() as db:
            row = db.execute('SELECT * FROM leases WHERE id=?', (final_receipt.get('lease'),)).fetchone()
            if not row: raise ValueError('unknown lease')
            lease = json.loads(row['lease'])
            body = verify_object(final_receipt, lease['aud'])
            if set(body) != {'typ','lease','spent','final','amount','unit'} or body['typ'] != 'settle' or body['final'] is not True or body['amount'] != lease['amount'] or body['unit'] != lease['unit'] or type(body['spent']) is not int or not 0 <= body['spent'] <= lease['amount']:
                raise ValueError('invalid receipt')
            encoded = _json(final_receipt)
            if row['state'] == 'CLOSED':
                if row['receipt'] != encoded:
                    db.execute('INSERT INTO conflicts VALUES (?,?)', (lease['id'],encoded)); conflict = True
            else:
                db.execute("UPDATE leases SET state='CLOSED', receipt=? WHERE id=?", (encoded,lease['id']))
        if conflict: raise ValueError('conflicting receipt')

    def forfeit(self, lease_id, *, admin):
        if admin not in self.admins: raise ValueError('unauthorized admin')
        with self.store.transaction() as db:
            row = db.execute('SELECT state FROM leases WHERE id=?', (lease_id,)).fetchone()
            if not row or row['state'] != 'OPEN': raise ValueError('lease not open')
            db.execute("UPDATE leases SET state='FORFEITED' WHERE id=?", (lease_id,))
