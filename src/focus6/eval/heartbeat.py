"""B5 uses parent-signed heartbeats with a uniform freshness window.

The root authority relays a bundle of heartbeats for the presented path. Each parent signs the grant identifier
on its delivery to model HBHC's selective child distribution over NLIP. A withdrawn link stops receiving
fresh heartbeats. Its siblings still receive their own. A cached bundle remains usable until it ages out.
"""
from ..core.errors import MandateError
from ..lease.live import sign_object, verify_object


class HeartbeatBoard:
    def __init__(self, authority, clock, *, period=1):
        self.authority, self.clock, self.period = authority, clock, period
        self.parents = {}
        self.stopped_links = set()

    def register(self, identity):
        self.parents[identity.did] = identity

    def _t(self):
        now = self.clock.now() if hasattr(self.clock, 'now') else self.clock()
        return int(now // self.period * self.period)

    def stop_link(self, link_id):
        self.stopped_links.add(link_id)

    def bundle(self, chain):
        root = chain[0]
        if any(grant.gid in self.stopped_links for grant in chain):
            raise MandateError('LEASE_REFRESH_REFUSED', 'heartbeat withheld for revoked link')
        beats = [sign_object({'typ': 'hb-root', 'root': root.gid, 't': self._t()}, self.authority)]
        for g in chain[1:]:
            if g.iss not in self.parents:
                raise MandateError('LEASE_REFRESH_REFUSED', 'heartbeat issuer unavailable')
            beats.append(sign_object({'typ': 'hb', 'link': g.gid, 't': self._t()}, self.parents[g.iss]))
        return {'typ': 'heartbeats', 'beats': beats}


def verify_heartbeats(bundle, *, chain, authority_key, now, window, skew):
    try:
        beats = bundle['beats']
        if len(beats) != len(chain):
            raise ValueError('one heartbeat per link required')
        for i, (beat, g) in enumerate(zip(beats, chain)):
            if i == 0:
                body = verify_object(beat, authority_key)
                if body.get('typ') != 'hb-root' or body.get('root') != g.gid:
                    raise ValueError('root heartbeat mismatch')
            else:
                body = verify_object(beat, g.iss)
                if body.get('typ') != 'hb' or body.get('link') != g.gid:
                    raise ValueError('parent heartbeat mismatch')
            if body['t'] > now + skew or now - body['t'] > window:  # tolerance only for future-dated beats, as for leases
                raise ValueError('stale heartbeat')
    except (KeyError, TypeError, ValueError) as exc:
        raise MandateError('LEASE_STALE', 'missing or stale heartbeat: ' + str(exc)) from exc
