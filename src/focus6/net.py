"""In-process HTTP network with injectable transport faults (§5.4)."""
from collections import Counter
import json
from urllib.parse import urlsplit

import httpx


class _Transport(httpx.AsyncBaseTransport):
    def __init__(self, network, src):
        self.network, self.src = network, src

    async def handle_async_request(self, request):
        net = self.network
        host = request.url.host
        dst = str(request.url.copy_with(path='', query=None, fragment=None)).rstrip('/')
        net.counters[(self.src, dst, request.url.path)] += 1
        if request.url.path == '/nlip/':
            try:
                payload = json.loads(request.content)
                subs = payload.get('submessages', [])
                net.disclosures['nlip_requests'] += 1
                net.disclosures['nlip_bytes'] += len(request.content)
                net.disclosures['token_submessages'] += sum(str(s.get('format','')).lower() == 'token' for s in subs)
                net.disclosures['token_bytes'] += sum(len(json.dumps(s.get('content'))) for s in subs if str(s.get('format','')).lower() == 'token')
                for sub in subs:
                    if str(sub.get('label','')).lower() == 'intent' and isinstance(sub.get('content'), dict):
                        net.disclosures['intent_fields'] += len(sub['content'])
                        net.disclosures['intent_param_fields'] += len(sub['content'].get('params', {}))
            except (ValueError, TypeError, AttributeError):
                pass
        if net.clock() < net.outages.get(host, net.outages.get(dst, float('-inf'))):
            raise httpx.ConnectError('simulated outage', request=request)
        if any(p(request) for p in net.drops):
            return httpx.Response(204, request=request)
        app = net.apps.get(dst)
        if app is None:
            raise httpx.ConnectError('unknown host', request=request)
        return await httpx.ASGITransport(app=app).handle_async_request(request)


class Network:
    def __init__(self, clock=None):
        import time
        self.clock = clock or time.time
        if not callable(self.clock):
            self.clock = self.clock.now
        self.apps, self.outages, self.drops = {}, {}, []
        self.counters = Counter()
        self.disclosures = Counter()

    def mount(self, base_url, app):
        url = urlsplit(base_url)
        if not url.scheme or not url.netloc or url.path not in ('', '/'):
            raise ValueError('expected base URL')
        self.apps[f'{url.scheme}://{url.netloc}'.lower()] = app

    register = mount

    def client(self, src='', **kwargs):
        return httpx.AsyncClient(transport=_Transport(self, src), **kwargs)

    def outage(self, host, until):
        self.outages[host.lower()] = until

    def drop(self, predicate):
        self.drops.append(predicate)
