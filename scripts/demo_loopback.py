"""Send a signed echo request to a Tether-protected stock NLIP server over loopback TCP."""
import multiprocessing
import os
from pathlib import Path
import socket
import sys
from tempfile import TemporaryDirectory

import uvicorn
from nlip_server.echo import app as echo_app

from focus6.audit import AuditLog, verify_receipt
from focus6.authority.service import AuthorityService, proof
from focus6.clock import SystemClock
from focus6.core.grant import encode_chain, issue
from focus6.core.identity import Identity
from focus6.core.policy import Policy
from focus6.core.pop import SQLiteReplayCache
from focus6.core.verify import TrustAnchor, Verifier
from focus6.lease.freshness import FreshnessPolicy
from focus6.nlip.binding import (
    SUB_LEASE, SUB_MANDATE, SUB_POP, SUB_RECEIPT, add_token, build_message,
    digest_of, sign_message, single_token,
)
from focus6.pep.context import ContextStore
from focus6.pep.inbound import InboundPEP

ACTION, RESOURCE, PURPOSE = 'message.echo', 'echo:local', 'demo.connectivity'


def receiver(issuer_did, directory, ready):
    identity, clock = Identity.generate(), SystemClock()
    policy = Policy.from_dict({'rules': [{
        'id': 'allow-local-echo', 'effect': 'permit', 'action': ACTION,
        'resource': RESOURCE, 'purpose': PURPOSE,
    }]})
    app = InboundPEP(
        echo_app, verifier=Verifier(identity.did, [TrustAnchor(issuer_did)], clock=clock.now),
        freshness=FreshnessPolicy({ACTION: 5}), policy=policy,
        contexts=ContextStore(directory/'contexts.db', clock), worker_for=lambda scope: 'echo-worker',
        replay=SQLiteReplayCache(str(directory/'replay.db')), audit=AuditLog(identity, directory/'echo.jsonl'),
    )
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        ready.send((listener.getsockname()[1], identity.did))
        ready.close()
        server = uvicorn.Server(uvicorn.Config(app, log_level='critical', access_log=False, limit_max_requests=1))
        server.run(sockets=[listener])


def stock_client():
    try:
        from nlip_client.nlip_client import NLIP_HTTPX_Client
    except ModuleNotFoundError as exc:
        if exc.name != 'nlip_client':
            raise
        checkout = Path(__file__).resolve().parents[1] / 'third_party/nlip/nlip_client'
        if not (checkout/'nlip_client/nlip_client.py').is_file():
            raise SystemExit('Install the upstream nlip_client or fetch its checkout under third_party/nlip/nlip_client.')
        sys.path.insert(0, str(checkout))
        from nlip_client.nlip_client import NLIP_HTTPX_Client
    return NLIP_HTTPX_Client


def exchange(client, owner, receiver_did, directory):
    holder, status_key, clock = Identity.generate(), Identity.generate(), SystemClock()
    now = int(clock.now())
    chain = issue(owner, holder.did, [(ACTION, RESOURCE)], PURPOSE, aud=[receiver_did], ttl=60,
                  status={'url': 'https://127.0.0.1/authority', 'key': status_key.did,
                          'not_before': now - 1, 'not_after': now + 120}, clock=clock.now)
    authority = AuthorityService(directory/'issuer.db', status_key, clock)
    authority.create_root(chain[0])
    ids = [chain[0].gid]
    lease = authority.issue_live(ids, requester_proof=proof(holder, 'live', ids))
    request = build_message('Tether loopback check', conversation='local-check',
                            intent={'action': ACTION, 'resource': RESOURCE, 'purpose': PURPOSE})
    add_token(request, SUB_MANDATE, encode_chain(chain))
    add_token(request, SUB_LEASE, lease)
    sign_message(request, holder, receiver_did)
    response = client.send(request)
    if response.extract_text() != request.extract_text() or response.extract_conversation_token() != 'local-check':
        raise RuntimeError('Expected the stock server to echo the text and conversation token')
    for kind in (SUB_MANDATE, SUB_LEASE, SUB_POP):
        if single_token(response, kind, required=True) != single_token(request, kind, required=True):
            raise RuntimeError('A credential changed on the NLIP round trip')
    receipt = single_token(response, SUB_RECEIPT, required=True)
    if not verify_receipt(receipt) or receipt['agent'] != receiver_did or receipt['req'] != digest_of(request):
        raise RuntimeError('Expected a receiver-signed audit receipt for this request')


def main():
    transport = stock_client()
    # The stock HTTPX transport honors proxy environment variables.
    os.environ['NO_PROXY'] = os.environ['no_proxy'] = '127.0.0.1'
    owner = Identity.generate()
    spawn = multiprocessing.get_context('spawn')
    with TemporaryDirectory(prefix='tether-loopback-') as folder:
        directory = Path(folder)
        receive_ready, send_ready = spawn.Pipe(duplex=False)
        process = spawn.Process(target=receiver, args=(owner.did, directory, send_ready))
        process.start()
        send_ready.close()
        try:
            if not receive_ready.poll(15):
                raise RuntimeError('Loopback receiver failed to start within 15 seconds')
            port, receiver_did = receive_ready.recv()
            exchange(transport.create_from_url(f'http://127.0.0.1:{port}/nlip/'), owner, receiver_did, directory)
            process.join(5)
            if process.exitcode != 0:
                raise RuntimeError('The one-request loopback receiver did not shut down cleanly')
            print('Stock NLIP HTTPX client -> loopback TCP -> Tether ingress -> stock NLIP echo server')
            print('Authorized echo returned. Conversation and all three credential tokens matched.')
            print('Verified the receiver’s signed receipt for this request.')
        finally:
            receive_ready.close()
            if process.is_alive():
                process.terminate()
                process.join(5)
            if process.is_alive():
                process.kill()
                process.join()
            process.close()


if __name__ == '__main__':
    main()
