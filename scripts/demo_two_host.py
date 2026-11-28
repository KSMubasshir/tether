"""Run the synthetic bank and wallet workflow over verified HTTPS on two Linux hosts."""
import argparse
from contextlib import ExitStack, contextmanager
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import secrets
import select
import shlex
import shutil
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory

import httpx
from cryptography.hazmat.primitives import serialization

from demo_distributed import DEPLOY, create_transport_keys, stop, wait_for_role
from deployment.ssh_wallet import host_facts
from focus6.deployment import load_key

ADDRESSES = {'authority': '127.0.0.1', 'bank': '127.0.0.3', 'wallet': '127.0.0.4'}
WORKER = Path(__file__).parent / 'deployment' / 'ssh_wallet.py'


def event(connection, expected, ssh_log):
    if not select.select([connection.stdout], [], [], 30)[0]:
        raise TimeoutError(f'Wallet did not acknowledge {expected}')
    line = connection.stdout.readline()
    if not line:
        raise RuntimeError(f'Wallet closed before {expected}: {ssh_log.read_text()[-1400:]}')
    body = json.loads(line)
    if body['event'] != expected:
        raise RuntimeError(f'Unexpected wallet event {body["event"]}')
    return body


@contextmanager
def wallet_session(folder, destination, python, challenge):
    mux = str(folder / 'ssh-control')
    ssh = ['ssh', '-T', '-S', mux, '-o', 'BatchMode=yes', '-o', 'StrictHostKeyChecking=yes',
           '-o', 'ForwardAgent=no', '-o', 'GatewayPorts=no', '-o', 'ExitOnForwardFailure=yes',
           '-o', 'ConnectTimeout=15', '-o', 'ServerAliveInterval=10', '-o', 'ServerAliveCountMax=3']
    remote = shlex.join([python, '-u', '-c', WORKER.read_text(), challenge])
    ssh_log = folder / 'ssh.log'
    with ssh_log.open('w') as log:
        connection = subprocess.Popen(
            [*ssh, '-o', 'ControlMaster=yes', '-o', 'ControlPersist=no', '-o', 'ClearAllForwardings=yes',
             '--', destination, remote], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log, text=True)
        try:
            identity = event(connection, 'enrolled', ssh_log)
            yield connection, identity, ssh, ssh_log
            connection.stdin.close()
            event(connection, 'stopped', ssh_log)
            if connection.wait(timeout=15) != 0:
                raise RuntimeError('Wallet SSH session did not exit cleanly')
        finally:
            if not connection.stdin.closed:
                connection.stdin.close()
            try:
                connection.wait(timeout=12)
            except subprocess.TimeoutExpired:
                stop(connection)
            connection.stdout.close()


def listener(address):
    sock = socket.socket()
    try:
        sock.bind((address, 0))
        sock.listen()
    except BaseException:
        sock.close()
        raise
    return sock


def configure_forward(ssh, destination, flag, spec):
    subprocess.run([*ssh, '-O', 'forward', flag, spec, '--', destination],
                   check=True, capture_output=True, text=True, timeout=20)


def run(trials, destination, python, output):
    challenge = secrets.token_hex(24)
    local = host_facts(challenge)
    with TemporaryDirectory(prefix='tether-two-', dir='/tmp') as temporary:
        folder = Path(temporary)
        for name in ('issuer', *ADDRESSES):
            (folder / name).mkdir(mode=0o700)
        manifest = {'issuer': load_key(folder / 'issuer', initialize=True).did}
        manifest_path = folder / 'manifest.json'
        payments = folder / 'payments.json'
        with wallet_session(folder, destination, python, challenge) as (connection, enrolled, ssh, ssh_log):
            remote = enrolled['host']
            if remote['payment_runtime_sha256'] != local['payment_runtime_sha256']:
                raise ValueError('The installed Tether sources differ between hosts')
            if remote['challenged_boot_sha256'] == local['challenged_boot_sha256']:
                raise ValueError('The coordinator and wallet report the same Linux boot identity')
            peer_key = serialization.load_pem_public_key(enrolled['public_tls_key'].encode('ascii'))
            ca = create_transport_keys(folder, ADDRESSES, wallet_public_key=peer_key)
            with ExitStack() as stack:
                listeners = {r: stack.enter_context(listener(ADDRESSES[r])) for r in ('authority', 'bank')}
                authority_port = listeners['authority'].getsockname()[1]
                with listener(ADDRESSES['wallet']) as free:
                    wallet_port = free.getsockname()[1]
                configure_forward(ssh, destination, '-R', f'127.0.0.1:{authority_port}:127.0.0.1:{authority_port}')
                configure_forward(ssh, destination, '-L', f'127.0.0.4:{wallet_port}:127.0.0.1:{enrolled["port"]}')
                for role, sock in listeners.items():
                    manifest[role] = {'did': load_key(folder / role, initialize=True).did,
                                      'url': f'https://{ADDRESSES[role]}:{sock.getsockname()[1]}'}
                manifest['wallet'] = {'did': enrolled['did'], 'url': f'https://127.0.0.4:{wallet_port}'}
                manifest_path.write_text(json.dumps(manifest, indent=2)+'\n')
                settings = {'manifest': manifest, 'ca': ca.read_text(), 'authority_port': authority_port,
                            'certificate': (folder / 'wallet' / 'tls.pem').read_text()}
                connection.stdin.write(json.dumps(settings)+'\n')
                connection.stdin.flush()
                event(connection, 'started', ssh_log)
                servers = {'wallet': (connection, ssh_log)}
                for role, sock in listeners.items():
                    state = folder / role
                    log = stack.enter_context((state / 'server.log').open('w'))
                    fd = sock.fileno()
                    process = subprocess.Popen(
                        [*DEPLOY, 'serve', role, '--state-dir', state, '--manifest', manifest_path, '--fd', str(fd),
                         '--ca', ca, '--certfile', state / 'tls.pem', '--keyfile', state / 'tls.key'],
                        pass_fds=(fd,), stdout=log, stderr=log)
                    stack.callback(stop, process)
                    servers[role] = process, state / 'server.log'
                with httpx.Client(verify=ssl.create_default_context(cafile=str(ca)), trust_env=False,
                                  timeout=6) as health:
                    for role, (process, log) in servers.items():
                        wait_for_role(health, manifest[role]['url'], role, manifest[role]['did'], process, log)
                subprocess.run([*DEPLOY, 'run', '--state-dir', folder / 'issuer', '--manifest', manifest_path,
                                '--ca', ca, '--trials', str(trials), '--output', payments], check=True)
        # Verify after both endpoints and the SSH forwards have gone away.
        summary = json.loads(subprocess.check_output([*DEPLOY, 'verify', '--manifest', manifest_path,
                                    '--input', payments], text=True))
        topology = {'completed_utc': datetime.now(timezone.utc).isoformat(), 'challenge': challenge,
                    'hosts': {'coordinator': {**local, 'roles': ['issuer', 'authority', 'bank']},
                              'wallet': {**remote, 'roles': ['wallet']}},
                    'transport': 'CA-verified HTTPS carried through loopback-bound OpenSSH forwards',
                    'wallet_bootstrap_sha256': hashlib.sha256(WORKER.read_bytes()).hexdigest(),
                    'launcher_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
        output.mkdir(parents=True, exist_ok=False)
        for path in (manifest_path, payments):
            shutil.copyfile(path, output / path.name)
        for filename, body in [('summary.json', summary), ('topology.json', topology)]:
            (output / filename).write_text(json.dumps(body, indent=2)+'\n')
        print('Verified the two-host run after shutdown:', json.dumps(summary, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--wallet-ssh', required=True, help='SSH destination with an already trusted host key')
    parser.add_argument('--wallet-python', required=True, help='absolute remote Tether virtual environment interpreter')
    parser.add_argument('--trials', type=int, default=1)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if (not args.wallet_ssh or args.wallet_ssh.startswith('-') or
            any(char.isspace() for char in args.wallet_ssh) or not args.wallet_python.startswith('/')):
        parser.error('provide an SSH destination and an absolute remote interpreter path')
    if args.trials < 1 or args.output.exists():
        parser.error('positive trials and a new evidence directory are required')
    run(args.trials, args.wallet_ssh, args.wallet_python, args.output)


if __name__ == '__main__':
    main()
