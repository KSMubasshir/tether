"""Wallet enrollment and cleanup on the second Linux host, over a verified SSH session."""
import hashlib
import json
import os
from pathlib import Path
import platform
import select
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from focus6.deployment import load_key
import focus6


def payment_runtime_sha256():
    package = Path(focus6.__file__).resolve().parent
    paths = [package / name for name in ('__init__.py', 'clock.py', 'agents/__init__.py',
             'eval/__init__.py', 'eval/heartbeat.py', 'scenarios/__init__.py', 'scenarios/travel.py')]
    for directory in ('authority', 'core', 'nlip', 'lease', 'pep', 'audit', 'deployment'):
        paths.extend((package / directory).rglob('*.py'))
    digest = hashlib.sha256()
    for path in sorted(paths):
        digest.update(path.relative_to(package).as_posix().encode() + b'\0' + hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def host_facts(challenge):
    boot = Path('/proc/sys/kernel/random/boot_id').read_text().strip()
    return {
        'os': platform.freedesktop_os_release()['PRETTY_NAME'],
        'kernel_release': platform.release(),
        'architecture': platform.machine(),
        'python': platform.python_version(),
        'payment_runtime_sha256': payment_runtime_sha256(),
        'challenged_boot_sha256': hashlib.sha256((challenge + ':' + boot).encode()).hexdigest(),
    }


def check_reverse_bind(port):
    # OpenSSH servers configured with GatewayPorts=yes can override a loopback request.
    # Check the actual Linux listeners before starting either payment endpoint.
    bindings = []
    for table in ('tcp', 'tcp6'):
        path = Path('/proc/net') / table
        if path.exists():
            for line in path.read_text().splitlines()[1:]:
                columns = line.split()
                address, service = columns[1].split(':')
                if columns[3] == '0A' and int(service, 16) == port:
                    bindings.append((table, address))
    # /proc/net/tcp displays host-endian address words; ::1 is allowed alongside 127.0.0.1.
    expected_v4 = socket.inet_aton('127.0.0.1')
    v4 = int.from_bytes(expected_v4, sys.byteorder).to_bytes(4, 'big').hex().upper()
    loopback_v6 = ''.join(int.from_bytes(group, sys.byteorder).to_bytes(4, 'big').hex().upper()
                          for group in (b'\0'*4, b'\0'*4, b'\0'*4, b'\0\0\0\1'))
    if ('tcp', v4) not in bindings or set(bindings) - {('tcp', v4), ('tcp6', loopback_v6)}:
        raise RuntimeError('The authority reverse-forward must listen exclusively on loopback. Check sshd GatewayPorts.')


def emit(event, **fields):
    print(json.dumps({'event': event, **fields}), flush=True)


def main():
    challenge = sys.argv[1]
    os.umask(0o077)
    with TemporaryDirectory(prefix='tether-wallet-') as folder, socket.socket() as listener:
        state = Path(folder)
        listener.bind(('127.0.0.1', 0))
        listener.listen()
        signing = load_key(state, initialize=True)
        tls_key = ec.generate_private_key(ec.SECP256R1())
        key_path = state / 'tls.key'
        key_path.write_bytes(tls_key.private_bytes(serialization.Encoding.PEM,
                                  serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        public_key = tls_key.public_key().public_bytes(serialization.Encoding.PEM,
                                                       serialization.PublicFormat.SubjectPublicKeyInfo)
        emit('enrolled', did=signing.did, public_tls_key=public_key.decode('ascii'),
             port=listener.getsockname()[1], host=host_facts(challenge))
        setup = sys.stdin.readline()
        if not setup:
            return
        settings = json.loads(setup)
        check_reverse_bind(settings['authority_port'])
        manifest = state / 'manifest.json'
        manifest.write_text(json.dumps(settings['manifest']))
        (state / 'tls.pem').write_text(settings['certificate'])
        (state / 'ca.pem').write_text(settings['ca'])
        process = subprocess.Popen(
            [sys.executable, '-m', 'focus6.deployment', 'serve', 'wallet', '--state-dir', state,
             '--fd', str(listener.fileno()), '--manifest', manifest, '--certfile', state / 'tls.pem',
             '--keyfile', key_path, '--ca', state / 'ca.pem'],
            pass_fds=(listener.fileno(),), stdin=subprocess.DEVNULL, stdout=sys.stderr)
        try:
            emit('started')
            while not select.select([sys.stdin], [], [], 1)[0]:
                if process.poll() is not None:
                    raise RuntimeError('wallet terminated during the deployment')
            # The coordinator closes this channel after verification or on an exception.
            sys.stdin.readline()
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait()
    emit('stopped')


if __name__ == '__main__':
    main()
