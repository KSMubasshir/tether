"""Run the payment deployment on verified HTTPS endpoints on this machine."""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
import json
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import sys
from tempfile import TemporaryDirectory
import time

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

DEPLOY = [sys.executable, '-m', 'focus6.deployment']
ADDRESSES = {'authority': '127.0.0.2', 'bank': '127.0.0.3', 'wallet': '127.0.0.4'}


def certificate(name, public_key, issuer, signer, address=None):
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    builder = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer or subject)
               .public_key(public_key).serial_number(x509.random_serial_number())
               .not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=1))
               .add_extension(x509.BasicConstraints(ca=address is None, path_length=None), critical=True))
    if address is not None:
        builder = (builder.add_extension(x509.SubjectAlternativeName([x509.IPAddress(ip_address(address))]), False)
                   .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), False))
    return builder.sign(signer, hashes.SHA256())


def create_transport_keys(folder, addresses=ADDRESSES, wallet_public_key=None):
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca = certificate('Tether local demo CA', ca_key.public_key(), None, ca_key)
    ca_file = folder / 'ca.pem'
    ca_file.write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    for role, address in addresses.items():
        role_dir = folder / role
        if role == 'wallet' and wallet_public_key is not None:
            public_key = wallet_public_key
        else:
            key = ec.generate_private_key(ec.SECP256R1())
            key_file = role_dir / 'tls.key'
            key_file.touch(mode=0o600)
            key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                   serialization.NoEncryption()))
            public_key = key.public_key()
        cert = certificate(role, public_key, ca.subject, ca_key, address)
        (role_dir / 'tls.pem').write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return ca_file


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def wait_for_role(client, url, role, did, process, log):
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError(f'{role} exited during startup. {log.read_text()[-1200:]}')
        try:
            response = client.get(url + '/deployment/health')
        except httpx.ConnectError:
            time.sleep(0.1)
            continue
        response.raise_for_status()
        health = response.json()
        if health['did'] != did or health['role'] != role:
            raise RuntimeError(f'Unexpected identity at {url}')
        return
    raise RuntimeError(f'Waited 30 seconds for {role} at {url}')


def run(folder, trials, output):
    roles = ('issuer', *ADDRESSES)
    def init(role):
        state = folder / role
        state.mkdir(mode=0o700)
        return subprocess.check_output([*DEPLOY, 'init', '--state-dir', state], text=True).strip()

    with ThreadPoolExecutor(max_workers=len(roles)) as pool:
        identities = dict(zip(roles, pool.map(init, roles)))
    ca = create_transport_keys(folder)
    manifest = {'issuer': identities['issuer']}
    manifest_path = folder / 'manifest.json'
    result = folder / 'payments.json'
    with ExitStack() as stack:
        listeners = {}
        processes = {}
        for role, address in ADDRESSES.items():
            listener = stack.enter_context(socket.socket())
            listener.bind((address, 0))
            listener.listen()
            manifest[role] = {'did': identities[role], 'url': f'https://{address}:{listener.getsockname()[1]}'}
            listeners[role] = listener
        manifest_path.write_text(json.dumps(manifest, indent=2) + '\n')
        for role, listener in listeners.items():
            state = folder / role
            log = stack.enter_context((state / 'server.log').open('w'))
            fd = listener.fileno()
            process = subprocess.Popen([*DEPLOY, 'serve', role, '--state-dir', state, '--manifest', manifest_path,
                                        '--fd', str(fd), '--ca', ca, '--certfile', state / 'tls.pem',
                                        '--keyfile', state / 'tls.key'], pass_fds=(fd,), stdout=log, stderr=log)
            stack.callback(stop, process)
            processes[role] = process
        with httpx.Client(verify=ssl.create_default_context(cafile=str(ca)), trust_env=False, timeout=5) as client:
            for role, process in processes.items():
                wait_for_role(client, manifest[role]['url'], role, identities[role], process, folder / role / 'server.log')
        subprocess.run([*DEPLOY, 'run', '--state-dir', folder / 'issuer', '--manifest', manifest_path,
                        '--ca', ca, '--trials', str(trials), '--output', result],
                       check=True, stdout=subprocess.DEVNULL)
    verified = subprocess.check_output([*DEPLOY, 'verify', '--manifest', manifest_path, '--input', result], text=True)
    summary = json.loads(verified)
    print(verified, end='')
    receipts = summary['verified_nlip_receipts']
    refusals = summary['verified_budget_refusals']
    statements = summary['verified_statements']
    print(f"Within-cap trip: ${summary['within_cap_posted_usd']} posted. "
          f"Over-cap trip: ${summary['over_cap_posted_usd']} posted, hotel refused. "
          f"Verified {receipts} receipt{'s' if receipts != 1 else ''}, "
          f"{refusals} refusal{'s' if refusals != 1 else ''}, "
          f"{statements} statement{'s' if statements != 1 else ''}.")
    if output is not None:
        output.mkdir(parents=True, exist_ok=False)
        shutil.copyfile(manifest_path, output / manifest_path.name)
        shutil.copyfile(result, output / result.name)
        print(f'Public role manifest and signed records saved in {output}.')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--trials', type=int, default=1, help='pairs of trips')
    parser.add_argument('--output', type=Path, help='new directory for public evidence')
    args = parser.parse_args()
    if args.trials < 1:
        parser.error('--trials must be positive')
    if args.output is not None and args.output.exists():
        parser.error('--output must be a new directory')
    with TemporaryDirectory(prefix='tether-https-') as temp:
        run(Path(temp), args.trials, args.output)


if __name__ == '__main__':
    main()
