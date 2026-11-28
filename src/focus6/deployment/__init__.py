"""Role-local state and public pins for the distributed payment experiment."""
import json
import os
import ssl
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ..core.identity import Identity, public_key_from_did

ROLES = ('authority', 'bank', 'wallet')
PURPOSE = 'travel.booking.demo'
CAP = 800
SCHEMA = 'tether-payment-deployment-v1'


def read_manifest(path):
    manifest = json.loads(Path(path).read_text())
    if set(manifest) != {'issuer', *ROLES}:
        raise ValueError('expected issuer, authority, bank and wallet in the public manifest')
    identities = [manifest['issuer']]
    origins = set()
    for role in ROLES:
        endpoint = manifest[role]
        url = urlsplit(endpoint['url'])
        if (url.scheme not in ('http', 'https') or not url.hostname or url.username is not None
                or url.password is not None or url.path not in ('', '/') or url.query or url.fragment):
            raise ValueError(f'expected an HTTP(S) origin for {role}')
        endpoint['url'] = endpoint['url'].rstrip('/')
        origins.add(endpoint['url'])
        identities.append(endpoint['did'])
    if len(origins) != len(ROLES) or len(identities) != len(set(identities)):
        raise ValueError('each role requires its own endpoint and identity')
    for did in identities:
        public_key_from_did(did)
    return manifest


def load_key(state, *, initialize=False):
    path = Path(state) / 'identity.key'
    if initialize:
        path.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        with tempfile.NamedTemporaryFile(dir=path.parent) as temporary:
            temporary.write(os.urandom(32))
            temporary.flush()
            try:
                os.link(temporary.name, path)
            except FileExistsError:
                pass
    return Identity(Ed25519PrivateKey.from_private_bytes(path.read_bytes()))


def tls_context(ca):
    return ssl.create_default_context(cafile=ca)
