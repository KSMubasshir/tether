"""Run one independently provisioned role or verify a saved experiment."""
import argparse
import json
from pathlib import Path

from . import ROLES, load_key, read_manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    init = commands.add_parser('init', help='create or read the public DID for this role')
    serve = commands.add_parser('serve', help='start an authority or payment owner')
    run = commands.add_parser('run', help='run two ordinary price quotes per trial')
    verify = commands.add_parser('verify', help='verify saved observations with public key pins')
    for cmd in (serve, run, verify):
        cmd.add_argument('--manifest', type=Path, required=True)
    for cmd in (init, serve, run):
        cmd.add_argument('--state-dir', type=Path, required=True)
    for cmd in (serve, run):
        cmd.add_argument('--ca', type=str, help='CA certificate for outgoing HTTPS')
    serve.add_argument('role', choices=ROLES)
    serve.add_argument('--bind', default='127.0.0.1')
    listen = serve.add_mutually_exclusive_group()
    listen.add_argument('--port', type=int, default=8080)
    listen.add_argument('--fd', type=int, help='inherited, prebound TCP listening socket')
    serve.add_argument('--certfile')
    serve.add_argument('--keyfile')
    run.add_argument('--trials', type=int, default=1)
    run.add_argument('--output', type=Path, required=True)
    verify.add_argument('--input', type=Path, required=True)
    args = parser.parse_args()
    if args.command == 'init':
        print(load_key(args.state_dir, initialize=True).did)
        return
    manifest = read_manifest(args.manifest)
    if args.command == 'verify':
        from .trip import verify as verify_package
        print(json.dumps(verify_package(manifest, json.loads(args.input.read_text())), sort_keys=True))
        return

    key = load_key(args.state_dir)
    if args.command == 'serve':
        import uvicorn
        from .server import authority_app, owner_app
        endpoint = manifest[args.role]
        if key.did != endpoint['did']:
            parser.error('local signing key differs from public role pin')
        use_tls = endpoint['url'].startswith('https://')
        if bool(args.certfile) != bool(args.keyfile) or use_tls != bool(args.certfile):
            parser.error('configure a matching TLS certificate and key for HTTPS')
        app = (authority_app(args.state_dir, key, manifest, args.ca) if args.role == 'authority'
               else owner_app(args.role, args.state_dir, key, manifest, args.ca))
        uvicorn.run(app, host=args.bind, port=args.port, fd=args.fd, ssl_certfile=args.certfile,
                    ssl_keyfile=args.keyfile, access_log=False)
        return

    if key.did != manifest['issuer']:
        parser.error('local issuer key differs from the public manifest')
    from .trip import collect, verify as verify_package
    package = collect(manifest, key, args.trials, args.ca)
    summary = verify_package(manifest, package)
    # Never silently replace an earlier independent measurement.
    with args.output.open('x') as f:
        json.dump(package, f, indent=2)
        f.write('\n')
    print(json.dumps(summary, sort_keys=True))


if __name__ == '__main__':
    main()
