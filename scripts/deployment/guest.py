"""Guest-side control protocol; serial output contains only public identity and test evidence."""
import json
import os
from pathlib import Path
import platform
import socket
import ssl
import subprocess
import sys
import time
import urllib.request
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

STATE = Path("/state")
DEPLOY = [sys.executable, "-m", "focus6.deployment"]


def emit(kind, **details):
    print("TETHER " + json.dumps({"event": kind, **details}, separators=(",", ":")), flush=True)


def enrollment(role):
    key = ec.generate_private_key(ec.SECP256R1())
    (STATE / "tls.key").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                     serialization.NoEncryption()))
    request = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, role)])).sign(key, hashes.SHA256())
    return request.public_bytes(serialization.Encoding.PEM).decode()


def boot_role(role, address):
    os.umask(0o077)
    did = subprocess.check_output([*DEPLOY, "init", "--state-dir", str(STATE)], text=True).strip()
    if not did.startswith("did:key:") or "\n" in did:
        raise RuntimeError("Unexpected identity returned by role init")
    private_disk_id = subprocess.check_output(["/usr/bin/blkid", "-s", "UUID", "-o", "value", "/dev/vdb"],
                                              text=True).strip()
    if not private_disk_id:
        raise RuntimeError("Missing guest state volume UUID")
    routes = [line.split() for line in Path("/proc/net/route").read_text().splitlines()[1:]]
    if any(row[1] == "00000000" for row in routes):
        raise RuntimeError("Guest has a default route")
    emit("identity", did=did, csr=enrollment(role), role=role, ip=address,
         default_route=False, private_disk_uuid=private_disk_id,
         hostname=socket.gethostname(), boot_id=Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
         kernel=platform.release(), mac=Path("/sys/class/net/eth0/address").read_text().strip())
    config = json.loads(sys.stdin.readline())
    manifest = STATE / "manifest.json"
    manifest.write_text(json.dumps(config["manifest"]))
    for filename, field in (("ca.pem", "ca"), ("tls.pem", "certificate")):
        (STATE / filename).write_text(config[field])
    common = ["--state-dir", str(STATE), "--manifest", str(manifest), "--ca", str(STATE / "ca.pem")]
    if role == "driver":
        emit("ready")
        if json.loads(sys.stdin.readline()) != {"command": "run"}:
            raise ValueError("Expected run command")
        output = STATE / "observations.json"
        subprocess.run([*DEPLOY, "run", *common, "--trials", str(config["trials"]), "--output", str(output)], check=True)
        emit("observations", evidence=json.loads(output.read_text()))
        wait_stop()
    else:
        command = [*DEPLOY, "serve", role, *common, "--bind", address, "--port", "8443",
                   "--certfile", str(STATE / "tls.pem"), "--keyfile", str(STATE / "tls.key")]
        server = subprocess.Popen(command)
        try:
            url = config["manifest"][role]["url"] + "/deployment/health"
            context = ssl.create_default_context(cafile=str(STATE / "ca.pem"))
            for attempt in range(100):
                if server.poll() is not None:
                    raise RuntimeError(f"{role} exited during startup")
                try:
                    with urllib.request.urlopen(url, context=context, timeout=1) as response:
                        health = json.load(response)
                    break
                except OSError:
                    time.sleep(0.15)
            else:
                raise TimeoutError(f"{role} failed to start")
            if health.get("role") != role or health.get("did") != did:
                raise ValueError(f"Unexpected health response from {role}")
            emit("ready")
            wait_stop()
        finally:
            server.terminate()
            server.wait(timeout=10)
    emit("stopped", **{key: int(Path("/sys/class/net/eth0/statistics", key).read_text())
                        for key in ("rx_bytes", "tx_bytes", "rx_packets", "tx_packets")})


def wait_stop():
    if json.loads(sys.stdin.readline()) != {"command": "stop"}:
        raise ValueError("Expected stop command")


if __name__ == "__main__":
    boot_role(*sys.argv[1:])
