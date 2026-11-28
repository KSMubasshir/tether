#!/usr/bin/env python3
"""Run four Linux guests on a rootless, private Ethernet bridge and verify the payment evidence."""
import argparse
from collections import deque
from datetime import datetime, timedelta, timezone
import hashlib
import importlib.metadata
import ipaddress
import json
import os
from pathlib import Path
import queue
import shutil
import subprocess
import sys
import tempfile
import threading

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from build_image import build

ROLES = ("authority", "bank", "wallet", "driver")
ADDRESSES = {role: f"192.0.2.{10 + index}" for index, role in enumerate(ROLES)}
HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]


def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)


def write_json(path, contents):
    path.write_text(json.dumps(contents, indent=2) + "\n")


def source_fingerprint(packed):
    digest = hashlib.sha256()
    files = {p.relative_to(packed / "opt").as_posix(): p for p in (packed / "opt/src").rglob("*.py")}
    for name, path in (("guest.py", packed / "opt/guest.py"), ("guest-init", packed / "init"),
                       ("build_image.py", HERE / "build_image.py"), ("run_guests.py", HERE / "run_guests.py")):
        files["scripts/deployment/" + name] = path
    for relative, installed in sorted(files.items()):
        digest.update(relative.encode() + b"\0" + hashlib.sha256(installed.read_bytes()).digest())
    return digest.hexdigest(), sorted(files)


class TestCA:
    """Only this provisioning process holds the CA key. Guest TLS keys stay in their guests."""
    def __init__(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Tether isolated demonstration CA")])
        self.start = datetime.now(timezone.utc) - timedelta(days=1)
        self.end = self.start + timedelta(days=3)
        self.cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                     .public_key(self.key.public_key()).serial_number(x509.random_serial_number())
                     .not_valid_before(self.start).not_valid_after(self.end)
                     .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
                     .sign(self.key, hashes.SHA256()))

    def enroll(self, role, csr):
        request = x509.load_pem_x509_csr(csr.encode())
        if not request.is_signature_valid:
            raise ValueError(f"Invalid certificate request from {role}")
        leaf = (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, role)]))
                .issuer_name(self.cert.subject).public_key(request.public_key()).serial_number(x509.random_serial_number())
                .not_valid_before(self.start).not_valid_after(self.end)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address(ADDRESSES[role]))]),
                               critical=False)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .sign(self.key, hashes.SHA256()))
        return leaf.public_bytes(serialization.Encoding.PEM).decode()


class Guest:
    def __init__(self, role, index, work, image, args):
        self.role = role
        disk = work / f"{role}.ext4"
        with disk.open("wb") as stream:
            stream.truncate(32 * 1024**2)
        run("mke2fs", "-q", "-t", "ext4", "-F", str(disk))
        tap = "tap" + str(index)
        run("ip", "tuntap", "add", "dev", tap, "mode", "tap")
        run("ip", "link", "set", tap, "master", "tether-br")
        run("ip", "link", "set", tap, "up")
        command = [args.qemu, "-name", f"tether-{role}", "-accel", "kvm", "-cpu", "host", "-smp", "1", "-m", "320M",
                   "-nodefaults", "-no-reboot", "-display", "none", "-monitor", "none", "-serial", "stdio",
                   "-kernel", str(args.kernel), "-append",
                   f"root=/dev/vda rootfstype=ext4 ro rootwait init=/init console=ttyS0,115200 quiet panic=-1 tether.role={role} tether.ip={ADDRESSES[role]}",
                   "-drive", f"file={image},if=virtio,format=raw,readonly=on",
                   "-drive", f"file={disk},if=virtio,format=raw",
                   "-netdev", f"tap,id=link,ifname={tap},script=no,downscript=no",
                   "-device", f"virtio-net-pci,netdev=link,mac=52:54:00:63:00:{index + 1:02x},romfile=",
                   "-object", "rng-random,id=random,filename=/dev/urandom", "-device", "virtio-rng-pci,rng=random"]
        if args.firmware:
            command += ["-bios", str(args.firmware)]
        if args.qemu_data:
            command += ["-L", str(args.qemu_data)]
        self.process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                        stderr=subprocess.STDOUT, text=True, errors="replace", bufsize=1)
        self.events = queue.Queue()
        self.logs = deque(maxlen=100)
        threading.Thread(target=self.read_console, daemon=True).start()

    def read_console(self):
        for line in self.process.stdout:
            if line.startswith("TETHER "):
                try:
                    self.events.put(json.loads(line.removeprefix("TETHER ")))
                except ValueError:
                    self.logs.append("Unparseable guest evidence")
            else:
                self.logs.append(line.strip())
        self.events.put({"event": "exit"})

    def expect(self, kind, timeout=120):
        try:
            obj = self.events.get(timeout=timeout)
        except queue.Empty:
            obj = {"event": "timeout"}
        if obj["event"] != kind:
            raise RuntimeError(f"{self.role}: expected {kind}, received {obj['event']}; console: " +
                               "\n".join(self.logs))
        return {key: val for key, val in obj.items() if key != "event"}

    def send(self, obj):
        self.process.stdin.write(json.dumps(obj, separators=(",", ":")) + "\n")
        self.process.stdin.flush()

    def close(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait()


def campaign(args, work):
    run("ip", "link", "add", "tether-br", "type", "bridge")
    run("ip", "link", "set", "tether-br", "up")
    image = work / "system.ext4"
    print("Building the read-only Linux guest filesystem.", flush=True)
    build(work, image)
    fingerprint, source_files = source_fingerprint(work / "root")
    ca = TestCA()
    guests = {}
    try:
        for i, role in enumerate(ROLES):
            guests[role] = Guest(role, i, work, image, args)
        identities = {role: guest.expect("identity") for role, guest in guests.items()}
        if any(identities[r]["role"] != r or identities[r]["ip"] != ADDRESSES[r] for r in ROLES):
            raise ValueError("Guest role or address mismatch")
        for field in ("did", "boot_id", "mac", "hostname", "private_disk_uuid"):
            if len({member[field] for member in identities.values()}) != len(ROLES):
                raise ValueError("Duplicate guest identity: " + field)
        manifest = {role: {"did": node["did"], "url": f"https://{ADDRESSES[role]}:8443"}
                    for role, node in identities.items() if role != "driver"}
        manifest["issuer"] = identities["driver"]["did"]
        for role, guest in guests.items():
            cert = ca.enroll(role, identities[role].pop("csr"))
            guest.send({"manifest": manifest, "certificate": cert, "trials": args.trials,
                        "ca": ca.cert.public_bytes(serialization.Encoding.PEM).decode()})
        for guest in guests.values():
            guest.expect("ready")
        print(f"Four guests ready on private Ethernet. Running {args.trials} pairs of trips over HTTPS.", flush=True)
        driver = guests["driver"]
        driver.send({"command": "run"})
        evidence = driver.expect("observations", timeout=max(120, 30 * args.trials))["evidence"]
        for guest in guests.values():
            guest.send({"command": "stop"})
        for role, guest in guests.items():
            network = guest.expect("stopped")
            if not network["tx_packets"] or not network["rx_packets"]:
                raise ValueError(f"No observed Ethernet exchange for {role}")
            identities[role]["eth0"] = network
            if guest.process.wait(20) != 0:
                raise RuntimeError(f"{role} failed to shut down cleanly")
    finally:
        for guest in guests.values():
            guest.close()
    package = work / "public"
    package.mkdir()
    write_json(package / "manifest.json", manifest)
    write_json(package / "observations.json", evidence)
    output = run(sys.executable, "-m", "focus6.deployment", "verify", "--manifest", str(package / "manifest.json"),
                 "--input", str(package / "observations.json"), stdout=subprocess.PIPE, text=True)
    summary = json.loads(output.stdout)
    write_json(package / "summary.json", summary)
    topology = {"schema": "tether-kvm-run-v1", "date_utc": datetime.now(timezone.utc).isoformat(),
                "qemu": subprocess.check_output([args.qemu, "--version"], text=True).splitlines()[0],
                "virtualization": "KVM, four Linux guest kernels on one physical host",
                "network": "HTTPS, isolated TAP bridge in a fresh user/network namespace, no uplink or default route",
                "storage": "shared read-only guest binary image, separate writable ext4 partition per role",
                "guest_kernel_sha256": hashlib.sha256(args.kernel.read_bytes()).hexdigest(),
                "python": sys.version.split()[0],
                "packages": {name: importlib.metadata.version(name) for name in
                             ("cryptography", "httpx", "nlip-sdk", "nlip-server", "uvicorn", "fastapi")},
                "deployment_source_sha256": fingerprint, "source_files": source_files, "guests": identities}
    write_json(package / "topology.json", topology)
    # Publish the evidence only after host-side offline verification succeeds.
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=args.output.parent, prefix=".tether-staging-") as staging:
        staged = Path(staging) / "public"
        shutil.copytree(package, staged)
        if args.output.exists():
            raise FileExistsError(args.output)
        staged.rename(args.output)
    print(json.dumps(summary, indent=2))
    print(f"Verified public evidence in {args.output}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kernel", required=True, type=Path, help="readable bootable Linux bzImage with built-in virtio and ext4")
    parser.add_argument("--output", required=True, type=Path, help="new directory for public measurements")
    parser.add_argument("--trials", type=int, default=5)
    parser.add_argument("--qemu", default="qemu-system-x86_64")
    parser.add_argument("--firmware", type=Path, help="override QEMU's default x86 BIOS")
    parser.add_argument("--qemu-data", type=Path, help="override QEMU's firmware search directory")
    parser.add_argument("--inside", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.output.exists() or args.trials < 1 or not args.kernel.is_file():
        parser.error("provide a new output path, a positive trial count, and a readable guest kernel")
    if not args.inside:
        os.execvp("unshare", ["unshare", "--user", "--map-root-user", "--net", "--", sys.executable,
                             str(Path(__file__).resolve()), "--inside", *sys.argv[1:]])
    # Abort if --inside was supplied directly on the host's existing network.
    interfaces = json.loads(subprocess.check_output(["ip", "-j", "link", "show"]))
    if {nic["ifname"] for nic in interfaces} != {"lo"} or os.geteuid() != 0:
        raise SystemExit("A fresh rootless user/network namespace is required")
    with tempfile.TemporaryDirectory(prefix="tether-guests-") as staging:
        campaign(args, Path(staging))


if __name__ == "__main__":
    main()
