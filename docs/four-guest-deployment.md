# Run the payment workflow on four Linux guests

The driver, authority, bank and wallet each boot a Linux kernel under QEMU/KVM. Each has one virtual Ethernet interface on a bridge in a fresh network namespace. The bridge has no connection to the host network. Every guest gets the same read-only runtime and its own writable ext4 volume. It generates its own signing and TLS private keys. The host enrolls the guests' certificate requests in a temporary CA and provisions their public identity pins over the virtual serial consoles. All application traffic, including the resource statements collected by the driver, crosses the private guest network over HTTPS.

One trial purchases a $450 flight and a $300 hotel under an $800 grant. A second trip starts with a fresh grant and a $400 hotel quote. At the end, the host verifies the evidence with public pins after all guests have shut down. This topology measures the behavior of one operator's deployment on four virtual machines on one physical host.

## Verify the saved run

After `make setup`, the following command checks the signed observations from five pairs of trips. It runs offline and reads only public data.

```sh
.venv/bin/python -m focus6.deployment verify \
  --manifest evidence/deployment/manifest.json \
  --input evidence/deployment/observations.json
```

All five $750 bookings succeeded. In all five higher-quote cases the bank posted $450 and the authority refused the wallet's requested $400 reservation. The offline verifier checked 15 NLIP receipts, five signed reservation refusals and 30 other signed statements. The [public evidence](../evidence/deployment/) includes the four boot IDs and private volume identifiers.

## Reproduce

On an x86-64 Linux machine, use the repository's Python 3.12 environment from `make setup`. The runner uses the system Python installation that backs this environment. We tested Ubuntu's `/usr/bin/python3.12`. It also needs QEMU's x86 system emulator and firmware, KVM access for the current user, unprivileged user/network namespaces with TAP, `iproute2`, `busybox-static` and `e2fsprogs`. Budget at least 1.3 GiB of guest RAM plus host working memory and 2 GiB of temporary storage. All guest disks and private keys are temporary.

Provide a readable x86-64 Linux boot image with built-in ext4, virtio PCI, virtio network/block, devtmpfs, and serial-console support. On Ubuntu, a user can obtain a copy of the running packaged kernel without administrative access in an empty working directory:

```sh
apt-get download "linux-image-unsigned-$(uname -r)"
dpkg-deb -x linux-image-unsigned-*.deb kernel-package
```

From the project root, run with an unused output directory. Replace the kernel argument with the path to your image.

```sh
.venv/bin/python scripts/deployment/run_guests.py \
  --kernel /path/to/kernel-package/boot/vmlinuz-VERSION \
  --trials 5 --output results/four-guests
.venv/bin/python -m focus6.deployment verify \
  --manifest results/four-guests/manifest.json \
  --input results/four-guests/observations.json
```

The launcher creates the network namespace itself. `--qemu`, `--qemu-data` and `--firmware` select locally extracted QEMU binaries and firmware when the emulator is outside the normal search path. See `--help` for their arguments.

## Inspect the evidence

- `manifest.json` pins the four public application identities and the three service URLs.
- `observations.json` records the signed workload outcomes for replay with the offline verifier.
- `summary.json` contains the output of that verifier.
- `topology.json` records the emulator, kernel checksum, deployment-source fingerprint, guest boot IDs, private volume identifiers, interface addresses and Ethernet counters. The source digest covers the listed runtime files packaged in the guest and the four files used to build and launch the deployment. The guest boot IDs and counters are operator-recorded observations.

The unprivileged host process starts and disposes of the four services. Actual organizations can provision the same roles on their own hosts through the role-specific CLI, exchanged public key pins, and their own certificates. Organizational adoption and Internet latency require separate evidence.
