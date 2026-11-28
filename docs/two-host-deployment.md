# Run the wallet on a second host

Keep the trip driver, authority and bank on the first machine. Run the wallet under an SSH account on the second machine. The wallet generates its own signing and TLS private keys, applies the resource-side payment checks, posts to its own SQLite journal and settles reservations back to the authority. The driver receives signed observations over HTTPS. Both directions use SSH port forwarding on loopback interfaces.

## Run the experiment

Install the same revision of Tether on both hosts. The ordinary setup uses Python 3.12 and `make setup`. The second host needs an SSH server that permits local and remote TCP forwarding. Use an existing SSH login with a verified host key. The private test code can be installed directly on the second host. Publishing a repository is unnecessary for this experiment.

On the first host, use the SSH account and the absolute path to the remote project's Python interpreter. The example saves the evidence to a new directory.

```sh
.venv/bin/python scripts/demo_two_host.py \
  --wallet-ssh user@your-wallet-host \
  --wallet-python /absolute/path/to/remote/project/.venv/bin/python \
  --trials 10 --output results/two-host
```

Each trial opens two fresh $800 grants. A $450 flight and a $300 hotel should both post. For the other grant, the hotel costs $400. The authority should refuse the $400 reservation after the $450 flight posts. The remote wallet should report an empty journal for that grant. The verifier checks the signature on the refusal, the journal entries and the authority's final committed and reserved balances. The launcher shuts down the services and removes its temporary role state.

## Check a saved run

The public manifest contains the role keys used to verify signatures. In an operator handoff, get those pins from the role owners through an authenticated channel before checking the evidence. A reviewer can check the archived run offline from the repository root after `make setup`.

```sh
.venv/bin/python -m focus6.deployment verify \
  --manifest evidence/two-host/manifest.json \
  --input evidence/two-host/payments.json
```

The signatures attest what each pinned role recorded. Service placement comes from the deployment procedure. An organization independently adopting or operating a role would provide additional evidence about integration effort.

The saved experiment ran the wallet on Ubuntu 20.04 and the other roles on Ubuntu 24.04. Both hosts used the payment runtime from revision `4db8539` and reported the same runtime fingerprint. Among ten pairs of fresh grants, all ten ordinary trips posted $750 and all ten higher-quote trips posted only the $450 flight. Offline verification checked 30 payment receipts, ten signed refusals and 60 signed role statements. [Saved results](../evidence/two-host/summary.json) · [Host placement and versions](../evidence/two-host/topology.json)

For four independently booted guest kernels on one Linux machine, use the [four-guest runner](four-guest-deployment.md). For a short three-service HTTPS run on one machine using ordinary processes, run `make demo-distributed`.
