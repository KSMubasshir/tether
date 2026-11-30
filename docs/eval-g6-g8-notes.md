# G6–G8 evaluation notes

> Historical milestone notes from development. The [README](../README.md) and the report describe the current system. The report calls status and budget leases *liveness* and *quota* leases.

## Conservation

`python -m focus6.eval.conservation` runs named fault trials for Ours, B4,
B3 and A-ledger. Ours uses the authority reserve endpoint, B4 the atomic
`/check` endpoint, and B3/A-ledger independent `LocalLedger`s. Four threads
interleave at durable operation boundaries; each operation is followed under
the same observation lock by an authority-cap and independent effect-log
check. Each row reports the number of checks, invariant violations and maximum
observed overspend. Independent effect logs record executed effects; an admitted
but unexecuted debit is not an effect. The CLI defaults to eight workers and
accepts `--workers` to change parallelism. The evidence index records the settings used for the reported runs.
`conservation.partial.csv` records completed trials during the run; only
`conservation.csv` is complete. Pass `--resume` with the same parameters to
continue a matching checkpoint.
Each (configuration, fault) group has 100 trials, cycling over four lease sizes.
Ours requests the larger of the selected size and the effect amount; B4
reserves only the effect amount. Seeds fix server counts and amounts; thread
scheduling and grant IDs may vary.
Faults without a corresponding mechanism in local-ledger configurations are
marked `fault_applicable=false`. Lease forfeiture uses the administrative
`forfeit` operation after advancing the fake clock beyond expiry; it is not an
automatic expiry service. Recovery reopens each resource ledger, closes any unclosed accepted
leases, and resends persisted final receipts. Pending debits are conservatively included
in the receipt. The stranded measure integrates unused open
reservation amounts over a one-second recovery delay (11 seconds for expiry).
The benchmark checks a root budget of 800 USD and a delegated subtree budget
of 600 USD after each operation.

```
MPLCONFIGDIR=/tmp/focus6-mpl .venv/bin/python -m focus6.eval.conservation --trials 1 --rounds 1 --output results
MPLCONFIGDIR=/tmp/focus6-mpl .venv/bin/python -m focus6.eval.conservation --trials 100 --rounds 1 --workers 16 --output results
# If interrupted, resume with the same arguments and --resume.
MPLCONFIGDIR=/tmp/focus6-mpl .venv/bin/python -m focus6.eval.conservation --trials 100 --rounds 1 --workers 16 --resume --output results
```

The Python `run()` entry point retains the older mixed-fault prototype for
compatibility; passing `faults=FAULTS` to it or using the CLI runs the named
matrix. The full sweep
produced 6,400 rows, 100 per configuration and fault. Ours and B4 each had
zero trials with overspend or invariant violations. B3 and A-ledger each had
510 trials with root overspend and 1,273 with at least one subtree invariant
violation. The saved configuration and trial-level results are in [the evidence index](../evidence/revised/README.md).

## Latency

Both protected configurations in this microbenchmark use the same signed NLIP input, verifier and audit log.
Tether reserves one standing use lease before timing, debits it locally for each effect and settles after the
series. B4 includes an online check and reservation (`/check`) and settlement in every timed request. Both
record a durable SQLite effect and its ledger outcome. The stock server executes the same SQLite effect.
Each protected configuration and delay series starts with a fresh authority database.

The benchmark adds two configured one-way delays per timed HTTP round trip to the measured local elapsed time.
The historical `rtt_ms` field records **one-way** delay. Payload construction and sender signing precede the timer.
Parallel depths compete for host resources. The full Makefile target runs with `--workers 1`.

```
MPLCONFIGDIR=/tmp/focus6-mpl .venv/bin/python -m focus6.eval.latency --samples 1 --max-depth 2 --output results
MPLCONFIGDIR=/tmp/focus6-mpl .venv/bin/python -m focus6.eval.latency --samples 200 --max-depth 8 --workers 1 --output results
```

## Audit

Signed postcard and receipt overhead, verification versus log length, and
1,000 seeded tamper trials per evidence condition are measured. Forks are
re-signed suffixes. Wilson intervals are in `audit_tamper.csv`.

Each of the 210 verdict cases executes a committed UC1 revocation with delivered notifications, lost notifications, or a deliberately lax verifier. A seed selects a post-commit delay and the monitor omitted in the missing-log condition. The signed inventory is pinned to the authority key. Both monitors sign coverage for their actual lifetimes, and the auditor checks the supplied window against the same clock. A missing log or a window extending past shutdown tests how the verdict changes with incomplete evidence. The directory independently records whether an effect occurred after the deadline.

```sh
.venv/bin/python -m focus6.eval.audit --quick --output results/quick
.venv/bin/python -m focus6.eval.audit --output results
```

The [revised confusion matrix](../evidence/revised/audit_confusion.csv) records 54 fully evidenced clean windows and 54 windows with a late effect. The auditor established a violation in 46 of the latter and returned indeterminate for eight. Earlier verdicts, including cases with synthetic coverage, are identified separately in the [original snapshot](../evidence/original/README.md).
