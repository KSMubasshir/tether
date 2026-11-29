# Standing-lease size

The [archived repeated-payment run](../revised/messages.csv) reserves the whole 100-payment run ($500) in one standing lease. This follow-up repeats the same 100 $5 bank payments, one per second, with standing leases of $10, $20, $50, and $100. The bank settles each exhausted lease before the payer reserves the next, so a crash can strand at most the unspent part of one lease.

| Lease size | Tether runtime contacts | Budget | Status | B4 runtime contacts |
| --- | ---: | ---: | ---: | ---: |
| $500, whole run (archived run) | 27 | 2 | 25 | 200 |
| $100 | 35 | 10 | 25 | 200 |
| $50 | 45 | 20 | 25 | 200 |
| $20 | 75 | 50 | 25 | 200 |
| $10 | 125 | 100 | 25 | 200 |

Each lease adds one reservation and one settlement. Status contacts depend on the freshness limit, not on the lease size. B5 matched Tether in every row. B4 reserves and checks each payment online, so lease size does not apply to it. Every run admitted all 100 payments. As in the [archived message counts](../revised/messages.csv), the [counts](messages.csv) exclude registration, subscriptions, and audit checkpoints.

Figure 4 of the report plots this table. The run used package fingerprint `fc0190f9…` on 2026-11-29, on the same 12th Gen Intel Core i7-12700H machine as the archived run ([environment](env.json)). From the repository root, after `make setup`, reproduce it with

```sh
.venv/bin/python -m focus6.eval.messages --lease-sizes --output results/lease-size
```
