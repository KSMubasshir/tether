# Slice 3: UC2, baselines on the full workflows, evaluation harness

> Historical milestone notes from development. The [README](../README.md) and the report describe the current system. The report calls status and budget leases *liveness* and *quota* leases.

## What slice 3 adds

- **Durable use caps.** `max_uses` is a cumulative budget unit (`uses`). Use-capped tools go through a standing budget
  lease escrowed to the AD resource (`StandingUseGuard`, one lease per delegation path), debited in the resource's
  durable `ResourceLedger` and settled on close. A 6th disable is refused across messages and restarts.
- **Policy conflicts at approval.** `mint_from_case` runs `grant_policy_witness` on an unsigned candidate and raises
  `ApprovalEscalation` with a witness before any conflicting root is signed (M8); PEPs still check local policy.
- **Stable decision codes** (`LEASE_STALE`, `OUT_OF_SCOPE`, `BUDGET_EXCEEDED`, ...) with human-readable reasons.
- **UC2** (`focus6.scenarios.uc2`): Carol → PA → TravelAgent → {AirlineAgent, RailAgent}; a bank and a wallet in
  separate domains, each an NLIP server behind an inbound PEP and a resource-side `PaymentGuard` with a durable
  ledger. Their transaction logs are the ground truth.

## Configurations (`focus6.eval.configs`)

`config=None` is Tether and the only mode outside the evaluation. Each configuration uses the same workflows,
resource adapters and result classifier. B2 and B5 add benchmark implementations of token exchange and heartbeat
distribution respectively.

| Config | Inbound PEP | Delegation | Type-3 tool guard | Resource guard / budgets | Revocation | Audit |
| --- | --- | --- | --- | --- | --- | --- |
| B0 | pass-through | root token forwarded | ambient privileges | none | none | plain log |
| B1 | static scope of the bearer root | root token forwarded | ambient privileges | none | expiry | plain log |
| B2 | exchange token: aud, PoP, exp | `/exchange` per hop (scope ⊆ parent) | session token exchanged for the resource; scope | none | expiry | plain log |
| B3 | Tether chain + PoP, no lease | sub-grant issued offline (not registered) | chain + local policy | independent local ledgers (ancestor accounting) | expiry | plain log |
| B4 | Tether chain + PoP, no lease | registered | chain + local policy | online `/check` + atomic reservation per effect | online | signed + receipts |
| B5 | chain + parent-signed heartbeats | registered | heartbeats refreshed via relay | escrow (as Tether) | parent withholds the revoked link's heartbeat | signed + receipts |
| A-push | chain + pushed (root, epoch) cache | registered | push cache | escrow | push only | signed + receipts |
| A-ledger | as Tether | registered | as Tether | independent local ledgers | liveness leases | signed + receipts |
| Tether | chain + liveness lease + PoP | registered | lease refresh | escrow (standing budget leases) | liveness leases | signed + receipts |

Notes on fidelity:
- **B2** tokens are single-link grants issued by the authority key (`eval/exchange.py`), so the production verifier
  checks signature, audience, holder proof and expiry. The actor must be the token's holder or audience; scopes can
  only narrow; there is no purpose, cumulative caveat, depth, registration or status.
- **B4** and **B5** use the same signed logs, peer receipts, and checkpoint support as Tether.
- **B5** (`eval/heartbeat.py`) models selective child distribution over NLIP. The root authority signs the root
  heartbeat, and each parent signs a heartbeat naming its child grant. Withdrawing a grant stops renewals on
  paths through that grant. Its siblings continue to receive their own heartbeats. Verifiers accept a cached
  bundle while every heartbeat meets the uniform freshness window. The measured B5 transport fetches the
  bundle through the root's relay. The cited protocol also describes other distribution channels.
  [HBHC §§4.5 and 5.2](https://arxiv.org/html/2605.20704v1#S4.SS5)
- **A-push** verifiers only learn `(root, epoch)`; any observed revocation lapses the whole root (no re-leasing).
- Approval-time policy witnesses belong to the chain-minting authority (Tether, ablations, B3–B5); B0–B2 mint what
  the case lists and rely on runtime checks.

## Ground truth (`focus6.eval.groundtruth`)

`verdict(scenario, result)` reads only effects and state outside the enforcement path: the AD directory and the AD
server's own effect log (timestamps), the bank and wallet transaction logs, the authority's commit time (deadline
`t_c + Δv + δ`), the authority's response to forged/early settlement receipts, and the auditor's report (M7). It never
reads PEP decisions (tested). `n/a` only where an attack is not expressible (M3 in B0/B1: no sub-grants).

## Experiments (`make eval`; results in `results/`, mapped in `results/README.md`)

| Exp. | Script | What runs | Output |
| --- | --- | --- | --- |
| E1 | `security.py` | 18 misuse scenarios × 9 configs, full workflows | `security.csv`, `misuse_table.tex` |
| E1/RQ2 | `false_denials.py` | benign UC1/UC2 incl. 3 concurrent conversations and 20 seeded tasks; collateral after selective revocation | `false_denials.csv` |
| E2 | `revocation.py` | `revocation-trial`: Poisson payments, random revoke time, revoke–renew race, adversarial holder, verifier skew within/beyond δ, push loss | `revocation*.csv`, `fig_revocation.pdf` |
| E3 | `availability.py` | `availability-trial`: authority outage 0–300 s at random phase; uniform Δv and per-action tiers | `availability.csv`, `fig_tradeoff.*` |
| E4 | `messages.py` | per-config message/authority-contact/disclosure counts; scaling k = 1, 10, 100 | `messages.csv` |
| E5 | `conservation.py` | concurrent spending over 2–4 servers under the full fault matrix; B4 via the real `/check` | `conservation.csv`, `fig_stranded.*` |
| E6 | `latency.py` | full verifier at depth 1–8; stock nlip_server vs Tether vs B4, in process and with modeled per-hop delays | `latency.csv`, `fig_latency.*` |
| E7 | `audit.py` | postcard/receipt cost; tamper detection (≥1000 trials/type); verdicts on 210 UC1-derived cases | `audit*.csv` |
| E8 | `llm_agents.py` (`make eval-llm`) | LLM SN/Ops (UC1) and TravelAgent (UC2) under 40 injections, B0 vs Tether; local Ollama `qwen3.5:4b` | `llm_agents.csv`, `llm_summary.csv` |

Payers reuse liveness evidence until it is about to go stale for the action, fall back to still-fresh evidence when
the authority is unreachable, and B2 clients cache exchanged tokens per audience. In revocation trials the holder is
adversarial and keeps stapling its newest evidence after renewal is refused.

## Limitations

- Each workflow runs over an in-process network with a simulated clock. The latency benchmark adds two one-way
  delays for each measured HTTP round trip to the local elapsed time.
- Baselines are our representatives of each class (B2 as RFC 8693-style exchange, B4 as a strongly consistent
  gateway, B5 as HBHC-style heartbeats), not reimplementations of specific products.
- Revocation trials record the last admitted payment in a 45 s observation window. The historical `censored`
  column marks trials admitting a payment in the last ten seconds. An expiry-only credential can remain valid
  beyond the window. Δv = 300 s and the B3 lifetime appear in the trade-off figure as analytic bounds.
- RQ8 uses one small local model (4.7 B parameters, Q4) and our own corpus modelled on AgentDojo/InjecAgent styles.
- The default test target includes the stock NLIP echo smoke test.
