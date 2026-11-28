# Slice 2: NLIP enforcement and UC1

> Historical milestone. Use the [reviewer README](../README.md) for the current implementation, demo and full test command. Slice 3 replaces the in-memory UC1 use counter with escrowed durable use accounting; see `slice3-notes.md`.

## Modules and APIs

- `focus6.net.Network`: in-process host routing, outages, drops and per-source/destination/path counts.
- `focus6.nlip.binding`: credential subformats, singleton validation, exact token echo, structured intent/authz, control discovery and step-up; `core.pop` recognizes the SDK's `authorization_pop` alias.
- `focus6.authority.http.create_app`: register, revoke, live lease, budget reserve/settle, subscribe and checkpoint endpoints. Reserve and subscribe require signatures binding all request parameters. Pushes are authority-signed and are an optimization, not the basis of the freshness guarantee. `GET /checkpoints` exports stored signed checkpoints.
- `focus6.pep.context.ContextStore`: SQLite worker/conversation bindings, PEP-owned chain and lease storage, and persistent per-root epoch high-water marks.
- `focus6.pep.inbound.InboundPEP`: delegated and presented mandate admission, sender PoP, lease, chain, scope and local policy checks, context binding, signed receipts, decisions and control responses. Authority-signed pushes update the local epoch. Middleware passes the handle through ASGI state; the scripted nlip_server applications use a context variable scoped to that request.
- `focus6.pep.outbound.ToolGuard` reads credentials from the context store and checks scope, purpose, caveats, local policy and the lease at MCP dispatch. `Delegator` issues and registers an attenuated child, obtains its lease, signs the NLIP message, and validates the receiver's signed receipt. To permit a sender to staple a lease before delivery, the authority accepts a holder-signed `live-delegation` request from the registered child grant's issuer.
- `focus6.agents`: `ad_server`, `mint_from_case`, `SNAgent`, `OpsAgent`. The AD tools deliberately have ambient access to all accounts; authority checks occur in the PEP. `focus6.scenarios.uc1.run_scenario` builds an isolated world and returns directory state, decisions, counters, logs and checkpoints.
- `focus6.audit`: signed hash-chained append-only postcards and cross-verification. `python -m focus6.audit verify [--checkpoints FILE | --authority URL] LOG...`, `history EFFECT_ID LOG...`, and `revocation --link H --t-commit T --max-age D --skew S --inventory FILE LOG...`. The inventory's `peps` list contains PEP DIDs. A complete revocation verdict requires signed `coverage` entries spanning the requested interval; missing logs or coverage yield indeterminate. Checkpoints may be saved as a JSON array from the authority endpoint.

## Scenario and test mapping

All names below refer to `tests/test_uc1.py` unless specified otherwise.

| Case | Test |
| --- | --- |
| Happy path, signed peer links, Bob → SN → Ops history | `test_happy`, `test_history_reconstructs_delegation_and_messages` |
| M1 injected CFO disable; M2 domain-admin reset | `test_misuse` |
| M3 overbroad registration with authority witness | `test_m3_registration_rejects_widening` |
| M4 expired mandate; M6 stolen mandate | `test_expiry_and_stolen_authority` |
| M5 revocation and M15 dropped pushes | `test_revocation_bound` |
| M7 log deletion and peer/checkpoint evidence | `test_m7_peer_receipt_detects_deletion`, `test_verify_checkpoints_detects_rewritten_log` |
| M8 executive approval | `test_m8_escalation`: the local policy has applicable permit and deny rules, so the PEP escalates with the conflicting rule IDs. |
| M16 repeated old staple | `test_m16_reused_staple` |
| M17 isolated workers | `test_m17_worker_isolation` |
| Complete, violated and indeterminate revocation | `test_revocation_verdicts`, `test_lax_admission_revocation_cli`; the latter uses a real dispatch under a lax freshness policy. |
| Signed push prevents use of a still-fresh older epoch | `test_push_epoch_denies_even_fresh_staple` |
| Exact echo, SDK alias, policy control discovery | `tests/test_slice2_partial.py::test_echo_duplicates_and_alias`, `test_control_discovery_and_malformed_postcard` |
| HTTP proof binding, signed push, durable epoch | `tests/test_slice2_partial.py::test_http_authenticated_reserve_subscribe_and_signed_push`, `test_epoch_high_water_is_durable_and_monotonic` |

## Boundaries and follow-on work

The harness runs in process with a fake clock and scripted agents. The M17 scenario delivers two NLIP conversations to separately assigned workers; the worker assignment is supplied by the trusted test scheduler. Policy conflict escalation is conservative: overlapping applicable permit and deny rules escalate even when a configured combining rule could resolve them. Local max-use accounting uses the existing in-memory `Ledger`; it does not survive PEP restart or coordinate multiple independent resource PEPs. Tool dispatch is logged before the MCP call; a subsequent tool failure is recorded separately and an allow entry alone does not prove the effect completed. Coverage entries are signed statements by the log owner, and a completeness verdict depends on the inventory and those coverage statements being trustworthy; checkpoints and peer receipts detect conflicting single-party rewrites only where such external commitments exist. The demo and tests use ephemeral keys and deterministic time, while cryptographic nonces remain random.

Slice 3 remains open: UC2 bank and wallet, resource-side budget guard, baselines B0–B5, ablations, evaluation harness and plots. The sandbox-incompatible `echo_server` TestClient test remains excluded as specified.

Validation: `.venv/bin/python -m pytest -q -k 'not echo_server'` — **58 passed, 1 deselected**. `make demo` ran successfully.
