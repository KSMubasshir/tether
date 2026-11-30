# Slice 1: library and tests

> Historical milestone notes from development. The [README](../README.md) and the report describe the current system. The report calls status and budget leases *liveness* and *quota* leases.

This slice implements the library for grants and registration, enforcement points, the authority service, liveness and budget leases, and policy conflicts (report §§4.1–4.5). The authority uses SQLite WAL and `BEGIN IMMEDIATE` to serialize registrations, revocations, issuance, escrow and settlement. A resource server has its own durable debit/outbox database and fences a lease before signing its final receipt.

## Module and API map

- `core`: canonical JSON and compact encoding; Ed25519 `Identity` and `did:key`; patterns; signed `Grant`, `issue` and attenuation; caveats, `Request`, `Verifier`, PoP and replay caches, `Policy`, policy witnesses and the draft-compatible in-memory authorization/ledger.
- `clock`: `Clock`, `SystemClock`, `FakeClock`. Grant issuance, verification and PoP require an explicit callable clock; services and resource ledgers take a clock object.
- `lease.live.verify_live`: signature, authority validity, exact path, freshness, expiry, skew and optional minimum epoch. `lease.freshness.FreshnessPolicy` chooses the smallest matching maximum age and denies if none match. `lease.budget.verify_budget` verifies server binding with an explicit skew (default one second).
- `authority.store.Store`: SQLite initialization and write transactions. `authority.service.AuthorityService`: `create_root`, `register`, `revoke`, `issue_live`, `reserve_budget`, `settle`, `forfeit`, `budget_state`. `challenge` and `proof` supply domain-separated signed operation proofs. Admin identities are configured through `admins`.
- `pep.ledger.ResourceLedger`: `accept`, `debit`, `record_outcome`, `close`. `accept` verifies and persists a lease even if it is never spent; closing it then returns a zero-spend final receipt. Both acceptance and debit use the ledger's configurable skew.

Signing keys use `core.identity.Identity`, and public keys are `did:key` strings. Cumulative budget caveats use the draft representation `{"type":"budget","value":800,"currency":"USD"}`. Final receipts additionally carry amount and unit to support explicit matching.

## Requirement and regression mapping

Names refer to `tests/test_slice1.py` and `tests/test_slice1_followup.py`.

| Original task requirement | Coverage |
| --- | --- |
| Non-negative integer debit amounts, including rejecting bool | `test_debit_invalid_amount`, `test_policy_before_debit_and_legacy_invalid_amounts` |
| Missing stateful ledger fails closed; policy before debit | `test_policy_and_stateful_fail_closed`, `test_policy_before_debit_and_legacy_invalid_amounts` |
| Lease required; verified holder binding; per-hop audience | `test_per_hop_audience_and_required_status`, `test_holder_pop_binding_and_root_hop_audience` |
| Exact PoP exclusion, duplicate detection, durable mandatory replay | `test_pop_exact_and_durable` |
| Indeterminate deny and default-deny policy | `test_policy_and_stateful_fail_closed` |
| Defensive grant copies and root status key | `test_grant_defensive_copy`, `test_live_revocation_and_exact_path` |
| Registration proof, attenuation, depth and witness | `test_registration_requires_proof_and_request_ids_bind_arguments`, `test_registration_depth_audience_and_revocation`, `test_depth_lease_boundaries_and_subtree_revocation`, `test_uc1_policy_conflict_witness`, `test_policy_witness_respects_caveat_and_combining` |
| Exact live path, freshness, skew, epoch and stale staples | `test_live_revocation_and_exact_path`, `test_depth_lease_boundaries_and_subtree_revocation`, `test_freshness_policy_and_staple_expiry`, `test_selective_intermediate_revocation_with_siblings` |
| Selective and ancestor revocation; issuance serialization | `test_selective_intermediate_revocation_with_siblings`, `test_depth_lease_boundaries_and_subtree_revocation`, `test_advancing_clock_revocation_issuance_race` |
| Thread and process reservation serialization; cap, expiry, retries | `test_parallel_reservation_cap`, `test_multiprocess_reservations_never_exceed_cap`, `test_registration_requires_proof_and_request_ids_bind_arguments`, `test_escrow_and_durable_ledger` |
| Multi-server conservation, outcomes, expiry, lost/duplicate/forged receipts, replay and restarts | `test_seeded_multiserver_crash_fault_conservation` (650 operations, seed 72615, three servers, root cap 800 and child cap 600); `test_forged_receipt_and_server_replay` |
| Settlement, duplicate conflict and forfeiture adjustment | `test_escrow_and_durable_ledger`, `test_forfeit_adjusts_once` |
| Idempotent debit, unknown outcomes and close fencing | `test_escrow_and_durable_ledger`, `test_failed_releases_and_unknown_does_not` |
| Configurable outstanding-lease and chain limits; idempotent revocation | `test_configurable_chain_and_open_lease_limits_and_revocation_retry` |
| Existing NLIP compatibility | `test_message_roundtrip_with_token_submessage`, `test_sdk_quirks_documented_in_notes`; HTTP smoke test is excluded in this sandbox as instructed |

## Follow-up mapping

1. Unused lease acceptance and zero-spend close: `test_accept_unused_and_budget_clock_skew`.
2. Budget skew, including beyond the boundary: `test_accept_unused_and_budget_clock_skew`.
3. One-second verifier skew, mandatory path lease and removed revocation-source fallback: `test_per_hop_audience_and_required_status`, `test_depth_lease_boundaries_and_subtree_revocation`.
4. Grant-versus-policy witness and UC1 executive rule: `test_uc1_policy_conflict_witness`, `test_policy_witness_respects_caveat_and_combining`. Candidates are checked against the whole chain and the policy's actual combining algorithm.
5. Explicit clocks on core enforcement and issuance: the above tests supply `FakeClock.now` or an explicit callable.
6. Thread-safe advancing-clock revocation race: `test_advancing_clock_revocation_issuance_race`.
7. Four spawned processes: `test_multiprocess_reservations_never_exceed_cap`.
8. Seeded multi-server test: `test_seeded_multiserver_crash_fault_conservation`.
9. Remaining targeted regressions: `test_per_hop_audience_and_required_status`, `test_holder_pop_binding_and_root_hop_audience`, `test_depth_lease_boundaries_and_subtree_revocation`, `test_forfeit_adjusts_once`, `test_policy_before_debit_and_legacy_invalid_amounts`.
10. This mapping and the final test count are reported here and in the final response.

## Design limits and slice 2

Policy witness search enumerates representative pattern and scalar boundaries and validates every reported witness with runtime predicates. Witnesses are sound examples rather than proof of complete conflict detection. Analysis rejects unsupported values and searches exceeding its complexity limit rather than silently accepting those inputs. Python's JSON encoder is deterministic for this implementation but is not a cross-language RFC 8785 implementation; interoperability needs a shared canonicalization profile. Signed receipts include amount and unit as described above. The in-memory ledger remains only for the draft-compatible baseline and is not the durable escrow path.

The slice does not implement HTTP endpoints, NLIP middleware, task contexts, postcards, the auditor, agents or scenarios; those remain for subsequent slices. The existing HTTP smoke test was verified by the lead outside the sandbox and is excluded here because its AnyIO portal hangs inside the sandbox.

Validation: `.venv/bin/python -m pytest -q -k "not echo_server"` — **30 passed, 1 deselected**.
