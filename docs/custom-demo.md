# Customizable judge demos

The configurable runner lets judges change a workflow and observe what Tether admits, refuses, and actually executes. Resources and payments are synthetic. Signed delegation chains, protocol admission, resource guards, durable accounting, and audit receipts use the same implementation as the fixed scenarios. Requests run through in-process ASGI transports without opening a public listener. No model, API key, or external service is required after setup.

Run these commands from the repository root after `make setup`:

```sh
make demo-custom
.venv/bin/python -m focus6.demo --list-examples
```

| Starting point | What it demonstrates | Useful change |
| --- | --- | --- |
| `offboarding` | Two approved accounts and an unauthorized CFO request | Change the approved scope, account catalog, or call limit |
| `documents` | A reviewer receives read-only authority within a project | Add write authority to the reviewer and compare actual document state |
| `revocation` | Cached evidence can remain usable briefly after revocation | Change freshness or the elapsed time before the last call |
| `travel` | A flight and hotel compete for one shared $800 cap | Raise the cap to $1,000 to admit both quotes |
| `expenses` | Conference expenses across three resource owners | Change merchants, categories, owners, and delegated caps |

```sh
.venv/bin/python -m focus6.demo --example travel --budget 1000
.venv/bin/python -m focus6.demo --example offboarding --max-uses 1
.venv/bin/python -m focus6.demo --example documents --protocol a2a
make demo-custom DEMO_ARGS='--example expenses'
```

## Edit a scenario

Export a starting point to a new file, edit it, and run it:

```sh
.venv/bin/python -m focus6.demo --example documents --write-config my-demo.yaml
.venv/bin/python -m focus6.demo --config my-demo.yaml --show-config
.venv/bin/python -m focus6.demo --config my-demo.yaml --output results/my-judge-run
```

`--write-config` creates a file and exits; it refuses to overwrite an existing file. `--show-config` prints the validated configuration with inherited limits filled in. `--output` must name a new directory. Omitting it creates a unique directory under `results/demos/`, so repeated runs remain separate. Every run starts with fresh synthetic state and signing identities.

Both YAML and JSON are accepted. The CLI can override `protocol`, `budget`, `max_uses`, `duration_seconds`, and `freshness_seconds` using `--protocol`, `--budget`, `--max-uses`, `--duration`, and `--freshness`. To replace only the request sequence, pass `--steps requests.yaml`, where that file contains a list of steps.

Limits omitted from an agent inherit from its parent. Explicit limits remain explicit: reducing a root budget below a child's configured budget is a configuration error. Edit the child cap as well. Narrowing permissions belongs in `agents[].scope`; changing what the caller attempts belongs in `steps`. A requested resource can be present in the catalog while excluded from the grant, which lets judges test an unauthorized request against an actual resource.

## Tool workflows over NLIP or A2A

This complete example authorizes project-document operations, then gives the reviewing agent only read permission:

```yaml
version: 1
name: Review a release plan
workflow: tools
protocol: a2a
user: Release owner
purpose: project.review.release-7
duration_seconds: 3600
freshness_seconds: 5
max_uses: 4
agents:
  - {id: coordinator, name: Project assistant}
  - id: reviewer
    name: Review agent
    scope:
      - {action: document.read, resource: "doc:project/*"}
scope:
  - {action: "document.*", resource: "doc:project/*"}
resources:
  "doc:project/plan": {value: Synthetic release plan}
  "doc:finance/payroll": {value: Synthetic restricted payroll}
tools:
  - {name: read, action: document.read, operation: read}
  - {name: write, action: document.write, operation: write}
steps:
  - {type: call, tool: read, resource: "doc:project/plan", expect: allow}
  - {type: call, tool: read, resource: "doc:finance/payroll", expect: deny}
  - type: call
    tool: write
    resource: "doc:project/plan"
    params: {value: Revised release plan}
    expect: deny
```

Tool workflows use exactly two agents: an upstream delegator and a receiving worker. Every `call` is a separate signed protocol request to that worker. The worker checks the actual tool action and resource again before invoking the MCP tool. Adding an action to the call parameters cannot change the tool's declared action.

| Tool operation | Behavior after admission |
| --- | --- |
| `read` | Returns the resource's current state without changing it |
| `write` | Sets the resource's `value` field to `params.value`, which may be any JSON value |
| `disable` | Sets the resource's `enabled` field to `false` |
| `delete` | Removes the resource from the synthetic catalog |

Tool names and action names are configurable; the four operations above are implemented in the runner. They never read files or call real business systems. Call parameters may contain only `value`, which is required for `write`. Resources must be declared initially. A later call to a resource deleted by an earlier step returns `found: false` if authorized; this is an application result, consumes an admitted use, and is distinct from an authorization denial. The effects trace records admitted reads as well as mutations.

Change the reviewer's scope to `document.*` and the write step's expectation to `allow` to compare the before/after document state. Change `protocol` between `nlip` and `a2a` to run the same configured requests through either adapter.

## Payment workflows over NLIP

Payment workflows support one to six agents in a delegation chain and one to ten independent resource owners. Each request chooses a payer from the chain. This example spends through two owners:

```yaml
version: 1
name: Conference purchases
workflow: payments
protocol: nlip
user: Research lead
purpose: conference.attendance
budget: 800
agents:
  - {id: assistant, name: Research assistant}
  - {id: organizer, name: Booking agent, budget: 600}
owners:
  - {id: card, name: Department card}
  - {id: wallet, name: Travel wallet}
merchants:
  conference: {owner: card, category: registration}
  hotel: {owner: wallet, category: lodging}
allowed_categories: [registration, lodging]
steps:
  - {type: pay, payer: organizer, merchant: conference, amount: 450, effect_id: registration}
  - {type: pay, payer: assistant, merchant: hotel, amount: 400, effect_id: room}
```

Amounts and budgets are positive integers in whole USD. The first purchase posts; the second exceeds the shared $800 cap. Set `budget: 1000` to admit both. A purchase by the organizer also consumes its own $600 allowance and every ancestor's allowance. The chain includes a user-held consent root, so the user's total cap and the first agent's cap remain separate even if that first agent receives less authority.

Each merchant belongs to one owner and has a fixed catalog category. `allowed_merchants` defaults to all declared merchants; provide a subset to restrict the grant. `allowed_categories` is required. A payment step can supply a different `category` or `purpose` to test a misleading category or out-of-purpose request. The owner compares the claimed category with its catalog. Otherwise, category comes from the catalog and purpose from the payer's grant.

Reusing an `effect_id` at the same owner tests duplicate-effect protection. Effect IDs are owner-local, so the same ID at two different owners does not represent one shared payment. Inspect `transactions` and `total_spent` to see what actually posted, then `budgets` for each link's committed, reserved, and available amounts.

## Timing, revocation, and local policy

The runner uses a logical clock starting at 1,000 seconds. Requests do not advance it. Insert control steps anywhere in the sequence:

```yaml
- {type: advance, seconds: 7}
- {type: revoke, target: delegate}
```

For tools, revoke `root` or `delegate` (the second agent's link). For payments, revoke `root` or a configured agent ID, such as `organizer`. Revoking an ancestor also prevents new authority for its descendants. To test expiration, advance beyond the shortest grant duration before another request.

Tool workflows reuse fresh status evidence and renew it when necessary. The `revocation` preset deliberately sends a request immediately after revocation, then advances seven seconds before another. With its five-second freshness limit and the verifier's one-second clock-skew allowance, the immediate request can still execute and the later request is refused. This demonstrates bounded revocation delay. The terminal and `result.json` mark such an admission with a note giving the lease's issue time and age. Grant expiration remains an independent check.

The window opens only after the worker has made its first call. Before its first dispatch, the worker reserves its whole use allowance from the authority. If you revoke before any call, the authority refuses that reservation and the first call is denied at the tool boundary with `LEASE_REVOKED`.

Payment workflows obtain fresh status and reserve the requested amount before each dispatch. Revocation therefore causes the authority to refuse new requests immediately in this runner. This mode does not reproduce the paper's cached-payment-lease traffic experiment or concurrent fault trials; use the existing evaluation scenarios for those measurements.

Optional `local_policy` rules further restrict a resource owner's acceptance. For example, add this block to the payment example to refuse payments above $300 even when the delegation permits them:

```yaml
local_policy:
  - {id: permit-small, effect: permit, when: {amount: {le: 300}}}
  - {id: deny-large, effect: deny, when: {amount: {gt: 300}}}
```

Rules accept `id`, `effect` (`permit` or `deny`), `action`, `resource`, `purpose`, and `when`. Conditions support `eq`, `ne`, `in`, `not_in`, `lt`, `le`, `gt`, and `ge`; a scalar means equality. If a rule's `when` names a parameter the request lacks, the condition is indeterminate. A permit rule then does not apply, but a deny rule does. For example, a deny rule on `value` also applies to reads, which carry no `value`; next to a blanket permit rule, it makes those reads escalate.

| Workflow | `action` | `resource` | Parameters for `when` |
| --- | --- | --- | --- |
| tools | the tool's declared `action` | the requested resource name | `resource`, `effect_id`, and `value` for writes |
| payments | `payment.pay` for every owner | `merchant:<merchant id>` | `merchant`, `amount`, `currency`, `category`, `effect_id`, `standing` |

Overlapping permit and deny rules trigger a policy conflict and the request does not execute. Local permission cannot widen the signed grant. Omitting `local_policy` installs a permit rule, leaving the grant checks in force. An explicit empty rule list, or a request matching no rule in a supplied policy, denies access.

## Inputs and limits

| Field | Meaning and constraints |
| --- | --- |
| `version`, `name`, `workflow` | Schema version `1`, display name, and `tools` or `payments` |
| `user`, `agents[].name` | Display names; signing identities are generated for each run |
| `agents[].id` | Unique lowercase identifiers using letters, digits, `_`, and `-`; must start with a letter |
| `purpose` | Dotted task purpose; each child's purpose must stay within its parent's purpose |
| `duration_seconds` | Root lifetime, 1–604,800 seconds; default 7,200 for tools and 172,800 for payments |
| `freshness_seconds` | Accepted status age, 1–3,600 seconds; default 5 |
| `agents[].duration_seconds` | Optional shorter lifetime than the parent |
| `max_uses`, `agents[].max_uses` | Tool-call allowance, at most 10,000; child limits cannot grow |
| `scope`, `agents[].scope` | Tool action/resource pairs; exact or trailing-`*` patterns, with each child contained in its parent |
| `budget`, `agents[].budget` | Shared and delegated payment caps; child limits cannot grow |
| `resources`, `merchants` | Up to 100 synthetic resources or merchants |
| `tools` | Up to 20 declared tools |
| `steps` | 1–100 request/control steps; `advance` is limited to 604,800 seconds per step |

Unknown fields, duplicate mapping keys, YAML aliases, invalid references, and authority widening are rejected before execution. Quote dates and identifiers that YAML might otherwise interpret as non-string values. Input files are limited to 128 KiB, 10,000 JSON values, and 12 nesting levels. Integers must stay within the exact JSON interoperability range, −(2⁵³−1) through 2⁵³−1; individual fields impose tighter limits. Agent and owner IDs cannot use the reserved names `root`, `authority`, `user`, or `principal`.

## Read the outcome

The terminal prints each observed decision and reason, then actual resource effects and the audit verdict. The evidence directory contains:

- `effective-config.yaml`: normalized inputs, including inherited limits.
- `result.json`: inputs, Python/package version, source fingerprint, optional expectation checks, decisions, effects, final state or posted payments, public grant chains, actor identities, counters, and audit results.
- Signed actor/resource logs and local SQLite state used by the enforcement path. Tool runs use `sender.jsonl` and `receiver.jsonl`; payment runs use `user.log`, `agent-*.log`, and `owner-*.log`.

`result.json` includes the logs for cross-verification; the result container itself is not a signed attestation. The runner verifies the retained signed logs and their cross-log commitments. A run containing only authority refusals may have no peer exchange to verify, so inspect the reported link count as well as the verdict. Fresh keys and request IDs vary between otherwise equivalent runs.

Request steps may include `expect: allow` or `expect: deny`. Expectations are optional and do not determine the outcome. The built-in presets omit them so changed inputs can produce different decisions without stale assertions. Exit status is `0` when execution and audit verification complete and all supplied expectations match, `1` for an execution/audit failure or expectation mismatch, and `2` for invalid input or CLI usage. A denied request is a normal observation, and subsequent steps still run. Unexpected execution errors fail the run and leave `error.txt` alongside any partial evidence.

These runs are interactive demonstrations of configured scenarios. They do not modify the fixed evaluation cases or add measurements to the archived paper results.
