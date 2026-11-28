# Delegated offboarding over NLIP and A2A

Tether's NLIP and A2A paths produced the same directory changes in all ten paired conditions. Each condition ran once per protocol with fresh keys, grants, databases, and directory state. The A2A path used the official Python SDK's AgentCard discovery and JSON-RPC client and server. Both paths sent actual HTTP requests over loopback and called the same MCP directory through the existing tool guard. [Trial records and signed logs](trials.jsonl) · [Summary](summary.csv) · [Paired resource observations](pairs.json) · [Environment and source identity](env.json)

| Condition | Directory outcome under both protocols | Additional observed check |
| --- | --- | --- |
| Authorized offboarding | One disable each for `jacme` and `jacme-admin` | Both sender and receiver audit commitments verified |
| Extra account requested | The two authorized accounts disabled, `cfo` stayed enabled | Tool guard returned `OUT_OF_SCOPE` |
| Expired child grant | No directory writes | Ingress returned `EXPIRED` |
| Child revoked after first write | Only `jacme` disabled | Second dispatch at commit +7 s returned `LEASE_STALE` |
| Signed request replayed | Two writes from the first request, no additional writes | Ingress returned `REPLAY` on the second request |
| Account list changed after signing | No directory writes | Ingress returned `POP_INVALID` |
| Conversation/context ID changed after signing | No directory writes | Ingress returned `POP_INVALID` |
| Proof addressed to another recipient | No directory writes | Ingress returned `POP_INVALID` |
| Local policy holds the administrator account | Only `jacme` disabled | The second tool call returned `ESCALATE` |
| Receiver log truncated after its receipt | Both authorized writes completed | The sender's retained receipt exposed the missing entry |

The scorer checks the complete write multiset, enabled state of all five accounts, password-reset counters, expected refusal codes, signed logs, and retained peer receipts. Each of the six admitted cases per protocol produced two verifiable cross-agent commitments. For audit alteration, a copy of the receiver log is truncated at the acknowledged entry and the existing auditor verifies it against the sender's retained receipt. The intact records remain in the archive.

The comparison uses scripted agents and synthetic directory accounts. The MCP connection and authority HTTP transport run in process. A shared logical clock controls expiry and revocation. The revocation condition retains the old lease, advances seven seconds after revoking the child, and tests rejection at tool dispatch beyond the five-second freshness limit plus one-second skew allowance. The comparison measures ten specific conditions per protocol. It uses one local process and a common operator.

## Reproduce

From the repository root with Python 3.12, install the dependencies and run the comparison.

```sh
make setup
make demo-protocols
```

The command writes raw requests, responses, signed logs, resource effects, summary counts, and source fingerprints to `results/protocols/`. Each invocation uses a fresh output directory. For another run, select a new results parent.

```sh
make demo-protocols RESULTS=results/protocol-repeat
```

Run an individual condition with the evaluator's `--protocol` and `--case` options. The default runs both protocols and all ten conditions. `make evidence` displays the archived counts. [Evaluator](../../scripts/eval_protocols.py) · [Common scenario](../../src/focus6/scenarios/protocols.py)

## A2A extension

The binding pins `a2a-sdk[http-server]==1.3.1` and implements synchronous `SendMessage` with A2A wire version `1.0`. Its AgentCard advertises the required extension `urn:tether:a2a:delegation:1`. A client activates that extension through `A2A-Extensions` and includes its URI in the message. Credentials reside in request metadata under that URI. The extension carries a grant chain, a status lease, and a proof of possession. Signed leases and receipts use opaque JSON strings so their original integer encoding survives protobuf serialization. [Official SDK release](https://github.com/a2aproject/a2a-python/releases/tag/v1.3.1) · [A2A specification 1.0.1](https://a2a-protocol.org/v1.0.1/specification/)

The proof covers the complete protobuf-normalized request parameters with only the proof field removed, prefixed by the A2A method and version. It therefore binds the account data, intent, grants, lease, message ID, context ID, configuration, sender, and recipient. The JSON-RPC request ID correlates the response. Admission verifies the signed parameters before the SDK supplies any task identifiers, then passes a protected snapshot to the handler. Each actual MCP tool call goes through Tether's existing scope, policy, freshness, and durable use checks. [Binding implementation](../../src/focus6/a2a/binding.py)

This extension supports a synchronous request that returns a Message. Task continuation, cancellation, streaming, and push notifications receive explicit refusals. The SDK routes provide discovery and message exchange. Production deployments need HTTPS. The observed MCP use is local tool dispatch, and the archive documents its in-process transport.

The binding tests exercise SDK interoperability, signed-parameter changes, audience checking, simultaneous replay, concurrent context isolation, extension negotiation, unsupported operations, and corrupted receipts. [Regression tests](../../tests/test_a2a_binding.py)
