# NLIP notes relevant to Focus Area 6

> Background notes taken from the NLIP standards before the design was settled. The report and the [README](../README.md) describe the design Tether implements.

Read from the standards in `references/specs/` and the nlip-project repos in `third_party/nlip/`.
These are facts for the design discussion, not design decisions.

## The standards (Ecma TC56, approved 2025-12-10)

| Doc | Title | Local copy |
|---|---|---|
| ECMA-430 | Natural Language Interaction Protocol (NLIP) | references/specs/ECMA-430.{pdf,txt} |
| ECMA-431 | NLIP binding over HTTP/HTTPS | ECMA-431 |
| ECMA-432 | NLIP binding over WebSocket (CBOR, JSON fallback) | ECMA-432 |
| ECMA-433 | NLIP binding over AMQP | ECMA-433 |
| ECMA-434 | Security profiles for NLIP | ECMA-434 |
| TR/113 | Explanatory guide to NLIP (informative) | ECMA_TR-113 |

## ECMA-430 message model

- A message is a JSON object: `MessageType` (optional; `control` is reserved), `Format`, `Subformat`, `Content`,
  and optional ordered `Submessages` (each with an optional `Label`, plus `Format`, `Subformat`, `Content`).
  Key capitalization does not matter.
- `Format` values: `text`, `token`, `structured` (json/uri/xml/html/<prog>), `binary`, `location`, `generic`.
- **Token submessages (§5.3, §6.2)** carry state and credentials. The subformat is `<prefix>_<suffix>`. The prefixes
  `authentication` and `conversation` are reserved, and any other prefix is allowed for application use
  (for example, group identity). Content is opaque to the protocol.
- **Echo rule (§6.2):** an endpoint must return each token submessage it received, with the same format,
  subformat and content, in its response, except for tokens it created itself.
- The authentication-token creator must be able to map the token back to credentials. The peer must return it unmodified.
- **Control messages (§5.1.1)** handle non-functional concerns, "e.g. to query about its applicable policies,
  or to negotiate any parameters". This is a natural place for policy or capability discovery.
- §7.2: the base transport must enable authentication. NLIP itself has no authorization or delegation semantics.

## ECMA-431 HTTP binding

- The endpoint is `https://<server>:<port>/nlip`, and messages are sent with `POST`. HTTP/1.1 or HTTP/2.
- An optional separate endpoint can be used for large binary uploads.

## ECMA-434 security profiles (the clauses most relevant to Focus Area 6)

Profile 1 is mandatory for production use: TLS, agent authentication, and an ethics statement. Profile 2
(enterprise) and Profile 3 (service providers) are recommended, and each requires at least one of its SCOs:

- **7.2.1 Client authentication** "using secure practices or protocols such as OAuth".
- **7.2.2 Client authorization** before security- or privacy-sensitive actions (tool invocation, external
  services, models, datasets).
- **7.2.3 Privilege misuse prevention**: avoid acting on behalf of low-privileged clients with the agent's own
  privileges (the confused deputy problem).
- **7.2.4 Observability & audit**: behaviour "traceable across multi-agent chains and agent-client chains,
  auditable for compliance and forensic needs, and cost-aware to help prevent budget overruns".
- 7.2.6 Data governance and privacy (GDPR data-controller responsibilities).
- **7.3.1** Prompt injection (including indirect) countermeasures; **7.3.2** runtime behaviour controls
  (limit, monitor, validate); **7.3.3** information leakage.

The standard explicitly leaves *how* to implement these out of scope. That gap is the opening for Focus Area 6.

## Python stack (installed in .venv)

- `nlip_sdk` 0.1.3 (Apache-2.0): `from nlip_sdk.nlip import NLIP_Message, NLIP_SubMessage, NLIP_Factory,
  AllowedFormats, ReservedTokens`. These are pydantic models, and `to_json()` / `to_dict()` exclude None values.
- `nlip_server` 0.1.3 (Apache-2.0): subclass `NLIP_Application` (with `create_session()`) and `NLIP_Session`
  (with `execute(msg) -> msg`), then call `nlip_server.server.setup_server(app)` to get a FastAPI app. A new
  session is created per request. `correlated_execute` echoes the `conversation` token.

### SDK quirks found so far

1. `ReservedTokens.auth == "authorization"`, but ECMA-430 reserves **`authentication`**. Spec and SDK disagree.
2. `NLIP_Message.add_token()` calls `self.add_submessage(self, submsg)` and raises `TypeError` for non-reserved
   token types. The workaround is to build an `NLIP_SubMessage` and call `add_submessage`.
3. `add_error_code` and `create_error_code` are each defined twice, so the second definition shadows the first.
4. `nlip_server` mounts the route at `/nlip/` (with a trailing slash). ECMA-431 says `/nlip`. A POST to `/nlip`
   gets a 307 redirect.
5. `nlip_server` depends on `fastapi[standard]`, which pulls in fastapi-cli, fastapi-cloud-cli and others.
6. `nlip_server`'s session framework (`correlated_execute`) handles only the `conversation` token. Echoing other
   token submessages, as §6.2 requires, is left to each application's `execute()`.

## Other nlip-project repos (in third_party/nlip/)

nlip_client (httpx client wrapper), nlip-iam (front-end authentication server), security_guidelines (NLIP Security
WG best practices), nlip_agents (agents using NLIP as transport), nlip_soln, nlip_swarm, examples.
None of them have been reviewed in depth yet. nlip-iam and security_guidelines should be read before the design discussion.
