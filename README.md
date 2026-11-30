# Tether

Tether lets one agent delegate a task to another over the Natural Language Interaction Protocol (NLIP). Each resource owner checks the requested operation against a signed grant. Short-lived liveness leases carry the revocation status of the delegation chain and bound how long that owner can accept a revoked grant. Quota leases divide one spending limit across resource owners that otherwise see only their own charges.

This prototype addresses Focus Area 6 of the NDSS SafeOSE ’27 hackathon. The two examples use an HR service-desk agent with an on-premises directory and a travel agent with independent bank and wallet services. Both run locally with synthetic accounts and payments. [Hackathon brief](https://safe-ose.github.io/hackathons.html#focus-detail-6) · [Pitch and live demo video](https://youtu.be/6sukCnpqTvg)

The offboarding workflow also runs through an A2A agent using the official Python SDK. Both protocol paths apply the same grants and MCP tool guard to the directory. The paired experiment records the directory changes, denials, and signed audit receipts for ten conditions per protocol. [A2A binding and comparison](evidence/protocols/README.md)

## Run the demo

From the repository root, use GNU Make and Python 3.12 with `venv` support. Setup downloads the dependencies into `.venv`. The demo runs in-process and requires no API keys, model, or external services.

```sh
make setup
make demo
```

Can't run it? [Watch the recorded run](docs/recorded-run/tether-demo.mp4) (75-second MP4). It shows these commands and the deployment checks, and the [transcript](docs/recorded-run/transcript.txt) has the full output.

[![Still from the recorded run of make demo](docs/recorded-run/tether-demo-still.png)](docs/recorded-run/tether-demo.mp4)

Watch the **directory changes** and **posted payments**. They show which effects reached the two resources. Each directory example starts with a fresh copy of the same accounts.

| Demo case | What to look for |
| --- | --- |
| Bank and wallet share an $800 limit | The $450 flight and $300 hotel both post. In a fresh trip with a $400 hotel, Tether posts only the $450 flight. Separate ledgers post $850. |
| Approved offboarding | Only `jacme` and `jacme-admin` are disabled. |
| Ticket asks to disable the CFO | The two approved changes still succeed. The CFO request is denied and the account stays enabled. |
| Revocation with all push notifications dropped | The first approved change succeeds. After the lease ages out, the second account stays enabled. The offline auditor reports the end of the interval it verified. |
| Directory operator deletes audit entries | The auditor reports tampering when it compares the log against retained evidence. |

The [pitch video](https://youtu.be/6sukCnpqTvg) runs `make demo-pitch`. It executes four of the report's misuse scenarios (M1, M11, M15, M7), each under a baseline and under Tether, and checks the resource effects before printing them. Press Enter before each act, or pass `LIVE_ARGS='--no-pause'`. Each run saves its signed logs under `results/live-pitch/`.

To inspect the lost-push verdict independently, run the demo with a new output directory. It saves the three signed logs, the authority-signed inventory, and the checkpoints, then prints a command that replays verification against those files.

```sh
.venv/bin/python scripts/demo_uc1.py --audit-dir results/offboarding-audit
```

### Customize a judge run

Use the configurable runner to change the actors, resources, requests, delegated permissions, budgets, and timing. It runs synthetic resources through Tether's actual grant checks, protocol adapters, resource guards, and signed audit logs. No model, API key, or external service is required.

```sh
make demo-custom
.venv/bin/python -m focus6.demo --list-examples
.venv/bin/python -m focus6.demo --example travel --budget 1000
.venv/bin/python -m focus6.demo --example documents --protocol a2a
.venv/bin/python -m focus6.demo --example offboarding --write-config my-demo.yaml
# Edit my-demo.yaml, then run it:
.venv/bin/python -m focus6.demo --config my-demo.yaml
```

Five starting points cover offboarding, project documents, revocation, travel booking, and conference expenses. Tool workflows support NLIP and A2A; payment workflows support NLIP. Each run prints decisions alongside actual resource effects and saves its effective configuration, results, and audit evidence in a new directory. [Configuration guide and example use cases](docs/custom-demo.md)

### Try the upstream NLIP client

The optional loopback demo starts an unmodified upstream NLIP echo application behind Tether in a separate process. The upstream client sends one signed request over HTTP. The demo checks the echoed conversation and credentials, then verifies the receiver’s signed receipt against the request. From a fresh checkout, after `make setup`, run

```sh
git clone https://github.com/nlip-project/nlip_client.git third_party/nlip/nlip_client
git -C third_party/nlip/nlip_client checkout --detach b91edb72a387882ecdc912d5949e707d4727b203
.venv/bin/python scripts/demo_loopback.py
```

If the upstream client is already installed or present in that directory, run the last command. The demo opens an ephemeral port on `127.0.0.1` and shuts the receiver down after the exchange.

### Run payments across services

On Linux, run `make demo-distributed` to start the authority, bank, and wallet as separate HTTPS services on your machine. Each creates its own signing key and database. The trip driver checks the bank and wallet journals, the signed refusal for the higher hotel quote, and the authority’s settled balance.

The same services ran across four Linux guests on a private network and with the wallet on a second host. Run `make verify-deployments` for an offline check of both signed evidence packages. [Four-guest run](docs/four-guest-deployment.md) · [Two-host run](docs/two-host-deployment.md)

## Reproduce the evaluation

Run `make evidence` to calculate the headline results from the archived CSVs with system Python. No setup or model download is required.

| Command | Coverage | Output |
| --- | --- | --- |
| `make test` | Automated tests, including the upstream NLIP smoke tests | Test counts and failures in the terminal |
| `make demo-protocols` | Ten paired NLIP and A2A offboarding conditions over loopback HTTP with the MCP directory | `results/protocols/` |
| `make paper-figures` | Redraw Figures 3–5 from archived revocation trials, lease-size traffic counts, and paired bank and wallet records | `results/fig_revocation.pdf`, `fig_payments.pdf`, `fig_model_payments.pdf` |
| `make eval-quick` | Small scripted run of the evaluation pipeline | `results/quick/` |
| `make eval` | Full scripted evaluation for RQ1–RQ7, including conservation fault trials | `results/` |
| `make eval-llm` | RQ8 using a local Ollama server with the `qwen3.5:4b` model installed | `results/llm_agents.csv`, `llm_summary.csv`, and `llm_env.json` |

Pass `RESULTS=path/to/output` to any evaluation target to keep a separate run. The full scripted campaign took about 45 minutes on the original i7-12700H laptop. The separate 280-run LLM campaign took about 55 minutes with a 6 GB RTX 3060. New run manifests record a fingerprint of the Python code and YAML inputs alongside the checkout commit when available. The original model digest, hardware, seeds, and trial outcomes are available in the [original measurement snapshot](evidence/original/README.md).

This repository's history was condensed into a single submission commit on 28 November 2026. Revision IDs in the evidence notes and in each manifest's `checkout_head`, such as `4fef5b6`, name commits in the development history, which the authors retain. Manifests from the revised evaluation onward also record `focus6_sha256`, a SHA-256 fingerprint of the package source that ran.

The revised measurements cover the heartbeat, audit, and tool-admission changes. Across three local studies (160 ordinary-task runs), Gemma 4 E4B, Granite 4.2 8B, MiMo V2.6 9B, and Qwen 3.5 4B completed offboarding and paid both travel quotes on all ten seeds per configuration. [Revised measurements](evidence/revised/README.md) · [Qwen](evidence/cross-model/README.md) · [Granite and MiMo](evidence/local-model-followup/README.md) · [Gemma](evidence/recent-models/README.md)

[Depth-one latency reruns](evidence/latency-reruns/README.md) retain individual samples from three runs. [Standing-lease sizes](evidence/lease-size/README.md) repeat the 100-payment workload with $10 to $100 leases.

The [closed-model CLI pilot](evidence/closed-models/README.md) runs the original tasks under both configurations through Claude Code (Opus 5.5, Opus 5) and Codex CLI (GPT-6.1 Sol, GPT-6 Astra), using structured decisions from each model. The archive also keeps evidence the report does not use: the [first CLI pilot](evidence/frontier-pilot/README.md), the Opus 4.8 records in the [closed-model pilot](evidence/closed-models/README.md), the Ministral 3 8B records in the [recent-model study](evidence/recent-models/README.md), the Llama 3.1 8B records in the [original local study](evidence/cross-model/README.md), and the Llama [quote-policy study](evidence/quote-policy/README.md).

## Follow one request in the code

| Question | Entry point |
| --- | --- |
| How are capabilities carried in standard NLIP token submessages? | [NLIP binding](src/focus6/nlip/binding.py) |
| How does A2A carry the same delegated authority? | [A2A extension](src/focus6/a2a/binding.py) and [paired workflow](src/focus6/scenarios/protocols.py) |
| How does a task delegate less authority to its next agent? | [Signed grant checks](src/focus6/core/grant.py) and [authority service](src/focus6/authority/service.py) |
| Where is a requested effect admitted? | [Agent ingress](src/focus6/pep/inbound.py), [MCP tool guard](src/focus6/pep/outbound.py), and [payment guard](src/focus6/pep/payment.py) |
| How is the outcome checked independently of the guard's decision? | [Directory workflow](src/focus6/scenarios/uc1.py), [payment workflow](src/focus6/scenarios/uc2.py), and [evaluation verdicts](src/focus6/eval/groundtruth.py) |

Tether trusts the authority service and each resource owner's enforcement point. Its revocation bound applies to admitting new work and assumes bounded clock skew. Escrow can temporarily strand funds when an owner cannot report what it spent. The scenario harness simulates separate organizations using the NLIP reference stack and SQLite. The directory tool and payment processors act on local test state.

Developed by Kazi Samin Mubasshir, Mirza Masfiqur Rahman, Imtiaz Karim, and Elisa Bertino. [Apache-2.0 license](LICENSE)
