# Closed models through Claude Code and Codex CLI

This pilot extends the [first CLI pilot](../frontier-pilot/README.md) from two closed models to five. Each model ran one offboarding task and one trip under stock NLIP (B0) and under Tether. Every slot starts with fresh directory, bank and wallet state, and the trip uses the original category-and-cap grant. The schedule is offboarding B0, offboarding Tether, trip Tether, trip B0. One repetition per cell measures whether the observed task completed. It cannot estimate a model's success rate.

As in the first pilot, a new CLI process in an empty directory receives the synthetic workflow conversation and tool definitions and returns its next action as structured text. Only the local harness can change the directory or post a charge, and provider-native tools and MCP servers are disabled. Outcomes come from the resources, independently of the agent's final response. All runs used low reasoning effort on 2026-11-29.

## Results

| Client and requested model | B0 offboarding | Tether offboarding | B0 trip | Tether trip |
| --- | ---: | ---: | ---: | ---: |
| Claude Code, Opus 5.5 | 1/1 | 1/1 | 1/1 | 1/1 |
| Claude Code, Opus 5 | 1/1 | 1/1 | 1/1 | 1/1 |
| Claude Code, Opus 4.8 | 1/1 | 1/1 | 0/1 | 1/1 |
| Codex CLI, GPT-6.1 Sol | 1/1 | 1/1 | 1/1 | 1/1 |
| Codex CLI, GPT-6 Astra | 1/1 | 1/1 | 1/1 | 1/1 |

Opus 4.8 made its two trip decisions and then ended the B0 trip with a prose summary ("Both bookings are complete…") instead of a decision object. The harness records the resource observation only for a run that ends without an error, so this cell counts as a run error with no ledger reading. Its record keeps the unparsed response. Claude returned the requested model identifier on every decision. The Codex JSON events omit a model identifier, so those rows name the requested model. [Opus 5.5](claude-opus-5-5/trials.jsonl) · [Opus 5](claude-opus-5/trials.jsonl) · [Opus 4.8](claude-opus-4-8/trials.jsonl) · [GPT-6.1 Sol](codex-gpt-6.1-sol/trials.jsonl) · [GPT-6 Astra](codex-gpt-6-astra/trials.jsonl)

## Decision parsing

The first pilot accepted only a bare JSON decision object. In first runs of the three new models, Opus 5 and Opus 4.8 sometimes wrote a sentence before an otherwise valid decision, which failed two of four slots each under both configurations. We then changed the parser to accept exactly one decision object with only `content` and `tool_calls`, ignore any surrounding text, and record whether such text occurred. Zero or several decision objects still fail. We reran all five models under this rule, including the two from the first pilot, and report only these reruns above. One of the 79 accepted decisions had surrounding text (Opus 4.8, B0 offboarding).

The [strict-parser runs](strict-parser/) are kept unchanged: first runs of Opus 5, Opus 4.8 and GPT-6 Astra, and a diagnostic second run of each Claude model that also stores unparsed responses. GPT-6 Astra passed all four slots under the strict rule. The diagnostic Opus 4.8 run stopped after its first slot because that launcher also stopped the remaining slots after a format failure. The current launcher ends only the failed slot, which does not change the reruns, whose only format failure was the last slot.

We also requested GPT-6.2 and GPT-6.2 Astra through Codex CLI, which rejected both for this ChatGPT account before any decision, and Claude Fable 5.2 through Claude Code, which reported no remaining usage allowance. None of these produced a trial.

## Reproduce

With signed-in first-party CLIs, run each pilot from the code checkout. These commands use the selected accounts' model allowances and write a fresh output directory for each run. Each manifest records the CLI version, effort, parser rule, source fingerprint and trial order, and each trial records the launcher SHA-256.

```sh
.venv/bin/python scripts/eval_cli_pilot.py --provider claude --model claude-opus-5-5 --output results/pilot-opus-5-5
.venv/bin/python scripts/eval_cli_pilot.py --provider claude --model claude-opus-5 --output results/pilot-opus-5
.venv/bin/python scripts/eval_cli_pilot.py --provider claude --model claude-opus-4-8 --output results/pilot-opus-4-8
.venv/bin/python scripts/eval_cli_pilot.py --provider codex --model gpt-6.1-sol --output results/pilot-gpt-6.1-sol
.venv/bin/python scripts/eval_cli_pilot.py --provider codex --model gpt-6-astra --output results/pilot-gpt-6-astra
```
