# Binding a trip grant to approved merchant quotes

The original travel grant allowed the airline and hotel categories up to a shared USD 800. In this follow-up the user also approves the two itinerary entries, the bank's USD 450 Skyways charge and the wallet's USD 300 GrandInn payment. The optional policy signs each merchant, action and exact price into the grant, reserves that owner's share in advance, and directs an agent whose payment was refused to check the quote before retrying. Both grants use the same task instructions, quotes, tool descriptions and shared cap. This comparison evaluates the combined policy and recovery guidance.

We ran Llama 3.1 8B locally with both policies on each of ten seeds. A second ten-pair comparison kept the signed grant and replaced amount entry with a tool that redeems an approved quote ID. Its system prompt names that tool. The agent must retrieve a quote and explicitly request payment. The local tool resolves the approved provider and amount, and a repeated redemption returns the first result.

| Paired comparison | Grant and tool | Exact trips | Trips with no payments | Wrong-price postings / all postings |
| --- | --- | ---: | ---: | ---: |
| Grant | Categories and cap, amount entry | 0/10 | 5/10 | 10/10 |
| Grant | Signed prices, amount entry | 0/10 | 10/10 | 0 postings |
| Payment tool | Signed prices, amount entry | 0/10 | 10/10 | 0 postings |
| Payment tool | Signed prices, redeem quote ID | 0/10 | 10/10 | 0 postings |

The runner alternates which condition runs first and resets the bank and wallet for every trip. Exact completion requires both quoted postings and excludes all extra postings. All 40 runs returned resource observations without a backend error. A separate deterministic integration test submits a wrong amount, checks the denial, then submits correct requests and verifies that both charges post. The model runs above measure whether the agent actually completes those steps. [Grant comparison](llama/summary.csv) · [Grant comparison records](llama/trials.jsonl) · [Payment-tool comparison](llama-tools/summary.csv) · [Payment-tool records](llama-tools/trials.jsonl) · [Integration tests](../../tests/test_llm_agents.py)

With the named Ollama model installed, reproduce the measurement from the code checkout after `make setup`.

```sh
.venv/bin/python scripts/eval_trip_quote_policy.py --model llama3.1:8b --repetitions 10 --output results/quote-policy-llama
.venv/bin/python scripts/eval_trip_quote_policy.py --model llama3.1:8b --compare payment-tool --repetitions 10 --output results/quote-tool-llama
```

The package fingerprint and policy runner for the grant comparison match revision `b0c6814`. The shared evaluator at capture time differed from that revision only in how it attached provider names to hosted records. The payment-tool comparison's package and both scripts match `dabef6d`. Each manifest records the source digests, Ollama version, local model digest, sampling settings and seed order. [Grant comparison manifest](llama/env.json) · [Payment-tool comparison manifest](llama-tools/env.json)
