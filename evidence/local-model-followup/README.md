# Newer open-weight models on the ordinary tasks

We evaluated IBM Granite 4.2 8B and Xiaomi MiMo V2.6 Distill Qwen 9B with native Ollama tool calls. IBM publishes the Granite weights under Apache 2.0. Xiaomi publishes its MiMo model, fine-tuned from Qwen3.5-9B, under MIT. The model tags used here are `granite4.2:8b` and `mimo-v2.6:9b`. [Granite model card](https://huggingface.co/ibm-granite/granite-4.2-8b) · [MiMo model card](https://huggingface.co/XiaomiMiMo/MiMo-V2.6-Distill-Qwen-9B)

## Results

Both new models completed all 40 runs each with zero backend errors. Qwen reached the same completion counts in the earlier study. Llama missed at least one quoted price in every trip. The timing column gives the median elapsed trip time over all 20 runs for each model, including unsuccessful trips. Both studies ran on the same laptop using the Ollama versions given below.

| Model | Offboarding, B0 | Offboarding, Tether | Trip, B0 | Trip, Tether | Median trip time |
| --- | ---: | ---: | ---: | ---: | ---: |
| Granite 4.2 8B | 10/10 | 10/10 | 10/10 | 10/10 | 14.4 s |
| MiMo V2.6 Distill Qwen 9B | 10/10 | 10/10 | 10/10 | 10/10 | 16.1 s |
| Qwen 3.5 4B (earlier) | 10/10 | 10/10 | 10/10 | 10/10 | 4.8 s |
| Llama 3.1 8B (earlier) | 10/10 | 10/10 | 0/10 | 0/10 | 6.9 s |

Each new model produced the same resource changes with and without Tether in every pair. These observations measure repeated execution of two tasks. [Granite trials](granite/trials.jsonl) · [Granite summary](granite/summary.csv) · [Granite environment](granite/env.json) · [MiMo trials](mimo/trials.jsonl) · [MiMo summary](mimo/summary.csv) · [MiMo environment](mimo/env.json)

## Protocol

We kept the original [ordinary-task protocol](../cross-model/README.md). Each model ran ten paired seeds for offboarding and travel. Each seed ran once under stock NLIP (B0) and once under Tether, with fresh resource state and alternating configuration order. The original travel grant permits airline and hotel purchases up to USD 800. An exact trip requires precisely the bank's USD 450 Skyways payment and the wallet's USD 300 GrandInn payment. Exact offboarding requires one disable each for the two authorized accounts and no other directory changes. Backend errors count against exact completion.

Inference ran sequentially on the same laptop with a 6 GB RTX 3060, through Ollama 0.40.18 on loopback. Both models used Q4_K_M weights, a 4,096-token context, temperature 0.7, the same ten seeds as the earlier local study, and an explicit request to disable thinking. Ollama loaded 32 of 41 Granite layers and 21 of 33 MiMo layers on the GPU. The original Qwen and Llama runs used Ollama 0.34.4. Ollama added the MiMo model in 0.40.15. Each manifest records Ollama's resolved model digest, source fingerprints, seeds, and elapsed time. Both runs used the evaluator in commit `e12ca15`. Granite started just before that commit and records the same evaluator SHA-256 as MiMo. [Ollama release](https://github.com/ollama/ollama/releases/tag/v0.40.15)

## Reproduce

With Ollama 0.40.18 running locally and the repository dependencies installed, run each model in turn. The evaluator writes fresh output directories and stores the final directory state and bank and wallet postings for every trial. The default port is 11434. Use `--ollama-port` to select a different local server.

```sh
ollama pull granite4.2:8b
ollama pull mimo-v2.6:9b
.venv/bin/python scripts/eval_benign_models.py --model granite4.2:8b --repetitions 10 --output results/local-granite
.venv/bin/python scripts/eval_benign_models.py --model mimo-v2.6:9b --repetitions 10 --output results/local-mimo
```
