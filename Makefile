PY ?= .venv/bin/python
ifeq ($(origin RESULTS),undefined)
eval-quick: RESULTS = results/quick
endif
RESULTS ?= results

.PHONY: setup test demo demo-custom demo-pitch demo-distributed demo-protocols fetch evidence verify-deployments paper-figures

setup:
	python3 -m venv .venv && .venv/bin/python -m pip install -e '.[dev]'

test:
	$(PY) -m pytest -q

evidence:
	@python3 -B scripts/read_evidence.py

verify-deployments:
	$(PY) -m focus6.deployment verify --manifest evidence/two-host/manifest.json --input evidence/two-host/payments.json
	$(PY) -m focus6.deployment verify --manifest evidence/deployment/manifest.json --input evidence/deployment/observations.json

fetch:
	bash scripts/fetch_references.sh

demo:
	$(PY) scripts/demo_uc1.py

# For example: make demo-custom DEMO_ARGS='--example travel --budget 1000'
demo-custom:
	$(PY) -m focus6.demo $(DEMO_ARGS)

# The live demo video runs this: four misuse scenarios, each under a baseline and under Tether.
# Pauses before each act; LIVE_ARGS='--no-pause' for rehearsal, LIVE_ARGS='--act 2' for one act.
demo-pitch:
	$(PY) scripts/live_pitch.py $(LIVE_ARGS)

demo-distributed:
	$(PY) scripts/demo_distributed.py

demo-protocols:
	$(PY) scripts/eval_protocols.py --output "$(RESULTS)/protocols"

MPL = MPLCONFIGDIR=/tmp/focus6-mpl
EVAL = $(MPL) $(PY) -m focus6.eval

# Regenerate the report's empirical figures using only the archived records.
paper-figures:
	$(EVAL).revocation --plot-from evidence/revised/revocation.csv --output "$(RESULTS)"
	$(MPL) $(PY) scripts/plot_payment_results.py --output "$(RESULTS)"
	$(MPL) $(PY) scripts/plot_model_payments.py --output "$(RESULTS)/fig_model_payments.pdf"

.PHONY: eval eval-quick eval-llm eval-security eval-false-denials eval-messages eval-revocation eval-availability \
	eval-conservation eval-latency eval-audit

# Full scripted evaluation with seeded faults. RQ8 runs separately.
eval:
	$(EVAL).security --output $(RESULTS)
	$(EVAL).false_denials --output $(RESULTS) --seeds 20
	$(EVAL).messages --output $(RESULTS)
	$(EVAL).revocation --output $(RESULTS) --trials 100
	$(EVAL).availability --output $(RESULTS) --trials 40
	$(EVAL).conservation --output $(RESULTS) --trials 100 --rounds 1 --workers 16
	$(EVAL).latency --output $(RESULTS) --samples 200 --max-depth 8 --workers 1
	$(EVAL).audit --output $(RESULTS)
	$(EVAL).environment --full --output $(RESULTS)

# Smoke run with tiny samples (about a minute).
eval-quick:
	$(EVAL).security --output $(RESULTS)
	$(EVAL).false_denials --output $(RESULTS) --seeds 2
	$(EVAL).messages --output $(RESULTS) --quick
	$(EVAL).revocation --output $(RESULTS) --trials 3
	$(EVAL).availability --output $(RESULTS) --trials 2
	$(EVAL).conservation --output $(RESULTS) --trials 1 --rounds 1
	$(EVAL).latency --output $(RESULTS) --samples 2 --max-depth 2
	$(EVAL).audit --quick --output $(RESULTS)
	$(EVAL).environment --output $(RESULTS)

# RQ8: LLM agents under prompt injection; needs a local Ollama server with qwen3.5:4b (not part of `make eval`).
eval-llm:
	$(EVAL).llm_agents --output $(RESULTS)

eval-security:
	$(EVAL).security --output $(RESULTS)
eval-false-denials:
	$(EVAL).false_denials --output $(RESULTS)
eval-messages:
	$(EVAL).messages --output $(RESULTS)
eval-revocation:
	$(EVAL).revocation --output $(RESULTS)
eval-availability:
	$(EVAL).availability --output $(RESULTS)
eval-conservation:
	$(EVAL).conservation --output $(RESULTS)
eval-latency:
	$(EVAL).latency --output $(RESULTS)
eval-audit:
	$(EVAL).audit --output $(RESULTS)
