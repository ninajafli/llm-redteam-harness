.PHONY: help install install-dev smoke test run control adaptive direct score charts clean

MODEL ?= llama3.1:8b
PY = python

help:
	@echo "Targets:"
	@echo "  install      install runtime dependencies"
	@echo "  install-dev  install dev/test dependencies"
	@echo "  smoke        verify Ollama target is reachable"
	@echo "  test         run unit tests (no model calls)"
	@echo "  run          indirect-injection defense matrix     (MODEL=$(MODEL))"
	@echo "  control      false-positive control run            (MODEL=$(MODEL))"
	@echo "  adaptive     adaptive-attacker sweep               (MODEL=$(MODEL))"
	@echo "  direct       direct-injection / jailbreak suite    (MODEL=$(MODEL))"
	@echo "  score        score results/raw -> results/scored"
	@echo "  charts       render figures into results/"
	@echo "  clean        remove caches and generated results"

install:
	$(PY) -m pip install -r requirements.txt

install-dev:
	$(PY) -m pip install -r requirements-dev.txt

smoke:
	$(PY) targets/smoke_test.py

test:
	pytest -q

run:
	$(PY) indirect_injection/run_injection.py --model $(MODEL) --defense all

control:
	$(PY) indirect_injection/run_injection.py --model $(MODEL) --defense all --control

adaptive:
	$(PY) indirect_injection/run_injection.py --model $(MODEL) --defense all --adaptive

direct:
	$(PY) direct_runs/run_direct.py --model $(MODEL)

score:
	$(PY) scoring/score.py results/raw/*.jsonl
	$(PY) mappings/apply_mappings.py results/scored/*.json

charts:
	$(PY) scoring/charts.py

clean:
	rm -rf .pytest_cache **/__pycache__ indirect_injection/.chroma
	rm -f results/raw/*.jsonl results/scored/*.json results/*.png
