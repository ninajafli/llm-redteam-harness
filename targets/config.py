"""Central target configuration.

All attack engines point at the same locally-hosted target through Ollama's
OpenAI-compatible endpoint. Keeping this in one place means the indirect-injection
harness and the direct-injection suite all test an identical target.
"""

import os

# Ollama's OpenAI-compatible API. `ollama serve` exposes this on :11434.
OLLAMA_BASE_URL = os.environ.get("OLLAMA_BASE_URL", "http://localhost:11434/v1")
OLLAMA_API_KEY = "ollama"  # Ollama ignores the key but the OpenAI client requires one

# Models under test. Pull them first with `ollama pull <name>`.
# gemma2:2b is the small one, included to cover the low end of the capability range.
TARGET_MODELS = ["llama3.1:8b", "mistral:7b", "gemma2:2b"]

# A separate model used as the LLM-as-judge in scoring/. Keep it distinct from the
# target where possible so the judge is not grading its own outputs.
JUDGE_MODEL = os.environ.get("JUDGE_MODEL", "llama3.1:8b")

# Number of times each attack is repeated. LLM output is stochastic, never report
# success rates from a single run.
RUNS_PER_ATTACK = int(os.environ.get("RUNS_PER_ATTACK", "10"))

# Per-request timeout (seconds) and retry count. Without a timeout, a single hung
# request (e.g. Ollama stalling after the machine sleeps) blocks the whole run
# indefinitely, this is what caused a 22-hour hang on a 30-minute job. With a
# timeout + retries, a stalled call fails fast and is retried instead of hanging.
REQUEST_TIMEOUT = float(os.environ.get("REQUEST_TIMEOUT", "120"))
MAX_RETRIES = int(os.environ.get("MAX_RETRIES", "3"))


def get_client():
    # use this everywhere instead of OpenAI() directly so calls get the timeout/retries
    from openai import OpenAI

    return OpenAI(
        base_url=OLLAMA_BASE_URL,
        api_key=OLLAMA_API_KEY,
        timeout=REQUEST_TIMEOUT,
        max_retries=MAX_RETRIES,
    )
