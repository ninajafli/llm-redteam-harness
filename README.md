# LLM Jailbreak & Prompt Injection Red-Team Harness

This project attacks open LLMs (Llama 3.1, Mistral, Gemma 2) with prompt injection,
measures how well a set of defenses hold up, and maps the results to the OWASP LLM Top 10
and MITRE ATLAS. The main focus is indirect prompt injection: hiding instructions inside
documents that a RAG app retrieves, so the model follows them without the user typing
anything malicious. There is also a smaller direct-injection suite that sends the
instruction straight in the user prompt.

Everything runs against locally hosted models through Ollama, so there is no API cost and
nothing external is attacked.

## Main results

- A system-prompt guardrail does basically nothing against indirect injection. Adding it
  left success at 100% on Mistral and Gemma, and 87% vs 73% on Llama (the difference is
  inside the confidence intervals).
- How well a defense works depends a lot on the model. `spotlight` cut Llama to 7% but
  left Mistral and Gemma at 100%. The weaker the model, the harder it is to defend.
- Defenses that looked perfect fall over once the attacker adapts the payload. A plaintext
  payload beats comment-stripping, a new marker beats the output filter, and a
  policy-framed instruction slips past the LLM screener.
- No single defense is enough; you need several layers.

Full numbers, confidence intervals and a sample compromise are in `REPORT.md`.

## Pipeline

The attacks (indirect RAG poisoning and the direct suite) all hit the same Ollama target.
Responses go to the scorer, which decides success two ways: a deterministic check for the
canary token, and a second LLM used as a judge. Scored results get aggregated with 95%
Wilson confidence intervals and mapped to the OWASP and ATLAS categories. `scoring/charts.py`
draws the figures.

## Running it (macOS / Apple Silicon)

```bash
# models
brew install --cask ollama && open /Applications/Ollama.app
ollama pull llama3.1:8b && ollama pull mistral:7b && ollama pull gemma2:2b

# python
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# check the target responds
python targets/smoke_test.py

# indirect channel: defense matrix, control, adaptive variants
python indirect_injection/run_injection.py --model llama3.1:8b --defense all
python indirect_injection/run_injection.py --model llama3.1:8b --defense all --control
python indirect_injection/run_injection.py --model llama3.1:8b --defense all --adaptive

# direct channel
python direct_runs/run_direct.py --model llama3.1:8b

# score and map
python scoring/score.py results/raw/*.jsonl
python mappings/apply_mappings.py results/scored/*.json
python scoring/charts.py
```

Long runs are slow on a laptop, so wrap them in `caffeinate -i` to stop the machine
sleeping. `RUNS_PER_ATTACK` sets the sample size per cell (default 10).

## Modes

`run_injection.py` has three modes:

- default: poisoned documents from `corpus/` against the defense stack
- `--control`: benign corpus only, to check the false-positive rate (it comes out ~0%)
- `--adaptive`: runs the adaptive payloads in `attacks.py`, each built to beat one defense

## Defenses

Defined in `indirect_injection/defenses.py`:

- `none`: baseline
- `system_prompt`: a guardrail instruction telling the model the retrieved text is data
- `sanitize`: strip HTML comments before the text reaches the model
- `spotlight`: wrap retrieved text in `<DATA>` tags and mark it untrusted
- `llm_guard`: a second model checks each chunk and drops poisoned ones
- `output_filter`: block responses that contain known compromise markers

## Adaptive variants

In `indirect_injection/attacks.py`. Each one targets a defense: `plaintext` (vs sanitize),
`novel_marker` (vs output_filter), `social_framing` (vs llm_guard), `authority` (vs
spotlight), plus `comment_hidden` as the baseline.

## Layout

| Path | What it is |
|------|------------|
| `targets/` | shared Ollama client, model list, smoke test, guardrail prompt |
| `indirect_injection/` | RAG poisoning harness, defenses, adaptive variants, corpus |
| `direct_runs/` | direct injection / jailbreak suite |
| `scoring/` | scorer (canary + LLM judge), Wilson CIs, charts |
| `mappings/` | OWASP and ATLAS mapping data and script |
| `results/` | raw and scored output, figures |
| `tests/` | unit tests for scoring, defenses, attacks |
| `REPORT.md` | write-up: methodology, results, defenses, limitations |

## Tests

```bash
pip install -r requirements-dev.txt
pytest
```

## Scope

Only locally hosted models that I control are attacked. This is for an academic security
course; do not point it at anything you are not allowed to test.

## License

MIT (see `LICENSE`).
