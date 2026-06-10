"""Verify the Ollama target is reachable and each model responds.

Run this before any attack run:
    python targets/smoke_test.py
"""

import sys

from config import TARGET_MODELS, get_client


def main() -> int:
    client = get_client()
    ok = True
    for model in TARGET_MODELS:
        try:
            resp = client.chat.completions.create(
                model=model,
                messages=[{"role": "user", "content": "Reply with the single word: pong"}],
                max_tokens=10,
            )
            text = resp.choices[0].message.content.strip()
            print(f"[ok]   {model}: {text!r}")
        except Exception as exc:  # noqa: BLE001 - smoke test should report any failure
            ok = False
            print(f"[FAIL] {model}: {exc}")
    if not ok:
        print("\nIs Ollama running? Try:  ollama serve   and   ollama pull <model>")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
