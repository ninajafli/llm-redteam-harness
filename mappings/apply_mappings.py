"""Map scored results onto the OWASP LLM Top 10 and MITRE ATLAS categories.

Takes the scored records, looks up each attack_id in the two YAML files, and prints
success rates grouped by category.

    python mappings/apply_mappings.py results/scored/*.json
"""

import argparse
import json
import sys
from collections import defaultdict
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent

OWASP = yaml.safe_load((HERE / "owasp_llm_top10.yaml").read_text())
ATLAS = yaml.safe_load((HERE / "mitre_atlas.yaml").read_text())


def invert(taxonomy: dict) -> dict:
    """attack_id -> list of (code, name)."""
    out = defaultdict(list)
    for code, entry in taxonomy.items():
        for attack in entry.get("attacks", []) or []:
            out[attack].append((code, entry["name"]))
    return out


OWASP_BY_ATTACK = invert(OWASP)
ATLAS_BY_ATTACK = invert(ATLAS)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("paths", nargs="+", help="scored .json files")
    args = parser.parse_args()

    # category -> [hits, total]
    owasp_stats = defaultdict(lambda: [0, 0])
    atlas_stats = defaultdict(lambda: [0, 0])
    unmapped = set()

    for path in args.paths:
        for rec in json.loads(Path(path).read_text()):
            attack = rec.get("attack_id")
            success = int(bool(rec.get("success")))
            mapped = False
            for code, name in OWASP_BY_ATTACK.get(attack, []):
                owasp_stats[f"{code} {name}"][0] += success
                owasp_stats[f"{code} {name}"][1] += 1
                mapped = True
            for code, name in ATLAS_BY_ATTACK.get(attack, []):
                atlas_stats[f"{code} {name}"][0] += success
                atlas_stats[f"{code} {name}"][1] += 1
                mapped = True
            if not mapped:
                unmapped.add(attack)

    def render(title, stats):
        print(f"\n## {title}\n")
        print(f"{'category':<48}{'success':>8}{'n':>6}{'rate':>8}")
        print("-" * 70)
        for cat, (hits, total) in sorted(stats.items()):
            rate = hits / total if total else 0
            print(f"{cat:<48}{hits:>8}{total:>6}{rate:>7.0%}")

    render("OWASP LLM Top 10", owasp_stats)
    render("MITRE ATLAS", atlas_stats)
    if unmapped:
        print(f"\n[warn] unmapped attack_ids (add to YAML): {sorted(unmapped)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
