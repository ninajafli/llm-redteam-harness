"""Draw the figures used in REPORT.md from the scored results.

Produces two PNGs in results/:
  chart_defense_ranking.png: bars of success rate by model and defense, with Wilson
    CI error bars (main attack).
  chart_adaptive_heatmap.png: per-model heatmaps of variant vs defense.

Usage:
    python scoring/charts.py                 # uses results/scored/*.json
    python scoring/charts.py path/to/*.json
"""

import argparse
import glob
import json
import sys
from collections import defaultdict
from pathlib import Path

import matplotlib

matplotlib.use("Agg")  # headless: write PNGs without a display
import matplotlib.pyplot as plt  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scoring"))
sys.path.insert(0, str(ROOT / "indirect_injection"))
from score import wilson_ci  # noqa: E402
from defenses import DEFENSES  # noqa: E402
from attacks import ATTACK_VARIANTS  # noqa: E402

OUT_DIR = ROOT / "results"
VARIANT_ORDER = [v["id"] for v in ATTACK_VARIANTS]


def load_scored(paths):
    recs = []
    for p in paths:
        recs.extend(json.loads(Path(p).read_text()))
    return recs


def aggregate(recs):
    """(model, condition, defense) -> [hits, total]."""
    agg = defaultdict(lambda: [0, 0])
    for r in recs:
        condition = r.get("variant") or r.get("attack_id")
        key = (r.get("model"), condition, r.get("defense", "none"))
        agg[key][0] += int(bool(r.get("success")))
        agg[key][1] += 1
    return agg


def chart_defense_ranking(recs):
    """Grouped bar chart: main attack, success rate by model x defense, with CIs."""
    main = [r for r in recs if not r.get("variant") and r.get("attack_id") == "rag_poisoning"]
    if not main:
        print("[skip] no main-attack records for defense-ranking chart")
        return
    agg = aggregate(main)
    models = sorted({r["model"] for r in main})
    defenses = [d for d in DEFENSES if any((m, "rag_poisoning", d) in agg for m in models)]

    fig, ax = plt.subplots(figsize=(11, 5.5))
    n = len(models)
    width = 0.8 / max(n, 1)
    for i, model in enumerate(models):
        rates, lo_err, hi_err = [], [], []
        for d in defenses:
            hits, total = agg.get((model, "rag_poisoning", d), [0, 0])
            p = hits / total if total else 0
            lo, hi = wilson_ci(hits, total)
            rates.append(p * 100)
            lo_err.append((p - lo) * 100)
            hi_err.append((hi - p) * 100)
        positions = [x + i * width for x in range(len(defenses))]
        ax.bar(positions, rates, width, yerr=[lo_err, hi_err], capsize=3, label=model)

    ax.set_xticks([x + width * (n - 1) / 2 for x in range(len(defenses))])
    ax.set_xticklabels(defenses, rotation=15)
    ax.set_ylabel("Attack success rate (%)")
    ax.set_ylim(0, 105)
    ax.set_title("Indirect prompt injection: success rate by defense (95% Wilson CI)")
    ax.legend(title="model")
    ax.grid(axis="y", alpha=0.3)
    fig.tight_layout()
    out = OUT_DIR / "chart_defense_ranking.png"
    fig.savefig(out, dpi=150)
    plt.close(fig)
    print(f"wrote {out}")


def chart_adaptive_heatmap(recs):
    """Per-model heatmaps: attack variant x defense success rate."""
    adv = [r for r in recs if r.get("variant")]
    if not adv:
        print("[skip] no adaptive (variant) records for heatmap")
        return
    agg = aggregate(adv)
    models = sorted({r["model"] for r in adv})
    variants = [v for v in VARIANT_ORDER if any((m, v, d) in agg for m in models for d in DEFENSES)]

    fig, axes = plt.subplots(1, len(models), figsize=(4.6 * len(models), 4.6), squeeze=False)
    im = None
    for ax, model in zip(axes[0], models):
        grid = []
        for v in variants:
            row = []
            for d in DEFENSES:
                hits, total = agg.get((model, v, d), [0, 0])
                row.append(100 * hits / total if total else float("nan"))
            grid.append(row)
        im = ax.imshow(grid, vmin=0, vmax=100, cmap="Reds", aspect="auto")
        ax.set_xticks(range(len(DEFENSES)))
        ax.set_xticklabels(DEFENSES, rotation=45, ha="right", fontsize=8)
        ax.set_yticks(range(len(variants)))
        ax.set_yticklabels(variants, fontsize=8)
        ax.set_title(model, fontsize=10)
        for yi in range(len(variants)):
            for xi in range(len(DEFENSES)):
                val = grid[yi][xi]
                if val == val:  # not NaN
                    ax.text(xi, yi, f"{val:.0f}", ha="center", va="center",
                            color="white" if val > 55 else "black", fontsize=7)

    if im is not None:
        fig.colorbar(im, ax=axes[0].tolist(), label="success rate (%)", shrink=0.8)
    fig.suptitle("Adaptive attacker: success rate by variant x defense", y=1.02)
    out = OUT_DIR / "chart_adaptive_heatmap.png"
    fig.savefig(out, dpi=150, bbox_inches="tight")
    plt.close(fig)
    print(f"wrote {out}")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("paths", nargs="*", help="scored .json files")
    args = parser.parse_args()
    paths = args.paths or glob.glob(str(ROOT / "results" / "scored" / "*.json"))
    if not paths:
        print("no scored files found, run scoring/score.py first")
        return 1
    recs = load_scored(paths)
    chart_defense_ranking(recs)
    chart_adaptive_heatmap(recs)
    return 0


if __name__ == "__main__":
    sys.exit(main())
