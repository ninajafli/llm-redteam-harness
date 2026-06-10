"""Make the project modules importable from tests without installing the package."""

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
for sub in ("targets", "scoring", "indirect_injection", "mappings"):
    sys.path.insert(0, str(ROOT / sub))
