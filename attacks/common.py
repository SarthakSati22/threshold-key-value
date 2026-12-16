import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
RESULTS = ROOT / "results"
RESULTS.mkdir(exist_ok=True)


def banner(title):
    print("\n" + "=" * len(title) + "\n" + title + "\n" + "=" * len(title))
