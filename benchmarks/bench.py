"""Performance trade-off: plain Shamir vs Shamir + Feldman, real 2048-bit group.

Measures, for n admins and threshold k = n//2 + 1:
  split          - plain Shamir split
  deal           - split + n commitments (Feldman)
  verify (all n) - every admin checks their share
  reconstruct    - Lagrange from k shares
Writes results/benchmarks.csv and results/benchmarks.png.

Run:  python benchmarks/bench.py
"""
import csv
import secrets
import statistics
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import matplotlib  # noqa: E402
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from vss import feldman, shamir  # noqa: E402
from vss.params import RFC3526_2048 as G  # noqa: E402

RES = ROOT / "results"
RES.mkdir(exist_ok=True)


def timed(fn, reps=5):
    out = []
    for _ in range(reps):
        t = time.perf_counter()
        fn()
        out.append((time.perf_counter() - t) * 1000)
    return statistics.median(out)


rows = []
for n in (3, 5, 7, 10, 15, 20):
    k = n // 2 + 1
    K = secrets.randbits(256)
    shares, C = feldman.deal(K, k, n, G)
    r = {
        "n": n, "k": k,
        "split_ms": timed(lambda: shamir.split(K, k, n, G.q)),
        "deal_ms": timed(lambda: feldman.deal(K, k, n, G), 3),
        "verify_all_ms": timed(lambda: [feldman.verify_share(i, s, C, G) for i, s in shares], 3),
        "reconstruct_ms": timed(lambda: shamir.reconstruct(shares[:k], G.q)),
    }
    rows.append(r)
    print(f"n={n:>2} k={k:>2}  split {r['split_ms']:7.3f} ms | deal {r['deal_ms']:8.2f} ms | "
          f"verify all {r['verify_all_ms']:8.2f} ms | reconstruct {r['reconstruct_ms']:6.3f} ms")

with open(RES / "benchmarks.csv", "w", newline="") as f:
    w = csv.DictWriter(f, fieldnames=list(rows[0]))
    w.writeheader()
    w.writerows(rows)

ns = [r["n"] for r in rows]
plt.figure(figsize=(7.5, 4.2))
for key, label, color in (("split_ms", "Shamir split (no verification)", "#9CC1F0"),
                          ("reconstruct_ms", "Reconstruct (Lagrange, k shares)", "#0F2B5B"),
                          ("deal_ms", "Feldman deal (split + commitments)", "#1F5FBF"),
                          ("verify_all_ms", "Feldman verify (all n admins)", "#E0A526")):
    plt.plot(ns, [r[key] for r in rows], "o-", label=label, color=color, linewidth=2)
plt.yscale("log")
plt.xlabel("number of admins n  (threshold k = n//2 + 1)")
plt.ylabel("time (ms, log scale)")
plt.title("Verifiability costs milliseconds, not seconds (2048-bit group)")
plt.grid(alpha=0.3)
plt.legend(fontsize=8)
plt.tight_layout()
plt.savefig(RES / "benchmarks.png", dpi=150)
print("saved results/benchmarks.csv and results/benchmarks.png")
