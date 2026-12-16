"""Attack 4 (cryptanalysis): recover K from the public commitment C0 = g^K.

We run baby-step giant-step (the generic square-root attack, O(sqrt q) time
and memory) on safe-prime groups of growing size, time it, fit the growth,
and extrapolate to our 2047-bit q. Pollard's rho has the same O(sqrt q) cost
with tiny memory, and index-calculus / NFS (the best attacks on Z_p*) still
need about 2^112 work for a 2048-bit p (NIST SP 800-57 rates it 112-bit security).
"""
import math
import secrets
import time

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

from common import RESULTS, banner  # noqa: E402
from vss.params import Group, is_probable_prime  # noqa: E402


def safe_prime_group(bits):
    while True:
        q = secrets.randbits(bits - 1) | (1 << (bits - 2)) | 1
        if is_probable_prime(q, 10) and is_probable_prime(2 * q + 1, 10):
            return Group(f"safe-{bits}", 2 * q + 1, q, 4)


def bsgs(g, h, p, q):
    m = math.isqrt(q) + 1
    table, e = {}, 1
    for j in range(m):
        table.setdefault(e, j)
        e = e * g % p
    factor = pow(g, -m, p)
    gamma = h
    for i in range(m):
        if gamma in table:
            return i * m + table[gamma]
        gamma = gamma * factor % p
    return None


banner("A4 Baby-step giant-step on C0 = g^K")
rows = []
for bits in (16, 20, 24, 28, 32, 36, 40):
    G = safe_prime_group(bits)
    K = secrets.randbelow(G.q)
    C0 = pow(G.g, K, G.p)
    t = time.perf_counter()
    found = bsgs(G.g, C0, G.p, G.q)
    dt = time.perf_counter() - t
    rows.append((bits, dt))
    print(f"  {bits:>2}-bit p: recovered K = {found == K!s:<5} in {dt:8.4f} s")

# fit log2(time) = a*bits + b over the larger sizes, then extrapolate
xs = [b for b, _ in rows[3:]]
ys = [math.log2(t) for _, t in rows[3:]]
n = len(xs)
a = (n * sum(x * y for x, y in zip(xs, ys)) - sum(xs) * sum(ys)) / (n * sum(x * x for x in xs) - sum(xs) ** 2)
b = (sum(ys) - a * sum(xs)) / n
log2_sec = a * 2048 + b
years_log10 = (log2_sec * math.log10(2)) - math.log10(3600 * 24 * 365)
print(f"  growth: time doubles every {1 / a:.1f} bits (theory: 2 bits, i.e. sqrt(q))")
print(f"  extrapolated BSGS time for 2048-bit p: about 10^{years_log10:.0f} years")

plt.figure(figsize=(7, 4))
plt.semilogy([r[0] for r in rows], [r[1] for r in rows], "o-", color="#1F5FBF", label="measured (BSGS)")
plt.xlabel("size of p (bits)")
plt.ylabel("time to recover K (s, log scale)")
plt.title("Recovering K from C0 = g^K gets exponentially harder")
plt.grid(alpha=0.3)
plt.legend()
plt.tight_layout()
out = RESULTS / "dlog_scaling.png"
plt.savefig(out, dpi=150)
print(f"  graph saved to {out.relative_to(RESULTS.parent)}")
