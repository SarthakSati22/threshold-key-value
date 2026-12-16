"""Attack 1: what can k-1 colluding admins learn?

(a) Shamir: two admins pool (1,1) and (2,10) in the toy field. We enumerate
    EVERY degree-2 polynomial mod 11 (11^3 = 1331 of them), keep the ones that
    match both shares, and count how often each K appears. Result: uniform.
(b) Naive splitting for comparison: a 24-bit key cut in two halves. One
    insider holds 12 bits and brute-forces the other 12 bits instantly.
"""
import itertools
import secrets
import time
from collections import Counter

from common import banner
from vss import shamir
from vss.params import TOY

banner("A1(a) Shamir: two shares vs every possible polynomial")
q = TOY.q
seen = Counter()
for K, a1, a2 in itertools.product(range(q), repeat=3):
    c = [K, a1, a2]
    if shamir.eval_poly(c, 1, q) == 1 and shamir.eval_poly(c, 2, q) == 10:
        seen[K] += 1
print("  candidate K :", " ".join(f"{k:>2}" for k in range(q)))
print("  # matching  :", " ".join(f"{seen[k]:>2}" for k in range(q)))
print(f"  every K is equally likely (1/{q}): the two insiders learned nothing.")

banner("A1(b) Naive split: insider holds half the key")
key = secrets.randbits(24)
hi, lo = key >> 12, key & 0xFFF
target = key  # attacker can test a guess, e.g. by trying to decrypt a known file
t = time.perf_counter()
for guess in range(1 << 12):
    if (hi << 12 | guess) == target:
        break
dt = time.perf_counter() - t
print(f"  insider knew the top 12 bits; found the full key after {guess + 1} guesses in {dt*1000:.2f} ms")
print("  for a 256-bit key a half still leaves 128 bits, but the key is lost if that half is lost,")
print("  and every holder already knows 50% of it. Shamir shares leak 0 bits.")
