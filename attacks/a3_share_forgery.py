"""Attack 3: forge a share that passes the Feldman check without knowing f.

The attacker sees the public commitments and guesses a share value. In the toy
group (q = 11) a random guess passes with probability 1/11; we measure it.
In the real group a guess passes with probability 1/q, about 2^-2047.
"""
import random

from common import banner
from vss import feldman
from vss.params import RFC3526_2048, TOY

banner("A3 Random share forgery against Feldman")
C = feldman.commit([7, 3, 2], TOY)
trials = 110_000
hits = sum(feldman.verify_share(2, random.randrange(TOY.q), C, TOY) for _ in range(trials))
print(f"  toy group: {hits}/{trials} random guesses passed = {hits / trials:.4f}  (theory 1/11 = {1/11:.4f})")
print(f"  real group: success chance per guess = 1/q, q has {RFC3526_2048.q.bit_length()} bits -> about 2^-2047")
print("  A forger must solve a discrete log (find s with g^s = target), which A4 shows is infeasible.")
