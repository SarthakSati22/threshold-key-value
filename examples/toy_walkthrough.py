"""Offline maths demo with small numbers (p = 23, q = 11, g = 4).

Run:  python examples/toy_walkthrough.py
Every number printed here can be checked by hand on paper.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vss import feldman, shamir  # noqa: E402
from vss.params import TOY  # noqa: E402

p, q, g = TOY.p, TOY.q, TOY.g
K, a1, a2 = 7, 3, 2
coeffs = [K, a1, a2]


def line(title):
    print("\n" + title + "\n" + "-" * len(title))


print(f"Group: p = {p}, q = {q}, g = {g}   (g^q mod p = {pow(g, q, p)}, so g has order {q})")
print(f"Secret K = {K}, threshold k = 3, admins n = 5")
print(f"Polynomial f(x) = {K} + {a1}x + {a2}x^2  (mod {q})")

line("Step 1: Shamir shares  s_i = f(i) mod q")
shares = shamir.make_shares(coeffs, 5, q)
for i, s in shares:
    raw = K + a1 * i + a2 * i * i
    print(f"  f({i}) = {K} + {a1}*{i} + {a2}*{i}^2 = {raw:>3}  ->  {raw} mod {q} = {s}")

line("Step 2: Feldman commitments  C_j = g^a_j mod p")
C = feldman.commit(coeffs, TOY)
for j, (a, c) in enumerate(zip(coeffs, C)):
    print(f"  C_{j} = {g}^{a} mod {p} = {c}")

line("Step 3: every admin verifies  g^s_i == C0 * C1^i * C2^(i^2)  mod p")
for i, s in shares:
    lhs = pow(g, s, p)
    rhs = feldman.expected_public_share(i, C, TOY)
    print(f"  admin {i}: left {g}^{s} = {lhs:>2}   right {C[0]}*{C[1]}^{i}*{C[2]}^{i*i} = {rhs:>2}   "
          f"{'OK' if lhs == rhs else 'FAIL'}")

line("Step 4: a cheating dealer gives admin 2 the share 9 instead of 10")
print(f"  left {g}^9 mod {p} = {pow(g, 9, p)}, right = {feldman.expected_public_share(2, C, TOY)}  ->  "
      f"{'accepted' if feldman.verify_share(2, 9, C, TOY) else 'REJECTED'}")

line("Step 5: admins 1, 2, 3 rebuild K with Lagrange at x = 0")
xs = [1, 2, 3]
total = 0
for i in xs:
    others = [j for j in xs if j != i]
    num = 1
    den = 1
    for j in others:
        num *= -j
        den *= (i - j)
    lam = shamir.lagrange_coefficient(i, xs, q)
    y = dict(shares)[i]
    total += y * lam
    print(f"  lambda_{i} = {num}/{den}  =  {num % q} * inverse({den % q})  mod {q}  =  {lam}"
          f"      s_{i} * lambda_{i} = {y} * {lam} = {y * lam}")
print(f"  K = {total} mod {q} = {total % q}")

line("Step 6: two shares are not enough")
print("  Through (1,1) and (2,10) there is one parabola for EVERY possible K:")
for cand in range(q):
    print(f"    K = {cand:>2}: f(0)={cand}, f(1)=1, f(2)=10  is a valid degree-2 polynomial")
print("  so 2 admins learn nothing about K.")
