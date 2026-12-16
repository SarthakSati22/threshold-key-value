"""Attack 2: a corrupted share (malicious dealer or insider).

Plain Shamir has no check: one bad share silently produces a WRONG key, and
nobody can tell which share was bad. With Feldman each share is checked
before use, the bad one is named, and the key comes out right.
"""
import secrets

from common import banner
from vss import feldman, shamir
from vss.params import RFC3526_2048 as G

K = secrets.randbits(256)
shares, C = feldman.deal(K, 3, 5, G)
bad = list(shares)
bad[1] = (bad[1][0], (bad[1][1] + 1) % G.q)  # admin 2's share is off by one

banner("A2(a) Plain Shamir with one corrupted share")
rebuilt = shamir.reconstruct(bad[:3], G.q)
print(f"  original K : ...{hex(K)[-20:]}")
print(f"  rebuilt K  : ...{hex(rebuilt)[-20:]}   correct? {rebuilt == K}")
print("  The vault would decrypt garbage or lock everyone out, and cannot say who cheated.")

banner("A2(b) Same shares with Feldman verification")
good = []
for i, s in bad:
    ok = feldman.verify_share(i, s, C, G)
    print(f"  admin {i}: {'valid' if ok else 'INVALID - rejected'}")
    if ok:
        good.append((i, s))
rebuilt = shamir.reconstruct(good[:3], G.q)
print(f"  rebuilt from valid shares: correct? {rebuilt == K}, and g^K == C0? {feldman.check_reconstruction(rebuilt, C, G)}")
