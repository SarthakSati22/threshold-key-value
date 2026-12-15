"""Dealer-free mode: distributed key generation + threshold decryption.

No single person ever knows the master secret x.

DKG (Pedersen's joint-Feldman protocol):
  1. Every party P_i picks a random z_i and Feldman-deals it to everyone:
     shares s_{i,j} and commitments C_{i,0..k-1}.
  2. Every P_j verifies each s_{i,j}. A dealer whose share fails is disqualified
     (in a real deployment P_j broadcasts a complaint).
  3. Over the qualified set QUAL:
        x_j  = sum_i s_{i,j}         (P_j's final share of x)
        A_m  = prod_i C_{i,m}         (joint commitments)
        y    = A_0 = g^x              (the vault's public key)
     where x = sum_i z_i is never computed by anybody.

Threshold ElGamal KEM:
  Encrypt (anyone, using only y):  R = g^r,  shared = y^r,  key = SHA-256(shared)
  Decrypt (any k parties):         d_j = R^{x_j}  plus a proof that it is honest
                                   R^x = prod_j d_j^{lambda_j}   (Lagrange in the exponent)
  So the vault key is used without x ever being rebuilt in one place.

Proof of honest partial decryption (Chaum-Pedersen, Fiat-Shamir):
  proves log_g(Y_j) = log_R(d_j) where Y_j = g^{x_j} is computable from the
  joint commitments. A cheating party's d_j is rejected.
"""
import hashlib
import secrets
from dataclasses import dataclass, field
from typing import Dict, List, Sequence, Tuple

from . import feldman, shamir
from .params import Group


@dataclass
class Party:
    index: int
    grp: Group
    k: int
    n: int
    _z: int = field(default=0, repr=False)
    received: Dict[int, int] = field(default_factory=dict, repr=False)  # dealer -> share
    final_share: int = field(default=0, repr=False)

    def deal(self) -> Tuple[Dict[int, int], List[int]]:
        """Phase 1: share a fresh random z_i. Returns ({recipient: share}, commitments)."""
        self._z = secrets.randbelow(self.grp.q)
        shares, commitments = feldman.deal(self._z, self.k, self.n, self.grp)
        return {x: y for x, y in shares}, commitments


@dataclass
class DKGResult:
    qualified: List[int]
    disqualified: List[int]
    joint_commitments: List[int]
    public_key: int  # y = g^x


def run_dkg(parties: Sequence[Party], tamper: Dict[Tuple[int, int], int] = None) -> DKGResult:
    """Run the protocol among `parties`. `tamper[(dealer, recipient)] = value`
    lets a test or demo make a dealer cheat."""
    grp = parties[0].grp
    tamper = tamper or {}
    dealt = {p.index: p.deal() for p in parties}

    disqualified = set()
    for dealer, (shares, commitments) in dealt.items():
        for rec in parties:
            s = tamper.get((dealer, rec.index), shares[rec.index])
            if feldman.verify_share(rec.index, s, commitments, grp):
                rec.received[dealer] = s
            else:
                disqualified.add(dealer)  # complaint against this dealer

    qual = sorted(set(dealt) - disqualified)
    for p in parties:
        p.final_share = sum(p.received[d] for d in qual) % grp.q

    k = len(dealt[qual[0]][1])
    joint = []
    for m in range(k):
        acc = 1
        for d in qual:
            acc = acc * dealt[d][1][m] % grp.p
        joint.append(acc)
    return DKGResult(qual, sorted(disqualified), joint, joint[0])


# ---------- threshold ElGamal KEM ----------

def kem_encrypt(public_key: int, grp: Group) -> Tuple[int, bytes]:
    """Return (R, 32-byte key). Store R next to the ciphertext."""
    r = secrets.randbelow(grp.q - 1) + 1
    R = pow(grp.g, r, grp.p)
    shared = pow(public_key, r, grp.p)
    return R, _kdf(shared, grp)


def _kdf(shared: int, grp: Group) -> bytes:
    return hashlib.sha256(b"TVAULT-KEM" + shared.to_bytes((grp.p.bit_length() + 7) // 8, "big")).digest()


def _hash_to_q(grp: Group, *vals: int) -> int:
    h = hashlib.sha256(b"TVAULT-DLEQ")
    for v in vals:
        h.update(v.to_bytes((grp.p.bit_length() + 7) // 8, "big"))
    return int.from_bytes(h.digest(), "big") % grp.q


@dataclass
class PartialDecryption:
    index: int
    d: int  # R^{x_j}
    c: int  # proof challenge
    z: int  # proof response


def partial_decrypt(party: Party, R: int) -> PartialDecryption:
    grp = party.grp
    x = party.final_share
    d = pow(R, x, grp.p)
    w = secrets.randbelow(grp.q)
    a1, a2 = pow(grp.g, w, grp.p), pow(R, w, grp.p)
    Y = pow(grp.g, x, grp.p)
    c = _hash_to_q(grp, grp.g, R, Y, d, a1, a2)
    z = (w + c * x) % grp.q
    return PartialDecryption(party.index, d, c, z)


def verify_partial(pd: PartialDecryption, R: int, joint_commitments: Sequence[int], grp: Group) -> bool:
    Y = feldman.expected_public_share(pd.index, joint_commitments, grp)  # g^{x_j}, public
    if not (0 < pd.d < grp.p and pow(pd.d, grp.q, grp.p) == 1):
        return False
    a1 = pow(grp.g, pd.z, grp.p) * pow(Y, -pd.c, grp.p) % grp.p
    a2 = pow(R, pd.z, grp.p) * pow(pd.d, -pd.c, grp.p) % grp.p
    return pd.c == _hash_to_q(grp, grp.g, R, Y, pd.d, a1, a2)


def combine(partials: Sequence[PartialDecryption], R: int, joint_commitments: Sequence[int], grp: Group) -> bytes:
    """Check every partial, then R^x = prod d_j^{lambda_j}. Raises if any partial is bad."""
    for pd in partials:
        if not verify_partial(pd, R, joint_commitments, grp):
            raise ValueError(f"party {pd.index} sent an invalid partial decryption")
    xs = [pd.index for pd in partials]
    acc = 1
    for pd in partials:
        lam = shamir.lagrange_coefficient(pd.index, xs, grp.q)
        acc = acc * pow(pd.d, lam, grp.p) % grp.p
    return _kdf(acc, grp)
