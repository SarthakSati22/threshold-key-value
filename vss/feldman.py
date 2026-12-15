"""Feldman's Verifiable Secret Sharing on top of Shamir.

The dealer publishes C_j = g^{a_j} mod p for every coefficient (never a_j itself).
Party i accepts share s_i only if

    g^{s_i} == prod_j C_j^{(i^j mod q)}   (mod p)

Both sides equal g^{f(i)} because exponents add, so an honest share always
passes and a wrong share fails unless it equals f(i). Learning K from
C_0 = g^K is the discrete-log problem.
"""
from typing import List, Sequence, Tuple

from . import shamir
from .params import Group

Commitments = List[int]


def commit(coeffs: Sequence[int], grp: Group) -> Commitments:
    return [pow(grp.g, a, grp.p) for a in coeffs]


def deal(secret: int, k: int, n: int, grp: Group) -> Tuple[List[shamir.Share], Commitments]:
    """Shamir-split `secret` and return (shares, public commitments)."""
    shares, coeffs = shamir.split(secret, k, n, grp.q)
    commitments = commit(coeffs, grp)
    coeffs[:] = [0] * len(coeffs)  # drop the polynomial; the dealer no longer needs it
    return shares, commitments


def expected_public_share(i: int, commitments: Sequence[int], grp: Group) -> int:
    """prod_j C_j^{i^j} = g^{f(i)}: the public 'image' of party i's share."""
    acc, power = 1, 1  # power = i^j mod q
    for c in commitments:
        acc = acc * pow(c, power, grp.p) % grp.p
        power = power * i % grp.q
    return acc


def verify_share(i: int, s: int, commitments: Sequence[int], grp: Group) -> bool:
    if not (1 <= i < grp.q and 0 <= s < grp.q):
        return False
    if not all(0 < c < grp.p and pow(c, grp.q, grp.p) == 1 for c in commitments):
        return False  # commitments must lie in the order-q subgroup
    return pow(grp.g, s, grp.p) == expected_public_share(i, commitments, grp)


def public_key(commitments: Sequence[int]) -> int:
    """C_0 = g^K. Lets anyone check a reconstructed K without seeing any share."""
    return commitments[0]


def check_reconstruction(secret: int, commitments: Sequence[int], grp: Group) -> bool:
    return pow(grp.g, secret, grp.p) == commitments[0]
