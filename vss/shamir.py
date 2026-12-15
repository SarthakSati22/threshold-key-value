"""Shamir's (k, n) secret sharing over the prime field Z_q, written from scratch.

    f(x) = K + a1*x + ... + a_{k-1}*x^{k-1}   (mod q)
    share for party i = (i, f(i)),  i = 1..n
    K = f(0) = sum_i  y_i * lambda_i,  lambda_i = prod_{j != i} (-x_j) / (x_i - x_j)   (mod q)

Any k shares fix the polynomial; any k-1 shares are consistent with every
possible K, so they reveal nothing (information-theoretic secrecy).
"""
import secrets
from typing import List, Sequence, Tuple

Share = Tuple[int, int]  # (x, y) = (party index, f(x) mod q)


def eval_poly(coeffs: Sequence[int], x: int, q: int) -> int:
    """Evaluate a0 + a1 x + a2 x^2 + ... mod q with Horner's rule."""
    acc = 0
    for a in reversed(coeffs):
        acc = (acc * x + a) % q
    return acc


def random_polynomial(secret: int, k: int, q: int) -> List[int]:
    """Coefficients [K, a1, ..., a_{k-1}] with fresh CSPRNG randomness."""
    if not 0 <= secret < q:
        raise ValueError("secret must be in [0, q)")
    if k < 1:
        raise ValueError("threshold k must be at least 1")
    return [secret] + [secrets.randbelow(q) for _ in range(k - 1)]


def make_shares(coeffs: Sequence[int], n: int, q: int) -> List[Share]:
    if n < len(coeffs):
        raise ValueError("need n >= k")
    if n >= q:
        raise ValueError("need n < q so that every party gets a distinct non-zero x")
    return [(i, eval_poly(coeffs, i, q)) for i in range(1, n + 1)]


def split(secret: int, k: int, n: int, q: int) -> Tuple[List[Share], List[int]]:
    """Split `secret` into n shares, any k of which recover it. Returns (shares, coeffs)."""
    if not 1 <= k <= n:
        raise ValueError("need 1 <= k <= n")
    coeffs = random_polynomial(secret, k, q)
    return make_shares(coeffs, n, q), coeffs


def lagrange_coefficient(i: int, xs: Sequence[int], q: int, at: int = 0) -> int:
    """lambda_i = prod_{j != i} (at - x_j) / (x_i - x_j)  mod q."""
    num, den = 1, 1
    for j in xs:
        if j == i:
            continue
        num = num * (at - j) % q
        den = den * (i - j) % q
    if den == 0:
        raise ValueError("duplicate x values")
    return num * pow(den, -1, q) % q  # modular inverse (Python 3.8+)


def interpolate(shares: Sequence[Share], q: int, at: int = 0) -> int:
    """Value at `at` of the unique polynomial through `shares` (degree < len(shares))."""
    xs = [x for x, _ in shares]
    if len(set(xs)) != len(xs):
        raise ValueError("duplicate share indices")
    return sum(y * lagrange_coefficient(x, xs, q, at) for x, y in shares) % q


def reconstruct(shares: Sequence[Share], q: int) -> int:
    """Recover K = f(0). Pass exactly k (or more, consistent) shares."""
    if not shares:
        raise ValueError("no shares given")
    return interpolate(shares, q, 0)


def bytes_to_int(b: bytes) -> int:
    return int.from_bytes(b, "big")


def int_to_bytes(v: int, length: int) -> bytes:
    return v.to_bytes(length, "big")
