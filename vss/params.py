"""Group parameters for Shamir + Feldman.

Shamir shares live in the field Z_q. Feldman commitments live in the
subgroup of prime order q inside Z_p*, where p = 2q + 1 is a safe prime.
g generates that subgroup, so g^q = 1 (mod p).

Two parameter sets:
  * RFC3526_2048 - the real one (RFC 3526, group 14). Used by the vault.
  * TOY          - p = 23, q = 11, g = 4. Small enough to check by hand,
                   used in the maths walkthrough and in the attack demos.
"""
from dataclasses import dataclass


@dataclass(frozen=True)
class Group:
    name: str
    p: int  # safe prime, p = 2q + 1
    q: int  # prime order of the subgroup; shares are taken mod q
    g: int  # generator of the order-q subgroup

    @property
    def share_bytes(self) -> int:
        """Bytes needed to store one share (a number mod q)."""
        return (self.q.bit_length() + 7) // 8

    def validate(self) -> None:
        """Check the structure we rely on. Raises ValueError if anything is off."""
        if self.p != 2 * self.q + 1:
            raise ValueError("p must equal 2q + 1")
        if not (is_probable_prime(self.p) and is_probable_prime(self.q)):
            raise ValueError("p and q must both be prime")
        if self.g in (0, 1, self.p - 1) or pow(self.g, self.q, self.p) != 1:
            raise ValueError("g must generate the order-q subgroup")


def is_probable_prime(n: int, rounds: int = 40) -> bool:
    """Miller-Rabin primality test (deterministic small bases plus random ones)."""
    import secrets

    if n < 2:
        return False
    small = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for sp in small:
        if n % sp == 0:
            return n == sp
    d, s = n - 1, 0
    while d % 2 == 0:
        d //= 2
        s += 1
    bases = list(small) + [secrets.randbelow(n - 3) + 2 for _ in range(rounds)]
    for a in bases:
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


_RFC3526_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74"
    "020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437"
    "4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05"
    "98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB"
    "9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718"
    "3995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF",
    16,
)

# g = 4 = 2^2 is a quadratic residue, so it lies in (and generates) the order-q subgroup.
RFC3526_2048 = Group("RFC3526-2048", _RFC3526_P, (_RFC3526_P - 1) // 2, 4)
TOY = Group("TOY-23", 23, 11, 4)
