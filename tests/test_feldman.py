import secrets

from vss import feldman, shamir
from vss.params import RFC3526_2048, TOY


def test_toy_commitments_and_checks():
    C = feldman.commit([7, 3, 2], TOY)
    assert C == [8, 18, 16]
    assert feldman.verify_share(2, 10, C, TOY)
    assert not feldman.verify_share(2, 9, C, TOY)  # 4^9 = 13 != 6


def test_all_honest_shares_pass_real_group():
    K = secrets.randbits(256)
    shares, C = feldman.deal(K, 3, 5, RFC3526_2048)
    assert all(feldman.verify_share(i, s, C, RFC3526_2048) for i, s in shares)
    assert feldman.check_reconstruction(shamir.reconstruct(shares[1:4], RFC3526_2048.q), C, RFC3526_2048)


def test_tampered_share_rejected_real_group():
    shares, C = feldman.deal(secrets.randbits(256), 3, 5, RFC3526_2048)
    i, s = shares[0]
    assert not feldman.verify_share(i, (s + 1) % RFC3526_2048.q, C, RFC3526_2048)


def test_commitment_outside_subgroup_rejected():
    shares, C = feldman.deal(5, 2, 3, TOY)
    bad = [TOY.p - 1] + C[1:]  # -1 has order 2, not q
    assert not feldman.verify_share(shares[0][0], shares[0][1], bad, TOY)
