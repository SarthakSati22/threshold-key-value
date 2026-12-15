import itertools
import secrets

import pytest

from vss import shamir
from vss.params import RFC3526_2048, TOY


def test_toy_example_from_slides():
    coeffs = [7, 3, 2]
    shares = shamir.make_shares(coeffs, 5, TOY.q)
    assert shares == [(1, 1), (2, 10), (3, 1), (4, 7), (5, 6)]
    assert [shamir.lagrange_coefficient(i, [1, 2, 3], TOY.q) for i in (1, 2, 3)] == [3, 8, 1]
    assert shamir.reconstruct(shares[:3], TOY.q) == 7


def test_any_k_of_n_rebuild_real_group():
    K = secrets.randbits(256)
    shares, _ = shamir.split(K, 3, 5, RFC3526_2048.q)
    for subset in itertools.combinations(shares, 3):
        assert shamir.reconstruct(subset, RFC3526_2048.q) == K


def test_k_minus_one_shares_give_wrong_answer():
    K = secrets.randbits(256)
    shares, _ = shamir.split(K, 3, 5, RFC3526_2048.q)
    assert shamir.reconstruct(shares[:2], RFC3526_2048.q) != K


def test_two_shares_fit_every_secret_toy():
    # for ANY candidate K there is exactly one degree-2 polynomial through (1,1),(2,10) and (0,K)
    for candidate in range(TOY.q):
        pts = [(0, candidate), (1, 1), (2, 10)]
        assert shamir.interpolate(pts, TOY.q, 0) == candidate


def test_input_validation():
    with pytest.raises(ValueError):
        shamir.split(5, 4, 3, TOY.q)
    with pytest.raises(ValueError):
        shamir.split(TOY.q, 2, 3, TOY.q)
    with pytest.raises(ValueError):
        shamir.reconstruct([(1, 2), (1, 3)], TOY.q)


def test_groups_are_valid():
    TOY.validate()
    RFC3526_2048.validate()
    assert RFC3526_2048.share_bytes == 256
