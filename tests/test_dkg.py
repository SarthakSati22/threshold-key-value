import pytest

from vss import dkg
from vss.params import RFC3526_2048, TOY


def make(n, k, grp):
    return [dkg.Party(i, grp, k, n) for i in range(1, n + 1)]


@pytest.mark.parametrize("grp", [TOY, RFC3526_2048])
def test_threshold_decrypt_any_k(grp):
    ps = make(5, 3, grp)
    res = dkg.run_dkg(ps)
    R, key = dkg.kem_encrypt(res.public_key, grp)
    for chosen in ([1, 2, 3], [2, 4, 5], [1, 3, 5]):
        partials = [dkg.partial_decrypt(ps[i - 1], R) for i in chosen]
        assert dkg.combine(partials, R, res.joint_commitments, grp) == key


def test_cheating_dealer_disqualified():
    ps = make(5, 3, RFC3526_2048)
    res = dkg.run_dkg(ps, tamper={(4, 2): 12345})
    assert res.disqualified == [4] and 4 not in res.qualified
    R, key = dkg.kem_encrypt(res.public_key, RFC3526_2048)
    partials = [dkg.partial_decrypt(ps[i - 1], R) for i in (1, 2, 5)]
    assert dkg.combine(partials, R, res.joint_commitments, RFC3526_2048) == key


def test_bad_partial_decryption_caught():
    grp = RFC3526_2048
    ps = make(4, 2, grp)
    res = dkg.run_dkg(ps)
    R, _ = dkg.kem_encrypt(res.public_key, grp)
    good = dkg.partial_decrypt(ps[0], R)
    bad = dkg.partial_decrypt(ps[1], R)
    bad.d = bad.d * grp.g % grp.p
    with pytest.raises(ValueError):
        dkg.combine([good, bad], R, res.joint_commitments, grp)
