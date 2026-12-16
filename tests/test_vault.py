import pytest

from vss.transport import Identity
from vss.vault import Admin, KeyVault, VaultError


@pytest.fixture
def setup():
    admins = [Admin(Identity.generate(f"admin{i}")) for i in range(1, 6)]
    v = KeyVault(3, [a.public for a in admins])
    envs = v.setup({"db_password": b"s3cr3t!", "api_key": b"AKIA-123"})
    for i, a in enumerate(admins, start=1):
        a.accept_share(envs[i], v.identity.public, v.vault_id, v.commitments, v.grp)
    return v, admins


def unseal_with(v, admins, idxs):
    sid = v.begin_unseal()
    for i in idxs:
        assert v.submit(admins[i - 1].unseal_envelope(v.identity.public, v.vault_id, sid, v.grp))
    v.unseal()


def test_sealed_after_setup(setup):
    v, _ = setup
    assert v.sealed
    with pytest.raises(VaultError):
        v.get("db_password")


def test_any_three_unseal(setup):
    v, admins = setup
    for idxs in ([1, 2, 3], [3, 4, 5], [1, 4, 5]):
        unseal_with(v, admins, idxs)
        assert v.get("db_password") == b"s3cr3t!"
        v.seal()


def test_two_admins_not_enough(setup):
    v, admins = setup
    sid = v.begin_unseal()
    for a in admins[:2]:
        v.submit(a.unseal_envelope(v.identity.public, v.vault_id, sid, v.grp))
    with pytest.raises(VaultError):
        v.unseal()


def test_fake_share_rejected_and_logged(setup):
    v, admins = setup
    admins[0].share = (admins[0].share + 1) % v.grp.q
    sid = v.begin_unseal()
    assert not v.submit(admins[0].unseal_envelope(v.identity.public, v.vault_id, sid, v.grp))
    assert v.log.entries[-1]["event"] == "reject" and "Feldman" in v.log.entries[-1]["reason"]


def test_replay_rejected(setup):
    v, admins = setup
    sid = v.begin_unseal()
    old = admins[0].unseal_envelope(v.identity.public, v.vault_id, sid, v.grp)
    assert v.submit(old)
    v.seal()
    v.begin_unseal()
    assert not v.submit(old)


def test_audit_log_tamper_detected(setup):
    v, admins = setup
    unseal_with(v, admins, [1, 2, 3])
    assert v.log.verify()
    v.log.entries[1]["name"] = "something_else"
    assert not v.log.verify()
