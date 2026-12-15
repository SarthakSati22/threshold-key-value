import os

import pytest

from vss import transport
from vss.transport import Identity

L = 256


def test_round_trip():
    a, b = Identity.generate("alice"), Identity.generate("bob")
    vid, sid = os.urandom(16), os.urandom(16)
    env = transport.send_share(a, b.public, b"DEAL", vid, sid, 3, 123456789, L)
    assert transport.receive_share(b, a.public, env, L) == (vid, sid, 3, 123456789)


def test_wrong_recipient_cannot_open():
    a, b, eve = (Identity.generate(n) for n in ("alice", "bob", "eve"))
    env = transport.send_share(a, b.public, b"DEAL", os.urandom(16), os.urandom(16), 1, 42, L)
    with pytest.raises(ValueError):
        transport.receive_share(eve, a.public, env, L)


def test_tampered_ciphertext_and_header_rejected():
    a, b = Identity.generate("alice"), Identity.generate("bob")
    env = transport.send_share(a, b.public, b"DEAL", os.urandom(16), os.urandom(16), 1, 42, L)
    flipped = bytearray(env.blob)
    flipped[-1] ^= 1
    env2 = transport.Envelope(env.purpose, env.sender, env.index, bytes(flipped))
    with pytest.raises(ValueError):
        transport.receive_share(b, a.public, env2, L)
    env3 = transport.Envelope(env.purpose, env.sender, 2, env.blob)  # header changed
    with pytest.raises(ValueError):
        transport.receive_share(b, a.public, env3, L)


def test_forged_sender_rejected():
    a, b, mallory = (Identity.generate(n) for n in ("alice", "bob", "alice"))  # same name, other key
    env = transport.send_share(mallory, b.public, b"DEAL", os.urandom(16), os.urandom(16), 1, 42, L)
    with pytest.raises(ValueError):
        transport.receive_share(b, a.public, env, L)


def test_package_layout():
    pkg = transport.encode_package(b"V" * 16, b"S" * 16, 5, 7, L)
    assert pkg[:6] == b"VSS-v1" and len(pkg) == 6 + 16 + 16 + 1 + L
    assert transport.decode_package(pkg, L)[2:] == (5, 7)
