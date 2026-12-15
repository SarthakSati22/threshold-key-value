"""Key generation and secure key transmission.

Each admin has two key pairs:
  * X25519 (ECDH)  - to receive data encrypted only for them
  * ECDSA P-256    - to sign what they send

Sending a share to someone (dealer -> admin at setup, admin -> vault at unseal):
  1. Encode the share package in one fixed byte layout (see encode_package).
  2. Sign the encoded bytes with the sender's ECDSA key.
  3. Encrypt package + signature for the recipient:
       ephemeral X25519 key  ->  ECDH shared secret  ->  HKDF-SHA256  ->  AES-256-GCM key
     The header (purpose, recipient index) is bound as AES-GCM associated data.
So the share is confidential (only the recipient can open it), authentic
(signature) and tamper-evident (GCM tag + signature).
"""
import os
import struct
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

VERSION = b"VSS-v1"  # 6 bytes, starts every share package
_RAW = dict(encoding=serialization.Encoding.Raw, format=serialization.PublicFormat.Raw)


@dataclass
class Identity:
    """An admin's (or the vault's / dealer's) key pairs."""
    name: str
    sign_key: ec.EllipticCurvePrivateKey
    kex_key: x25519.X25519PrivateKey

    @classmethod
    def generate(cls, name: str) -> "Identity":
        return cls(name, ec.generate_private_key(ec.SECP256R1()), x25519.X25519PrivateKey.generate())

    @property
    def public(self) -> "PublicIdentity":
        return PublicIdentity(self.name, self.sign_key.public_key(), self.kex_key.public_key())


@dataclass
class PublicIdentity:
    name: str
    verify_key: ec.EllipticCurvePublicKey
    kex_pub: x25519.X25519PublicKey


# ---------- signatures ----------

def sign(identity: Identity, data: bytes) -> bytes:
    return identity.sign_key.sign(data, ec.ECDSA(hashes.SHA256()))


def verify(pub: PublicIdentity, data: bytes, signature: bytes) -> bool:
    try:
        pub.verify_key.verify(signature, data, ec.ECDSA(hashes.SHA256()))
        return True
    except InvalidSignature:
        return False


# ---------- fixed byte layout of a share package ----------

def encode_package(vault_id: bytes, session_id: bytes, index: int, share: int, share_len: int) -> bytes:
    """VSS-v1 (6) | vault_id (16) | session_id (16) | index (1) | share (share_len), big-endian."""
    if len(vault_id) != 16 or len(session_id) != 16:
        raise ValueError("vault_id and session_id must be 16 bytes")
    if not 1 <= index <= 255:
        raise ValueError("index must fit in one byte")
    return VERSION + vault_id + session_id + struct.pack(">B", index) + share.to_bytes(share_len, "big")


def decode_package(data: bytes, share_len: int):
    if len(data) != 6 + 16 + 16 + 1 + share_len or data[:6] != VERSION:
        raise ValueError("malformed share package")
    vault_id, session_id = data[6:22], data[22:38]
    index = data[38]
    share = int.from_bytes(data[39:], "big")
    return vault_id, session_id, index, share


# ---------- hybrid encryption to one recipient ----------

def _derive_key(shared: bytes, eph_pub: bytes, rec_pub: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"TVAULT-transport" + eph_pub + rec_pub).derive(shared)


def seal_for(recipient: PublicIdentity, plaintext: bytes, header: bytes) -> bytes:
    """Encrypt to `recipient`. Output: eph_pub (32) | nonce (12) | AES-GCM ciphertext+tag."""
    eph = x25519.X25519PrivateKey.generate()
    eph_pub = eph.public_key().public_bytes(**_RAW)
    rec_pub = recipient.kex_pub.public_bytes(**_RAW)
    key = _derive_key(eph.exchange(recipient.kex_pub), eph_pub, rec_pub)
    nonce = os.urandom(12)
    return eph_pub + nonce + AESGCM(key).encrypt(nonce, plaintext, header)


def open_sealed(me: Identity, blob: bytes, header: bytes) -> bytes:
    """Inverse of seal_for. Raises ValueError if the blob or header was altered."""
    eph_pub, nonce, ct = blob[:32], blob[32:44], blob[44:]
    rec_pub = me.kex_key.public_key().public_bytes(**_RAW)
    key = _derive_key(me.kex_key.exchange(x25519.X25519PublicKey.from_public_bytes(eph_pub)), eph_pub, rec_pub)
    try:
        return AESGCM(key).decrypt(nonce, ct, header)
    except InvalidTag as e:
        raise ValueError("envelope failed authentication (tampered or wrong recipient)") from e


@dataclass
class Envelope:
    """What actually travels: who it is from/for, and the encrypted signed package."""
    purpose: bytes  # b"DEAL" (dealer -> admin) or b"UNSL" (admin -> vault)
    sender: str
    index: int
    blob: bytes

    @property
    def header(self) -> bytes:
        return self.purpose + struct.pack(">B", self.index) + self.sender.encode()


def send_share(sender: Identity, recipient: PublicIdentity, purpose: bytes, vault_id: bytes,
               session_id: bytes, index: int, share: int, share_len: int) -> Envelope:
    pkg = encode_package(vault_id, session_id, index, share, share_len)
    sig = sign(sender, pkg)
    env = Envelope(purpose, sender.name, index, b"")
    env.blob = seal_for(recipient, struct.pack(">H", len(sig)) + sig + pkg, env.header)
    return env


def receive_share(me: Identity, sender_pub: PublicIdentity, env: Envelope, share_len: int):
    """Decrypt, check signature, decode. Returns (vault_id, session_id, index, share)."""
    if env.sender != sender_pub.name:
        raise ValueError("envelope sender does not match expected sender")
    plain = open_sealed(me, env.blob, env.header)
    (sig_len,) = struct.unpack(">H", plain[:2])
    sig, pkg = plain[2:2 + sig_len], plain[2 + sig_len:]
    if not verify(sender_pub, pkg, sig):
        raise ValueError("bad signature on share package")
    vault_id, session_id, index, share = decode_package(pkg, share_len)
    if index != env.index:
        raise ValueError("index in package does not match envelope")
    return vault_id, session_id, index, share
