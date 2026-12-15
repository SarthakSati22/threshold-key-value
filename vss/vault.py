"""The key vault: generation, encryption, decryption, split and unseal.

Setup (once):
  * the vault generates a random 256-bit master key K (CSPRNG)
  * secrets are encrypted with AES-256-GCM under K
  * K is Feldman-dealt into n shares; each share is sent to its admin in an
    encrypted, signed envelope; each admin verifies it against the commitments
  * K is wiped: the vault is now SEALED and stores only ciphertexts,
    commitments and public keys

Unseal (any k admins):
  * the vault opens a session with a fresh random 16-byte session ID
  * each admin sends their share in an envelope signed by them, encrypted to
    the vault, and bound to that session ID
  * the vault checks: known admin, signature, session is current, no duplicate,
    Feldman equation; bad packages are rejected and logged
  * with k good shares it rebuilds K by Lagrange interpolation, checks
    g^K == C_0, and can then decrypt; seal() wipes K and ends the session
"""
import hashlib
import json
import os
import secrets
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import feldman, shamir, transport
from .params import RFC3526_2048, Group
from .transport import Envelope, Identity, PublicIdentity


class VaultError(Exception):
    pass


@dataclass
class AuditLog:
    """Append-only, hash-chained log: editing any old entry breaks every later hash."""
    entries: List[dict] = field(default_factory=list)

    def add(self, event: str, **info) -> None:
        prev = self.entries[-1]["hash"] if self.entries else "0" * 64
        body = {"t": round(time.time(), 3), "event": event, **info, "prev": prev}
        body["hash"] = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
        self.entries.append(body)

    def verify(self) -> bool:
        prev = "0" * 64
        for e in self.entries:
            body = {k: v for k, v in e.items() if k != "hash"}
            if body["prev"] != prev:
                return False
            if hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest() != e["hash"]:
                return False
            prev = e["hash"]
        return True


@dataclass
class Admin:
    """Client side of one key holder."""
    identity: Identity
    index: int = 0
    share: Optional[int] = None

    @property
    def public(self) -> PublicIdentity:
        return self.identity.public

    def accept_share(self, env: Envelope, vault_pub: PublicIdentity, vault_id: bytes,
                     commitments: List[int], grp: Group) -> None:
        """Open the setup envelope and keep the share only if Feldman says it is genuine."""
        vid, _, index, share = transport.receive_share(self.identity, vault_pub, env, grp.share_bytes)
        if vid != vault_id:
            raise VaultError("share belongs to a different vault")
        if not feldman.verify_share(index, share, commitments, grp):
            raise VaultError(f"{self.identity.name}: share failed Feldman check, complain publicly")
        self.index, self.share = index, share

    def unseal_envelope(self, vault_pub: PublicIdentity, vault_id: bytes, session_id: bytes,
                        grp: Group) -> Envelope:
        if self.share is None:
            raise VaultError("this admin holds no share")
        return transport.send_share(self.identity, vault_pub, b"UNSL", vault_id, session_id,
                                    self.index, self.share, grp.share_bytes)


class KeyVault:
    def __init__(self, k: int, admins: List[PublicIdentity], grp: Group = RFC3526_2048):
        if not 2 <= k <= len(admins) <= 255:
            raise VaultError("need 2 <= k <= n <= 255")
        self.grp, self.k, self.n = grp, k, len(admins)
        self.identity = Identity.generate("vault")
        self.vault_id = os.urandom(16)
        self.admins: Dict[int, PublicIdentity] = {i + 1: a for i, a in enumerate(admins)}
        self.commitments: List[int] = []
        self.store: Dict[str, Tuple[bytes, bytes]] = {}  # name -> (nonce, ciphertext)
        self.log = AuditLog()
        self._key: Optional[bytearray] = None
        self._session: Optional[bytes] = None
        self._used_sessions: set = set()
        self._collected: Dict[int, int] = {}

    # ---------- setup ----------
    def setup(self, initial_secrets: Dict[str, bytes]) -> Dict[int, Envelope]:
        """Generate K, encrypt the secrets, deal shares. Returns one envelope per admin index."""
        K = secrets.randbits(256)
        self._key = bytearray(K.to_bytes(32, "big"))
        for name, data in initial_secrets.items():
            self.put(name, data)
        shares, self.commitments = feldman.deal(K, self.k, self.n, self.grp)
        setup_session = os.urandom(16)
        envelopes = {
            i: transport.send_share(self.identity, self.admins[i], b"DEAL", self.vault_id,
                                    setup_session, i, s, self.grp.share_bytes)
            for i, s in shares
        }
        del K, shares
        self.seal()
        self.log.add("setup", k=self.k, n=self.n, secrets=sorted(initial_secrets))
        return envelopes

    # ---------- encryption ----------
    def put(self, name: str, data: bytes) -> None:
        key = self._require_key()
        nonce = os.urandom(12)
        self.store[name] = (nonce, AESGCM(bytes(key)).encrypt(nonce, data, self.vault_id + name.encode()))
        self.log.add("put", name=name)

    def get(self, name: str) -> bytes:
        key = self._require_key()
        nonce, ct = self.store[name]
        self.log.add("get", name=name)
        return AESGCM(bytes(key)).decrypt(nonce, ct, self.vault_id + name.encode())

    def _require_key(self) -> bytearray:
        if self._key is None:
            raise VaultError("vault is sealed")
        return self._key

    # ---------- unseal ----------
    def begin_unseal(self) -> bytes:
        self._session = os.urandom(16)
        self._collected = {}
        self.log.add("begin_unseal", session=self._session.hex())
        return self._session

    def submit(self, env: Envelope) -> bool:
        """Accept one admin's unseal envelope. Returns True if accepted; logs every rejection."""
        try:
            if env.purpose != b"UNSL":
                raise VaultError("wrong envelope type")
            admin = self.admins.get(env.index)
            if admin is None or admin.name != env.sender:
                raise VaultError("unknown admin or index mismatch")
            vid, sid, index, share = transport.receive_share(self.identity, admin, env, self.grp.share_bytes)
            if vid != self.vault_id:
                raise VaultError("package is for another vault")
            if self._session is None or sid != self._session or sid in self._used_sessions:
                raise VaultError("stale or replayed session ID")
            if index in self._collected:
                raise VaultError("duplicate share from this admin")
            if not feldman.verify_share(index, share, self.commitments, self.grp):
                raise VaultError("share failed Feldman verification")
        except (VaultError, ValueError) as e:
            self.log.add("reject", admin=env.sender, reason=str(e))
            return False
        self._collected[index] = share
        self.log.add("accept_share", admin=env.sender, index=index)
        return True

    def unseal(self) -> None:
        if len(self._collected) < self.k:
            raise VaultError(f"need {self.k} valid shares, have {len(self._collected)}")
        chosen = sorted(self._collected.items())[: self.k]
        K = shamir.reconstruct(chosen, self.grp.q)
        if not feldman.check_reconstruction(K, self.commitments, self.grp):
            raise VaultError("reconstructed key does not match C0")
        self._key = bytearray(K.to_bytes(32, "big"))
        self.log.add("unsealed", by=[i for i, _ in chosen])

    def seal(self) -> None:
        """Wipe K (best effort in Python) and close the session so it cannot be replayed."""
        if self._key is not None:
            for i in range(len(self._key)):
                self._key[i] = 0
        self._key = None
        if self._session is not None:
            self._used_sessions.add(self._session)
        self._session, self._collected = None, {}
        if self.log.entries:
            self.log.add("sealed")

    @property
    def sealed(self) -> bool:
        return self._key is None
