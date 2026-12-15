"""Dealer-free mode: 5 admins jointly create a key nobody knows, then any 3 decrypt.

Run:  python examples/dealer_free_demo.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # noqa: E402

from vss import dkg  # noqa: E402
from vss.params import RFC3526_2048 as G  # noqa: E402

parties = [dkg.Party(i, G, k=3, n=5) for i in range(1, 6)]
print("1. Every admin deals a random value with Feldman VSS; admin 4 cheats against admin 2.")
res = dkg.run_dkg(parties, tamper={(4, 2): 999})
print(f"   qualified dealers: {res.qualified}   disqualified: {res.disqualified}")
print(f"   public key y = g^x  ({G.p.bit_length()}-bit): {hex(res.public_key)[:34]}...")
print("   No one ever computed x itself.")

print("2. Anyone encrypts with the public key only (ElGamal KEM + AES-256-GCM).")
R, key = dkg.kem_encrypt(res.public_key, G)
ct = AESGCM(key).encrypt(b"\0" * 12, b"Root CA private key backup", None)

print("3. Admins 1, 3, 5 each send a partial decryption R^x_i with a Chaum-Pedersen proof.")
partials = [dkg.partial_decrypt(parties[i - 1], R) for i in (1, 3, 5)]
key2 = dkg.combine(partials, R, res.joint_commitments, G)
print("   recovered:", AESGCM(key2).decrypt(b"\0" * 12, ct, None).decode())

print("4. Admin 2 sends a fake partial decryption:")
bad = dkg.partial_decrypt(parties[1], R)
bad.d = bad.d * G.g % G.p
try:
    dkg.combine([partials[0], bad, partials[2]], R, res.joint_commitments, G)
except ValueError as e:
    print("   rejected ->", e)
