"""Case study: protecting a university's end-semester question papers.

Problem: question papers are encrypted, but whoever holds the one decryption
key can leak them. Paper leaks force re-exams for thousands of students.

Our design: the paper key is split among 5 officials. Any 3 must be present
on exam morning to decrypt. Fewer than 3 learn nothing, a fake share is
caught, a recorded request cannot be replayed, and every action is logged.

Run:  python case_study/exam_paper_vault.py
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from vss.transport import Identity  # noqa: E402
from vss.vault import Admin, KeyVault, VaultError  # noqa: E402

OFFICIALS = ["Controller of Exams", "Dean Academics", "HOD CSE", "Registrar", "External Examiner"]


def step(msg):
    print(f"\n== {msg}")


step("1. Key generation: each official creates an ECDSA (signing) + X25519 (key-exchange) key pair")
admins = [Admin(Identity.generate(name)) for name in OFFICIALS]
for a in admins:
    print(f"   {a.identity.name:<20} keys ready")

step("2. Setup: vault generates a 256-bit AES key K and encrypts the papers with AES-256-GCM")
vault = KeyVault(k=3, admins=[a.public for a in admins])
papers = {
    "CS301_Cryptography.pdf": b"Q1. Prove that Shamir's scheme is perfectly secret...",
    "CS302_Networks.pdf": b"Q1. Explain TCP congestion control...",
}
envelopes = vault.setup(papers)
print(f"   stored {len(vault.store)} encrypted papers; vault sealed = {vault.sealed}")
print(f"   ciphertext sample: {vault.store['CS301_Cryptography.pdf'][1][:24].hex()}...")

step("3. Key transmission: each share travels encrypted (X25519+HKDF+AES-GCM) and signed (ECDSA)")
for i, a in enumerate(admins, start=1):
    a.accept_share(envelopes[i], vault.identity.public, vault.vault_id, vault.commitments, vault.grp)
    print(f"   {a.identity.name:<20} got share #{a.index}, Feldman check passed")

step("4. Night before the exam: only 2 officials try to open it")
sid = vault.begin_unseal()
for a in admins[:2]:
    vault.submit(a.unseal_envelope(vault.identity.public, vault.vault_id, sid, vault.grp))
try:
    vault.unseal()
except VaultError as e:
    print("   blocked ->", e)
vault.seal()

step("5. Exam morning: a dishonest official submits a modified share")
sid = vault.begin_unseal()
cheat = admins[3]
real = cheat.share
cheat.share = (real + 12345) % vault.grp.q
ok = vault.submit(cheat.unseal_envelope(vault.identity.public, vault.vault_id, sid, vault.grp))
print(f"   {cheat.identity.name} share accepted? {ok}  (reason: {vault.log.entries[-1]['reason']})")
cheat.share = real

step("6. Three honest officials unseal; the paper is decrypted")
recorded = None
for a in (admins[0], admins[2], admins[4]):
    env = a.unseal_envelope(vault.identity.public, vault.vault_id, sid, vault.grp)
    recorded = recorded or env
    print(f"   {a.identity.name:<20} share accepted? {vault.submit(env)}")
vault.unseal()
print("   decrypted:", vault.get("CS301_Cryptography.pdf").decode())
vault.seal()

step("7. An attacker replays a recorded envelope in a later session")
vault.begin_unseal()
print("   replay accepted?", vault.submit(recorded), "->", vault.log.entries[-1]["reason"])
vault.seal()

step("8. Audit trail (hash-chained)")
for e in vault.log.entries:
    extra = {k: v for k, v in e.items() if k not in ("t", "prev", "hash", "event")}
    print(f"   {e['event']:<13} {extra}")
print("   log intact:", vault.log.verify())
