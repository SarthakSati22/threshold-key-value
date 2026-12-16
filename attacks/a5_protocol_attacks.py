"""Attack 5: attacks on the unseal protocol itself.

  (a) replay a recorded, valid envelope in a later session
  (b) flip one bit of an envelope in transit
  (c) impersonate an admin (right name, wrong signing key)
  (d) eavesdrop: a third party tries to open an envelope meant for the vault
"""
from common import banner
from vss import transport
from vss.transport import Identity
from vss.vault import Admin, KeyVault

admins = [Admin(Identity.generate(f"admin{i}")) for i in range(1, 6)]
v = KeyVault(3, [a.public for a in admins])
envs = v.setup({"secret": b"top secret"})
for i, a in enumerate(admins, 1):
    a.accept_share(envs[i], v.identity.public, v.vault_id, v.commitments, v.grp)
vp = v.identity.public

banner("A5(a) Replay")
sid = v.begin_unseal()
recorded = admins[0].unseal_envelope(vp, v.vault_id, sid, v.grp)
v.submit(recorded)
v.seal()
v.begin_unseal()
print("  replayed envelope accepted?", v.submit(recorded), "|", v.log.entries[-1]["reason"])

banner("A5(b) Bit-flip in transit")
env = admins[1].unseal_envelope(vp, v.vault_id, v._session, v.grp)
blob = bytearray(env.blob)
blob[60] ^= 0x01
env.blob = bytes(blob)
print("  tampered envelope accepted?", v.submit(env), "|", v.log.entries[-1]["reason"])

banner("A5(c) Impersonation")
mallory = Admin(Identity.generate("admin3"), index=3, share=12345)
env = mallory.unseal_envelope(vp, v.vault_id, v._session, v.grp)
print("  impersonator accepted?", v.submit(env), "|", v.log.entries[-1]["reason"])

banner("A5(d) Eavesdropping")
eve = Identity.generate("eve")
env = admins[2].unseal_envelope(vp, v.vault_id, v._session, v.grp)
try:
    transport.open_sealed(eve, env.blob, env.header)
    print("  eve read the share!")
except ValueError as e:
    print("  eve could not decrypt:", e)
print("\n  audit log still intact:", v.log.verify())
