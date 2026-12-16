# Security analysis

## Threat model
- Up to k − 1 admins may collude and pool their shares.
- The dealer, or any admin, may be malicious and send wrong shares.
- The network is hostile: an attacker can read, modify and replay messages.
- The attacker has bounded computing power (no large quantum computer).

## Attack results (run `python attacks/run_all.py`)

| # | Attack | Result | Why it fails |
|---|---|---|---|
| A1 | k − 1 admins pool their shares | all 11 values of K exactly equally likely (toy field) | Shamir is information-theoretically secure |
| A1b | Naive split: insider holds half the key | rest of a 24-bit toy key brute-forced in under 1 ms | shows why plain splitting leaks |
| A2 | One corrupted share, plain Shamir | silently wrong key; culprit unknown | no verification in plain Shamir |
| A2 | Same share, with Feldman | bad share named and rejected; correct K rebuilt | g^{sᵢ} ≠ Π Cⱼ^{iʲ} |
| A3 | Guess a share that passes Feldman | toy: 9.1 % ≈ 1/11 as theory says; real group: about 2⁻²⁰⁴⁷ | needs a discrete log |
| A4 | Recover K from C₀ = g^K with baby-step giant-step | 40-bit p falls in 0.27 s; time doubles every ~2 bits; 2048-bit extrapolates to ~10³¹⁶ years | generic attacks cost about √q |
| A5a | Replay a recorded unseal envelope | rejected | session ID is fresh per unseal and single-use |
| A5b | Flip one bit in transit | rejected | AES-GCM tag |
| A5c | Impersonate an admin | rejected | ECDSA signature does not verify |
| A5d | Eavesdrop on an envelope | cannot decrypt | X25519 key agreement; only the recipient has the private key |

The best known attack on discrete log in a 2048-bit Z_p* is the number field sieve, not
BSGS. Its cost corresponds to about 112-bit security (NIST SP 800-57), which is still
far out of reach.

## Comparison with existing systems

| | HashiCorp Vault (Shamir seal) | SLIP-39 (Trezor wallet backup) | **Our vault** |
|---|---|---|---|
| Field | GF(2⁸), byte by byte | GF(256), byte by byte | prime field Z_q (2047-bit) |
| Below-threshold secrecy | yes | yes | yes |
| Detects a bad share **before** using it | no | no (a digest only checks the final secret) | **yes, Feldman, per share** |
| Identifies **which** share is bad | no | no | **yes** |
| Shares sent encrypted and signed | out of scope (operators enter shares by hand) | paper mnemonics | **yes: X25519 + AES-GCM + ECDSA** |
| Replay protection | n/a | n/a | **session IDs** |
| Dealer-free option | no | no | **yes (DKG + threshold decryption)** |
| Tamper-evident audit log | audit devices | no | **hash-chained log** |
| Cost | microseconds | microseconds | ~130 ms to verify all 5 shares (2048-bit) |

Sources: Vault splits keys with Shamir over GF(2⁸)
([Vault shamir package, via the sops fork](https://pkg.go.dev/go.mozilla.org/sops/v3/shamir)).
SLIP-39 applies Shamir per byte over GF(256) and encodes a digest to check the recovered
secret ([SLIP-0039](https://github.com/satoshilabs/slips/blob/master/slip-0039.md)).

## Performance (run `python benchmarks/bench.py`)
On the 2048-bit group, a plain Shamir split takes well under 1 ms. Feldman dealing takes
about 55 ms for n = 5, and verifying all 5 shares about 130 ms. Verifiability costs
milliseconds, which is acceptable for an operation done a few times a day. See
`results/benchmarks.png`; exact times vary by machine.

## Limitations
- Feldman reveals g^K. This is safe while discrete log is hard; Pedersen VSS would hide even that.
- The discrete-log parts (Feldman, ECDSA, X25519) are not quantum-safe. Shamir and
  AES-256 are. Lattice-based VSS is the path forward.
- Python cannot guarantee that memory is wiped. We zero a bytearray as a best effort.
  A production system would use an HSM or Rust/C with explicit zeroisation.
- In single-dealer mode the dealer briefly knows K. Dealer-free mode removes this.
