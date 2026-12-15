# Verifiable Threshold Key Vault

**Shamir's Secret Sharing + Feldman's VSS for distributed key management**
Cryptography AAT, Topic 5

A master key is split among *n* administrators so that any *k* of them can
unlock the vault, any *k − 1* learn nothing, and every share can be checked
for honesty. Case study: protecting university question papers from leaks.

## What is implemented

| Part | File | What it does |
|---|---|---|
| Group parameters | `vss/params.py` | RFC 3526 2048-bit safe-prime group, toy group (p=23, q=11, g=4), Miller–Rabin |
| Shamir (from scratch) | `vss/shamir.py` | split, Horner evaluation, Lagrange interpolation, reconstruction |
| Feldman VSS (from scratch) | `vss/feldman.py` | commitments g^aⱼ, share verification, check g^K = C₀ |
| Dealer-free mode | `vss/dkg.py` | Pedersen DKG, threshold ElGamal decryption, Chaum–Pedersen proofs |
| Key generation and transmission | `vss/transport.py` | ECDSA P-256 + X25519 keys, signed and encrypted share envelopes (HKDF + AES-256-GCM) |
| Vault | `vss/vault.py` | AES-256-GCM encryption/decryption, setup, unseal sessions, replay protection, hash-chained audit log |
| Case study | `case_study/exam_paper_vault.py` | end-to-end exam-paper scenario |
| Cryptanalysis | `attacks/` | 5 attack demos (below-threshold, malicious dealer, forgery, discrete log, protocol attacks) |
| Benchmarks | `benchmarks/bench.py` | plain Shamir vs Feldman cost for n = 3…20 |

## Quick start

```bash
pip install -r requirements.txt
python -m pytest -q                      # 25 tests
python examples/toy_walkthrough.py       # maths with small numbers (offline demo)
python case_study/exam_paper_vault.py    # full product demo
python examples/dealer_free_demo.py      # no single dealer
python attacks/run_all.py                # cryptanalysis
python benchmarks/bench.py               # performance graphs -> results/
```

## Documentation

- [`docs/MATHS.md`](docs/MATHS.md): the mathematics, with a worked small-number example
- [`docs/SECURITY_ANALYSIS.md`](docs/SECURITY_ANALYSIS.md): threat model, attack results, comparison with existing systems
- [`docs/CASE_STUDY.md`](docs/CASE_STUDY.md): the exam-paper scenario

## Team

| Member | Module |
|---|---|
| Sarthak | Group parameters, Shamir secret sharing, maths walkthrough |
| Shriniket | Feldman VSS, dealer-free DKG and threshold decryption |
| Yoshitha | Key generation, secure transmission, vault, case study |
| Tejaswini | Cryptanalysis, benchmarks, security analysis and comparison |
