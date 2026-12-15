# Mathematics

## 1. Finite field Z_q
All share arithmetic is done modulo a prime q. Because q is prime, every non-zero
a has an inverse a⁻¹ with a·a⁻¹ ≡ 1 (mod q). Python computes it as `pow(a, -1, q)`
(equivalently a^(q−2) mod q by Fermat's little theorem). This is what makes the
division in Lagrange interpolation possible.

## 2. The group for Feldman
p = 2q + 1 is a **safe prime** (we use RFC 3526 group 14, 2048 bits). The squares mod p
form a subgroup of prime order q, and g = 4 = 2² generates it, so g^q ≡ 1 (mod p).
Exponents therefore live in Z_q, the same field as the shares.

## 3. Key generation
- Master key K: 256 random bits from Python's `secrets` (a CSPRNG).
- Shamir coefficients a₁ … a_{k−1}: uniform in Z_q, also from `secrets`.
- Each admin: an ECDSA P-256 key pair (signatures) and an X25519 key pair (key exchange).

## 4. Shamir split (k = 3, n = 5)
f(x) = K + a₁x + a₂x² (mod q), and admin i receives sᵢ = f(i).

**Why k − 1 shares reveal nothing:** through 2 points and any chosen value of f(0) there
is exactly one parabola. So every K in Z_q is equally consistent with 2 shares.
`attacks/a1_below_threshold.py` checks this by enumerating all 11³ toy polynomials.

## 5. Reconstruction (Lagrange interpolation at x = 0)
K = Σ sᵢ·λᵢ, with λᵢ = Π_{j≠i} (−j)/(i − j) (mod q).

## 6. Feldman verification
The dealer publishes Cⱼ = g^{aⱼ} mod p. Admin i accepts only if

g^{sᵢ} ≡ C₀ · C₁^{i} · C₂^{i²} (mod p).

Both sides equal g^{f(i)} because exponents add. Getting K from C₀ = g^K is the
discrete-log problem. *Implementation note:* we use the unreduced exponent iʲ (tiny)
instead of iʲ mod q. This is valid because every Cⱼ has order q, and it makes
verification about 4× faster.

## 7. Worked example (p = 23, q = 11, g = 4, K = 7)
Run `python examples/toy_walkthrough.py` to print every step.

| Step | Calculation | Result |
|---|---|---|
| Polynomial | f(x) = 7 + 3x + 2x² mod 11 | |
| Shares | f(1..5) | (1,1) (2,10) (3,1) (4,7) (5,6) |
| Commitments | 4⁷, 4³, 4² mod 23 | C = 8, 18, 16 |
| Verify admin 2 | 4¹⁰ = 6 and 8·18²·16⁴ = 6 mod 23 | accept |
| Tampered (2, 9) | 4⁹ = 13 ≠ 6 | reject |
| Lagrange (1,2,3) | λ = 6/2, 3/(−1), 2/2 mod 11 | 3, 8, 1 |
| Rebuild | 1·3 + 10·8 + 1·1 = 84 mod 11 | **K = 7** |

## 8. Encryption and decryption
Secrets are encrypted with **AES-256-GCM** under K, using a fresh 12-byte nonce each
time. The associated data is vault_id ‖ name, so a ciphertext cannot be moved to another
name. GCM's 128-bit tag detects any modification.

## 9. Key transmission (share envelopes)
To send a share to recipient R:
1. Encode `VSS-v1 | vault_id | session_id | index | share` (fixed layout, big-endian).
2. Sign it with the sender's ECDSA P-256 key (SHA-256).
3. Generate an ephemeral X25519 key e. Compute the shared secret = X25519(e, R_pub) and
   derive key = HKDF-SHA256(shared, info = e_pub ‖ R_pub).
4. Encrypt signature ‖ package with AES-256-GCM, binding the header
   (purpose, index, sender) as associated data.

Only R can decrypt it (confidentiality), only the sender could have signed it
(authenticity), and any change breaks the tag (integrity). The session ID stops replay.

## 10. Dealer-free mode (DKG + threshold decryption)
Each admin i Feldman-deals a random zᵢ. Bad dealers are disqualified. Each admin's
final share is xⱼ = Σᵢ s_{i,j}, and the public key is y = Π Cᵢ,₀ = g^{Σzᵢ}.
Nobody knows x = Σzᵢ.
- Encrypt: R = g^r, key = SHA-256(y^r).
- Decrypt: each of k admins sends dⱼ = R^{xⱼ} plus a Chaum–Pedersen proof that
  log_g(g^{xⱼ}) = log_R(dⱼ). Then R^x = Π dⱼ^{λⱼ}, so x is never rebuilt anywhere.
