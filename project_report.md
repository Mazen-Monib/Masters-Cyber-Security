# Project Report
## Data Security Project: Comprehensive Cryptographic Implementation Suite

| | |
|---|---|
| **Student Name** | Mazen Mahmoud Monib |
| **Project** | Comprehensive Cryptographic Implementation Suite |
| **Tool** | PARI/GP Calculator |
| **Subject** | Data Security |

---

## Executive Summary

### Project Overview
This project implements a comprehensive suite of cryptographic primitives using the **PARI/GP** computer algebra system. All operations are centered on the SHA-256 hash of a personal student image (`student.jpg`), which serves as the fundamental message element for every cryptographic scheme.

**Master Hash (H_img):**
```
f75bb3521ee8e914f6b406868b56824d1509eadf1675ab46dd671d2b149533d7
```
This 64-character hexadecimal string (256 bits) was computed via `sha256sum student.jpg` and treated as the primary plaintext, signing message, and secret seed throughout all implementations.

### Objectives Achieved

| Objective | Status |
|-----------|--------|
| Hex-to-integer conversion using `fromdigits` | ✅ `01_hash_conversion.gp` |
| Modulus reduction for multiple cryptographic moduli | ✅ Demonstrated for 3 primes |
| ElGamal Encryption & Decryption over Z_p | ✅ `02_elgamal_finite.gp` |
| ElGamal Digital Signature & Verification over Z_p | ✅ `02_elgamal_finite.gp` |
| EC ElGamal Encryption & Decryption (secp256k1) | ✅ `03_elgamal_ec.gp` |
| ECDSA Signature & Verification (secp256k1) | ✅ `03_elgamal_ec.gp` |
| Pedersen (2,3) Threshold Signature with Feldman VSS | ✅ `04_pedersen_threshold.gp` |

### Implementation Challenges and Solutions

| Challenge | Solution Applied |
|-----------|----------|
| Converting 64-char hex to big integer in PARI/GP | `Vecsmall()` for ASCII codes + `fromdigits(v, 16)` |
| Finding a safe prime efficiently | Deterministic `nextprime(2^511)` loop — < 1 second |
| Elliptic curve arithmetic | PARI/GP built-in `ellinit`/`ellpow`/`elladd` |
| Message-to-point mapping on EC | Try-and-increment with `issquare()` + `sqrt()` on `Mod` elements |
| Threshold aggregation correctness | Lagrange interpolation with λ₁=2, λ₂=−1 (mod q) |

---

## Technical Methodology

### 2.1 Hash Extraction & Parameter Conversion

The SHA-256 hash of the student image is extracted using Ubuntu's built-in utility:
```bash
sha256sum student.jpg
```
This produces the 256-bit Master Hash **H_img**, a 64-character lowercase hexadecimal string.

**Conversion Algorithm:**
```
1. Parse each hex character → integer digit (0–15) via ASCII arithmetic
2. Assemble digit vector: Vecsmall(H_img) → ASCII codes → digits[1..64]
3. Reconstruct integer: m = fromdigits(digits, 16)
```

**Result:**
- `m` is a ~256-bit integer encoding all 256 bits of the SHA-256 hash
- Modulus reductions demonstrated: `m mod p_secp256k1`, `m mod p_512bit`, `m mod n_curve`
- Since `m ≈ 2^255` and all demonstration primes are ≥ 2^256, `m mod p = m`

**Key PARI/GP functions:**
- `Vecsmall(s)` — O(n) ASCII code extraction
- `fromdigits(v, 16)` — integer reconstruction in base 16
- `Mod(m, p)` / `lift()` — modular arithmetic with automatic reduction

---

### 2.2 ElGamal over Finite Field

#### System Parameters

| Parameter | Value | Rationale |
|-----------|-------|-----------|
| `p` | 512-bit safe prime | Prevents Pohlig-Hellman attacks |
| `q` | 511-bit prime | q = (p-1)/2, subgroup order |
| `g` | Primitive root mod p | Generator of full group Z_p* (order p-1) |
| `x` | Private key | Integer in [1, p-2] |
| `y = g^x mod p` | Public key | Discrete log problem ensures security |

**Safe Prime Generation:**
```
q ← nextprime(2^511)
repeat:
    p ← 2q + 1
    if isprime(p): break
    q ← nextprime(q + 2)
```
This averages ~350 iterations at microseconds each.

**Primitive Root Identification:**
For safe prime p = 2q+1, g is a primitive root (order p-1) iff `g^q ≢ 1 (mod p)`.

#### Part A: ElGamal Encryption

```
Encryption:  c1 = g^k mod p
             c2 = M · y^k mod p   (ephemeral key k, gcd(k, p-1) = 1)

Decryption:  M' = c2 · (c1^x)^(-1) mod p
                = M · g^(xk) · g^(-xk) mod p = M  ✓
```

**Correctness:** c1^x = (g^k)^x = g^(kx) = y^k, so c2 / c1^x = M · y^k / y^k = M.

#### Part B: ElGamal Digital Signature

```
Sign:    r = g^k mod p
         s = k^(-1) · (m - x·r) mod (p-1)

Verify:  g^m ≡ y^r · r^s (mod p)
```

**Correctness:** y^r · r^s = g^(xr+ks). Since ks = m − xr (mod p−1), we get xr+ks ≡ m, so g^(xr+ks) = g^m (mod p). ✓

---

### 2.3 ElGamal over Elliptic Curve + ECDSA

#### Curve: secp256k1

```
y² = x³ + 7   (mod p_curve)
p_curve = 2^256 − 2^32 − 977   (p ≡ 3 mod 4 → fast sqrt)
```

#### Message-to-Point Mapping (Try-and-Increment)

```
x ← m mod p_curve
for attempt = 0 to 1000:
    rhs ← x³ + 7 mod p_curve
    if issquare(rhs):         [~50% probability each try]
        y ← sqrt(rhs) mod p  [= rhs^((p+1)/4) since p ≡ 3 mod 4]
        return (x, y)
    x ← x + 1
```

#### Part A: EC ElGamal

```
Key Gen:    Q = d · G
Encrypt:    C1 = k·G,   C2 = P_m + k·Q
Decrypt:    P_m' = C2 − d·C1 = P_m + k·d·G − d·k·G = P_m  ✓
```

#### Part B: ECDSA

```
Sign:    R = k·G;   r = R.x mod n;   s = (e + d·r) · k^(-1) mod n

Verify:  w = s^(-1) mod n
         u1 = e·w mod n,   u2 = r·w mod n
         R' = u1·G + u2·Q
         Valid iff R'.x mod n == r
```

**Correctness:** R' = e·s^(-1)·G + r·s^(-1)·d·G = s^(-1)·(e+d·r)·G = k·G = R ✓

---

### 2.4 Pedersen (2,3) Threshold Signature with Feldman VSS

#### Feldman Verifiable Secret Sharing

```
Secret:      a = m mod q
Polynomial:  f(x) = a + a1·x  (mod q),  degree = t-1 = 1
Shares:      s_i = f(i) mod q   for i = 1, 2, 3
Commitments: C0 = g^a mod p,   C1 = g^a1 mod p  (public)
```

**Share Verification:**
```
g^{s_i} ≡ C0 · C1^i  (mod p)
Proof: g^{a + a1·i} = g^a · (g^a1)^i = C0 · C1^i  ✓
```

**Partial Signatures:**
```
sigma_i = s_i · H_m  mod q
Correctness: g^{sigma_i} ≡ (C0·C1^i)^{H_m}  (mod p)  ✓
```

#### Lagrange Aggregation (Players 1 & 2)

```
λ_1 = (0−2)/(1−2) = 2      (mod q)
λ_2 = (0−1)/(2−1) = −1     (mod q) = q−1

S = sigma1·λ1 + sigma2·λ2 mod q
  = H_m · (2f(1) − f(2)) mod q
  = H_m · a mod q           (by Lagrange theorem)  ✓
```

#### Final Verification

```
g^S ≡ C0^{H_m}  (mod p)
Proof: g^{a·H_m} = (g^a)^{H_m} = C0^{H_m}  ✓
```

---

## Results and Analysis

### 3.1 Performance Comparison: Finite Fields vs. Elliptic Curves

| Metric | Finite Field (512-bit) | Elliptic Curve (256-bit) |
|--------|----------------------|--------------------------|
| Key size | 512 bits | **256 bits** (half) |
| Security level | ~112–128 bits | **128 bits** |
| Encrypt speed | O(log p) mults in Z_p | O(log n) EC point ops |
| Verify speed | 3 modular exponentiations | 2 scalar mults + point add |
| Group structure | Multiplicative Z_p* | Additive elliptic curve group |
| Standard use today | Legacy (DH, ElGamal) | **Preferred** (ECDSA, ECDH) |

**Conclusion:** Elliptic curves achieve equivalent security with half the key size and comparable or faster operations. secp256k1 is used in Bitcoin/Ethereum for this reason.

### 3.2 Security Analysis

| Scheme | Security Assumption | Attack Resistance |
|--------|--------------------|--------------------|
| ElGamal Enc (FF) | DDH in Z_p* | Pohlig-Hellman prevented by safe prime p=2q+1 |
| ElGamal Sig (FF) | DLP in Z_p* | Ephemeral key reuse → private key exposure |
| EC ElGamal | DDH on secp256k1 | ECDLP has no known sub-exponential algorithm |
| ECDSA | ECDLP on secp256k1 | Same-k attack; nonce reuse breaks security |
| Pedersen Threshold | DLP + secret sharing | t−1 = 1 colluding player cannot recover secret |

### 3.3 Computational Complexity Observations

| Primitive | Dominant Cost | PARI/GP Runtime |
|-----------|--------------|----------------|
| Hash conversion | O(64) string ops | < 1 ms |
| Safe prime generation | ~350 × isprime(512-bit) | 1–5 seconds |
| ElGamal encrypt/decrypt | O(log p) = 512 mults | < 50 ms |
| EC scalar mult | O(log n) = 256 point doublings | < 10 ms |
| Threshold aggregation | O(t) = O(2) | < 1 ms |

---

## Conclusion

### Lessons Learned

1. **PARI/GP's built-in EC support** (`ellinit`, `ellpow`, `elladd`) is powerful and precise — implementing EC arithmetic manually would be error-prone and much slower.

2. **Safe primes are non-negotiable** for ElGamal security. Standard primes allow Pohlig-Hellman attacks exploiting small subgroup factors.

3. **Feldman VSS** enables each player to independently verify their share's authenticity using only the public commitments `C0`, `C1` — no trusted third party is needed during verification.

4. **Ephemeral key discipline** is the most critical operational concern: reusing `k` in ElGamal or ECDSA allows full private key recovery from just two messages.

5. **Message encoding** (try-and-increment) works reliably for SHA-256 hashes — approximately 2 iterations on average due to the ~50% quadratic residue probability on secp256k1.

### Potential Improvements

1. **Random ephemeral keys:** Replace demo values (k=11, k=7, d=54321) with `random()` in production.
2. **Constant-time arithmetic:** PARI/GP is not side-channel resistant; production systems should use libsodium or BoringSSL.
3. **Pairing-based verification:** On BLS12-381, replace the finite-field check with `e(S, G) = e(H_m, C0)`.
4. **Schnorr PoK:** Add zero-knowledge proofs of share knowledge to formally prevent rogue-key attacks.
5. **Proactive refresh:** Periodically regenerate shares (keeping `a` constant) to limit the adversary's time window.

### Practical Applications

| Scheme | Real-World Application |
|--------|------------------------|
| ElGamal Encryption | OpenPGP secure email, encrypted file storage |
| ElGamal Signature | Authentication tokens, document signing |
| ECDSA (secp256k1) | Bitcoin/Ethereum transactions, TLS/HTTPS certificates |
| Pedersen Threshold | Multi-signature wallets, distributed HSM key ceremonies |

---

*Data Security Project Report — Submitted Week 14*  
*Student: **Mazen Mahmoud Monib***  
*All operations performed on: `sha256sum student.jpg` = `f75bb3521ee8e914f6b406868b56824d1509eadf1675ab46dd671d2b149533d7`*
