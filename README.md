# Data Security Project: Comprehensive Cryptographic Implementation Suite

> **Student Image Hash** → All cryptographic operations are performed on the SHA-256 hash of your personal image (`student.jpg`).

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [File Structure](#2-file-structure)
3. [Prerequisites & Installation](#3-prerequisites--installation)
4. [Step-by-Step Execution Guide](#4-step-by-step-execution-guide)
   - [Step 1 – Place Your Image](#step-1--place-your-student-image)
   - [Step 2 – Extract the Hash](#step-2--extract-the-sha-256-hash)
   - [Step 3 – Update Scripts](#step-3--update-the-hash-in-every-script)
   - [Step 4 – Hash Conversion](#step-4--run-hash-conversion)
   - [Step 5 – ElGamal Finite Field](#step-5--run-elgamal-over-finite-field)
   - [Step 6 – ElGamal Elliptic Curve](#step-6--run-elgamal-over-elliptic-curve--ecdsa)
   - [Step 7 – Pedersen Threshold](#step-7--run-pedersen-threshold-signature)
   - [Step 8 – Run Everything](#step-8--run-all-scripts-at-once-optional)
5. [Technical Details](#5-technical-details)
   - [Hash Conversion](#51-hash--parameter-conversion)
   - [ElGamal Finite Field](#52-elgamal-over-finite-field)
   - [ElGamal Elliptic Curve](#53-elgamal-over-elliptic-curve--ecdsa)
   - [Pedersen Threshold](#54-pedersen-threshold-signature)
6. [Expected Output](#6-expected-output-summary)
7. [Troubleshooting](#7-troubleshooting)
8. [Grading Rubric Reference](#8-grading-rubric-reference)

---

## 1. Project Overview

This project implements four cryptographic primitives in **PARI/GP**, all operating on the SHA-256 hash of a student image:

| Script | Cryptographic Primitive | Points |
|--------|------------------------|--------|
| `01_hash_conversion.gp` | Hex → Integer conversion, modulus reduction | 1 |
| `02_elgamal_finite.gp` | ElGamal Encryption + Signature over Z_p | 3 |
| `03_elgamal_ec.gp` | EC ElGamal + ECDSA over secp256k1 | 3 |
| `04_pedersen_threshold.gp` | Pedersen (2,3) Threshold Signature + Feldman VSS | 3 |
| **Total** | | **10** |

---

## 2. File Structure

```
crypto-project/
│
├── student.jpg                  ← YOUR student image (you must add this!)
├── extract_hash.sh              ← Step 1: extracts sha256sum → hash.txt
│
├── 01_hash_conversion.gp        ← Task 2.2.1: Hex→integer, Mod reduction
├── 02_elgamal_finite.gp         ← Task 2.3.1: ElGamal over Z_p
├── 03_elgamal_ec.gp             ← Task 2.3.2: EC ElGamal + ECDSA
├── 04_pedersen_threshold.gp     ← Task 2.4: Pedersen threshold + VSS
│
├── run_all.sh                   ← Runs all four scripts in sequence
└── README.md                    ← This file
```

---

## 3. Prerequisites & Installation

### On Ubuntu (required for hash extraction + PARI/GP)

```bash
# Update package lists
sudo apt-get update

# Install PARI/GP
sudo apt-get install -y pari-gp

# Verify installation
gp --version
# Expected output: GP/PARI CALCULATOR Version 2.x.x ...
```

> **Note:** All scripts were developed for **PARI/GP version 2.11+**.  
> Run `gp --version` to confirm. If you have an older version, run `sudo apt-get upgrade pari-gp`.

---

## 4. Step-by-Step Execution Guide

> ⚠️ **Follow every step exactly, in order. Do not skip any step.**

---

### Step 1 – Place Your Student Image

Copy your personal image into the `crypto-project/` directory and rename it `student.jpg`:

```bash
# Navigate to the project directory
cd /path/to/crypto-project

# Copy your image (replace ~/Pictures/myphoto.jpg with your actual path)
cp ~/Pictures/myphoto.jpg ./student.jpg

# Confirm the file exists
ls -lh student.jpg
```

> The image format does not matter (`.jpg`, `.png`, etc.) — just name it `student.jpg`.  
> The SHA-256 hash is computed on the raw file bytes, not the visual content.

---

### Step 2 – Extract the SHA-256 Hash

Run the provided Bash script to compute the hash:

```bash
# Make the script executable (first time only)
chmod +x extract_hash.sh

# Run the hash extraction
bash extract_hash.sh student.jpg
```

**Expected output:**
```
============================================================
  SHA-256 Hash Extraction for Cryptography Project
============================================================

  Image file  : student.jpg
  File size   : 245K

  H_img = 7a3f9c2e1b84d65091a2f3e4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c
  Length: 64 characters (must be 64)

  ✓ Hash saved to: hash.txt
============================================================
```

> **Write down your 64-character `H_img` value — you will need it in the next step.**

---

### Step 3 – Update the Hash in Every Script

Open each of the four `.gp` scripts and replace the placeholder hash with **your** `H_img` value.

The line to change looks like this in **all four scripts**:

```gp
H_img = "a8d9e3f2b1c4762534890fedc219ba3456789012cdef0abcd1234567890abcde";
```

Replace it with **your actual hash**:

```gp
H_img = "7a3f9c2e1b84d65091a2f3e4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c";
```

**Files to edit (all four):**

```bash
# Use sed to replace in all scripts at once (replace YOUR_HASH_HERE with your hash):
HASH=$(cat hash.txt)
sed -i "s/a8d9e3f2b1c4762534890fedc219ba3456789012cdef0abcd1234567890abcde/$HASH/g" \
    01_hash_conversion.gp \
    02_elgamal_finite.gp \
    03_elgamal_ec.gp \
    04_pedersen_threshold.gp

echo "Hash updated in all scripts."
```

Or edit manually with any text editor (nano, gedit, vim):

```bash
nano 01_hash_conversion.gp
# Find: H_img = "a8d9e3..."
# Replace with your hash value
```

---

### Step 4 – Run Hash Conversion

```bash
gp -q < 01_hash_conversion.gp
```

**What this does:**
- Converts your 64-char hex hash `H_img` to the large integer `m` using `fromdigits(v, 16)`
- Demonstrates modulus reduction `m mod p` for three different moduli
- Prints the bit length of `m` (should be ~256 bits)

**Expected output (values will differ for your hash):**
```
================================================================
  01 — Hash & Parameter Conversion
================================================================

Master Hash (H_img):
  7a3f9c2e1b84d65091a2f3e4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c
  Character count: 64  (must be 64)

--- Step 1: Hex → Integer Conversion ---
  m = 55323...  [large 256-bit integer]
  Bit length  : 256 bits  (SHA-256 → 256 bits)

--- Step 2: Modulus Reduction ---
  m mod p1 = ...   (True since m < p1)
  ...
================================================================
  Hash & Parameter Conversion: COMPLETE
================================================================
```

✅ **Check:** Bit length must be close to 256.

---

### Step 5 – Run ElGamal over Finite Field

```bash
gp -q < 02_elgamal_finite.gp
```

**What this does:**

1. **Safe Prime Generation:** Finds a 512-bit safe prime `p = 2q+1` starting from `nextprime(2^511)`. This takes a few seconds.
2. **Primitive Root:** Finds `g` with order `p-1` in Z_p.
3. **Key Generation:** Private key `x = 12345`, public key `y = g^x mod p`.
4. **Encryption:** Computes ciphertext `(c1, c2)` and decrypts to verify `M' == M`.
5. **Signature:** Computes `(r, s)` and verifies `g^m ≡ y^r · r^s (mod p)`.

**Expected output (abbreviated):**
```
================================================================
  02 — ElGamal over Finite Field
================================================================

Master Hash  H_img = ...
Message integer  m = ...

--- [1] Generating 512-bit Safe Prime p = 2q+1 ---
    q = [511-bit prime]
    p = [512-bit prime]
    isprime(p) = 1
    isprime(q) = 1
    Bit length of p: 512 bits

--- [2] Finding Primitive Root g ---
    g = 2   (or small integer)
    g^q mod p = [p-1]   (correct: g has order p-1)

================================================================
  PART A: ElGamal Encryption & Decryption
================================================================

Ciphertext  (c1, c2):
  c1 = [large number]
  c2 = [large number]

Decryption:
  M' = [same as M]
  ✓  DECRYPTION CORRECT: M' == M

================================================================
  PART B: ElGamal Digital Signature & Verification
================================================================

Signature  (r, s):
  r = [large number]
  s = [large number]

Verification:
  LHS = g^m mod p   = [value]
  RHS = y^r·r^s mod p = [same value]
  ✓  SIGNATURE VALID: LHS == RHS
```

✅ **Check:** Both `✓ DECRYPTION CORRECT` and `✓ SIGNATURE VALID` must appear.

---

### Step 6 – Run ElGamal over Elliptic Curve + ECDSA

```bash
gp -q < 03_elgamal_ec.gp
```

**What this does:**

1. **Curve Setup:** Initialises secp256k1 curve `y^2 = x^3 + 7` over the 256-bit field prime. Verifies the standard base point `G` lies on the curve.
2. **EC Key Generation:** Private key `d = 54321`, public key `Q = d·G`.
3. **Message Mapping:** Maps `m` to a curve point `P_m` using try-and-increment.
4. **EC ElGamal:** Encrypts `P_m` → `(C1, C2)`, decrypts, verifies `P_m' == P_m`.
5. **ECDSA Sign:** Computes signature `(r, s)` on `e = m mod n`.
6. **ECDSA Verify:** Computes `R' = u1·G + u2·Q`, checks `R'.x mod n == r`.

**Expected output (abbreviated):**
```
================================================================
  03 — ElGamal over Elliptic Curve + ECDSA (secp256k1)
================================================================

--- [1] secp256k1 Parameters ---
  ellisoncurve(E, G): 1  (must be 1)

--- Key Generation ---
  Private key  d = 54321
  Q = d·G:  [256-bit coordinates]

--- Message-to-Point Mapping ---
  Verify P_m on curve: 1

--- Decryption ---
  ✓  DECRYPTION CORRECT: P_m' == P_m

--- Verification ---
  ✓  ECDSA SIGNATURE VALID: R'.x mod n == r
```

✅ **Check:** `✓ DECRYPTION CORRECT` and `✓ ECDSA SIGNATURE VALID` must appear.

---

### Step 7 – Run Pedersen Threshold Signature

```bash
gp -q < 04_pedersen_threshold.gp
```

**What this does:**

1. **Group Setup:** Same 512-bit safe prime `p = 2q+1` and generator `g` as script 02.
2. **Dealer Phase (Feldman VSS):**
   - Secret `a = m mod q`
   - Polynomial `f(x) = a + a1·x` (degree 1 for threshold 2)
   - Three shares: `s1 = f(1)`, `s2 = f(2)`, `s3 = f(3)`
   - Commitments: `C0 = g^a`, `C1 = g^a1` (publicly verifiable)
3. **Share Verification:** Checks `g^{s_i} ≡ C0 · C1^i (mod p)` for each player.
4. **Partial Signatures:** `sigma_i = s_i · H_m mod q`
5. **Correctness Proofs:** Verifies `g^{sigma_i} ≡ (C0 · C1^i)^{H_m} (mod p)`.
6. **Lagrange Aggregation:** Combines players 1 and 2 with `λ_1 = 2, λ_2 = -1`.
7. **Verification:** Checks `g^S ≡ C0^{H_m} (mod p)`.

**Expected output (abbreviated):**
```
================================================================
  04 — Pedersen (2,3) Threshold Signature with Feldman VSS
================================================================

--- Share Verification ---
  Player 1:  g^s1 ≡ C0·C1^1  ✓  Share 1 VALID
  Player 2:  g^s2 ≡ C0·C1^2  ✓  Share 2 VALID
  Player 3:  g^s3 ≡ C0·C1^3  ✓  Share 3 VALID

--- Proof of Correctness ---
  Player 1: g^sigma1 ≡ (C0·C1^1)^H_m  ✓  Partial signature 1 CORRECT
  Player 2: g^sigma2 ≡ (C0·C1^2)^H_m  ✓  Partial signature 2 CORRECT
  Player 3: g^sigma3 ≡ (C0·C1^3)^H_m  ✓  Partial signature 3 CORRECT

--- Aggregated Signature ---
  S == a·H_m mod q: 1  (✓ Lagrange reconstruction correct)

--- Verification ---
  ✓  THRESHOLD SIGNATURE VALID: g^S == C0^H_m (mod p)
```

✅ **Check:** All shares valid, all partial sigs correct, final `✓ THRESHOLD SIGNATURE VALID`.

---

### Step 8 – Run All Scripts at Once (Optional)

```bash
chmod +x run_all.sh
bash run_all.sh
```

This runs scripts 01 through 04 sequentially and stops immediately if any error occurs.

---

## 5. Technical Details

### 5.1 Hash & Parameter Conversion

**Algorithm:**
```
H_img  →  Vecsmall(H_img)  →  ASCII codes  →  digit vector  →  fromdigits(v, 16)  →  m
```

**Key PARI/GP functions used:**
- `Vecsmall(s)` — converts string `s` to a vector of ASCII codes
- `fromdigits(v, b)` — interprets vector `v` as a number in base `b`
- `Mod(m, p)` — creates a residue-class object
- `lift(Mod(m, p))` — extracts the integer representative in `[0, p-1]`

**Why SHA-256?**
SHA-256 produces 256 bits = 64 hex characters = a single large integer that fits into:
- A 256-bit elliptic curve field (secp256k1)
- A 512-bit safe prime subgroup (as a message, since 2^256 < 2^512)

---

### 5.2 ElGamal over Finite Field

**System parameters:**

| Symbol | Meaning | How chosen |
|--------|---------|------------|
| `q` | Large prime (511-bit) | `nextprime(2^511)` |
| `p = 2q+1` | Safe prime (512-bit) | Both `p` and `q` must be prime |
| `g` | Primitive root mod `p` | Smallest `g` with `g^q ≢ 1 (mod p)` |
| `x` | Private key | Random in `[1, p-2]` |
| `y = g^x mod p` | Public key | Exponentiation |

**Why safe primes?** For `p = 2q+1`, the group Z_p* has order `p-1 = 2q`. The only subgroups have orders 1, 2, q, 2q. This prevents Pohlig-Hellman attacks (which exploit small subgroup factors).

**Encryption correctness:**
```
c1 = g^k,  c2 = M·y^k = M·g^(xk)
Decrypt: c2 / c1^x = M·g^(xk) / g^(kx) = M  ✓
```

**Signature correctness:**
```
r = g^k,  s = k^{-1}(m - xr) mod (p-1)
Verify: y^r · r^s = g^(xr) · g^(ks) = g^(xr+ks)
Since ks = m - xr, we get xr + ks = m, so g^m ✓
```

---

### 5.3 ElGamal over Elliptic Curve + ECDSA

**secp256k1 parameters:**

| Parameter | Value |
|-----------|-------|
| Field prime `p` | `0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F` |
| Curve order `n` | `0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141` |
| Generator `Gx` | `0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798` |
| Generator `Gy` | `0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8` |
| Equation | `y^2 = x^3 + 7 (mod p)` |

**Message-to-Point (Try-and-Increment):**
```
x ← m mod p_curve
Repeat:
  rhs ← x^3 + 7 mod p_curve
  If rhs is a quadratic residue: y ← sqrt(rhs) mod p; return (x, y)
  x ← x + 1
```
Since `p ≡ 3 (mod 4)`, the square root is computed as `rhs^((p+1)/4) mod p` — a single exponentiation.

**ECDSA Verification:** Uses the equation `u1·G + u2·Q = R'` where:
- `u1 = e·s^{-1} mod n`
- `u2 = r·s^{-1} mod n`
Valid iff `R'.x mod n == r`.

**PARI/GP EC functions used:**
- `ellinit([a4, a6], p)` — curve over F_p
- `ellpow(E, P, k)` — scalar multiplication k·P (fast double-and-add internally)
- `elladd(E, P, Q)` — point addition
- `ellneg(E, P)` — point negation -P
- `ellisoncurve(E, P)` — membership test

---

### 5.4 Pedersen Threshold Signature

**Scheme: (t=2, n=3) — any 2 of 3 players can sign**

**Dealer Phase (Feldman VSS):**
```
Secret: a = m mod q
Polynomial: f(x) = a + a1·x  (mod q),  degree t-1 = 1
Shares: s_i = f(i)  for i = 1,2,3
Commitments: C0 = g^a mod p,  C1 = g^a1 mod p
```

**Share Verification (any player i checks their share):**
```
g^{s_i} ≡ C0 · C1^i (mod p)
```
*Proof:* `g^{f(i)} = g^{a + a1·i} = g^a · (g^{a1})^i = C0 · C1^i`

**Partial Signature by player i:**
```
sigma_i = s_i · H_m  mod q
```
**Proof of correctness:** `g^{sigma_i} ≡ (C0·C1^i)^{H_m} (mod p)`

**Lagrange Interpolation (players 1 & 2, reconstructing f(0) = a):**
```
λ_1 = (0-2)/(1-2) = 2    mod q
λ_2 = (0-1)/(2-1) = -1   mod q

S = sigma_1·λ_1 + sigma_2·λ_2 mod q
  = H_m · (s_1·2 - s_2) mod q
  = H_m · a mod q   ✓ (by Lagrange interpolation theorem)
```

**Final Verification:**
```
g^S ≡ C0^{H_m} (mod p)
```
*Proof:* `g^{a·H_m} = (g^a)^{H_m} = C0^{H_m}`

---

## 6. Expected Output Summary

| Script | Key Verification Lines |
|--------|----------------------|
| `01_hash_conversion.gp` | `Bit length: 256 bits` |
| `02_elgamal_finite.gp` | `✓ DECRYPTION CORRECT: M' == M` |
| | `✓ SIGNATURE VALID: LHS == RHS` |
| `03_elgamal_ec.gp` | `ellisoncurve(E, G): 1` |
| | `✓ DECRYPTION CORRECT: P_m' == P_m` |
| | `✓ ECDSA SIGNATURE VALID: R'.x mod n == r` |
| `04_pedersen_threshold.gp` | `✓ Share 1/2/3 VALID` |
| | `✓ Partial signature 1/2/3 CORRECT` |
| | `✓ THRESHOLD SIGNATURE VALID: g^S == C0^H_m` |

> Every line with `✓` must appear. If any line shows `✗`, re-check the H_img value and ensure it is exactly 64 lowercase hex characters.

---

## 7. Troubleshooting

### Error: `gp: command not found`
```bash
sudo apt-get install -y pari-gp
```

### Error: `Image file 'student.jpg' not found`
Make sure `student.jpg` exists in the project directory:
```bash
ls -la student.jpg
```

### Wrong hash length (not 64 characters)
Re-run `bash extract_hash.sh student.jpg` and check the output. The hash must be exactly 64 characters.

### Hash length says 64 but verification fails (`✗` appears)
- Double-check you copied the full hash without spaces or newlines
- Make sure you updated H_img in **all four** `.gp` scripts
- Verify with: `grep "H_img" 01_hash_conversion.gp 02_elgamal_finite.gp 03_elgamal_ec.gp 04_pedersen_threshold.gp`

### Safe prime generation takes too long
This is normal on older hardware. The deterministic search from `nextprime(2^511)` typically completes in **under 10 seconds** on any modern CPU.

### PARI/GP version error
```bash
gp --version
# If < 2.11, upgrade:
sudo apt-get upgrade pari-gp
```

### `issquare` or `ellinit` errors
These functions require PARI/GP ≥ 2.9. If you see syntax errors, upgrade PARI/GP.

---

## 8. Grading Rubric Reference

| Category | Points | What to Check in Output |
|----------|--------|------------------------|
| Hash & Parameter Conversion | 1 | `01_hash_conversion.gp` runs, `m` printed, reductions shown |
| ElGamal (Finite Field) | 3 | Script 02: decryption correct + signature valid |
| ElGamal (Elliptic Curve) | 3 | Script 03: G on curve, EC decryption correct, ECDSA valid |
| Pedersen Threshold | 3 | Script 04: all shares valid, all partial sigs correct, threshold sig valid |
| **Total** | **10** | |

---

## Quick Reference — All Commands

```bash
# One-time setup
sudo apt-get install -y pari-gp
chmod +x extract_hash.sh run_all.sh

# Step 1: Place your image
cp /path/to/your/photo.jpg ./student.jpg

# Step 2: Extract hash
bash extract_hash.sh student.jpg

# Step 3: Update hash in all scripts (replace YOURHASH with actual hash)
HASH=$(cat hash.txt)
sed -i "s/a8d9e3f2b1c4762534890fedc219ba3456789012cdef0abcd1234567890abcde/$HASH/g" \
    01_hash_conversion.gp 02_elgamal_finite.gp 03_elgamal_ec.gp 04_pedersen_threshold.gp

# Step 4-7: Run scripts individually
gp -q < 01_hash_conversion.gp
gp -q < 02_elgamal_finite.gp
gp -q < 03_elgamal_ec.gp
gp -q < 04_pedersen_threshold.gp

# OR run all at once
bash run_all.sh
```

---

*Data Security Project — Comprehensive Cryptographic Implementation Suite*  
*Implemented in PARI/GP using SHA-256 image hash as the master message element.*
#   M a s t e r s - C y b e r - S e c u r i t y  
 