/* ================================================================
   03_elgamal_ec.gp
   Data Security Project — Task 2.3.2
   ElGamal over Elliptic Curve + ECDSA

   Uses the standard secp256k1 curve (Bitcoin's curve):
     y^2 = x^3 + 7  (mod p_curve)

   Implements:
     PART A — EC ElGamal: Encryption & Decryption
     PART B — ECDSA: Digital Signature & Verification

   PARI/GP built-in functions used:
     ellinit([a4, a6], p)   — define curve over F_p
     ellpow(E, P, k)        — scalar multiplication  k·P
     elladd(E, P, Q)        — point addition  P + Q
     ellneg(E, P)           — point negation  -P
     ellisoncurve(E, P)     — check if P is on E

   Run with:
     gp -q < 03_elgamal_ec.gp
   ================================================================ */

print("================================================================");
print("  03 — ElGamal over Elliptic Curve + ECDSA (secp256k1)          ");
print("================================================================\n");

/* ----------------------------------------------------------------
   Utility: Convert hex string to integer
   ---------------------------------------------------------------- */
hex_to_int(h) = {
  my(v = Vecsmall(h), n = #v, digits = vector(n), c);
  for(i = 1, n,
    c = v[i];
    if(c >= 48 && c <= 57,  digits[i] = c - 48,
    if(c >= 65 && c <= 70,  digits[i] = c - 55,
                            digits[i] = c - 87));
  );
  fromdigits(digits, 16)
}

/* ----------------------------------------------------------------
   IMPORTANT: Replace H_img with the output of:
     bash extract_hash.sh student.jpg
   ---------------------------------------------------------------- */
H_img = "f75bb3521ee8e914f6b406868b56824d1509eadf1675ab46dd671d2b149533d7";
m = hex_to_int(H_img);

print("Master Hash  H_img = ", H_img);
print("Message integer  m = ", m, "\n");

/* ================================================================
   SECTION 1: secp256k1 Curve Parameters
   ================================================================
   Curve equation:  y^2 = x^3 + 7  (mod p_curve)
   • p_curve: the 256-bit field prime
   • n_curve: the order of the base point G (also 256-bit prime)
   • G = (Gx, Gy): the standard generator (base point)
   ================================================================ */

print("--- [1] secp256k1 Parameters ---\n");

\\ Field prime  p = 2^256 - 2^32 - 977
p_curve = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;

\\ Curve order (order of G)
n_curve = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;

\\ Curve coefficients  y^2 = x^3 + ax + b
a_curve = 0;
b_curve = 7;

\\ Standard generator G = (Gx, Gy)
Gx = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798;
Gy = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8;

print("  Field prime  p_curve = ", p_curve);
print("  Curve order  n_curve = ", n_curve);
print("  Curve coeff  a = ", a_curve, ",  b = ", b_curve);
print("  Base point   Gx = ", Gx);
print("               Gy = ", Gy);
print("  p_curve ≡ 3 (mod 4): ", p_curve % 4 == 3,
      "  (enables fast sqrt)\n");

\\ Initialise the elliptic curve over F_{p_curve}
\\ ellinit([a4, a6], prime)  →  y^2 = x^3 + a4*x + a6 over F_p
E = ellinit([a_curve, b_curve], p_curve);

\\ Base point G as a PARI/GP point
G_pt = [Gx, Gy];

\\ Verify G is on the curve
print("  ellisoncurve(E, G): ", ellisoncurve(E, G_pt),
      "  (must be 1)\n");

/* ================================================================
   SECTION 2: Helper Functions
   ================================================================ */

/* ----------------------------------------------------------------
   map_to_point(m_val):
     Try-and-increment method to map integer m_val to a curve point.
     For x = m_val, m_val+1, m_val+2, ... check if y^2 = x^3+7
     has a solution mod p_curve.
     Since p_curve ≡ 3 (mod 4), the square root (if it exists) is:
       y = rhs^((p+1)/4) mod p_curve
   ---------------------------------------------------------------- */
map_to_point(m_val) = {
  my(x_int, rhs, y_sq, P);
  x_int = m_val % p_curve;          \\ Ensure x < p_curve
  for(attempt = 0, 1000,
    rhs = Mod(x_int, p_curve)^3 + b_curve;  \\ y^2 = x^3 + 7
    if(issquare(rhs, &y_sq),        \\ Is rhs a quadratic residue?
      P = [Mod(x_int, p_curve), y_sq];
      if(ellisoncurve(E, P), return(P))
    );
    x_int++;
    if(x_int >= p_curve, x_int = 0)
  );
  error("map_to_point: no curve point found in 1000 attempts")
}

/* ================================================================
   PART A: EC ElGamal Encryption & Decryption
   ================================================================
   Key Generation:
     Private key d ∈ [1, n-1]
     Public key  Q = d·G

   Encryption of message m (mapped to curve point P_m):
     Choose ephemeral k ∈ [1, n-1]
     C1 = k·G
     C2 = P_m + k·Q

   Decryption:
     P_m' = C2 - d·C1
           = (P_m + k·Q) - d·(k·G)
           = P_m + k·(d·G) - d·k·G
           = P_m  ✓
   ================================================================ */

print("================================================================");
print("  PART A: EC ElGamal Encryption & Decryption                    ");
print("================================================================\n");

\\ --- Key Generation ---
print("--- Key Generation ---\n");

\\ Private key d (DEMO VALUE — use random(n_curve-1)+1 in practice)
d = 54321;
Q = ellpow(E, G_pt, d);   \\ Public key Q = d·G

print("  Private key  d = ", d, "  [DEMO VALUE]");
print("  Public key   Q = d·G");
print("    Q.x = ", lift(Q[1]));
print("    Q.y = ", lift(Q[2]), "\n");

\\ --- Message-to-Point Mapping ---
print("--- Mapping message m to curve point P_m ---\n");

P_m = map_to_point(m);
print("  P_m = map_to_point(m)  (try-and-increment)");
print("    x_m = ", lift(P_m[1]));
print("    y_m = ", lift(P_m[2]));
print("  Verify P_m on curve: ", ellisoncurve(E, P_m), "\n");

\\ --- Encrypt ---
print("--- Encryption ---\n");

\\ Ephemeral key k (DEMO VALUE — use random in practice)
k_ec = 33;
C1 = ellpow(E, G_pt, k_ec);     \\ C1 = k·G
kQ = ellpow(E, Q, k_ec);        \\ k·Q
C2 = elladd(E, P_m, kQ);        \\ C2 = P_m + k·Q

print("  Ephemeral key  k = ", k_ec, "  [DEMO VALUE]");
print("  C1 = k·G:");
print("    C1.x = ", lift(C1[1]));
print("    C1.y = ", lift(C1[2]));
print("  C2 = P_m + k·Q:");
print("    C2.x = ", lift(C2[1]));
print("    C2.y = ", lift(C2[2]), "\n");

\\ --- Decrypt ---
print("--- Decryption ---\n");

\\ P_m' = C2 - d·C1
d_C1  = ellpow(E, C1, d);           \\ d·C1
P_dec = elladd(E, C2, ellneg(E, d_C1));  \\ C2 + (-(d·C1)) = C2 - d·C1

print("  d·C1:");
print("    x = ", lift(d_C1[1]));
print("    y = ", lift(d_C1[2]));
print("  P_m' = C2 - d·C1:");
print("    x = ", lift(P_dec[1]));
print("    y = ", lift(P_dec[2]), "\n");

\\ Verify decryption: P_dec should equal P_m
dec_ok = (lift(P_dec[1]) == lift(P_m[1])) && (lift(P_dec[2]) == lift(P_m[2]));
if(dec_ok,
  print("  ✓  DECRYPTION CORRECT: P_m' == P_m"),
  print("  ✗  ERROR: P_m' ≠ P_m")
);

/* ================================================================
   PART B: ECDSA — Digital Signature & Verification
   ================================================================
   Signing  (message hash e = m mod n):
     Choose ephemeral k ∈ [1, n-1]
     R = k·G;   r = R.x mod n   (if r = 0, retry)
     s = (e + d·r) · k^(-1) mod n   (if s = 0, retry)
     Signature: (r, s)

   Verification:
     e  = m mod n
     w  = s^(-1) mod n
     u1 = e·w mod n
     u2 = r·w mod n
     R' = u1·G + u2·Q
     Valid iff R'.x mod n == r
   ================================================================ */

print("\n================================================================");
print("  PART B: ECDSA — Digital Signature & Verification             ");
print("================================================================\n");

\\ Reduce message hash to the curve order
e = lift(Mod(m, n_curve));
print("--- Signing ---\n");
print("  Message hash  e = m mod n_curve = ", e, "\n");

\\ ECDSA uses the same private key d = 54321 from above
\\ Ephemeral key k for ECDSA (different from EC ElGamal k)
k_dsa = 99991;   \\ DEMO VALUE — must be random in practice!
print("  ECDSA ephemeral  k = ", k_dsa, "  [DEMO VALUE]");
print("  gcd(k, n_curve) = ", gcd(k_dsa, n_curve),
      "  (must be 1; always 1 since n_curve is prime)\n");

\\ R = k·G;  r = R.x mod n
R_pt = ellpow(E, G_pt, k_dsa);
r_dsa = lift(R_pt[1]) % n_curve;

\\ s = (e + d·r) · k^(-1) mod n
k_dsa_inv = lift(Mod(k_dsa, n_curve)^(-1));
s_dsa = lift(Mod(e + d * r_dsa, n_curve) * Mod(k_dsa_inv, n_curve));

print("Signature  (r, s):");
print("  R = k·G:");
print("    R.x = ", lift(R_pt[1]));
print("    R.y = ", lift(R_pt[2]));
print("  r = R.x mod n = ", r_dsa);
print("  k^(-1) mod n  = ", k_dsa_inv);
print("  s = (e + d·r)·k^(-1) mod n = ", s_dsa, "\n");

if(r_dsa == 0 || s_dsa == 0,
  print("  WARNING: r or s is 0, signature is invalid — choose different k"),
  print("  Signature (r, s) generated successfully.")
);

\\ --- Verify ---
print("\n--- Verification ---\n");

w  = lift(Mod(s_dsa, n_curve)^(-1));       \\ w = s^(-1) mod n
u1 = lift(Mod(e * w,       n_curve));       \\ u1 = e·w mod n
u2 = lift(Mod(r_dsa * w,   n_curve));       \\ u2 = r·w mod n

P1   = ellpow(E, G_pt, u1);                \\ u1·G
P2   = ellpow(E, Q, u2);                   \\ u2·Q
R_v  = elladd(E, P1, P2);                  \\ R' = u1·G + u2·Q

print("  w  = s^(-1) mod n = ", w);
print("  u1 = e·w mod n    = ", u1);
print("  u2 = r·w mod n    = ", u2);
print("  R' = u1·G + u2·Q:");
print("    R'.x = ", lift(R_v[1]));
print("    R'.y = ", lift(R_v[2]));

\\ Check R' is not point at infinity
if(#R_v < 2,
  print("\n  ✗  INVALID: R' is the point at infinity"),
  r_check = lift(R_v[1]) % n_curve;
  print("  R'.x mod n = ", r_check);
  print("  r          = ", r_dsa);
  print("");
  if(r_check == r_dsa,
    print("  ✓  ECDSA SIGNATURE VALID: R'.x mod n == r"),
    print("  ✗  INVALID SIGNATURE: R'.x mod n ≠ r")
  )
);

print("\n================================================================");
print("  ElGamal over Elliptic Curve + ECDSA: COMPLETE                 ");
print("================================================================\n");

quit()
