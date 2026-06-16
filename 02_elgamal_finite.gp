/* ================================================================
   02_elgamal_finite.gp
   Data Security Project — Task 2.3.1
   ElGamal Cryptosystem over a Finite Field

   Implements:
     PART A — ElGamal Encryption & Decryption
     PART B — ElGamal Digital Signature & Verification

   System Parameters:
     • p  : 512-bit safe prime  (p = 2q + 1, both p and q are prime)
     • g  : primitive root mod p  (generator of order p-1)
     • x  : private key  (random integer in [1, p-2])
     • y  : public key   y = g^x mod p

   Run with:
     gp -q < 02_elgamal_finite.gp
   ================================================================ */

print("================================================================");
print("  02 — ElGamal over Finite Field                                ");
print("================================================================\n");

/* ----------------------------------------------------------------
   Utility: Convert 64-character hex string to a large integer.
   Uses Vecsmall() to get ASCII codes, then fromdigits(v, 16).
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
print("Message integer  m = ", m);
print("Bit length of m    = ", #binary(m), " bits\n");

/* ================================================================
   SECTION 1: Generate a 512-bit Safe Prime  p = 2q + 1
   ================================================================
   A safe prime p = 2q+1 ensures:
   • The discrete logarithm problem in Z_p^* is as hard as possible
   • The only subgroup orders are 1, 2, q, and 2q (= p-1)
   • q is also prime, preventing Pohlig-Hellman attacks
   ================================================================ */

print("--- [1] Generating 512-bit Safe Prime p = 2q+1 ---");
print("    (Using nextprime starting from 2^511; deterministic)\n");

\\ Deterministic search: nextprime is always reproducible
q = nextprime(2^511);
p = 2*q + 1;
while(!isprime(p),
  q = nextprime(q + 2);   \\ Advance to next candidate prime q
  p = 2*q + 1;
);

print("    Subgroup order  q = ", q);
print("");
print("    Safe prime      p = 2q+1");
print("    p = ", p);
print("");
print("    Verification:");
print("      isprime(p)      = ", isprime(p));
print("      isprime(q)      = ", isprime(q));
print("      (p-1)/2 == q    = ", (p-1)/2 == q);
print("      Bit length of p = ", #binary(p), " bits\n");

/* ================================================================
   SECTION 2: Find Primitive Root g  (order p-1)
   ================================================================
   For safe prime p = 2q+1:
   • The group Z_p^* has order p-1 = 2q
   • g is a primitive root (order p-1) iff g^q ≢ 1 (mod p)
     because the only proper divisors of p-1 = 2q are 1, 2, q.
   • If g^q = p-1 = -1 (mod p), then g has order 2q = p-1. ✓
   ================================================================ */

print("--- [2] Finding Primitive Root g (generator of order p-1) ---\n");

g = 2;
while(lift(Mod(g, p)^q) == 1, g++);

print("    g = ", g);
print("    g^q mod p    = ", lift(Mod(g, p)^q),
      "  (must equal p-1 = ", p-1, ")");
print("    g^(p-1) mod p = ", lift(Mod(g, p)^(p-1)),
      "  (must be 1, by Fermat's Little Theorem)");
print("    Order of g   = p-1 = ", p-1, "\n");

/* ================================================================
   SECTION 3: Key Generation
   ================================================================ */

print("--- [3] Key Generation ---\n");

\\ ---------------------------------------------------------------
\\ Private key x: should be a cryptographically random integer
\\ in [1, p-2].  We use x = 12345 for reproducibility in this demo.
\\ In a real system: x = random(p - 2) + 1
\\ ---------------------------------------------------------------
x = 12345;   \\ DEMO VALUE — use random(p-2)+1 in production!

\\ Public key y = g^x mod p (shared openly)
y = lift(Mod(g, p)^x);

print("    Private key  x = ", x, "  [DEMO — use random() in practice]");
print("    Public key   y = g^x mod p");
print("    y = ", y, "\n");

/* ================================================================
   PART A: ElGamal Encryption & Decryption
   ================================================================
   Encryption of message M:
     Choose ephemeral key k  (gcd(k, p-1) = 1)
     c1 = g^k mod p
     c2 = M * y^k mod p     (y = g^x, so y^k = g^(xk))

   Decryption:
     M' = c2 * (c1^x)^(-1) mod p
        = M*g^(xk) * g^(-xk) mod p = M
   ================================================================ */

print("================================================================");
print("  PART A: ElGamal Encryption & Decryption                       ");
print("================================================================\n");

\\ Message: since m is 256-bit and p is 512-bit, m < p is guaranteed
M = m;
print("Plaintext message  M = m");
print("  M = ", M);
print("  M < p (so M is a valid group element): ", M < p, "\n");

\\ ---------------------------------------------------------------
\\ Ephemeral key k: must satisfy gcd(k, p-1) = 1
\\ Since p-1 = 2q, need k odd AND gcd(k, q) = 1.
\\ k = 11 works: 11 is odd and since q >> 11 is prime, gcd(11,q)=1.
\\ ---------------------------------------------------------------
k_enc = 11;   \\ DEMO VALUE — use random in practice
print("Ephemeral key  k_enc = ", k_enc, "  [DEMO VALUE]");
print("gcd(k_enc, p-1)      = ", gcd(k_enc, p-1), "  (must be 1)\n");

\\ --- Encrypt ---
c1 = lift(Mod(g, p)^k_enc);
c2 = lift(Mod(M, p) * Mod(y, p)^k_enc);

print("Ciphertext  (c1, c2):");
print("  c1 = g^k mod p     = ", c1);
print("  c2 = M·y^k mod p   = ", c2, "\n");

\\ --- Decrypt ---
\\ c1^x = (g^k)^x = g^(kx) = (g^x)^k = y^k
c1_x = lift(Mod(c1, p)^x);
M_dec = lift(Mod(c2, p) * Mod(c1_x, p)^(-1));

print("Decryption:");
print("  c1^x mod p         = ", c1_x);
print("  M' = c2·(c1^x)^-1  = ", M_dec);
print("");
if(M_dec == M,
  print("  ✓  DECRYPTION CORRECT: M' == M"),
  print("  ✗  ERROR: M' ≠ M — check parameters")
);

/* ================================================================
   PART B: ElGamal Digital Signature & Verification
   ================================================================
   Signing message m_sig:
     Choose ephemeral k  (gcd(k, p-1) = 1)
     r = g^k mod p
     s = (m_sig - x·r) · k^(-1) mod (p-1)
     Signature: (r, s)

   Verification: g^m ≡ y^r · r^s (mod p)

   Correctness:
     y^r · r^s = g^(xr) · g^(ks)
               = g^(xr + ks)
     Since s = k^-1(m-xr), we get ks ≡ m-xr (mod p-1),
     so xr+ks ≡ m (mod p-1), and g^(xr+ks) = g^m (mod p). ✓
   ================================================================ */

print("\n================================================================");
print("  PART B: ElGamal Digital Signature & Verification              ");
print("================================================================\n");

\\ m_sig = m mod (p-1)
\\ Since m is 256-bit and p-1 is 512-bit, m < p-1, so m_sig = m
m_sig = lift(Mod(m, p - 1));
print("Message to sign  m_sig = m mod (p-1)");
print("  m_sig = ", m_sig);
print("  m_sig == m: ", m_sig == m, "  (True, since m < p-1)\n");

\\ ---------------------------------------------------------------
\\ Signature ephemeral key k_s: gcd(k_s, p-1) = 1
\\ k_s = 7: odd, and q >> 7 so gcd(7, q) = 1, gcd(7, p-1) = 1. ✓
\\ ---------------------------------------------------------------
k_s = 7;   \\ DEMO VALUE
print("Signature ephemeral  k_s = ", k_s, "  [DEMO VALUE]");
print("gcd(k_s, p-1)            = ", gcd(k_s, p-1), "  (must be 1)\n");

\\ r = g^k mod p
r_sig = lift(Mod(g, p)^k_s);

\\ k_s^(-1) mod (p-1)
k_s_inv = lift(Mod(k_s, p - 1)^(-1));

\\ s = (m_sig - x·r) · k^(-1) mod (p-1)
\\ Mod() handles negative values correctly, giving result in [0, p-2]
s_sig = lift(Mod((m_sig - x * r_sig) * k_s_inv, p - 1));

print("Signature  (r, s):");
print("  r = g^k mod p              = ", r_sig);
print("  k_s^(-1) mod (p-1)        = ", k_s_inv);
print("  s = (m - x·r)·k^-1 mod(p-1) = ", s_sig, "\n");

\\ --- Verify: g^m ≡ y^r · r^s (mod p) ---
lhs = lift(Mod(g, p)^m_sig);
rhs = lift(Mod(y, p)^r_sig * Mod(r_sig, p)^s_sig);

print("Verification:  g^m ≡ y^r · r^s (mod p)");
print("  LHS = g^m_sig mod p       = ", lhs);
print("  RHS = y^r · r^s mod p     = ", rhs);
print("");
if(lhs == rhs,
  print("  ✓  SIGNATURE VALID: LHS == RHS"),
  print("  ✗  INVALID SIGNATURE — check parameters")
);

print("\n================================================================");
print("  ElGamal over Finite Field: COMPLETE                           ");
print("================================================================\n");

quit()
