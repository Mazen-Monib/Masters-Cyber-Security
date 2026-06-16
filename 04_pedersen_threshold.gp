/* ================================================================
   04_pedersen_threshold.gp
   Data Security Project — Task 2.4
   Pedersen (2, 3) Threshold Signature with Feldman VSS

   Implements a (t=2, n=3) threshold signature scheme:
   • The secret  a  (signing key) is split into 3 shares
   • Any 2 shares can reconstruct  a  via Lagrange interpolation
   • Each player generates a partial signature using only their share
   • Two partial signatures are combined into the final signature
   • Verification uses public commitments from Feldman's VSS

   Group Parameters:
   • p : 512-bit safe prime  (p = 2q+1)
   • g : primitive root of Z_p^*  (order p-1)
   • h : second generator  h = g^alpha mod p  (for Pedersen comms)
   • q : prime subgroup order

   Run with:
     gp -q < 04_pedersen_threshold.gp
   ================================================================ */

print("================================================================");
print("  04 — Pedersen (2,3) Threshold Signature with Feldman VSS      ");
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
   SECTION 1: Group Parameter Generation  (same algorithm as script 02)
   ================================================================ */

print("--- [1] Generating Group Parameters (512-bit Safe Prime) ---\n");

\\ Find 512-bit safe prime p = 2q+1 (deterministic, same as script 02)
q = nextprime(2^511);
p = 2*q + 1;
while(!isprime(p),
  q = nextprime(q + 2);
  p = 2*q + 1;
);

\\ Find primitive root g (generator of order p-1)
g = 2;
while(lift(Mod(g, p)^q) == 1, g++);

\\ Second generator h = g^2 mod p
\\ h has the same order as g (p-1), but is "independent" of g
\\ in the sense that log_g(h) = 2 is "publicly known" here.
\\ In a real Pedersen scheme, alpha = log_g(h) must be unknown.
alpha_h = 2;   \\ The discrete log of h base g (kept secret by setup)
h = lift(Mod(g, p)^alpha_h);

print("  Safe prime p = 2q+1:");
print("    q = ", q);
print("    p = ", p);
print("  Generator g = ", g);
print("    g^q mod p  = ", lift(Mod(g, p)^q), "  (= p-1, correct)");
print("  Second generator h = g^2 mod p = ", h, "\n");

/* ================================================================
   SECTION 2: Dealer Phase — Secret Sharing (Feldman VSS)
   ================================================================
   The dealer holds the secret signing key  a.
   We derive  a  deterministically from the message hash:
     a = m mod q
   (In practice a is a random long-term private key; here we tie
   the demo together by using the hash as the secret.)

   Degree-1 polynomial (for threshold t=2):
     f(x) = a + a1·x  (mod q)

   Shares: s_i = f(i) mod q  for  i = 1, 2, 3

   Feldman VSS Public Commitments:
     C0 = g^a  mod p
     C1 = g^a1 mod p

   Share Verification (each player can check their share):
     g^{s_i} ≡ C0 · C1^i  (mod p)

   Proof:
     g^{f(i)} = g^{a + a1·i} = g^a · (g^{a1})^i = C0 · C1^i  ✓
   ================================================================ */

print("================================================================");
print("  SECTION 2: Dealer Phase — Secret Sharing (Feldman VSS)        ");
print("================================================================\n");

\\ Secret:  a = m mod q  (the signing key being shared)
a = lift(Mod(m, q));
print("  Secret (signing key)  a = m mod q");
print("  a = ", a, "\n");

\\ Random polynomial coefficient a1 (DEMO VALUE)
\\ In practice: a1 = random(q-1) + 1
a1 = lift(Mod(m + 12345, q));   \\ Deterministic for demo
print("  Polynomial: f(x) = a + a1·x  mod q");
print("  Coefficient  a1 = ", a1, "  [DEMO VALUE]\n");

\\ Compute shares  s_i = f(i) mod q
s1 = lift(Mod(a + a1 * 1, q));   \\ f(1)
s2 = lift(Mod(a + a1 * 2, q));   \\ f(2)
s3 = lift(Mod(a + a1 * 3, q));   \\ f(3)

print("  Shares:");
print("    s1 = f(1) = a + a1·1 mod q = ", s1);
print("    s2 = f(2) = a + a1·2 mod q = ", s2);
print("    s3 = f(3) = a + a1·3 mod q = ", s3, "\n");

\\ Feldman VSS Commitments
C0 = lift(Mod(g, p)^a);    \\ Commits to secret a
C1 = lift(Mod(g, p)^a1);   \\ Commits to polynomial slope a1

print("  Feldman VSS Public Commitments:");
print("    C0 = g^a  mod p = ", C0);
print("    C1 = g^a1 mod p = ", C1, "\n");

\\ Share verification: g^{s_i} ≡ C0 · C1^i (mod p)
print("  --- Share Verification ---");
for(i = 1, 3,
  my(si = [s1, s2, s3][i]);
  lhs_v = lift(Mod(g, p)^si);
  rhs_v = lift(Mod(C0, p) * Mod(C1, p)^i);
  print("    Player ", i, ":  g^s", i, " mod p  = ", lhs_v);
  print("             C0·C1^", i, " mod p = ", rhs_v);
  if(lhs_v == rhs_v,
    print("             ✓  Share ", i, " VALID"),
    print("             ✗  Share ", i, " INVALID")
  );
  print("")
);

/* ================================================================
   SECTION 3: Signature Generation — Partial Signatures
   ================================================================
   Each player i produces a partial signature using their share s_i:
     sigma_i = s_i · H_m  mod q
   where H_m = a = m mod q  (the message hash reduced mod q).

   Note: H_m acts as the "hash of the message" in this scheme.
   In a production system H_m would be a proper hash function output.

   Proof of Correctness for player i:
     Verifier knows C0 · C1^i = g^{s_i}
     Verifier checks: g^{sigma_i} ≡ (C0 · C1^i)^{H_m}  mod p
     This holds because sigma_i = s_i · H_m.
   ================================================================ */

print("================================================================");
print("  SECTION 3: Partial Signatures                                  ");
print("================================================================\n");

\\ Message hash H_m (as an integer in [0, q-1])
H_m = lift(Mod(m, q));
print("  Message hash  H_m = m mod q = ", H_m, "\n");

\\ Partial signatures
sigma1 = lift(Mod(s1 * H_m, q));
sigma2 = lift(Mod(s2 * H_m, q));
sigma3 = lift(Mod(s3 * H_m, q));

print("  Partial signatures  sigma_i = s_i · H_m mod q:");
print("    sigma1 = s1 · H_m = ", sigma1);
print("    sigma2 = s2 · H_m = ", sigma2);
print("    sigma3 = s3 · H_m = ", sigma3, "\n");

\\ --- Proof of Correctness for each partial signature ---
print("  --- Proof of Correctness (g^{sigma_i} ≡ (C0·C1^i)^{H_m} mod p) ---\n");
sigma_arr = [sigma1, sigma2, sigma3];
for(i = 1, 3,
  my(sig_i = sigma_arr[i]);
  lhs_p = lift(Mod(g, p)^sig_i);
  rhs_p = lift(Mod(C0, p)^H_m * Mod(C1, p)^(i * H_m));
  print("    Player ", i, ":");
  print("      g^sigma", i, " mod p              = ", lhs_p);
  print("      (C0·C1^", i, ")^H_m mod p         = ", rhs_p);
  if(lhs_p == rhs_p,
    print("      ✓  Partial signature ", i, " CORRECT"),
    print("      ✗  ERROR in partial signature ", i)
  );
  print("")
);

/* ================================================================
   SECTION 4: Signature Aggregation — Lagrange Interpolation
   ================================================================
   We use players 1 and 2 (any 2 of 3 would work).

   Lagrange basis values at x=0, for nodes {1, 2}:
     λ_1 = (0-2) / (1-2) = (-2)/(-1) = 2   mod q
     λ_2 = (0-1) / (2-1) = (-1)/( 1) = -1  mod q

   Combined signature:
     S = sigma1·λ_1 + sigma2·λ_2  mod q
       = (s1·2 - s2) · H_m  mod q

   Correctness:
     s1·λ_1 + s2·λ_2 = f(1)·2 + f(2)·(-1)
       = 2(a+a1) - (a+2a1)  =  a   (= f(0) = secret)
     So S = a · H_m  mod q  ✓
   ================================================================ */

print("================================================================");
print("  SECTION 4: Signature Aggregation (Players 1 & 2)              ");
print("================================================================\n");

\\ Lagrange coefficients at x=0 for participants {1, 2}
lambda1 = lift(Mod(2,  q));   \\ λ_1 = 2 mod q
lambda2 = lift(Mod(-1, q));   \\ λ_2 = -1 mod q = q-1

print("  Lagrange coefficients at x=0 for {1, 2}:");
print("    λ_1 = (0-2)/(1-2) = 2    mod q = ", lambda1);
print("    λ_2 = (0-1)/(2-1) = -1   mod q = ", lambda2, "\n");

\\ Combined signature S = sigma1·λ1 + sigma2·λ2 mod q
S_agg = lift(Mod(sigma1 * lambda1 + sigma2 * lambda2, q));

print("  Aggregated signature:");
print("    S = sigma1·λ_1 + sigma2·λ_2 mod q");
print("    S = ", S_agg, "\n");

\\ Sanity check: should equal a·H_m mod q
S_expected = lift(Mod(a * H_m, q));
print("  Expected (a·H_m mod q) = ", S_expected);
print("  S == a·H_m mod q: ", S_agg == S_expected, "\n");

/* ================================================================
   SECTION 5: Signature Verification
   ================================================================
   The final signature on H_m is S = a · H_m mod q.

   Verification (simplified, without pairings):
     g^S ≡ C0^{H_m}  (mod p)

   Proof:
     g^S = g^{a·H_m} = (g^a)^{H_m} = C0^{H_m}  ✓

   In a pairing-based system:
     e(S·G, g) == e(H_m·G, C0)
   where e is a bilinear pairing — not available on secp256k1,
   but the finite-field analogue above is equivalent.
   ================================================================ */

print("================================================================");
print("  SECTION 5: Signature Verification                              ");
print("================================================================\n");

print("  Final threshold signature: (H_m, S)");
print("    H_m = ", H_m);
print("    S   = ", S_agg, "\n");

\\ Verification: g^S ≡ C0^{H_m} (mod p)
ver_lhs = lift(Mod(g, p)^S_agg);
ver_rhs = lift(Mod(C0, p)^H_m);

print("  Verification: g^S ≡ C0^H_m (mod p)");
print("    LHS = g^S mod p       = ", ver_lhs);
print("    RHS = C0^H_m mod p    = ", ver_rhs);
print("");
if(ver_lhs == ver_rhs,
  print("  ✓  THRESHOLD SIGNATURE VALID: g^S == C0^H_m (mod p)"),
  print("  ✗  INVALID SIGNATURE")
);

/* ================================================================
   SECTION 6: Rogue-Key Attack Note
   ================================================================ */
print("\n--- Rogue-Key Attack Prevention Note ---\n");
print("  In a multi-party setting, a malicious player could choose");
print("  their 'public key' as  y_i = g^{s_i} / prod_{j≠i}(y_j)");
print("  to cancel out other players' contributions (rogue-key attack).\n");
print("  Prevention methods:");
print("    1. PROOF OF POSSESSION: Each player proves knowledge of their");
print("       secret share via a zero-knowledge proof (e.g., Schnorr PoK).");
print("    2. KOSK (Knowledge of Secret Key) assumption enforced by the");
print("       Feldman VSS commitment scheme used here (C0 = g^a binds a).");
print("    3. BLS-style key aggregation with hash-based key separation:");
print("       H(pk_i, {all pks}) ensures independence.\n");

print("================================================================");
print("  Pedersen (2,3) Threshold Signature: COMPLETE                  ");
print("================================================================\n");

quit()
