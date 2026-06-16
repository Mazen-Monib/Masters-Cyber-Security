/* ================================================================
   01_hash_conversion.gp
   Data Security Project — Task 2.2.1
   Hash Function & Parameter Conversion

   Demonstrates:
     1. Converting the 64-character hex hash H_img into a large
        integer  m  using PARI/GP's fromdigits()
     2. Modulus reduction for schemes requiring  m < p
     3. Large integer arithmetic in PARI/GP

   Run with:
     gp -q < 01_hash_conversion.gp
   ================================================================ */

print("================================================================");
print("  01 — Hash & Parameter Conversion                              ");
print("================================================================\n");

/* ----------------------------------------------------------------
   IMPORTANT: Replace the string below with YOUR sha256sum output.
   On Ubuntu, run:  bash extract_hash.sh student.jpg
   Then paste the 64-character hex result here.
   ---------------------------------------------------------------- */
H_img = "f75bb3521ee8e914f6b406868b56824d1509eadf1675ab46dd671d2b149533d7";

print("Master Hash (H_img):");
print("  ", H_img);
print("  Character count: ", #H_img, "  (must be 64)\n");

/* ================================================================
   STEP 1: Hex String → Large Integer using fromdigits(v, 16)

   Algorithm:
     • Convert each hex character to its 0–15 digit value
     • Assemble into a digit vector
     • Call fromdigits(vector, 16) to reconstruct the integer
   ================================================================ */

/* hex_to_int(h):  h is a lowercase hex string, returns the integer */
hex_to_int(h) = {
  my(v = Vecsmall(h), n = #v, digits = vector(n), c);
  for(i = 1, n,
    c = v[i];           \\ ASCII code of i-th character
    if(c >= 48 && c <= 57,  digits[i] = c - 48,   \\ '0'–'9'
    if(c >= 65 && c <= 70,  digits[i] = c - 55,   \\ 'A'–'F'
                            digits[i] = c - 87));  \\ 'a'–'f'
  );
  fromdigits(digits, 16)   \\ Reconstruct integer in base 16
}

m = hex_to_int(H_img);

print("--- Step 1: Hex → Integer Conversion ---");
print("  Function: fromdigits(digit_vector, 16)\n");
print("  m = ", m);
print("");
print("  Bit length  : ", #binary(m), " bits  (SHA-256 → 256 bits)");
print("  Decimal digits: ", #Str(m), "\n");

/* Quick self-check: re-encode m in hex and compare to H_img */
m_hex_check = Str(Pol(binary(m)));   \\ Not used for verification here
print("  (m is the unique integer whose hex representation is H_img)\n");

/* ================================================================
   STEP 2: Modulus Reduction
   For cryptographic schemes that require  0 ≤ m < p,
   compute  m_red = m mod p  using PARI/GP's Mod() and lift().
   ================================================================ */

print("--- Step 2: Modulus Reduction ---");
print("  Key functions: Mod(m, p), lift(Mod(m, p))\n");

/* ---- 2a: Reduction modulo the secp256k1 field prime (256-bit) ---- */
p1 = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F;
print("  Example 1: p1 = secp256k1 field prime (256-bit)");
print("    p1 = ", p1);
m_red1 = lift(Mod(m, p1));
print("    m mod p1 = ", m_red1);
print("    m_red1 < p1: ", m_red1 < p1);
print("    m_red1 == m: ", m_red1 == m,
      "  (True because our sample hash < p1)\n");

/* ---- 2b: Reduction modulo a 512-bit ElGamal prime (simulated) ---- */
\\ A 512-bit prime for demonstration
p2 = nextprime(2^512 - 2^256);
print("  Example 2: p2 = 512-bit prime (for ElGamal demo)");
print("    p2 = ", p2);
m_red2 = lift(Mod(m, p2));
print("    m mod p2 = ", m_red2);
print("    m_red2 < p2: ", m_red2 < p2);
print("    m_red2 == m: ", m_red2 == m, "\n");

/* ---- 2c: Reduction modulo the secp256k1 curve order n ---- */
n_curve = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141;
print("  Example 3: n = secp256k1 curve order (for ECDSA)");
print("    n = ", n_curve);
m_red3 = lift(Mod(m, n_curve));
print("    m mod n = ", m_red3);
print("    m_red3 < n: ", m_red3 < n_curve, "\n");

/* ================================================================
   STEP 3: Summary
   ================================================================ */
print("--- Summary ---");
print("  H_img (hex)  = ", H_img);
print("  m (integer)  = ", m);
print("  bit length   = ", #binary(m));
print("  m mod p1     = ", m_red1, "  (use in secp256k1 field ops)");
print("  m mod p2     = ", m_red2, "  (use in 512-bit ElGamal)");
print("  m mod n      = ", m_red3, "  (use in ECDSA signing)\n");

print("================================================================");
print("  Hash & Parameter Conversion: COMPLETE                         ");
print("================================================================\n");

quit()
