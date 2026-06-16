#!/usr/bin/env bash
# ============================================================
# extract_hash.sh
# Data Security Project — SHA-256 Hash Extraction
#
# Usage:
#   bash extract_hash.sh                  (uses student.jpg)
#   bash extract_hash.sh myphoto.png      (uses custom file)
#
# Output:
#   • Prints the 64-character hex hash to stdout
#   • Saves it to hash.txt in the same directory
#
# Requirements:
#   • Ubuntu/Linux with sha256sum installed (comes by default)
#   • The image file must be in the current directory
# ============================================================

IMAGE="${1:-student.jpg}"

echo "============================================================"
echo "  SHA-256 Hash Extraction for Cryptography Project"
echo "============================================================"
echo ""

# Check the image file exists
if [ ! -f "$IMAGE" ]; then
    echo "  ERROR: Image file '$IMAGE' not found."
    echo ""
    echo "  Please place your student image in this directory:"
    echo "    $(pwd)"
    echo ""
    echo "  Then run:"
    echo "    bash extract_hash.sh student.jpg"
    echo ""
    exit 1
fi

echo "  Image file  : $IMAGE"
echo "  File size   : $(du -sh "$IMAGE" | cut -f1)"
echo ""

# Compute SHA-256
HASH=$(sha256sum "$IMAGE" | awk '{print $1}')
HASH_LEN=${#HASH}

echo "  H_img = $HASH"
echo "  Length: $HASH_LEN characters (must be 64)"
echo ""

# Sanity check
if [ "$HASH_LEN" -ne 64 ]; then
    echo "  WARNING: Hash length is $HASH_LEN, expected 64. Something went wrong."
    exit 1
fi

# Save hash to file
echo "$HASH" > hash.txt

echo "  ✓ Hash saved to: hash.txt"
echo ""
echo "============================================================"
echo "  NEXT STEPS:"
echo "============================================================"
echo "  1. Copy the H_img value above."
echo "  2. Open each .gp script and replace the H_img string:"
echo "       H_img = \"$HASH\";"
echo "  3. Run the PARI/GP scripts in order:"
echo "       gp -q < 01_hash_conversion.gp"
echo "       gp -q < 02_elgamal_finite.gp"
echo "       gp -q < 03_elgamal_ec.gp"
echo "       gp -q < 04_pedersen_threshold.gp"
echo "  4. Or run all at once:"
echo "       bash run_all.sh"
echo "============================================================"
