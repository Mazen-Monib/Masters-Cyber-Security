#!/usr/bin/env bash
# ============================================================
# run_all.sh
# Data Security Project — Master Runner Script
#
# Runs all four PARI/GP scripts in order.
# Usage:
#   bash run_all.sh
# ============================================================

set -e   # Stop on first error

echo "============================================================"
echo "  Data Security Project — Cryptographic Implementation Suite"
echo "  Running all scripts..."
echo "============================================================"
echo ""

# Check gp is installed
if ! command -v gp &> /dev/null; then
    echo "  ERROR: PARI/GP (gp) is not installed."
    echo "  Install with: sudo apt-get install pari-gp"
    exit 1
fi

echo "  PARI/GP version: $(gp --version 2>&1 | head -n1)"
echo ""

run_script() {
    local script="$1"
    local title="$2"
    echo "------------------------------------------------------------"
    echo "  Running: $script — $title"
    echo "------------------------------------------------------------"
    gp -q < "$script"
    echo ""
}

run_script "01_hash_conversion.gp"    "Hash & Parameter Conversion"
run_script "02_elgamal_finite.gp"     "ElGamal over Finite Field"
run_script "03_elgamal_ec.gp"         "ElGamal over Elliptic Curve + ECDSA"
run_script "04_pedersen_threshold.gp" "Pedersen Threshold Signature"

echo "============================================================"
echo "  ALL SCRIPTS COMPLETED SUCCESSFULLY"
echo "============================================================"
