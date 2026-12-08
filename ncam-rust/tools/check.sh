#!/usr/bin/env bash
# Comprueba el port: vectores de referencia + compilación + tests.
# Uso: ./tools/check.sh
set -euo pipefail
cd "$(dirname "$0")/.."

echo "== 1/3 verificación diferencial contra el C (no necesita toolchain) =="
python3 tools/verify_vectors.py

echo
echo "== 2/3 compilación =="
cargo build --release

echo
echo "== 3/3 batería de tests =="
cargo test --release

echo
echo "TODO OK"
