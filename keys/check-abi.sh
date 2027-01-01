#!/bin/sh
# Compiles nothing of ours: compares the declarations in keys/ffi.blood with the real headers.
# Usage: sh keys/check-abi.sh [openssl-include-dir]
set -eu
exec python3 -I "$(dirname "$0")/../ci/check-abi.py" "${1:-/opt/homebrew/include}"
