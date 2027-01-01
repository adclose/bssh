#!/bin/sh
# Checks the foreign declarations in ffi.blood against the C library's headers.
exec python3 -I "$(dirname "$0")/../ci/check-abi.py"
