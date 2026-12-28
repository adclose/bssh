#!/bin/sh
# Copies OpenSSL (3.5 or later) into keys/vendor, because Blood only links
# from inside the package. Usage: sh keys/setup-openssl.sh [openssl-prefix]
set -eu
prefix=${1:-/opt/homebrew/opt/openssl@3.6}
here=$(cd "$(dirname "$0")" && pwd)
test -f "$prefix/lib/libcrypto.a" || { echo "no libcrypto.a under $prefix/lib" >&2; exit 1; }
mkdir -p "$here/vendor/include" "$here/vendor/lib"
cp -R "$prefix/include/openssl" "$here/vendor/include/"
cp "$prefix/lib/libcrypto.a" "$here/vendor/lib/"
