#!/bin/sh
# Checks ossl.h against real OpenSSL headers.
# Usage: sh keys/check-abi.sh [openssl-include-dir]
set -eu
here=$(cd "$(dirname "$0")" && pwd)
inc=${1:-/opt/homebrew/include}
[ -f "$inc/openssl/evp.h" ] || { echo "no OpenSSL headers in $inc" >&2; exit 1; }
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for h in bn core_names crypto ec ecdsa evp param_build params rand; do
    echo "#include <openssl/$h.h>"
done > "$tmp/check.c"
echo '#define BSSH_ABI_CHECK
#include "ossl.h"' >> "$tmp/check.c"
# Every constant declared in ossl.h is compared by value with the header's.
awk '$1 == "#define" && $2 ~ /^(OSSL_|EVP_PKEY_|EVP_CTRL_)/ {
    if ($3 ~ /^"/) printf "_Static_assert(__builtin_strcmp(%s, %s) == 0, \"%s\");\n", $2, $3, $2
    else printf "_Static_assert((%s) == (%s), \"%s\");\n", $2, $3, $2
}' "$here/ossl.h" >> "$tmp/check.c"
[ "$(grep -c _Static_assert "$tmp/check.c")" -ge 9 ] || { echo "constants were not checked" >&2; exit 1; }
${CC:-cc} -std=c11 -fsyntax-only -Werror -Wno-deprecated-declarations -I"$inc" -I"$here" "$tmp/check.c"
echo "ossl.h matches $inc"
