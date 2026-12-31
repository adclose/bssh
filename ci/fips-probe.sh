#!/bin/sh
# Asks OpenSSL itself, not this library, whether the provider configured by $1 is the expected
# version and refuses what is not approved.
set -eu
export OPENSSL_CONF="$1"
version=${VERSION:-3.5.9}
fail() { echo "FIPS probe: $*" >&2; exit 1; }
openssl list -providers | grep -A2 '^  fips' | grep -q "version: $version" || fail "provider $version is not active"
for alg in ML-KEM-768 ML-DSA-87; do
    openssl genpkey -algorithm "$alg" -out /dev/null 2>/dev/null || fail "$alg should work"
    echo "allowed: $alg"
done
# OpenSSL has no encoder for the hybrid's key, so look for it rather than writing one.
openssl list -kem-algorithms | grep -q 'X25519MLKEM768 @ fips' || fail "X25519MLKEM768 should be offered"
echo "allowed: X25519MLKEM768"

# Failing is not enough: it has to fail because the algorithm cannot be fetched.
refused() {
    name=$1
    shift
    if out=$("$@" </dev/null 2>&1); then fail "$name was allowed"; fi
    echo "$out" | grep -q 'unsupported' || fail "$name failed for another reason: $out"
    echo "refused: $name"
}
refused X25519 openssl genpkey -algorithm X25519 -out /dev/null
refused MD5 openssl dgst -md5
