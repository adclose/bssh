#!/bin/sh
# Regenerates bssl's tests from the OpenSSL on this machine (3.5 or later, and Node), then runs them, so
# the Blood code is compared with an OpenSSL it has not seen. OpenSSL is used for this and nothing else.
set -eu
cd "$(dirname "$0")/../.."
"${OPENSSL:-openssl}" version
python3 -I ci/compare/sha3.py
python3 -I ci/compare/mlkem.py
python3 -I ci/compare/mldsa.py
python3 -I ci/compare/hybrid.py
node ci/compare/aes.js
node ci/compare/ec.js
node ci/compare/rsa.js
for p in bssl/sha2 bssl/mac bssl/sha3 bssl/aes bssl/ec bssl/rsa bssl/mlkem bssl/mldsa keys; do
    blood test "$p"
done
