#!/bin/sh
# Runs the tests with the FIPS provider enforced by the OpenSSL configuration in $1.
# The tests listed in ci/fips-expected-failures.txt must fail, and nothing else may.
set -eu
conf=$1
here=$(cd "$(dirname "$0")" && pwd)
OPENSSL_CONF=$conf openssl list -providers | grep -q 'OpenSSL FIPS Provider' || {
    echo "the FIPS provider is not active" >&2
    exit 1
}
log=$(mktemp)
status=0
OPENSSL_CONF=$conf blood test >"$log" 2>&1 || status=$?
cat "$log"
grep -q 'picked=[1-9]' "$log" || { echo "no test summary: the run did not finish" >&2; exit 1; }
# A result line follows the line naming its test.
actual=$(awk '/^  fail /{ sub(/ \(depth .*/, "", name); print name } { name = $0 }' "$log" | sort)
expected=$(grep -v '^#' "$here/fips-expected-failures.txt" | sort)
if [ "$actual" != "$expected" ]; then
    printf '\nFIPS run differs from what is expected.\nExpected to fail:\n%s\nFailed:\n%s\n' "$expected" "$actual" >&2
    exit 1
fi
[ "$status" -ne 0 ] || { echo "tests were expected to fail but the run passed" >&2; exit 1; }
echo "FIPS run matches: only the expected tests failed"
