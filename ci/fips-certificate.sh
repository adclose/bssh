#!/bin/sh
# Checks what this project relies on against NIST's own records: the certificate is Active and
# not past its sunset date, and its security policy still names the module version we build.
# Needs curl and pdftotext. This reads a validation that exists; it does not validate anything.
set -eu
cert=${CERT:-5586}
version=${VERSION:-3.5.9}
base=https://csrc.nist.gov
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fail() { echo "FIPS certificate check: $*" >&2; exit 1; }

curl -fsSL --retry 3 --max-time 120 -o "$work/page" "$base/projects/cryptographic-module-validation-program/certificate/$cert"
# The page as one line per piece of text.
sed 's/<[^>]*>/\n/g' "$work/page" | sed 's/\r//; s/^[[:space:]]*//; s/[[:space:]]*$//' | grep -v '^$' >"$work/text"
after() { awk -v k="$1" 'found { print; exit } $0 == k { found = 1 }' "$work/text"; }

[ "$(after 'Module Name')" = "OpenSSL FIPS Provider" ] || fail "#$cert is not the OpenSSL FIPS Provider"
[ "$(after 'Standard')" = "FIPS" ] || fail "cannot read the standard: has the page changed?"
status=$(after 'Status')
[ "$status" = "Active" ] || fail "#$cert is '$status', not Active"
sunset=$(after 'Sunset Date')
left=$(( ($(date -d "$sunset" +%s) - $(date +%s)) / 86400 ))
[ "$left" -gt 0 ] || fail "#$cert passed its sunset date, $sunset"

curl -fsSL --retry 3 --max-time 180 -o "$work/policy.pdf" "$base/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp$cert.pdf"
pdftotext -layout "$work/policy.pdf" "$work/policy.txt"
grep -qF "“OpenSSL FIPS Provider” and “$version”" "$work/policy.txt" || fail "the security policy does not name version $version"
grep -qF "openssl-$version.tar.gz" "$work/policy.txt" || fail "the security policy does not name openssl-$version.tar.gz"
grep -qE '^ *Debian 12 ' "$work/policy.txt" || fail "Debian 12 is no longer a tested environment"
echo "certificate #$cert: Active, sunset $sunset ($left days left), module version $version"
