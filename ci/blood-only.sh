#!/bin/sh
# All product code is Blood. Other languages are for testing and validation only: ci/, workflows and
# keys/check-abi.sh. OpenSSL is used only by ci/compare, to check results against.
set -eu
cd "$(dirname "$0")/.."

bad=0
# One path per line, spaces and all. git quotes stranger names, which then match nothing below.
set -f
IFS='
'
for f in $(git ls-files); do
    case $f in
    *.blood | *.md | ci/* | .github/* | keys/check-abi.sh) continue ;;
    .gitignore | LICENCE | */LICENSE | */NOTICES) continue ;;
    esac
    echo "$f: product code must be Blood" >&2
    bad=1
done
# A package manifest must not compile anything else either.
if grep -n -e 'c_sources' -- $(git ls-files '*package.blood'); then
    echo "a package compiles C" >&2
    bad=1
fi
[ "$bad" = 0 ] && echo "only Blood"
exit "$bad"
