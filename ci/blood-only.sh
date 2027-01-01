#!/bin/sh
# All product code is Blood. Other languages are for testing and validation only (ci/, workflows and
# keys/check-abi.sh). The C listed below is what is left to translate: remove entries, never add one.
set -eu
cd "$(dirname "$0")/.."

left="keys/entropy.c keys/ossl.h keys/shim.c"

bad=0
for f in $(git ls-files); do
    case $f in
    *.blood | *.md | ci/* | .github/* | keys/check-abi.sh) continue ;;
    .gitignore | LICENCE | */LICENSE | */NOTICES) continue ;;
    esac
    case " $left " in
    *" $f "*) continue ;;
    esac
    echo "$f: product code must be Blood" >&2
    bad=1
done
for f in $left; do
    [ -f "$f" ] || { echo "$f is gone: take it off the list in ci/blood-only.sh" >&2; bad=1; }
done
[ "$bad" = 0 ] && echo "only Blood, apart from: $left"
exit "$bad"
