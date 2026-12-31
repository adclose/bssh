#!/bin/sh
# Installs the Blood toolchain version $1 with blood-lang.org's installer, which is run only if it
# is the script that was read and recorded here. The installer checks the toolchain's own checksum.
# If this fails because the installer changed, read the new one before updating the sum.
set -eu
sum=aa370ee4ec5204e7c76273840e27af55ca55a72f8171f29de323aae0ad6a2a6e
script=$(mktemp)
trap 'rm -f "$script"' EXIT
curl -fsSL --retry 3 -o "$script" https://blood-lang.org/install.sh
if command -v sha256sum >/dev/null 2>&1; then got=$(sha256sum "$script"); else got=$(shasum -a 256 "$script"); fi
[ "${got%% *}" = "$sum" ] || { echo "install-blood: blood-lang.org/install.sh has changed: ${got%% *}" >&2; exit 1; }
sh "$script" --version "$1"
