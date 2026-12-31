#!/bin/sh
# Builds the OpenSSL 3.5.9 FIPS provider into $1 and writes a configuration that enforces it.
# This is a self-built provider: it tests that the code runs on approved algorithms, and is
# NOT a validated FIPS configuration.
set -eu
out=$1
v=3.5.9
sum=603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a
mkdir -p "$out"
if [ ! -f "$out/fips.so" ]; then
    work=$(mktemp -d)
    cd "$work"
    curl -fsSLO "https://github.com/openssl/openssl/releases/download/openssl-$v/openssl-$v.tar.gz"
    echo "$sum  openssl-$v.tar.gz" | sha256sum -c -
    tar xzf "openssl-$v.tar.gz"
    cd "openssl-$v"
    CC=clang ./Configure enable-fips no-tests no-docs >/dev/null
    make -s -j"$(nproc)" build_sw >make.log 2>&1 || { tail -40 make.log; exit 1; }
    cp providers/fips.so "$out/"
    LD_LIBRARY_PATH=. ./apps/openssl fipsinstall -pedantic -module "$out/fips.so" -out "$out/fipsmodule.cnf"
    sed -i "s|^\[fips_sect\]|[fips_sect]\nmodule = $out/fips.so|" "$out/fipsmodule.cnf"
fi
cat >"$out/openssl.cnf" <<CNF
config_diagnostics = 1
openssl_conf = openssl_init
.include $out/fipsmodule.cnf
[openssl_init]
providers = provider_sect
alg_section = algorithm_sect
[provider_sect]
fips = fips_sect
base = base_sect
[base_sect]
activate = 1
[algorithm_sect]
default_properties = fips=yes
CNF
