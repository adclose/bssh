"""Writes bssl/mlkem's tests from what the openssl tool produces."""
import hashlib
import os
import subprocess
import tempfile

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '')
OPENSSL = os.environ.get('OPENSSL', 'openssl')


# ---- vectors from OpenSSL ----

def message(n, k, c):
    return bytes((i * k + c) & 255 for i in range(n))


def run(*args):
    subprocess.run([OPENSSL, *args], check=True, capture_output=True)


cases = []
with tempfile.TemporaryDirectory() as d:
    for n in range(4):
        seed = message(64, 7 + 2 * n, 3 * n + 1)
        m = message(32, 11 + 2 * n, n)
        run('genpkey', '-algorithm', 'ML-KEM-768', '-pkeyopt', 'hexseed:' + seed.hex(), '-out', d + '/k.pem')
        run('pkey', '-in', d + '/k.pem', '-pubout', '-outform', 'DER', '-out', d + '/pub.der')
        public = open(d + '/pub.der', 'rb').read()[-1184:]
        run('pkeyutl', '-encap', '-inkey', d + '/pub.der', '-keyform', 'DER', '-pubin', '-pkeyopt', 'hexikme:' + m.hex(),
            '-out', d + '/ct', '-secret', d + '/ss')
        ct, ss = open(d + '/ct', 'rb').read(), open(d + '/ss', 'rb').read()
        bad = bytearray(ct)
        bad[n * 300] ^= 1
        open(d + '/bad', 'wb').write(bytes(bad))
        run('pkeyutl', '-decap', '-inkey', d + '/k.pem', '-in', d + '/bad', '-secret', d + '/rej')
        cases.append((seed, m, public, ct, ss, n * 300, open(d + '/rej', 'rb').read()))


def sha(b):
    return hashlib.sha256(b).hexdigest()


t = '''// Expected values were produced by the openssl tool: the keys from each seed, the ciphertext and secret
// for fixed randomness, and the implicit-rejection secret for a damaged ciphertext. Long values are
// compared by their SHA3-256.

namespace bmlkem

priv fn hex(data: Vec<u8>) -> str {
    let digits = "0123456789abcdef"
    let out = ""
    for x in data.view_of() {
        std.text.push(mut out, digits[(x >> 4).to_u64()..(x >> 4).to_u64() + 1])
        std.text.push(mut out, digits[(x & 15u8).to_u64()..(x & 15u8).to_u64() + 1])
    }
    out
}

priv fn message(n: u64, k: u64, c: u64) -> Vec<u8> {
    let v: Vec<u8> = []
    for i in 0..n { v.push(((i * k + c) % 256).to_u8()) }
    v
}

'''
for n, (seed, m, public, ct, ss, at, rej) in enumerate(cases):
    t += '''test "matches OpenSSL, seed %d" {
    let (public, secret) = keygen(message(64, %d, %d).view_of())?
    assert public.len() == PUBLIC_BYTES && secret.len() == SECRET_BYTES
    assert hex(bsha3.sha3_256(public.view_of())) == "%s"
    let (ct, shared) = encapsulate(public.view_of(), message(32, %d, %d).view_of())?
    assert hex(bsha3.sha3_256(ct.view_of())) == "%s"
    assert hex(shared) == "%s"
    assert hex(decapsulate(secret.view_of(), ct.view_of())?) == "%s"
    ct[%d] = ct[%d] ^ 1u8
    assert hex(decapsulate(secret.view_of(), ct.view_of())?) == "%s"
}

''' % (n, 7 + 2 * n, 3 * n + 1, hashlib.sha3_256(public).hexdigest(), 11 + 2 * n, n, hashlib.sha3_256(ct).hexdigest(),
       ss.hex(), ss.hex(), at, at, rej.hex())
t += '''priv fn keygen_refused(n: u64) -> bool { try { keygen(message(n, 1, 0).view_of())? }.is_err() }

priv fn encapsulate_refused(public: Vec<u8>, m: u64) -> bool {
    try { encapsulate(public.view_of(), message(m, 1, 0).view_of())? }.is_err()
}

priv fn decapsulate_refused(secret: Vec<u8>, ct: u64) -> bool {
    try { decapsulate(secret.view_of(), message(ct, 1, 0).view_of())? }.is_err()
}

test "wrong lengths and malformed keys are refused, not trapped" {
    assert keygen_refused(0) && keygen_refused(63) && keygen_refused(65)
    let (public, secret) = keygen(message(64, 3, 5).view_of())?
    assert encapsulate_refused(message(1183, 1, 0), 32)
    assert encapsulate_refused(public, 31)
    // A coefficient of 4095 is not below q.
    let big = public.clone()
    big[0] = 0xffu8
    big[1] = 0xffu8
    assert encapsulate_refused(big, 32)
    assert decapsulate_refused(secret, 1087)
    assert decapsulate_refused(message(2399, 1, 0), 1088)
    // The stored hash no longer matches the public key.
    let damaged = secret.clone()
    damaged[1200] = damaged[1200] ^ 1u8
    assert decapsulate_refused(damaged, 1088)
}

test "arithmetic mod q agrees with division over its whole range" {
    for a in 0..3329u64 {
        assert compress(a, 1) == ((a * 2 + 1664) / 3329) % 2
        assert compress(a, 4) == ((a * 16 + 1664) / 3329) % 16
        assert compress(a, 10) == ((a * 1024 + 1664) / 3329) % 1024
        assert add(a, 3328) == (a + 3328) % 3329
        assert sub(a, 3328) == (a + 1) % 3329
        assert mul(a, 3328) == (a * 3328) % 3329
    }
    assert reduce(4294967295) == 4294967295 % 3329
}
'''
open(ROOT + 'bssl/mlkem/mlkem_tests.blood', 'w').write(t)
