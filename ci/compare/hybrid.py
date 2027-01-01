"""Writes keys/hybrid_tests.blood: a known answer for the mlkem768x25519 layout, each half produced by
the openssl tool (which cannot export a key of the hybrid itself)."""
import os, subprocess, tempfile

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '')
OPENSSL = os.environ.get('OPENSSL', 'openssl')


def message(n, k, c):
    return bytes((i * k + c) & 255 for i in range(n))


def run(*args):
    subprocess.run([OPENSSL, *args], check=True, capture_output=True)


with tempfile.TemporaryDirectory() as d:
    def path(name):
        return os.path.join(d, name)

    def read(name):
        return open(path(name), 'rb').read()

    seed, m = message(64, 7, 1), message(32, 11, 0)
    run('genpkey', '-algorithm', 'ML-KEM-768', '-pkeyopt', 'hexseed:' + seed.hex(), '-out', path('k.pem'))
    run('pkey', '-in', path('k.pem'), '-pubout', '-outform', 'DER', '-out', path('k.pub'))
    run('pkeyutl', '-encap', '-inkey', path('k.pub'), '-keyform', 'DER', '-pubin', '-pkeyopt', 'hexikme:' + m.hex(),
        '-out', path('ct'), '-secret', path('ss'))

    def x25519(name, scalar):
        open(path(name), 'wb').write(bytes.fromhex('302e020100300506032b656e04220420') + scalar)
        run('pkey', '-inform', 'DER', '-in', path(name), '-pubout', '-outform', 'DER', '-out', path(name + '.pub'))
        return read(name + '.pub')[-32:]

    mine, theirs = message(32, 5, 3), message(32, 9, 4)
    my_public, their_public = x25519('mine', mine), x25519('theirs', theirs)
    run('pkeyutl', '-derive', '-inkey', path('mine'), '-keyform', 'DER', '-peerkey', path('theirs.pub'),
        '-peerform', 'DER', '-out', path('dh'))
    public = read('k.pub')[-1184:] + my_public
    ciphertext = read('ct') + their_public
    secret = read('ss') + read('dh')

text = '''// The mlkem768x25519 layout against values from the openssl tool (ci/compare/hybrid.py): ML-KEM's part
// comes first in the public key, the private key, the reply and the shared secret.

namespace sshkey

priv fn from_hex(text: str) -> Vec<u8> {
    let raw = std.bytes.of_str(text)
    let v: Vec<u8> = []
    let i = 0u64
    while i + 1 < raw.len() {
        let hi = if raw[i] >= 97u8 { raw[i] - 87u8 } else { raw[i] - 48u8 }
        let lo = if raw[i + 1] >= 97u8 { raw[i + 1] - 87u8 } else { raw[i + 1] - 48u8 }
        v.push(hi * 16u8 + lo)
        i = i + 2
    }
    v
}

test "mlkem768x25519 puts ML-KEM first, as OpenSSL's parts show" {
    let seed: Vec<u8> = []
    for i in 0..64u64 { seed.push(((i * 7 + 1) %% 256).to_u8()) }
    let made = try { bmlkem.keygen(seed.view_of())? }
    let .Ok((_, private)) = made else { assert false
        return }
    // The decapsulation key, then the X25519 scalar.
    for i in 0..32u64 { private.push(((i * 5 + 3) %% 256).to_u8()) }
    let reply = from_hex("%s")
    let want = from_hex("%s")
    let got = Vec.filled(64, 0u8)
    assert crypto_mlkem768x25519_decaps(private.view_of(), reply.view_of(), mut got) == 1i32
    assert got == want
    provide { Entropy } {
        let public = from_hex("%s")
        let sent = Vec.filled(1120, 0u8)
        let shared = Vec.filled(64, 0u8)
        assert crypto_mlkem768x25519_encaps(public.view_of(), mut sent, mut shared) == 1i32
        let back = Vec.filled(64, 0u8)
        assert crypto_mlkem768x25519_decaps(private.view_of(), sent.view_of(), mut back) == 1i32
        assert back == shared
    }
}
''' % (ciphertext.hex(), secret.hex(), public.hex())
open(ROOT + 'keys/hybrid_tests.blood', 'w').write(text)
