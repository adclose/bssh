"""Writes bssl/mldsa's tests from what the openssl tool produces."""
import hashlib, os, subprocess, tempfile

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '')
OPENSSL = os.environ.get('OPENSSL', 'openssl')

def message(n, k, c):
    return bytes((i * k + c) & 255 for i in range(n))

def run(*args):
    subprocess.run([OPENSSL, *args], check=True, capture_output=True)

def sha(b):
    return hashlib.sha3_256(b).hexdigest()

t = '''// Keys and signatures here were produced by the openssl tool (deterministic signing), and are compared
// by their SHA3-256.

namespace bmldsa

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
with tempfile.TemporaryDirectory() as d:
    for level in (44, 65, 87):
        seeds = []
        for n in range(3):
            seed = message(32, 5 + 2 * n, level + n)
            msg = message([1, 33, 400][n], 3, n)
            ctx = [b'', b'ssh-mldsa', message(255, 7, 1)][n]
            open(d + '/msg', 'wb').write(msg)
            run('genpkey', '-algorithm', 'ML-DSA-%d' % level, '-pkeyopt', 'hexseed:' + seed.hex(), '-out', d + '/k.pem')
            run('pkey', '-in', d + '/k.pem', '-pubout', '-outform', 'DER', '-out', d + '/pub.der')
            size = {44: 1312, 65: 1952, 87: 2592}[level]
            public = open(d + '/pub.der', 'rb').read()[-size:]
            args = ['pkeyutl', '-sign', '-rawin', '-inkey', d + '/k.pem', '-in', d + '/msg', '-out', d + '/sig', '-pkeyopt', 'deterministic:1']
            if ctx:
                args += ['-pkeyopt', 'hexcontext-string:' + ctx.hex()]
            run(*args)
            sig = open(d + '/sig', 'rb').read()
            mk = lambda b, k, c: 'message(%d, %d, %d).view_of()' % (len(b), k, c)
            context = ['[]', 'std.bytes.of_str("ssh-mldsa")', 'message(255, 7, 1).view_of()'][n]
            seeds.append('''    {
        let seed = message(32, %d, %d)
        let public = public_key(%d, seed.view_of())?
        assert hex(bsha3.sha3_256(public.view_of())) == "%s"
        let zero = Vec.filled(32, 0u8)
        let signature = sign(%d, seed.view_of(), %s, message(%d, 3, %d).view_of(), zero.view_of())?
        assert signature.len() == signature_bytes(%d)?
        assert hex(bsha3.sha3_256(signature.view_of())) == "%s"
        assert verify(%d, public.view_of(), %s, message(%d, 3, %d).view_of(), signature.view_of())
    }
''' % (5 + 2 * n, level + n, level, sha(public), level, context, len(msg), n, level, sha(sig), level, context, len(msg), n))
        t += 'test "ML-DSA-%d matches OpenSSL" {\n%s}\n\n' % (level, ''.join(seeds))

    for level in (44, 65, 87):
        seed, rnd, msg = message(32, 5, level), message(32, 13, 2), message(33, 3, 1)
        open(d + '/msg', 'wb').write(msg)
        run('genpkey', '-algorithm', 'ML-DSA-%d' % level, '-pkeyopt', 'hexseed:' + seed.hex(), '-out', d + '/k.pem')
        run('pkeyutl', '-sign', '-rawin', '-inkey', d + '/k.pem', '-in', d + '/msg', '-out', d + '/sig',
            '-pkeyopt', 'hextest-entropy:' + rnd.hex())
        t += '''test "ML-DSA-%d uses the signing randomness as OpenSSL does" {
    let signature = sign(%d, message(32, 5, %d).view_of(), [], message(33, 3, 1).view_of(), message(32, 13, 2).view_of())?
    assert hex(bsha3.sha3_256(signature.view_of())) == "%s"
}

''' % (level, level, level, sha(open(d + '/sig', 'rb').read()))

t += '''test "bad levels and lengths are refused, and changed signatures at every level" {
    assert (try { public_key(45, message(32, 1, 0).view_of())? }).is_err()
    assert (try { public_key(44, message(31, 1, 0).view_of())? }).is_err()
    assert (try { public_bytes(0)? }).is_err()
    assert public_bytes(44)? == 1312 && public_bytes(65)? == 1952 && public_bytes(87)? == 2592
    assert signature_bytes(44)? == 2420 && signature_bytes(65)? == 3309 && signature_bytes(87)? == 4627
    assert (try { signature_bytes(88)? }).is_err()
    let seed = message(32, 1, 2)
    assert (try { sign(44, seed.view_of(), [], [], message(31, 1, 0).view_of())? }).is_err()
    for level in [65u64, 87] {
        let public = public_key(level, seed.view_of())?
        let signature = sign(level, seed.view_of(), [], seed.view_of(), seed.view_of())?
        let n = signature_bytes(level)?
        assert verify(level, public.view_of(), [], seed.view_of(), signature.view_of())
        assert !verify(45, public.view_of(), [], seed.view_of(), signature.view_of())
        assert !verify(level, public.view_of(), message(256, 1, 0).view_of(), seed.view_of(), signature.view_of())
        for at in [0u64, 100, n - 60, n - 2, n - 1] {
            let bad = signature.clone()
            bad[at] = bad[at] ^ 1u8
            assert !verify(level, public.view_of(), [], seed.view_of(), bad.view_of())
        }
    }
}

'''
t += '''priv fn refused(level: u64, seed: u64, context: u64) -> bool {
    let zero = Vec.filled(32, 0u8)
    try { sign(level, message(seed, 1, 0).view_of(), message(context, 1, 0).view_of(), [], zero.view_of())? }.is_err()
}

test "changed signatures, wrong lengths and bad hints are refused, not trapped" {
    assert refused(45, 32, 0) && refused(44, 31, 0) && refused(44, 32, 256)
    let public = public_key(44, message(32, 1, 2).view_of())?
    let random = message(32, 9, 9)
    let text = message(50, 1, 1)
    let signature = sign(44, message(32, 1, 2).view_of(), [], text.view_of(), random.view_of())?
    assert verify(44, public.view_of(), [], text.view_of(), signature.view_of())
    assert !verify(87, public.view_of(), [], text.view_of(), signature.view_of())
    assert !verify(44, public.view_of(), [1u8], text.view_of(), signature.view_of())
    assert !verify(44, public.view_of(), [], message(50, 1, 2).view_of(), signature.view_of())
    assert !verify(44, public.view_of(), [], text.view_of(), signature.view_of()[0..2419])
    assert !verify(44, public.view_of()[0..1311], [], text.view_of(), signature.view_of())
    // A bit in the challenge, in z, and in each part of the hint.
    for at in [0u64, 31, 32, 1000, 2335, 2336, 2415, 2416, 2419] {
        let bad = signature.clone()
        bad[at] = bad[at] ^ 1u8
        assert !verify(44, public.view_of(), [], text.view_of(), bad.view_of())
    }
    // A level 44 hint area is 80 index bytes, then four cumulative counts.
    let decreasing = signature.clone()
    for i in 2336..2420u64 { decreasing[i] = 0u8 }
    decreasing[2336] = 1u8
    decreasing[2337] = 2u8
    decreasing[2416] = 2u8
    decreasing[2417] = 1u8
    assert !verify(44, public.view_of(), [], text.view_of(), decreasing.view_of())
    let padded = signature.clone()
    padded[2415] = 7u8
    assert padded[2419].to_u64() < 80
    assert !verify(44, public.view_of(), [], text.view_of(), padded.view_of())
    for fill in [0u8, 0xffu8, 80u8] {
        let bad = signature.clone()
        for i in 2336..2420u64 { bad[i] = fill }
        assert !verify(44, public.view_of(), [], text.view_of(), bad.view_of())
    }
}

test "arithmetic mod q agrees with division at its edges" {
    let edges = [0u64, 1, 2, 4095, 4096, 95232, 261888, 4190208, 4190209, 8380415, 8380416]
    for a in edges {
        for b in edges {
            assert mul(a, b) == (a * b) % 8380417
            assert add(a, b) == (a + b) % 8380417
            assert sub(a, b) == (a + 8380417 - b) % 8380417
        }
        assert magnitude(a) == std.num.min(a, 8380417 - a)
    }
    assert reduce((1u64 << 46) - 1) == ((1u64 << 46) - 1) % 8380417
    for level in [44u64, 87] {
        let p = parameters(level)?
        let r = 0u64
        while r < 8380417 {
            let (high, low) = decompose(r, p)
            assert (high * 2 * p.gamma2 + low) % 8380417 == r && magnitude(low) <= p.gamma2
            r = r + 997
        }
        for k in 0..(8380417 - 1) / (2 * p.gamma2) {
            for r in [k * 2 * p.gamma2 + p.gamma2 - 1, k * 2 * p.gamma2 + p.gamma2, k * 2 * p.gamma2 + p.gamma2 + 1] {
                let (high, low) = decompose(r, p)
                assert (high * 2 * p.gamma2 + low) % 8380417 == r && magnitude(low) <= p.gamma2
            }
        }
        for r in 8380417 - p.gamma2 - 2..8380417u64 {
            let (high, low) = decompose(r, p)
            assert (high * 2 * p.gamma2 + low) % 8380417 == r && magnitude(low) <= p.gamma2
        }
    }
}
'''
open(ROOT + 'bssl/mldsa/mldsa_tests.blood', 'w').write(t)
