// Writes bssl/ec's tests from what Node's crypto (OpenSSL) produces.
const c = require('crypto'), fs = require('fs')
const root = require('path').join(__dirname, '..', '..') + '/'

const L = 2n ** 252n + 27742317777372353535851937790883648493n
const N256 = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n
const N384 = 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973n
const N521 = 0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409n
const mod = (a, m) => ((a % m) + m) % m
const pow = (b, e, m) => { let r = 1n; b = mod(b, m); while (e > 0n) { if (e & 1n) r = r * b % m; b = b * b % m; e >>= 1n } return r }
const inv = (a, m) => pow(a, m - 2n, m)

// ---- tests ----
const msg = (n, k, o) => Buffer.from(Array.from({ length: n }, (_, i) => (i * k + o) & 255))
const M = (n, k, o) => `message(${n}, ${k}, ${o}).view_of()`
const hx = b => b.toString('hex')
const be = (v, n) => Buffer.from(v.toString(16).padStart(2 * n, '0'), 'hex')
const num = b => BigInt('0x' + hx(b))
const pk8 = (prefix, seed) => c.createPrivateKey({ key: Buffer.concat([Buffer.from(prefix, 'hex'), seed]), format: 'der', type: 'pkcs8' })
const rawPublic = k => c.createPublicKey(k).export({ format: 'der', type: 'spki' }).subarray(-32)

let t = `// Expected values were produced by OpenSSL (through Node's crypto); the ECDSA signature for a chosen
// nonce was worked out with big integers from OpenSSL's point.

namespace bec

priv fn hex(data: Option<Vec<u8>>) -> str {
    let .Some(bytes) = data else { return "none" }
    let digits = "0123456789abcdef"
    let out = ""
    for x in bytes.view_of() {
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

priv fn bytes(text: str) -> Vec<u8> {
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

test "X25519 matches OpenSSL" {
`
for (let n = 0; n < 4; n++) {
  const a = msg(32, 7 + n, 1 + n), b = msg(32, 13 + n, 5 * n)
  const ka = pk8('302e020100300506032b656e04220420', a), kb = pk8('302e020100300506032b656e04220420', b)
  const shared = c.diffieHellman({ privateKey: ka, publicKey: c.createPublicKey(kb) })
  t += `    assert hex(x25519_public(${M(32, 7 + n, 1 + n)})) == "${hx(rawPublic(ka))}"
    assert hex(x25519(${M(32, 7 + n, 1 + n)}, bytes("${hx(rawPublic(kb))}").view_of())) == "${hx(shared)}"
`
}
t += `    // Points of small order give no secret.
    let zero = Vec.filled(32, 0u8)
    assert x25519(message(32, 1, 1).view_of(), zero.view_of()) is .None
    zero[0] = 1u8
    assert x25519(message(32, 1, 1).view_of(), zero.view_of()) is .None
}

test "X25519 masks the top bit and reduces a u past the field" {
    let scalar = message(32, 7, 1)
    let nine = Vec.filled(32, 0u8)
    nine[0] = 9u8
    let want = hex(x25519_public(scalar.view_of()))
    nine[31] = 128u8
    assert hex(x25519(scalar.view_of(), nine.view_of())) == want
    assert hex(x25519(scalar.view_of(), bytes("f6${'ff'.repeat(30)}7f").view_of())) == want
}

test "Ed25519 matches OpenSSL" {
`
for (const [n, len] of [0, 1, 64, 200].entries()) {
  const seed = msg(32, 3 + n, 9 * n), m = msg(len, 5, 2)
  const k = pk8('302e020100300506032b657004220420', seed), sig = c.sign(null, m, k)
  t += `    {
        assert hex(ed25519_public(${M(32, 3 + n, 9 * n)})) == "${hx(rawPublic(k))}"
        assert hex(ed25519_sign(${M(32, 3 + n, 9 * n)}, ${M(len, 5, 2)})) == "${hx(sig)}"
        assert ed25519_verify(bytes("${hx(rawPublic(k))}").view_of(), ${M(len, 5, 2)}, bytes("${hx(sig)}").view_of())
    }
`
}
{
  const seed = msg(32, 3, 0), m = msg(20, 5, 2), k = pk8('302e020100300506032b657004220420', seed)
  const sig = c.sign(null, m, k), pub = rawPublic(k)
  const s = BigInt('0x' + hx(Buffer.from(sig.subarray(32)).reverse()))
  const high = Buffer.concat([sig.subarray(0, 32), be(s + L, 32).reverse()])
  t += `}

test "Ed25519 refuses changes, an S past the order and bad points" {
    let public = bytes("${hx(pub)}")
    let good = bytes("${hx(sig)}")
    let text = message(20, 5, 2)
    assert ed25519_verify(public.view_of(), text.view_of(), good.view_of())
    for at in [0u64, 31, 32, 63] {
        let bad = good.clone()
        bad[at] = bad[at] ^ 1u8
        assert !ed25519_verify(public.view_of(), text.view_of(), bad.view_of())
    }
    assert !ed25519_verify(public.view_of(), message(20, 5, 3).view_of(), good.view_of())
    // The same signature with S + L.
    assert !ed25519_verify(public.view_of(), text.view_of(), bytes("${hx(high)}").view_of())
    // y = p is not a canonical encoding; y = 2 is on no point.
    assert !ed25519_verify(bytes("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f").view_of(), text.view_of(), good.view_of())
    assert !ed25519_verify(bytes("0200000000000000000000000000000000000000000000000000000000000000").view_of(), text.view_of(), good.view_of())
    assert !ed25519_verify(public.view_of(), text.view_of(), good.view_of()[0..63])
}

test "Ed25519 refuses a sign bit on a zero x" {
    assert decode(bytes("01${'00'.repeat(30)}80").view_of()) is .None
    assert decode(bytes("ec${'ff'.repeat(31)}").view_of()) is .None
}

test "Ed25519 refuses every public key of small order" {
    // R the identity and S zero: accepted without the check whenever [k]A is the identity.
    let forged = bytes("01${'00'.repeat(63)}")
    for encoded in [${['01' + '00'.repeat(31), 'ec' + 'ff'.repeat(30) + '7f', '00'.repeat(32), '00'.repeat(31) + '80',
    '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05',
    '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85',
    'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a',
    'c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa'].map(h => `"${h}"`).join(', ')}] {
        let public = bytes(encoded)
        assert decode(public.view_of()) is .Some(_)
        for n in 0..64u64 { assert !ed25519_verify(public.view_of(), message(n, 1, 1).view_of(), forged.view_of()) }
    }
}
`
}
for (const [name, curve, n, N] of [['p256', 'prime256v1', 32, N256], ['p384', 'secp384r1', 48, N384], ['p521', 'secp521r1', 66, N521]]) {
  t += `\ntest "${name} keys and ECDH match OpenSSL" {\n`
  for (const [i, d] of [be(1n, n), be(2n, n), msg(n, 7, 1), be(N - 1n, n), be(N - 2n, n)].entries()) {
    const a = c.createECDH(curve); a.setPrivateKey(d)
    const bd = n === 66 ? be(0x1fe, n) : msg(n, 11, 3)
    const b = c.createECDH(curve); b.setPrivateKey(bd)
    t += `    assert hex(${name}_public(bytes("${hx(d)}").view_of())) == "${hx(a.getPublicKey())}"
    assert hex(${name}_shared(bytes("${hx(d)}").view_of(), bytes("${hx(b.getPublicKey())}").view_of())) == "${hx(a.computeSecret(b.getPublicKey()))}"
`
  }
  const g = c.createECDH(curve); g.setPrivateKey(msg(n, 7, 1))
  const point = g.getPublicKey(); const off = Buffer.from(point); off[off.length - 1] ^= 1
  t += `    // Zero, the order, a short scalar, and a point that is off the curve.
    assert ${name}_public(bytes("${hx(be(0n, n))}").view_of()) is .None
    assert ${name}_public(bytes("${hx(be(N, n))}").view_of()) is .None
    assert ${name}_public(message(${n - 1}, 1, 1).view_of()) is .None
    assert ${name}_shared(message(${n}, 7, 1).view_of(), bytes("${hx(off)}").view_of()) is .None
    assert ${name}_shared(message(${n}, 7, 1).view_of(), message(${2 * n + 1}, 0, 4).view_of()) is .None
}
`
}
for (const [name, hash, curve, crv, n, N, bits] of [['p256', 'sha256', 'prime256v1', 'P-256', 32, N256, 256], ['p384', 'sha384', 'secp384r1', 'P-384', 48, N384, 384], ['p521', 'sha512', 'secp521r1', 'P-521', 66, N521, 521]]) {
  const d = msg(n, 7, 1)
  // The digest is the raw hash (SHA-512 is 64 bytes for P-521); no caller padding. ECDSA uses its
  // leftmost `bits` bits, which only P-521 (66 bytes = 528 > 521) ever needs to truncate.
  const digest = c.createHash(hash).update('sample').digest()
  // The nonce must be a scalar in [1, n - 1]; P-521's order is only just over 2^520, so a pattern
  // that begins with 0x11 is out of range there. Start small for it, keep the old one elsewhere.
  const kp = n === 66 ? 1 : 5
  const koff = n === 66 ? 1 : 17
  const k = msg(n, kp, koff)
  const q = c.createECDH(curve); q.setPrivateKey(d)
  const kg = c.createECDH(curve); kg.setPrivateKey(k)
  const r = num(kg.getPublicKey().subarray(1, n + 1)) % N
  const s = inv(num(k) % N, N) * mod(num(digest) + r * num(d), N) % N
  const ours = Buffer.concat([be(r, n), be(s, n)])
  const priv = c.createPrivateKey({ key: { kty: 'EC', crv, d: d.toString('base64url'), x: q.getPublicKey().subarray(1, n + 1).toString('base64url'), y: q.getPublicKey().subarray(n + 1).toString('base64url') }, format: 'jwk' })
  if (!c.verify(hash, Buffer.from('sample'), { key: c.createPublicKey(priv), dsaEncoding: 'ieee-p1363' }, ours)) throw new Error('OpenSSL refuses the vector')
  // A digest past the order is truncated to `bits`, not reduced wholesale.
  const bigN = num(Buffer.alloc(n, 255))
  const bigTrunc = n * 8 > bits ? bigN >> BigInt(n * 8 - bits) : bigN
  const bigS = inv(num(k) % N, N) * mod((bigTrunc % N) + r * num(d), N) % N
  const bigSig = Buffer.concat([be(r, n), be(bigS, n)])
  const theirs = c.sign(hash, Buffer.from('sample'), { key: priv, dsaEncoding: 'ieee-p1363' })
  // A 66-byte digest with the top 7 bits (above the 521-bit order) set is truncated, not reduced.
  let truncLine = ''
  if (name === 'p521') {
    const top = Buffer.alloc(66)
    top[0] = 0xff
    for (let i = 1; i < 66; i++) top[i] = (i * 3 + 7) & 255
    const topTrunc = num(top) >> 7n
    const topS = inv(num(k) % N, N) * mod((topTrunc % N) + r * num(d), N) % N
    truncLine = `
    // Top bits set above the order: the digest is truncated to the leftmost 521 bits.
    assert hex(p521_sign(message(66, 7, 1).view_of(), bytes("${hx(top)}").view_of(), message(66, 1, 1).view_of())) == "${hx(Buffer.concat([be(r, 66), be(topS, 66)]))}"
`
  }
  t += `
test "${name} ECDSA signs for a chosen nonce and verifies OpenSSL's signatures" {
    let public = bytes("${hx(q.getPublicKey())}")
    let digest = bytes("${hx(digest)}")
    assert hex(${name}_sign(message(${n}, 7, 1).view_of(), digest.view_of(), message(${n}, ${kp}, ${koff}).view_of())) == "${hx(ours)}"
    assert ${name}_verify(public.view_of(), digest.view_of(), bytes("${hx(ours)}").view_of())
    let theirs = bytes("${hx(theirs)}")
    assert ${name}_verify(public.view_of(), digest.view_of(), theirs.view_of())
    for at in [0u64, ${n - 1}, ${n}, ${2 * n - 1}] {
        let bad = theirs.clone()
        bad[at] = bad[at] ^ 1u8
        assert !${name}_verify(public.view_of(), digest.view_of(), bad.view_of())
    }
    assert !${name}_verify(public.view_of(), message(${n}, 1, 1).view_of(), theirs.view_of())
    assert !${name}_verify(public.view_of(), digest.view_of(), message(${2 * n}, 0, 0).view_of())
    assert ${name}_sign(message(${n}, 7, 1).view_of(), digest.view_of(), message(${n}, 0, 0).view_of()) is .None
    let order = bytes("${hx(be(N, n))}")
    assert ${name}_sign(message(${n}, 7, 1).view_of(), digest.view_of(), order.view_of()) is .None
    assert ${name}_sign(message(${n}, 7, 1).view_of(), message(${n + 1}, 1, 1).view_of(), message(${n}, ${kp}, ${koff}).view_of()) is .None
    // r, then s, set to zero and to the order.
    for from in [0u64, ${n}] {
        for fill in [false, true] {
            let bad = theirs.clone()
            for i in 0..${n}u64 { bad[from + i] = if fill { order[i] } else { 0u8 } }
            assert !${name}_verify(public.view_of(), digest.view_of(), bad.view_of())
        }
    }
    assert !${name}_verify(public.view_of(), digest.view_of(), theirs.view_of()[0..${2 * n - 1}])
    assert !${name}_verify(public.view_of(), message(${n - 1}, 1, 1).view_of(), theirs.view_of())
    assert ${name}_on_curve(public.view_of())
    assert !${name}_on_curve(public.view_of()[0..${2 * n}])
    let off = public.clone()
    off[${2 * n}] = off[${2 * n}] ^ 1u8
    assert !${name}_on_curve(off.view_of())
    // Another point format, a coordinate past the field, and private scalars out of range.
    let compressed = public.clone()
    compressed[0] = 2u8
    assert !${name}_on_curve(compressed.view_of())
    let past = public.clone()
    for i in 1..${n + 1}u64 { past[i] = 255u8 }
    assert !${name}_on_curve(past.view_of())
    assert !${name}_verify(off.view_of(), digest.view_of(), theirs.view_of())
    assert !${name}_verify(public.view_of()[0..${2 * n}], digest.view_of(), theirs.view_of())
    for bad in [message(${n}, 0, 0), order.clone(), message(${n - 1}, 1, 1)] {
        assert ${name}_sign(bad.view_of(), digest.view_of(), message(${n}, ${kp}, ${koff}).view_of()) is .None
        assert ${name}_shared(bad.view_of(), public.view_of()) is .None
    }
    // A digest past the order is truncated to it, not refused.
    let big = bytes("${'ff'.repeat(n)}")
    assert hex(${name}_sign(message(${n}, 7, 1).view_of(), big.view_of(), message(${n}, ${kp}, ${koff}).view_of())) == "${hx(bigSig)}"
${truncLine}}
`
}
fs.writeFileSync(root + 'bssl/ec/ec_tests.blood', t)
