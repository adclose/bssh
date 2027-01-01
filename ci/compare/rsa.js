// Writes bssl/rsa's tests from what Node's crypto (OpenSSL) produces.
const c = require('crypto'), fs = require('fs')
const root = require('path').join(__dirname, '..', '..') + '/'
const b64u = s => Buffer.from(s, 'base64url').toString('hex')
const hx = b => b.toString('hex')
const num = b => BigInt('0x' + b.toString('hex'))
const be = (v, n) => Buffer.from(v.toString(16).padStart(2 * n, '0'), 'hex')

// Modular inverse by extended Euclid, for the blinding factor's inverse mod the (composite) modulus.
function inv(a, m) { let [old_r, r, old_s, s] = [a, m, 1n, 0n]; while (r) { const q = old_r / r; [old_r, r] = [r, old_r - q * r]; [old_s, s] = [s, old_s - q * s] } return ((old_s % m) + m) % m }

let t = `// Expected values were produced by OpenSSL (through Node's crypto).

namespace brsa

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

// Signing is deterministic (PKCS#1 v1.5), so blinding does not change the output.
priv fn byte_one() -> Vec<u8> {
    let v = Vec.filled(1, 0u8)
    v[0] = 1u8
    v
}

`

for (const bits of [2048, 3072, 4096]) {
  const { privateKey, publicKey } = c.generateKeyPairSync('rsa', { modulusLength: bits })
  const jwk = privateKey.export({ format: 'jwk' })
  const n = b64u(jwk.n), e = b64u(jwk.e), d = b64u(jwk.d)
  const k = n.length / 2
  const long = Buffer.alloc(70, 7)
  const theirs = {}
  for (const [label, msg] of [['short', Buffer.from('sample')], ['long', long]]) {
    for (const hash of ['sha256', 'sha512']) {
      const sig = c.sign(hash, msg, privateKey)
      if (!c.verify(hash, msg, publicKey, sig)) throw new Error('OpenSSL refuses its own signature')
      theirs[label + hash] = sig
    }
  }
  // Blinding factor r (a fixed value) and its inverse mod n.
  const r = 5n
  const rInv = inv(r, num(Buffer.from(n, 'hex')))
  const bad = Buffer.from(theirs.shortsha256); bad[bad.length - 1] ^= 1
  // A signature equal to the modulus (>= n) and one of the wrong width.
  const sigN = Buffer.from(n, 'hex')
  const sigLong = Buffer.concat([theirs.shortsha256, Buffer.alloc(1, 1)])
  // Deterministic "random" bytes for the blinding() test.
  const randomBytes = Buffer.alloc(2 * k)
  for (let i = 0; i < 2 * k; i++) randomBytes[i] = (i * 7 + 3) & 255
  t += `test "RSA-${bits} sign and verify match OpenSSL" {
    let .Some(k) = Key.new(bytes("${n}"), bytes("${e}"), bytes("${d}")) else { assert false; return }
    let sample = std.bytes.of_str("sample")
    let long = bytes("${hx(long)}")
    // OpenSSL's own signatures verify with the public operation.
    assert verify_sha256(k, sample, bytes("${hx(theirs.shortsha256)}").view_of())
    assert verify_sha512(k, sample, bytes("${hx(theirs.shortsha512)}").view_of())
    assert verify_sha256(k, long.view_of(), bytes("${hx(theirs.longsha256)}").view_of())
    assert verify_sha512(k, long.view_of(), bytes("${hx(theirs.longsha512)}").view_of())
    assert !verify_sha256(k, sample, bytes("${hx(bad)}").view_of())
    assert !verify_sha512(k, sample, bytes("${hx(theirs.shortsha256)}").view_of())
    assert !verify_sha256(k, long.view_of(), bytes("${hx(theirs.shortsha256)}").view_of())
    // A signature of the wrong width, or one that is not below the modulus, is refused.
    assert !verify_sha256(k, sample, bytes("${hx(sigLong)}").view_of())
    assert !verify_sha256(k, sample, bytes("${hx(sigN)}").view_of())
    // Signing (identity blinding) reproduces OpenSSL's value.
    assert hex(sign_sha256(k, sample, byte_one().view_of(), byte_one().view_of())) == "${hx(theirs.shortsha256)}"
    assert hex(sign_sha512(k, sample, byte_one().view_of(), byte_one().view_of())) == "${hx(theirs.shortsha512)}"
    assert hex(sign_sha256(k, long.view_of(), byte_one().view_of(), byte_one().view_of())) == "${hx(theirs.longsha256)}"
    assert hex(sign_sha512(k, long.view_of(), byte_one().view_of(), byte_one().view_of())) == "${hx(theirs.longsha512)}"
    // Real blinding gives the same signature, and a wrong r/r_inv pair is refused.
    let .Some(same) = sign_sha256(k, sample, bytes("${hx(be(r, k))}"), bytes("${hx(be(rInv, k))}")) else { assert false; return }
    assert hex(.Some(same.clone())) == "${hx(theirs.shortsha256)}"
    assert sign_sha256(k, sample, bytes("${hx(be(r, k))}"), bytes("${hx(be(r, k))}")) is .None
    // A public-only key verifies but cannot sign.
    let .Some(pubk) = Key.new_public(bytes("${n}"), bytes("${e}")) else { assert false; return }
    assert verify_sha256(pubk, sample, bytes("${hx(theirs.shortsha256)}").view_of())
    assert sign_sha256(pubk, sample, byte_one().view_of(), byte_one().view_of()) is .None
    // blinding() turns caller-supplied random bytes into a valid r, r_inv pair.
    let random = bytes("${hx(randomBytes)}")
    let .Some((br, br_inv)) = blinding(k, random.view_of()) else { assert false; return }
    let .Some(prod) = mod_mul(bytes("${n}").view_of(), br.view_of(), br_inv.view_of()) else { assert false; return }
    assert is_one_bytes(prod.view_of())
    assert hex(sign_sha256(k, sample, br.view_of(), br_inv.view_of())) == "${hx(theirs.shortsha256)}"
    assert blinding(k, bytes("01")) is .None
}
`
  // One validation block, on the 2048-bit key only.
  if (bits === 2048) {
    const evenN = Buffer.from(n, 'hex'); evenN[evenN.length - 1] &= 0xfe
    const shortN = be(num(Buffer.from(n, 'hex')) % (2n ** 1024n) | 1n, 128)
    const badE1 = Buffer.from('01', 'hex')
    const evenE = Buffer.from(e, 'hex'); evenE[evenE.length - 1] &= 0xfe
    const longE = Buffer.alloc(16, 3); longE[longE.length - 1] |= 1
    // Exactly n.length + 1 bytes, so it is longer than n whatever size the random d came out.
  const longD = Buffer.alloc(k + 1, 1)
    t += `test "RSA keys are validated on construction" {
    let n = bytes("${n}")
    let e = bytes("${e}")
    let d = bytes("${d}")
    // A good key is accepted; every bad one below is refused.
    assert Key.new(n.view_of(), e.view_of(), d.view_of()) is .Some(_)
    assert Key.new_public(n.view_of(), e.view_of()) is .Some(_)
    // Too small, and even.
    assert Key.new(bytes("${hx(shortN)}"), e.view_of(), d.view_of()) is .None
    assert Key.new(bytes("${hx(evenN)}"), e.view_of(), d.view_of()) is .None
    // e = 1 would let anyone forge, and even e is refused; a long e is refused (and must not trap).
    assert Key.new(n.view_of(), bytes("${hx(badE1)}"), d.view_of()) is .None
    assert Key.new(n.view_of(), bytes("${hx(evenE)}"), d.view_of()) is .None
    assert Key.new(n.view_of(), bytes("${hx(longE)}"), d.view_of()) is .None
    // d longer than n is refused.
    assert Key.new(n.view_of(), e.view_of(), bytes("${hx(longD)}")) is .None
    // A public key with an empty d verifies but cannot sign.
    let .Some(pubk) = Key.new_public(n.view_of(), e.view_of()) else { assert false; return }
    assert sign_sha256(pubk, std.bytes.of_str("sample"), byte_one().view_of(), byte_one().view_of()) is .None
}
`
  }
}

fs.writeFileSync(root + 'bssl/rsa/rsa_tests.blood', t + '\n')
