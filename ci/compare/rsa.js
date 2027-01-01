// Writes bssl/rsa's tests from what Node's crypto (OpenSSL) produces.
const c = require('crypto'), fs = require('fs')
const root = require('path').join(__dirname, '..', '..') + '/'
const b64u = s => Buffer.from(s, 'base64url').toString('hex')
const hx = b => b.toString('hex')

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

`

for (const bits of [2048, 3072]) {
  const { privateKey, publicKey } = c.generateKeyPairSync('rsa', { modulusLength: bits })
  const jwk = privateKey.export({ format: 'jwk' })
  const n = b64u(jwk.n), e = b64u(jwk.e), d = b64u(jwk.d)
  const msgs = [['short', Buffer.from('sample')], ['long', Buffer.alloc(70, 7)]]
  const verif = {}
  for (const [label, msg] of msgs) {
    for (const hash of ['sha256', 'sha512']) {
      const theirs = c.sign(hash, msg, privateKey)
      if (!c.verify(hash, msg, publicKey, theirs)) throw new Error('OpenSSL refuses its own signature')
      verif[label + hash] = theirs
    }
  }
  // A tampered signature must fail.
  const bad = Buffer.from(verif.shortsha256); bad[bad.length - 1] ^= 1
  t += `test "RSA-${bits} sign and verify match OpenSSL" {
    let n = bytes("${n}")
    let e = bytes("${e}")
    let d = bytes("${d}")
    let k = Key.new(n.view_of(), e.view_of(), d.view_of())
    let sample = std.bytes.of_str("sample")
    // OpenSSL's own signatures verify with the public operation.
    assert verify_sha256(k, sample, bytes("${hx(verif.shortsha256)}").view_of())
    assert verify_sha512(k, sample, bytes("${hx(verif.shortsha512)}").view_of())
    assert verify_sha256(k, bytes("${hx(msgs[1][1])}"), bytes("${hx(verif.longsha256)}").view_of())
    assert verify_sha512(k, bytes("${hx(msgs[1][1])}"), bytes("${hx(verif.longsha512)}").view_of())
    assert !verify_sha256(k, sample, bytes("${hx(bad)}").view_of())
    assert !verify_sha512(k, sample, bytes("${hx(verif.shortsha256)}").view_of())
    assert !verify_sha256(k, bytes("${hx(msgs[1][1])}"), bytes("${hx(verif.shortsha256)}").view_of())
    // Signing reproduces OpenSSL's value (the padding is deterministic).
    assert hex(sign_sha256(k, sample)) == "${hx(verif.shortsha256)}"
    assert hex(sign_sha512(k, sample)) == "${hx(verif.shortsha512)}"
    assert hex(sign_sha256(k, bytes("${hx(msgs[1][1])}"))) == "${hx(verif.longsha256)}"
    assert hex(sign_sha512(k, bytes("${hx(msgs[1][1])}"))) == "${hx(verif.longsha512)}"
    let .Some(own) = sign_sha256(k, sample) else { assert false
        return }
    assert verify_sha256(k, sample, own.view_of())
    assert !verify_sha512(k, sample, own.view_of())
    // A key whose modulus does not fit the padding is refused.
    let tiny = bytes("0101")
    let tinyk = Key.new(tiny.view_of(), e.view_of(), d.view_of())
    assert sign_sha256(tinyk, sample) is .None
    assert !verify_sha256(tinyk, sample, bytes("${hx(verif.shortsha256)}").view_of())
}
`
}

fs.writeFileSync(root + 'bssl/rsa/rsa_tests.blood', t)