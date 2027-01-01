// Writes the AES tests. Expected values come from Node's crypto (OpenSSL).
const c = require('crypto'), fs = require('fs')
const msg = (n, k, o) => Buffer.from(Array.from({length: n}, (_, i) => (i * k + o) & 255))
const call = (n, k, o) => `message(${n}, ${k}, ${o}).view_of()`
const sha = b => c.createHash('sha3-256').update(b).digest('hex')
let t = `// Expected values were produced by OpenSSL (through Node's crypto). Long values are compared by their
// SHA3-256.

namespace baes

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

test "the S-box circuit gives the S-box for all 256 bytes" {
    let digest: Vec<u8> = []
    let at = 0u64
    while at < 256 {
        let bytes: [u8; 64] = [0u8; 64]
        for i in 0..64u64 { bytes[i] = (at + i).to_u8() }
        let q: [u64; 8] = [0u64; 8]
        slice(bytes, mut q)
        sbox(mut q)
        unslice(q, mut bytes)
        for i in 0..64u64 { digest.push(bytes[i]) }
        at = at + 64
    }
    assert hex(bsha3.sha3_256(digest.view_of())) == "SBOX"
}

`
// The S-box from its definition: inverse in GF(2^8), then the affine map.
const gm = (a, b) => { let r = 0; for (let i = 0; i < 8; i++) { if (b & 1) r ^= a; b >>= 1; a = ((a << 1) ^ (a & 128 ? 0x11b : 0)) & 255 } return r }
const rot = (x, n) => ((x << n) | (x >> (8 - n))) & 255
const sbox = Buffer.from(Array.from({length: 256}, (_, x) => {
  let v = 0; for (let y = 1; y < 256; y++) if (gm(x, y) === 1) v = y
  return v ^ rot(v, 1) ^ rot(v, 2) ^ rot(v, 3) ^ rot(v, 4) ^ 0x63 }))
if (sbox[0] !== 0x63 || sbox[0x53] !== 0xed) throw new Error('S-box')
t = t.replace('SBOX', sha(sbox))

const key = msg(32, 7, 1), iv = msg(12, 5, 9)
const sizes = [[0, 0], [0, 4], [1, 0], [15, 4], [16, 16], [17, 20], [63, 4], [64, 0], [65, 33], [1000, 4], [4096, 4]]
t += 'test "GCM matches OpenSSL at the block boundaries" {\n    let k = Aes256.new(' + call(32, 7, 1) + ')\n'
for (const [n, a] of sizes) {
  const e = c.createCipheriv('aes-256-gcm', key, iv); e.setAAD(msg(a, 3, 2))
  const ct = Buffer.concat([e.update(msg(n, 11, 4)), e.final()]), tag = e.getAuthTag()
  t += `    {
        let (ct, tag) = k.seal(${call(12, 5, 9)}, ${call(a, 3, 2)}, ${call(n, 11, 4)})
        assert hex(bsha3.sha3_256(ct.view_of())) == "${sha(ct)}"
        assert hex(tag) == "${tag.toString('hex')}"
        let back = k.open(${call(12, 5, 9)}, ${call(a, 3, 2)}, ct.view_of(), tag.view_of())
        let .Some(plain) = back else { assert false
            return }
        assert plain == message(${n}, 11, 4)
    }
`
}
t += '}\n\n'
t += 'test "CTR matches OpenSSL, including a counter that carries across the block" {\n    let k = Aes256.new(' + call(32, 7, 1) + ')\n'
for (const [n, start] of [[1, msg(16, 1, 0)], [200, msg(16, 13, 2)], [200, Buffer.alloc(16, 255)], [100, Buffer.concat([Buffer.alloc(8), Buffer.alloc(8, 255)])]]) {
  const e = c.createCipheriv('aes-256-ctr', key, start)
  const ct = Buffer.concat([e.update(msg(n, 11, 4)), e.final()])
  const ivs = '[' + Array.from(start, x => x + 'u8').join(', ') + ']'
  t += `    assert hex(bsha3.sha3_256(k.ctr(${ivs}, ${call(n, 11, 4)}).view_of())) == "${sha(ct)}"\n`
}
t += `}

test "GCM's counter wraps in its last four bytes only" {
    let k = Aes256.new(message(32, 7, 1).view_of())
    let zero = Vec.filled(16, 0u8)
    let last: [u8; 16] = [1u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8, 8u8, 9u8, 10u8, 11u8, 12u8, 255u8, 255u8, 255u8, 255u8]
    let first: [u8; 16] = [1u8, 2u8, 3u8, 4u8, 5u8, 6u8, 7u8, 8u8, 9u8, 10u8, 11u8, 12u8, 0u8, 0u8, 0u8, 0u8]
    let want = k.ctr(last, zero.view_of())
    for x in k.ctr(first, zero.view_of()).view_of() { want.push(x) }
    let got: Vec<u8> = []
    stream(k, last, true, Vec.filled(32, 0u8).view_of(), mut got)
    assert got == want
}

// AES-256 with an all-zero key and IV, from the GCM specification's test cases 13 and 14.
test "published GCM vectors" {
    let k = Aes256.new(message(32, 0, 0).view_of())
    let (empty, first) = k.seal(message(12, 0, 0).view_of(), [], [])
    assert empty.len() == 0 && hex(first) == "530f8afbc74536b9a963b4f1c4cb738b"
    let (ct, tag) = k.seal(message(12, 0, 0).view_of(), [], message(16, 0, 0).view_of())
    assert hex(ct) == "cea7403d4d606b6e074ec5d3baf39d18"
    assert hex(tag) == "d0d1c8a799996bf0265b98b5d48ab919"
}

priv fn refused(k: Aes256, iv: Vec<u8>, aad: Vec<u8>, ct: Vec<u8>, tag: Vec<u8>) -> bool {
    k.open(iv.view_of(), aad.view_of(), ct.view_of(), tag.view_of()) is .None
}

test "GCM refuses any change, and a short tag" {
    let k = Aes256.new(message(32, 7, 1).view_of())
    let iv = message(12, 5, 9)
    let aad = message(4, 3, 2)
    let (ct, tag) = k.seal(iv.view_of(), aad.view_of(), message(40, 11, 4).view_of())
    assert !refused(k, iv, aad, ct, tag)
    let bad = tag.clone()
    bad[15] = bad[15] ^ 1u8
    assert refused(k, iv, aad, ct, bad)
    for at in [0u64, 7] {
        let other = tag.clone()
        other[at] = other[at] ^ 1u8
        assert refused(k, iv, aad, ct, other)
    }
    let changed = ct.clone()
    changed[39] = changed[39] ^ 128u8
    assert refused(k, iv, aad, changed, tag)
    assert refused(k, iv, message(4, 3, 3), ct, tag)
    assert refused(k, message(12, 5, 8), aad, ct, tag)
    assert refused(k, iv, aad, ct, message(15, 1, 0))
    k.wipe()
}
`
const root = require('path').join(__dirname, '..', '..') + '/'
fs.writeFileSync(root + 'bssl/aes/aes_tests.blood', t)
