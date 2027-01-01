"""Writes bssl/sha3's tests from what hashlib and the openssl tool produce."""
import hashlib, os, subprocess
ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '')
OPENSSL = os.environ.get('OPENSSL', 'openssl')
def msg(n): return bytes((i * 7 + 3) & 255 for i in range(n))
t = '''// Expected values come from Python's hashlib, checked against the openssl tool.

namespace bsha3

priv fn hex(data: Vec<u8>) -> str {
    let digits = "0123456789abcdef"
    let out = ""
    for x in data.view_of() {
        std.text.push(mut out, digits[(x >> 4).to_u64()..(x >> 4).to_u64() + 1])
        std.text.push(mut out, digits[(x & 15u8).to_u64()..(x & 15u8).to_u64() + 1])
    }
    out
}

priv fn message(n: u64) -> Vec<u8> {
    let v: Vec<u8> = []
    for i in 0..n { v.push(((i * 7 + 3) % 256).to_u8()) }
    v
}

'''
LENGTHS = [0, 1, 71, 72, 73, 103, 104, 105, 135, 136, 137, 143, 144, 145, 167, 168, 169, 500]
for name in ('sha3_224', 'sha3_256', 'sha3_384', 'sha3_512'):
    t += 'test "%s around every rate boundary" {\n' % name
    for n in LENGTHS:
        want = hashlib.new(name, msg(n)).hexdigest()
        got = subprocess.check_output([OPENSSL, 'dgst', '-' + name.replace('_', '-'), '-binary'], input=msg(n)).hex()
        assert got == want
        t += '    assert hex(%s(message(%d).view_of())) == "%s"\n' % (name, n, want)
    t += '}\n\n'
for bits, rate in (('128', 168), ('256', 136)):
    h = getattr(hashlib, 'shake_' + bits)
    t += 'test "SHAKE%s: input and output around the rate" {\n' % bits
    for n in (0, rate - 1, rate, rate + 1, 500):
        t += '    assert hex(shake%s(message(%d).view_of(), 32)) == "%s"\n' % (bits, n, h(msg(n)).hexdigest(32))
    for out in (0, 1, rate - 1, rate, rate + 1, 3 * rate + 5):
        t += '    assert hex(shake%s(message(5).view_of(), %d)) == "%s"\n' % (bits, out, h(msg(5)).hexdigest(out))
    t += '}\n\n'
    got = subprocess.check_output([OPENSSL, 'dgst', '-shake' + bits, '-xoflen', '64', '-binary'], input=msg(77)).hex()
    assert got == h(msg(77)).hexdigest(64)
whole = msg(600)
t += '''test "absorbing and squeezing in pieces gives the same bytes" {
    let data = message(600)
    for step in [1u64, 7, 71, 136, 137, 599] {
        let k = Keccak.shake256()
        let at = 0u64
        while at < 600 {
            let end = std.num.min(at + step, 600u64)
            k.update(data.view_of()[at..end])
            at = end
        }
        let out: Vec<u8> = []
        while out.len() < 400 {
            for x in k.squeeze(std.num.min(step, 400 - out.len())).view_of() { out.push(x) }
        }
        assert hex(out) == "%s"
        let s = Keccak.sha3_512()
        s.update(data.view_of()[0..step])
        s.update(data.view_of()[step..600])
        assert hex(s.finish()) == "%s"
    }
}
''' % (hashlib.shake_256(whole).hexdigest(400), hashlib.sha3_512(whole).hexdigest())
open(ROOT + 'bssl/sha3/sha3_tests.blood', 'w').write(t)
