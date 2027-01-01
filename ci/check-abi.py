"""Checks keys/ffi.blood against the real C headers: for every function, the number of arguments,
what each one is (pointer, 32-bit, 64-bit, double), which libcrypto object a handle points to, and
what comes back. Blood trusts these declarations, so a wrong one would corrupt memory.

Usage: check-abi.py <openssl-include-dir>   (needs clang; CLANG or BLOOD_CC names it)"""
import json
import os
import re
import subprocess
import sys

HEADERS = ['openssl/bn.h', 'openssl/evp.h', 'openssl/param_build.h', 'openssl/params.h', 'openssl/rand.h',
           'sched.h', 'stdlib.h', 'sys/resource.h', 'sys/statvfs.h', 'time.h', 'unistd.h']
HANDLES = {'Md': 'EVP_MD', 'MdCtx': 'EVP_MD_CTX', 'PKey': 'EVP_PKEY', 'PCtx': 'EVP_PKEY_CTX',
           'Cipher': 'EVP_CIPHER', 'CCtx': 'EVP_CIPHER_CTX', 'Bld': 'OSSL_PARAM_BLD', 'Params': 'OSSL_PARAM',
           'Bn': 'BIGNUM'}
# What a `mut x: T` parameter must point to.
OUT = {'Size': ['size_t', 'unsigned long'], 'Int': ['int', 'unsigned int'], 'Timespec': ['struct timespec'],
       'Rusage': ['struct rusage'], 'LoadAvg': ['double'], 'StatVfs': ['struct statvfs'],
       'Option<PKey>': ['EVP_PKEY *'], 'Option<Bn>': ['BIGNUM *']}


def split_params(text):
    parts, depth, start = [], 0, 0
    for i, ch in enumerate(text):
        depth += ch in '<[('
        depth -= ch in '>])' and text[i - 1:i + 1] != '->'
        if ch == ',' and depth == 0:
            parts.append(text[start:i])
            start = i + 1
    parts.append(text[start:])
    return [p.strip() for p in parts if p.strip()]


def lower(param):
    """The C arguments one Blood parameter becomes, as (kind, pointee or None)."""
    flat = param.startswith('@ptr ')
    param = param.removeprefix('@ptr ')
    mut = param.startswith('mut ')
    name, kind = param.removeprefix('mut ').split(': ', 1)
    if kind in ('[u8]', 'Option<[u8]>'):
        return [('ptr', None)] if flat else [('ptr', None), ('w64', None)]
    if mut:
        return [('ptr', OUT[kind])]
    bare = re.sub(r'^Option<(.*)>$', r'\1', kind)
    if bare in HANDLES:
        return [('ptr', [HANDLES[bare]])]
    if bare == 'std.ffi.CStr':
        return [('ptr', ['char'])]
    return [({'i32': 'w32', 'u64': 'w64', 'f64': 'f64'}[kind], None)]


def classify(c_type):
    c_type = c_type.strip()
    if '*' in c_type or '[' in c_type:
        return 'ptr'
    if c_type in ('int', 'unsigned int', 'clockid_t') or c_type.startswith('enum '):
        return 'w32'
    if c_type in ('long', 'unsigned long', 'long long', 'unsigned long long'):
        return 'w64'
    return {'double': 'f64', 'void': 'void'}.get(c_type, 'other:' + c_type)


def pointee(c_type):
    t = re.sub(r'\b(const|restrict|__restrict|volatile)\b', '', c_type)
    t = re.sub(r'\[[^\]]*\]$', '*', t.strip()).strip()
    assert t.endswith('*'), c_type
    return ' '.join(t[:-1].split())


def c_prototypes(include, wanted):
    source = ''.join('#include <%s>\n' % h for h in HEADERS)
    clang = os.environ.get('CLANG') or os.environ.get('BLOOD_CC') or 'clang'
    out = subprocess.run([clang, '-w', '-D_DEFAULT_SOURCE', '-I', include, '-x', 'c', '-fsyntax-only',
                          '-Xclang', '-ast-dump=json', '-'], input=source, text=True, capture_output=True,
                         check=True).stdout
    found = {}
    for node in json.loads(out)['inner']:
        if node.get('kind') == 'FunctionDecl' and node.get('name') in wanted:
            params = []
            for p in node.get('inner', []):
                if p.get('kind') == 'ParmVarDecl':
                    t = p['type']
                    params.append((t['qualType'], t.get('desugaredQualType', t['qualType'])))
            whole = node['type']['qualType']
            result = whole[:whole.index('(')].strip()
            found[node['name']] = (result, params)
    return found


# Constants written out in the Blood: (file, Blood name or literal, C expression).
CONSTANTS = [('ossl.blood', 'PUBLIC_KEY', 'EVP_PKEY_PUBLIC_KEY'), ('ossl.blood', 'KEYPAIR', 'EVP_PKEY_KEYPAIR'),
             ('ossl.blood', 'AEAD_GET_TAG', 'EVP_CTRL_AEAD_GET_TAG'),
             ('ossl.blood', 'AEAD_SET_TAG', 'EVP_CTRL_AEAD_SET_TAG'),
             ('entropy.blood', 'CLOCK_REALTIME', 'CLOCK_REALTIME'),
             ('entropy.blood', 'CLOCK_MONOTONIC_RAW', 'CLOCK_MONOTONIC_RAW')]
NAMES = {'group': 'OSSL_PKEY_PARAM_GROUP_NAME', 'seed': 'OSSL_PKEY_PARAM_ML_DSA_SEED',
         'priv': 'OSSL_PKEY_PARAM_PRIV_KEY', 'pub': 'OSSL_PKEY_PARAM_PUB_KEY',
         'context-string': 'OSSL_SIGNATURE_PARAM_CONTEXT_STRING'}


def check_values(root, include):
    """Constants, parameter names and struct sizes, as compile-time assertions."""
    lines = ['#include <%s>' % h for h in HEADERS + ['openssl/core_names.h']]

    def same(a, b, why):
        lines.append('_Static_assert(%s == %s, "%s");' % (a, b, why))

    for file, name, expr in CONSTANTS:
        text = open(os.path.join(root, 'keys', file)).read()
        value = re.search(r'^const %s: i32 = (\w+)$' % name, text, re.M).group(1)
        same(value, expr, '%s in %s' % (name, file))
    ossl = open(os.path.join(root, 'keys/ossl.blood')).read()
    used = set(re.findall(r'(?:push_\w+\(b|get_\w+_param\(k), c"([\w-]+)"', ossl))
    used |= set(re.findall(r'from_octets\(\w+, c"([\w-]+)"', ossl)) | set(re.findall(r'from_octets\(c"[\w-]+", c"([\w-]+)"', ossl))
    if used != set(NAMES):
        sys.exit('check-abi: parameter names in ossl.blood are %s; update NAMES' % sorted(used))
    for value, macro in NAMES.items():
        lines.append('_Static_assert(__builtin_strcmp("%s", %s) == 0, "%s");' % (value, macro, macro))
    same('OSSL_PKEY_PARAM_ML_KEM_SEED[0]', "'s'", 'the ML-KEM seed name')
    same('sizeof(struct timespec)', 16, 'Timespec')
    same('sizeof(struct rusage)', 144, 'Rusage')
    lines.append('_Static_assert(sizeof(struct statvfs) <= 256, "StatVfs");')
    if sys.platform == 'darwin':
        for name, value in (('CLOCK_MONOTONIC', 6), ('CLOCK_PROCESS_CPUTIME_ID', 12), ('CLOCK_THREAD_CPUTIME_ID', 16)):
            same(name, value, name)
    else:
        for name, value in (('CLOCK_MONOTONIC', 1), ('CLOCK_PROCESS_CPUTIME_ID', 2), ('CLOCK_THREAD_CPUTIME_ID', 3)):
            same(name, value, name)
        same('_SC_AVPHYS_PAGES', 86, '_SC_AVPHYS_PAGES')
    clang = os.environ.get('CLANG') or os.environ.get('BLOOD_CC') or 'clang'
    subprocess.run([clang, '-std=c11', '-D_DEFAULT_SOURCE', '-fsyntax-only', '-Werror', '-Wno-deprecated-declarations',
                    '-I', include, '-x', 'c', '-'], input='\n'.join(lines) + '\n', text=True, check=True)


def main():
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..')
    text = open(os.path.join(root, 'keys/ffi.blood')).read()
    # The whole file, however a declaration is indented: none may go unchecked.
    declared = re.findall(r'^[ \t]*fn \w+\((.*)\)(?: -> (.+?))? = "(\w+)"$', text, re.M)
    lines = sum(1 for line in text.splitlines() if re.match(r'\s*(pub\s+)?fn\s', line))
    symbols = {symbol for _, _, symbol in declared}
    manifest = open(os.path.join(root, 'keys/package.blood')).read()
    allowed = set(re.findall(r'"(\w+)"', manifest[manifest.index('symbols: ['):manifest.index(']', manifest.index('symbols: ['))]))
    if allowed != symbols:
        sys.exit('check-abi: keys/package.blood allows %s, declared are others' % sorted(allowed ^ symbols))
    if not declared or len(declared) != lines:
        sys.exit('check-abi: could not read every declaration in keys/ffi.blood')

    real = c_prototypes(sys.argv[1], {symbol for _, _, symbol in declared})
    bad = []
    for params, result, symbol in declared:
        if symbol not in real:
            bad.append('%s: not declared by the headers' % symbol)
            continue
        c_result, c_params = real[symbol]
        ours = [a for p in split_params(params) for a in lower(p)]
        if len(ours) != len(c_params):
            bad.append('%s: %d arguments here, %d in C' % (symbol, len(ours), len(c_params)))
            continue
        for i, ((kind, to), (written, plain)) in enumerate(zip(ours, c_params), 1):
            if classify(plain) != kind:
                bad.append('%s: argument %d is %s here, %s in C' % (symbol, i, kind, written))
            elif to is not None:
                unqualified = [re.sub(r'\s*\b(restrict|__restrict)\b', '', t).rstrip() for t in (written, plain)]
                names = {pointee(t) for t in unqualified if t.endswith(('*', ']'))}
                if not names & set(to):
                    bad.append('%s: argument %d points to %s in C, not %s' % (symbol, i, written, to))
        want = 'void' if not result else 'ptr' if re.sub(r'^Option<(.*)>$', r'\1', result) in HANDLES else \
            {'i32': 'w32', 'i64': 'w64', 'u64': 'w64'}[result]
        got = classify(c_result)
        if c_result.endswith(('size_t', 'pid_t')):
            got = 'w64' if c_result.endswith('size_t') else 'w32'
        if want != got:
            bad.append('%s: returns %s here, %s in C' % (symbol, want, c_result))
        elif want == 'ptr':
            handle = HANDLES[re.sub(r'^Option<(.*)>$', r'\1', result)]
            if pointee(c_result) != handle:
                bad.append('%s: returns %s in C, not %s *' % (symbol, c_result, handle))
    check_values(root, sys.argv[1])
    for line in bad:
        print('check-abi: ' + line, file=sys.stderr)
    if bad:
        sys.exit(1)
    print('keys/ffi.blood matches %s (%d functions)' % (sys.argv[1], len(declared)))


main()
