# bssh

An **unofficial** translation of parts of [OpenSSH](https://www.openssh.com/) into
[Blood](https://github.com/anomalyco/blood). Not affiliated with or endorsed by the OpenSSH project.
Translated from `openssh-portable` at `ff2488f5da81687e579b8ff3152755a85b82b4d0`.

**Early work.** There is no SSH protocol here yet. What exists:

| Package | Contents | Needs |
| --- | --- | --- |
| `bssh` (root) | Wire buffer (`sshbuf`) and error codes | Nothing: `caps: []`, no C |
| `sshkey` (`keys/`) | Post-quantum keys `ssh-mldsa87-p384` and `ssh-mldsa44-ed25519` | C code and OpenSSL 3.5+ |
See [PORT.md](PORT.md) for the plan. The translation was written with AI assistance (Claude) and has not been
independently reviewed. Do not rely on it for security. Licensed as OpenSSH is; see [LICENCE](LICENCE) and the notice
at the top of each translated file.

To depend on it:

```sh
blood pkg add github:adclose/bssh@v0.1.0
```

To work on it:

```sh
sh keys/setup-openssl.sh        # copies OpenSSL into keys/vendor
blood test && blood check && blood lint
```

## Keys

Generate, sign, verify, fingerprint, `authorized_keys`-style lines, and unencrypted OpenSSH private
key files. Cryptography is OpenSSL's, reached through `keys/shim.c`; a signature is accepted only if
both the ML-DSA and the classical half verify.

Checked against OpenSSH 10.7p1 in both directions: its signatures verify here (kept as tests in
`keys/interop_tests.blood`), and on 2026-12-28 its `ssh-keygen` read key files written here and
verified signatures made here. OpenSSH's own test keys load with matching fingerprints.

Limits:

- Tested only on macOS arm64 with OpenSSL 3.6.5. The FIPS provider has not been tried.
- `sshkey` works from a clone of this repository. It cannot yet be used as a Git dependency,
  because Blood links only libraries inside the package and OpenSSL is not committed.
- Passphrase-protected key files are refused (`KeyEncrypted`). Certificates are not supported.
- `authorized_keys` options are not parsed.
- Unlike OpenSSH, loading a private key also requires its ML-DSA seed to match its public key.
- `Key.free` wipes the stored secret, but temporary copies made while generating, loading, saving
  and signing are **not** wiped.

## Differences from the C

| OpenSSH | Here |
| --- | --- |
| Return codes and out parameters | Values, with failures as `SshErr` |
| Parent and child buffers, reference counts | `froms` and `fromb` return read-only copies |
| `_direct` accessors returning pointers | `ptr` and `peek_string` return views; `get_string` returns a copy |
| `sshbuf_free` always zeroes | Call `SshBuf.free`; dropping a buffer does **not** wipe it |
| `sshbuf_reserve` returns a pointer | `reserve` appends zeros; fill them with `poke` |
| `get_stringb` consumes the length before a failed append | Consumes nothing on failure |
| `putb(buf, buf)` returns an error | The borrow checker rejects it at compile time |
| `sshbuf_alloc` and exact allocation sizes | Not exposed |

Values returned by `get*`, and temporaries inside the base64 decoder, are not wiped.

## Not translated

- `sshbuf_putf`/`putfv`: use string interpolation and `put`.
- `sshbuf_read`, `sshbuf_load_file`, `sshbuf_write_file`, `sshbuf_dump`: this package takes no
  capabilities (`caps: []`), so it does no I/O.
- EC point and `BIGNUM` helpers: these belong with the cryptography, which will call OpenSSL.
