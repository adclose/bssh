# bssh

An **unofficial** translation of parts of [OpenSSH](https://www.openssh.com/) into
[Blood](https://github.com/anomalyco/blood). Not affiliated with or endorsed by the OpenSSH project.
Translated from `openssh-portable` at `ff2488f5da81687e579b8ff3152755a85b82b4d0`.

**Early work.** There is no SSH protocol here yet. What exists:

| Package | Contents | Needs |
| --- | --- | --- |
| `bssh` (`wire/`) | Wire buffer (`sshbuf`) and error codes | Nothing: `caps: []`, no C |
| `sshkey` (`keys/`) | Post-quantum keys, certificates, key files, `authorized_keys` | C code and OpenSSL 3.5+ |

See [PORT.md](PORT.md) for the plan. The translation was written with AI assistance (Claude) and has not been
independently reviewed. Do not rely on it for security. Licensed as OpenSSH is; see [LICENCE](LICENCE) and the notice
at the top of each translated file.

## Install

```sh
# the buffer only: no C code
blood pkg add https://github.com/adclose/bssh.git --tag v0.2.0 --path wire --name bssh
# keys (brings bssh with it)
blood pkg add https://github.com/adclose/bssh.git --tag v0.2.0 --path keys --name sshkey --allow-ffi
```

`v0.1.0` had the buffer at the repository root and still installs as before.

`sshkey` links the system's `libcrypto`, 3.5 or later: on macOS from Homebrew
(`brew install openssl`), on Linux from the development package (`libssl-dev`). No OpenSSL headers
are needed to build, because Blood only allows include paths inside a package: `keys/ossl.h`
declares the functions used, and `sh keys/check-abi.sh` checks it against real headers.

## Work on it

```sh
blood test && blood check && blood lint
sh keys/check-abi.sh            # pass the include directory if not /opt/homebrew/include
```

## Keys

- Generate, sign, verify and fingerprint `ssh-mldsa87-p384` and `ssh-mldsa44-ed25519`.
- Public key lines, and OpenSSH private key files, plain or passphrase-protected.
- Certificates: parse, verify, issue, and check validity and principals. A certificate that verifies
  is only as good as its `signature_key`: **check that it is an authority you trust.**
- `authorized_keys` lines and certificate options. They are parsed; enforcing them is up to you.

A signature is accepted only if both the ML-DSA and the classical half verify.

### Randomness

Randomness comes from OpenSSL's generator, seeded by the operating system. Before each operation
that draws from it, `keys/entropy.c` samples a randomly chosen set of at least four physical sources
(memory and scheduler timing, clocks, resource use, load, free memory, free disk, address layout)
and mixes the hash in, credited with zero entropy. It adds to the system's entropy and never
replaces it, because those readings alone can be guessed.

### Secrets in memory

Nothing is wiped automatically: use `defer key.wipe()`, and `zeroize` the key file bytes you read or
get back. The library wipes its own temporary copies. This has not been verified by inspecting
memory, and it cannot cover copies made by the compiler, OpenSSL's own allocations or swap.

### What has been checked

- Against OpenSSH 10.7p1 on 2026-12-28, both directions: signatures, certificates, and plain and
  passphrase-protected key files. Its output is kept as tests.
- macOS arm64 (OpenSSL 4.1.1) and Linux arm64 in a container (Debian, OpenSSL 3.5.10).
- Linux again with the FIPS provider (3.5.4, built from source) as the only algorithm provider.
  That shows the code runs on approved algorithms; it is **not** a validated FIPS configuration.
  `bcrypt_pbkdf`, used for passphrase files, is not an approved algorithm and runs outside the module.
- Not tested: x86-64, Windows.

### Limits

- Only post-quantum keys. Certificates signed by a classical authority are refused, including
  OpenSSH's own certificate test files.
- Times in `authorized_keys` must end in `Z` or `UTC`; OpenSSH also accepts local time.
- `permitopen` ports are numbers or `*`, not service names.
- Passphrase files with more than 1000 KDF rounds are refused. Files are written with
  `aes256-gcm@openssh.com`; `aes256-ctr` (the `ssh-keygen` default) is also read.
- Unlike OpenSSH, loading a private key also requires it to match its own public key.
- `shim.c`, `entropy.c` and `ossl.h` are new C that nobody else has reviewed.

## Differences from the C

| OpenSSH | Here |
| --- | --- |
| Return codes and out parameters | Values, with failures as `SshErr` |
| Parent and child buffers, reference counts | `froms` and `fromb` return read-only copies |
| `_direct` accessors returning pointers | `ptr` and `peek_string` return views; `get_string` returns a copy |
| `sshbuf_free` always zeroes | Call `wipe` or `free`; dropping a buffer does **not** wipe it |
| `sshbuf_reserve` returns a pointer | `reserve` appends zeros; fill them with `poke` |
| `get_stringb` consumes the length before a failed append | Consumes nothing on failure |
| `putb(buf, buf)` returns an error | The borrow checker rejects it at compile time |
| `sshbuf_alloc` and exact allocation sizes | Not exposed |

Values returned by `get*` are yours to wipe.

## Not translated

- `sshbuf_putf`/`putfv`: use string interpolation and `put`.
- `sshbuf_read`, `sshbuf_load_file`, `sshbuf_write_file`, `sshbuf_dump`: this package takes no
  capabilities (`caps: []`), so it does no I/O.
- EC point and `BIGNUM` helpers: these belong with the cryptography, which will call OpenSSL.
