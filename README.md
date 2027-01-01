# bssh-bssl

Two unofficial translations into [Blood](https://github.com/anomalyco/blood):

- **bssh**, parts of OpenSSH: the rest of this file.
- **bssl**, OpenSSL: just begun, with SHA-2, SHA-3, SHAKE, HMAC, HKDF, PBKDF2, ML-KEM-768, ML-DSA and AES-256 (CTR, GCM) and
the curves X25519, Ed25519, P-256 and P-384. See [PORT-OPENSSL.md](PORT-OPENSSL.md).

The repository was called `bssh`; old links still resolve.

## bssh

An **unofficial** translation of parts of [OpenSSH](https://www.openssh.com/) into
[Blood](https://github.com/anomalyco/blood). Not affiliated with or endorsed by the OpenSSH project.
Translated from `openssh-portable` at `ff2488f5da81687e579b8ff3152755a85b82b4d0`.

**Early work.** The pieces of an SFTP-only SSH server are here and work with OpenSSH's `sftp`, but
there is no network listener and no disk or cloud storage, so it is not a server you can run as it
is. What exists:

| Package | Contents | Needs |
| --- | --- | --- |
| `bssh` (`wire/`) | Wire buffer (`sshbuf`) and error codes | Nothing: `caps: []`, no C |
| `sshkey` (`keys/`) | Post-quantum keys, certificates, key files, `authorized_keys` | OpenSSL 3.5+ (`libcrypto`), called from Blood |
| `sshtransport` (`transport/`) | Version exchange, packets, key exchange, rekeying. Does no I/O | `sshkey` |
| `sshsftp` (`sftp/`) | SFTP version 3 server over a storage interface you supply. Does no I/O | Nothing: `caps: []`, no C |
| `sshserver` (`server/`) | Login, the session channel and the `sftp` subsystem, joining the two above. Does no I/O | `sshtransport`, `sshsftp` |

**Post-quantum by default.** Algorithms a quantum computer could break are refused unless you turn
them on: see [Classical algorithms](#classical-algorithms).

The goal is a drop-in replacement for OpenSSH. It is far from that today: there are no `ssh`,
`sshd`, `scp` or `ssh-keygen` programs. See [PORT.md](PORT.md) for the plan. The translation was written with AI assistance (Claude) and has not been
independently reviewed. Do not rely on it for security. Licensed as OpenSSH is; see [LICENCE](LICENCE) and the notice
at the top of each translated file.

## Install

```sh
# the buffer only
blood pkg add https://github.com/adclose/bssh-bssl.git --tag v0.9.0 --path wire --name bssh
# keys (brings bssh with it)
blood pkg add https://github.com/adclose/bssh-bssl.git --tag v0.9.0 --path keys --name sshkey --allow-ffi
# transport: add sshkey first, as above, which approves the foreign calls it brings in
blood pkg add https://github.com/adclose/bssh-bssl.git --tag v0.9.0 --path transport --name sshtransport --allow-ffi
# SFTP server: no foreign calls (brings bssh with it)
blood pkg add https://github.com/adclose/bssh-bssl.git --tag v0.9.0 --path sftp --name sshsftp
# the whole server: add in this order, which approves the foreign calls at each level
blood pkg add https://github.com/adclose/bssh-bssl.git --tag v0.9.0 --path keys --name sshkey --allow-ffi
blood pkg add https://github.com/adclose/bssh-bssl.git --tag v0.9.0 --path transport --name sshtransport --allow-ffi
blood pkg add https://github.com/adclose/bssh-bssl.git --tag v0.9.0 --path server --name sshserver --allow-ffi
blood pkg add https://github.com/adclose/bssh-bssl.git --tag v0.9.0 --path sftp --name sshsftp
# SHA-2 from the OpenSSL translation (not for security use)
blood pkg add https://github.com/adclose/bssh-bssl.git --tag v0.9.0 --path bssl/sha2 --name bsha2
```

`v0.1.0` had the buffer at the repository root and still installs as before.

`sshkey` links the system's `libcrypto`, 3.5 or later: on macOS from Homebrew
(`brew install openssl`), on Linux from the development package (`libssl-dev`). No OpenSSL headers
are needed to build. There is no C code: `keys/ffi.blood` declares the functions called, and
`sh keys/check-abi.sh` checks those declarations against real headers. (`v0.9.0` and earlier compile
a C shim.)

## Work on it

```sh
blood test && blood check && blood lint
sh keys/check-abi.sh            # pass the include directory if not /opt/homebrew/include
```

## Classical algorithms

Off by default. Every function that takes no `sshkey.Algorithms` is post-quantum only. To allow the rest:

```
let allowed = sshkey.Algorithms { classical: true }
let c = sshserver.Connection.new_with(host_keys, allowed)?
let k = sshkey.Key.from_line_with(line, allowed)?
```

- This adds `ssh-ed25519` host and user keys and `curve25519-sha256`. The hybrids are still offered
  first. ECDSA, RSA and classical certificates are not supported yet.
- Peers must still have strict key exchange, so OpenSSH 9.6 or later, or an older one with that fix.
- Traffic exchanged with X25519 alone can be recorded now and read once a quantum computer exists.
- With a FIPS provider enforced, `curve25519-sha256` fails even when allowed: X25519 on its own is not
  approved. A peer that offers only that cannot connect.
- Checked on 2026-12-31 (Linux arm64) with `sftp` from OpenSSH 9.6p1 and from the source commit above:
  3 MB each way, rekeying, and refusal of each classical algorithm when this is off.

## Automated checks

Every pull request is built and tested on Linux (x86-64, arm64) and macOS, and again with a FIPS
provider enforced (`ci/fips-test.sh`; a self-built provider, not a validated configuration). CodeQL
scans the checking tools and workflows; it does not read Blood. [OpenCode](https://opencode.ai) posts a code review and a security review, using DeepSeek V4.1 Flash 1214 (TEE) through OpenRouter. Those two need the `OPENROUTER_API_KEY`
repository secret, do not run for forks, can only read files, and only comment: they do
not replace review by a person.

All of these checks must pass before a merge into `main`; only an administrator can override them.
A passing review check means the review ran, not that it found nothing.
The reviews are skipped for forks and drafts, which GitHub counts as passing, so `AI reviews apply`
fails for them: a pull request from a fork needs review by hand and an administrator's override. A
fork can edit that check, so look for changes under `.github/` before merging one.
Documentation-only changes get no security review. The tests allowed to fail under FIPS are read
from the base branch; the script that reads them and the tests are the pull request's own, so
changes to them need reading.

`FIPS verification` also runs daily. It checks that certificate #5586 is still Active on NIST's site
and that its security policy names the version built here, then builds that version as the policy
says on Debian 12 x86-64, a tested operating environment, and runs the tests there. This is **not** a
FIPS validation of this library, and hosted runners are not the tested hardware.

## Transport

```
let t = sshtransport.Transport.client(trusted_host_key_blob)?   // or Transport.server(host_keys)?
defer t.close()
send(t.take_output())                 // your socket
t.feed(received)?                     // any failure ends the connection
if t.is_ready() { t.send(message)? }  // message type byte, then body
let next = t.next_message()
```

- Key exchange: `mlkem768x25519-sha256` and `mlkem768nistp256-sha256`. Cipher:
  `aes256-gcm@openssh.com`. No compression.
- A client must be given the server's host key, and accepts no other. Certificates are not yet
  accepted as host keys.
- Strict key exchange is required: a peer that does not offer it is refused.
- Keys are replaced after 1 GiB in either direction (`set_rekey_bytes`), when the peer asks, or with
  `start_rekey`. There is no time limit: with no I/O there is no clock, so call `start_rekey` yourself.
- While keys are being replaced, `send` holds up to 1024 messages back.
- It does not limit how long a handshake may take or how many connections exist. The caller must.
- Packet padding comes straight from OpenSSL's generator; the physical sources are sampled for the
  key exchange values, not again for every packet.

Checked against OpenSSH 10.7p1 on 2026-12-29 (macOS arm64), with each key exchange and each host key
type: `ssh` against this server, and this client against `sshd -i`, through key exchange and the
first encrypted messages. Rekeying after login is checked with `sftp` through `sshserver`
(below). The transport has not been tried on Linux.

## SFTP

```
provide { sshsftp.MemoryStorage(now) } {             // or your own `Storage` layer
    let s = sshsftp.Server.new(sshsftp.Options { home: "/home/u", user: "u" })
    defer s.close()
    s.feed(received)?                               // any failure ends the session
    send(s.take_output())                           // then s.feed([])? until nothing comes out
}
```

- Version 3, with OpenSSH's extensions: `posix-rename`, `statvfs`, `fstatvfs`, `hardlink`, `fsync`,
  `lsetstat`, `limits`, `expand-path`, `copy-data`, `home-directory`, `users-groups-by-id`.
- Read-only mode, and allow and deny lists by request name (exact names; OpenSSH takes patterns).
- A backend is a `layer` for the `Storage` service in `sftp/storage.blood`, and declares its own
  capabilities. `MemoryStorage` is the only one here; there is **no disk or cloud backend yet**.
- Every path reaches the backend absolute and normalized, so `..` cannot climb above `/`. It is
  resolved by name, which differs from the kernel when the path goes through a symbolic link.
  **Keeping users inside their own directory, and links inside it, is the backend's job.**
- A backend is told `close` when the client closes a file and `abort` when the session ends first,
  so it can publish only complete uploads.
- Listings show times in UTC. Storage calls block the session.

Checked with OpenSSH 10.7p1's `sftp -D` against `MemoryStorage` on 2026-12-29 (macOS arm64):
uploads and downloads up to 5 MB compared byte for byte, resuming both ways, listing, rename,
symbolic links, `chmod`, `cp`, `df`, `rm` and `rmdir`. Not checked over an SSH connection, against
a real filesystem, or on Linux.

## Server

```
provide { sshkey.Entropy, MyAuth, MyStorage } {
    let c = sshserver.Connection.new(host_keys)?     // one per network connection
    defer c.close()
    send(c.take_output())
    c.feed(received)?                               // any failure ends the connection
    send(c.take_output())                           // then c.feed([])? until nothing comes out
}
```

- **Keeping the host key elsewhere:** build the connection with `Connection.new_external` from
  public keys. When `signature_request` returns something, have it signed, call `sign_reply`, then
  `feed`. The request carries the whole exchange transcript, so a signer need not trust the caller's
  hash. `Auth.accept` gets each login signature and what it covers, so another process can decide.
- `Auth` (`server/auth.blood`) is a service you provide: which methods a user needs, whether a key
  or password is right, what their SFTP session may do, and an audit record of every attempt.
- Public key (the two post-quantum types), password and keyboard-interactive (one hidden question,
  for a one-time code), alone or chained. Six failures end the connection. No certificates or
  `authorized_keys` option enforcement.
- One session channel, and only the `sftp` subsystem: no shell, commands or forwarding.
- Stricter than OpenSSH: a message out of place or a peer that overruns its window is disconnected.
- **There is no clock and no network here.** The caller must accept connections, limit how many
  there are, time out logins and idle sessions, delay or lock out repeated failures, and replace
  keys by time (`rekey`).

Checked with OpenSSH 10.7p1's `sftp` over SSH on 2026-12-29 (macOS arm64), through a test program
using a `ProxyCommand` pipe and `MemoryStorage`: both user key types with both key exchanges,
password, key then password, wrong credentials, 5 MB each way, rekeying started by either side,
and refusal of commands, shells and forwarding. Not checked over a real socket or on Linux.

## Keys

- Generate, sign, verify and fingerprint `ssh-mldsa87-p384` and `ssh-mldsa44-ed25519`.
- Public key lines, and OpenSSH private key files, plain or passphrase-protected.
- Certificates: parse, verify, issue, and check validity and principals. A certificate that verifies
  is only as good as its `signature_key`: **check that it is an authority you trust.**
- `authorized_keys` lines and certificate options. They are parsed; enforcing them is up to you.

A signature is accepted only if both the ML-DSA and the classical half verify.

### Randomness

Randomness comes from OpenSSL's generator, seeded by the operating system. Before each operation
that draws from it, `keys/entropy.blood` samples a randomly chosen set of at least four physical sources
(memory and scheduler timing, clocks, resource use, load, free memory on Linux, free disk, allocator layout)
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
- On 2026-12-31, with the FIPS provider 3.5.9 enforced (`fips=yes`): all 88 tests on macOS arm64
  (OpenSSL 4.1.1) and Linux arm64 (OpenSSL 3.5.10), and OpenSSH interoperability in both directions
  on macOS. Self-built provider, so again **not** a validated configuration.
- Not tested: x86-64, Windows.

### Limits

- Only post-quantum keys, unless `ssh-ed25519` is [turned on](#classical-algorithms). Certificates signed by a classical authority are refused, including
  OpenSSH's own certificate test files.
- Times in `authorized_keys` must end in `Z` or `UTC`; OpenSSH also accepts local time.
- `permitopen` ports are numbers or `*`, not service names.
- Passphrase files with more than 1000 KDF rounds are refused. Files are written with
  `aes256-gcm@openssh.com`; `aes256-ctr` (the `ssh-keygen` default) is also read.
- Unlike OpenSSH, loading a private key also requires it to match its own public key.
- The calls into `libcrypto` (`ffi.blood`, `ossl.blood`) and the entropy sampler (`entropy.blood`) are new code that nobody else has reviewed.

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
