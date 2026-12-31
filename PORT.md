# Porting OpenSSH to Blood

A translation of the parts of OpenSSH that a post-quantum server needs, published as a standalone
Blood package. Source: `openssh/openssh-portable` at
`ff2488f5da81687e579b8ff3152755a85b82b4d0` (10.7).

## Contributing it

Blood does not take outside pull requests (its README, checked 2026-12-28). Blood has no central
package registry either, so the contribution is a public Git repository that others add with
`blood pkg add github:<owner>/<repo>@<tag>`, announced in a Blood issue. **Publishing and opening
the issue are done by a person, or with their explicit approval.**

## Rules

- A translation is a derived work: keep each source file's copyright and license notice in the
  translated file, and ship OpenSSH's `LICENCE`. The package is not "OpenSSH" and must not suggest
  it is endorsed by that project.
- Post-quantum only: classical-only algorithms are not ported.
- Cryptography is not translated. OpenSSH calls OpenSSL; so does the port.
- Translate behavior and limits faithfully, in idiomatic Blood. No trap on any input.
- Port OpenSSH's unit tests along with the code.

## Stages

Line counts are C source in the files listed, including parts that will be left out.

| Stage | OpenSSH source | Lines | Notes |
| --- | --- | --- | --- |
| 1 | `sshbuf*`, `ssherr*` | 2,500 | Wire buffers. Unit tests exist |
| 2 | `sshkey*`, `ssh-mldsa*` and friends | 6,900 | Only the two composite types |
| 3 | `packet.c`, `kex*`, `cipher*`, `mac.c` | 9,200 | Only ML-KEM hybrids and AES-256-GCM |
| 4 | `sftp-server.c`, `sftp-common.c` | 2,600 | Over a pluggable storage interface |
| 5 | `auth2*`, `channels.c`, server loop | up to 17,300 | Much is forwarding, shells and PAM: not ported |

The client programs, agent and key tools are out of scope unless asked for.

## Status

Stage 1 translated 2026-12-28 on macOS arm64: `blood test` (21 tests), `check` and `lint` pass.
Stage 2 (`keys/`) translated 2026-12-28, including certificates, passphrase-protected key files and
`authorized_keys` options, interoperating with OpenSSH 10.7p1.

Stage 3 (`transport/`) translated 2026-12-29: `blood test` (60 tests in all), `check` and `lint` pass
on macOS arm64, and the initial key exchange interoperates with OpenSSH 10.7p1 in both directions.
`mac.c` was not needed (AES-GCM authenticates packets). Still to check: rekeying against OpenSSH,
which needs stage 5's user authentication, and Linux.

Stage 4 (`sftp/`) translated 2026-12-29: `blood test` (75 tests in all), `check` and `lint` pass on
macOS arm64, and OpenSSH 10.7p1's `sftp` works against it with the in-memory backend. The system
calls became a `Storage` service; `sftp-realpath.c` was not translated (paths are normalized by
name). There is no disk or cloud backend.

Stage 5 (`server/`) translated 2026-12-29: `blood test` (83 tests in all), `check` and `lint` pass,
and OpenSSH's `sftp` works against it over SSH, including rekeying started by either side. Of
`auth2*`, `channels.c` and `serverloop.c`, only login, one session channel and the `sftp` subsystem
were translated. Remaining outside the five stages: a network listener, storage backends and a
Linux run.

0.6.0 adds what a privilege-separated server needs, after OpenSSH's `monitor.c`: a host key held
outside the connection, and `Auth.accept`. `Auth` implementations must add `accept`, returning true.

Fixed 2026-12-31: under FIPS the client failed on `mlkem768x25519-sha256`, because it did X25519 on
its own. Both sides now do the hybrid as one operation. Nothing changes on the wire.
