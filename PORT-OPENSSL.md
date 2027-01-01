# Porting OpenSSL to Blood

The goal is all of OpenSSL in Blood, in stages. Source: OpenSSL 3.5.9, about 549,000 lines of C
without tests and applications (`crypto/` 341,000, `ssl/` 103,000, `providers/` 70,000). This is
very large. Neither "OpenSSL" nor endorsement by that project is claimed.

## Do not use it for security

- **Not FIPS validated, and it does not inherit OpenSSL's validation.** A validation covers one
  built module. Code rewritten here is outside it. The repository's FIPS checks exercise bssh on
  OpenSSL's provider and say nothing about this code.
- **Not constant-time unless shown to be.** The compiler may turn branch-free source into branches,
  and nobody has measured the binaries.
- Not reviewed independently. Written with AI assistance (Claude).
- **bssh does not use it.** bssh keeps calling the real OpenSSL, and must until a stage here has been
  reviewed and the change is decided on purpose.

## Rules

- **All product code is Blood.** Other code is for testing and validation only. `ci/blood-only.sh`
  enforces it and lists the C still to be replaced.
- A translation is a derived work: keep each file's copyright and license notice and ship the
  Apache 2.0 license (`bssl/LICENSE`).
- Each stage is checked against published test vectors and against OpenSSL itself.
- No trap on any input. No secret-dependent branch or table index.
- Post-quantum by default, as in [PORT.md](PORT.md).

## Stages

| Stage | What | Status |
| --- | --- | --- |
| 1 | SHA-224, SHA-256, SHA-384, SHA-512 (`bssl/sha2/`) | Done |
| 2 | HMAC, HKDF, PBKDF2 (`bssl/mac/`) | Done |
| 3 | SHA-3, SHAKE | |
| 4 | Constant-time helpers, AES-GCM | |
| 5 | Big numbers | |
| 6 | Elliptic curves: X25519, Ed25519, P-256, P-384 | |
| 7 | ML-KEM, ML-DSA, SLH-DSA | |
| 8 | ASN.1, DER, PEM, X.509 | |
| 9 | TLS 1.3 | |
| 10 | EVP and provider interfaces, command-line tool, OpenSSL's own tests | |

Each stage is planned in detail when it starts; the order may change.

## C still in the product

| File | What it does | Replaced by |
| --- | --- | --- |
| `keys/shim.c`, `keys/ossl.h` | calls into OpenSSL's `libcrypto` | stages 2 to 7, an algorithm at a time |
| `keys/entropy.c` | reads machine state to mix into randomness | Blood, not yet started |

Moving an algorithm off `libcrypto` takes it out of the FIPS validated module. Decide that for each
one when its stage is done and reviewed.
