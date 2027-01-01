# Porting OpenSSL to Blood

The goal is all of OpenSSL in Blood, in stages. Source: OpenSSL 3.5.9, about 549,000 lines of C
without tests and applications (`crypto/` 341,000, `ssl/` 103,000, `providers/` 70,000). This is
very large. Neither "OpenSSL" nor endorsement by that project is claimed.

## Read this before relying on it

- **Not FIPS validated.** A validation covers one built module; code rewritten here is outside it.
- **Timing not measured.** The source avoids secret-dependent branches and table indexes, but the
  compiler may turn branch-free source into branches, and nobody has measured the binaries.
- Not reviewed independently. Written with AI assistance (Claude).
- **bssh uses it**, from `v0.10.0`, by the owner's decision of 2026-12-31. OpenSSL is used only to
  compare results in testing.

## Rules

- **All product code is Blood.** Other code is for testing and validation only. `ci/blood-only.sh`
  enforces it.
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
| 3 | SHA-3, SHAKE (`bssl/sha3/`) | Done |
| 4 | Constant-time helpers, AES-GCM (`bssl/aes/`) | AES-256 CTR and GCM done |
| 5 | Big numbers (only what the curves need, in `bssl/ec/`) | Done for the curves |
| 6 | Elliptic curves: X25519, Ed25519, P-256, P-384 (`bssl/ec/`) | Done (P-256: key agreement only; ECDSA on P-384) |
| 7 | ML-KEM, ML-DSA, SLH-DSA (`bssl/mlkem/`: ML-KEM-768; `bssl/mldsa/`: ML-DSA) | ML-KEM-768 and ML-DSA done |
| 8 | ASN.1, DER, PEM, X.509 | |
| 9 | TLS 1.3 | |
| 10 | EVP and provider interfaces, command-line tool, OpenSSL's own tests | |

Each stage is planned in detail when it starts; the order may change.

## What is not Blood

No code of ours. bssh calls eight functions of the C library, for randomness (`keys/ffi.blood`).
