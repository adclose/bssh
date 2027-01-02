# Timing-leak measurement harness

A dudect-style comparison of five bssl operations, to point at candidates for closer study. It is not
a proof either way: a large |t| suggests the two classes' timing distributions differ; a small |t|
does not show the code is constant-time. Nothing here measures a real attacker's setup, branch
predictors, compilers turning branch-free source into branches, or every input path.

## Run

```sh
cd ci/timing
blood run --release -- all            # every target, default sample counts (~10 s)
blood run --release -- mlkem 20000    # one target, N iterations (classes chosen at random)
blood run --release -- x25519 4000
```

Targets: `x25519`, `p256`, `mlkem`, `mldsa44`, `mldsa87`, `aes`, `controls`, `control-leaky`,
`control-constant`, or `all`. The first argument is the target and an optional second is the number
of measured iterations (split at random between the two classes). Use `--release`.

The two controls calibrate the report: `control-leaky` is an early-exit byte compare (it must show a
large |t|), and `control-constant` is a full-read compare (it should not). If the leaky control does
not stand out on a machine, do not read the other targets' numbers from that run.

## What it does

For each target, `main.blood` builds a pool of inputs before timing: one fixed secret and 64 random
secrets (or valid key/ciphertext pairs, or keys with matching ciphertexts and tags). The pool is
deterministic (SplitMix64).

Then for N iterations it chooses a class at random:

- class 0: the fixed secret;
- class 1: one of the random secrets.

The input and its class are picked before the first timestamp. It times one operation with
`std.perf.now_ns()` around the call, accumulates the two sets, and reports mean nanoseconds for each
class and Welch's t:

    t = (mean0 - mean1) / sqrt(var0 / n0 + var1 / n1)

`stats.blood` holds the arithmetic and `stats_tests.blood` its unit tests. As in dudect, |t| above
about 4.5 after enough samples is worth a look, not a verdict.

## Reading the numbers

What is timed, and what the "secret" is:

| Target | Operation | Secret |
| --- | --- | --- |
| `control-leaky` | early-exit compare of 4096 bytes | the input (should differ) |
| `control-constant` | full-read compare of 4096 bytes | the input |
| `x25519` | `bec.x25519(scalar, peer)` | the 32-byte scalar, fixed peer point |
| `p256-shared` | `bec.p256_shared(scalar, peer)` | the 32-byte scalar, fixed generator point |
| `mlkem768-decap` | `bmlkem.decapsulate(secret, ciphertext)` | the 2400-byte secret key (with its matching ciphertext) |
| `mldsa44-sign`, `mldsa87-sign` | `bmldsa.sign(level, seed, context, message, randomness)` | the 32-byte seed and randomness |
| `aes256gcm-open` | `baes.Aes256.new(key)` then `open(iv, aad, ct, tag)` | the 32-byte key |

Caveats to keep in mind when a number is large:

- Class 0 always reads the same memory; class 1 reads one of 64 entries spread over the pool. Cache
  locality alone can make class 1 slower, with no secret-dependent branch involved. That is a
  plausible explanation for a small systematic t on a large key such as ML-KEM's, but this harness
  does not distinguish the two.
- ML-DSA signing has rejection sampling prescribed by FIPS 204, so the number of iterations depends
  on the chosen seed: a fixed seed always takes the same number of iterations, while random seeds
  vary. A large |t| there is expected and is not by itself a side-channel.
- Timing is from one process on one machine, with no pinning, no cache flushing and no per-op
  isolation beyond the two clock reads around the operation. Compiler code generation is not
  inspected.

## Files

- `main.blood`: target measurements and the command-line entry point.
- `stats.blood`: the accumulators and Welch's t.
- `stats_tests.blood`: unit tests for the statistics.
