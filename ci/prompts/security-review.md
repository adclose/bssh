Do a security review of a pull request to an SSH and SFTP library. Read README.md and PORT.md first.
Head your answer "Security review". Check in particular:

- Memory safety and error paths where Blood calls libcrypto (keys/ffi.blood, ossl.blood, entropy.blood): every length checked before C sees a buffer, declarations matching C, handles freed once, secrets wiped, buffers alive while C holds them.
- Traps (out-of-bounds index, arithmetic overflow) reachable from network or file input.
- Authentication bypass, state machine and downgrade errors.
- Algorithms: classical algorithms must stay refused unless the caller passes
  sshkey.Algorithms { classical: true }, including on every new entry point.
- Path handling in SFTP, unbounded memory or work, and secrets in logs.
- Changes to workflows or CI scripts that widen permissions, expose secrets, run untrusted code,
  unpin a dependency or weaken a test.

Rate each finding Critical, High, Medium or Low, with how it would be exploited. If you find
nothing, say what you checked.
