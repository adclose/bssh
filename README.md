# bssh

An **unofficial** translation of parts of [OpenSSH](https://www.openssh.com/) into
[Blood](https://github.com/anomalyco/blood). Not affiliated with or endorsed by the OpenSSH project.
Translated from `openssh-portable` at `ff2488f5da81687e579b8ff3152755a85b82b4d0`.

**Early work.** Only the wire buffer (`sshbuf`) exists. There is no SSH protocol here yet.
See [PORT.md](PORT.md) for the plan. The translation was written with AI assistance (Claude) and has not been
independently reviewed. Do not rely on it for security. Licensed as OpenSSH is; see [LICENCE](LICENCE) and the notice
at the top of each translated file.

To depend on it:

```sh
blood pkg add github:adclose/bssh@v0.1.0
```

To work on it:

```sh
blood test && blood check && blood lint
```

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
