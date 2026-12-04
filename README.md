# pq-check

Check whether your domains negotiate post-quantum (hybrid ML-KEM) TLS key exchange. One domain or a whole list, with output for people and for CI.

Work in progress: v0.1 is being built. See [PRD.md](PRD.md) for what it will do and what it will not.

## Usage (so far)

```
go run ./cmd/pq-check example.com
go run ./cmd/pq-check example.com example.org --file domains.txt
```

Name domains as arguments, in files with `--file` (repeatable; one domain per line; blank lines and lines starting with `#` are ignored), or both. For each domain it performs one TLS handshake to `<domain>:443`, giving up after 10 seconds, with at most 10 handshakes at a time. One domain failing never stops the others.

It prints a table with a header row and one row per domain, in the order given (arguments first, then each file): the domain, the result (`pq`, `classical` or `error`), the negotiated key-exchange group, the TLS version, the certificate's signature algorithm, and for `error` the reason. Empty fields are `-`. `pq` means the group is a hybrid ML-KEM group such as `X25519MLKEM768`. The signature algorithm is shown for information only.

```
DOMAIN          RESULT     GROUP           TLS VERSION  CERT SIGNATURE  REASON
cloudflare.com  pq         X25519MLKEM768  TLS 1.3      ECDSA-SHA256    -
github.com      classical  X25519          TLS 1.3      ECDSA-SHA256    -
```

Each result describes one handshake from Go's TLS client, nothing more.

## License

MIT
