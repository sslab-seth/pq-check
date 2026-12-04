# pq-check

Check whether your domains negotiate post-quantum (hybrid ML-KEM) TLS key exchange. One domain or a whole list, with output for people and for CI.

Work in progress: v0.1 is being built. See [PRD.md](PRD.md) for what it will do and what it will not.

## Usage (so far)

```
go run ./cmd/pq-check example.com
```

It performs one TLS handshake to `example.com:443` (giving up after 10 seconds) and prints one tab-separated line: the domain, the result (`pq`, `classical` or `error`), the negotiated key-exchange group and the TLS version. `pq` means the group is a hybrid ML-KEM group such as `X25519MLKEM768`. For `error`, the group and version are `-` and the line ends with the reason.

The result describes this one handshake from Go's TLS client, nothing more.

## License

MIT
