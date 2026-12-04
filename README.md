# pq-check

Check whether your domains negotiate post-quantum (hybrid ML-KEM) TLS key exchange. One domain or a whole list, with output for people and for CI.

Work in progress: v0.1 is being built. See [docs/PRD.md](docs/PRD.md) for what it will do and what it will not.

## Usage (so far)

```
go run ./cmd/pq-check example.com
go run ./cmd/pq-check example.com example.org --file domains.txt
go run ./cmd/pq-check example.com --format json
go run ./cmd/pq-check --file domains.txt --fail-on-classical
go run ./cmd/pq-check --help
```

Name domains as arguments, in files with `--file` (repeatable; one domain per line; blank lines and lines starting with `#` are ignored), or both. For each domain it performs one TLS handshake to `<domain>:443`, giving up after 10 seconds, with at most 10 handshakes at a time. One domain failing never stops the others.

A domain may be pasted as a URL, such as `https://example.com/path` or `example.com:443`: the bare domain is checked and shown. Anything else that is not a domain, such as another port, becomes an `error` row.

By default it prints a table with a header row and one row per domain, in the order given (arguments first, then each file): the domain, the result (`pq`, `classical` or `error`), the negotiated key-exchange group, the TLS version, the certificate's signature algorithm, and for `error` the reason. Empty fields are `-`. `pq` means the group is a hybrid ML-KEM group such as `X25519MLKEM768`. The signature algorithm is shown for information only.

```
DOMAIN          RESULT     GROUP           TLS VERSION  CERT SIGNATURE  REASON
cloudflare.com  pq         X25519MLKEM768  TLS 1.3      ECDSA-SHA256    -
github.com      classical  X25519          TLS 1.3      ECDSA-SHA256    -
```

Each result describes one handshake from Go's TLS client, nothing more.

`--help` (or `-h`) lists every flag and exits 0.

Results, `--help` and `--version` go to stdout. The usage line and every message about a failure go to stderr, so redirecting stdout to a file never captures them.

### Output formats

`--format table|json|md` picks the output; `table` is the default. Any other value prints a message and exits with code 2 before any handshake.

```
go run ./cmd/pq-check cloudflare.com github.com --format json
go run ./cmd/pq-check --file domains.txt --format md >> "$GITHUB_STEP_SUMMARY"
```

`json` prints one object with a `results` list, one entry per domain in the same order as the table:

```json
{
  "results": [
    {
      "domain": "cloudflare.com",
      "result": "pq",
      "group": "X25519MLKEM768",
      "tls_version": "TLS 1.3",
      "cert_signature_algorithm": "ECDSA-SHA256",
      "reason": ""
    }
  ]
}
```

Every entry has all six fields; a field with no value is `""`.

| Field | Meaning |
| --- | --- |
| `domain` | The domain checked, without any `https://`, path or `:443` it was pasted with; for input that is not a domain, the input as given. |
| `result` | `pq`, `classical` or `error`. |
| `group` | The negotiated key-exchange group. |
| `tls_version` | The negotiated TLS version. |
| `cert_signature_algorithm` | The leaf certificate's signature algorithm, for information only. |
| `reason` | Why the check failed, for `error`. |

These names do not change once released; new fields may be added.

`md` prints a Markdown table with the same columns as the default table, ready to paste into an issue or pull request:

```
| DOMAIN | RESULT | GROUP | TLS VERSION | CERT SIGNATURE | REASON |
| --- | --- | --- | --- | --- | --- |
| cloudflare.com | pq | X25519MLKEM768 | TLS 1.3 | ECDSA-SHA256 | - |
| github.com | classical | X25519 | TLS 1.3 | ECDSA-SHA256 | - |
```

### Exit codes

`--fail-on-classical` turns the run into a CI gate. Once the domains are checked, the full output is printed in the chosen format before the process exits, whatever the exit code.

| Code | Meaning |
| --- | --- |
| `0` | The run completed. Without `--fail-on-classical` this holds for any mix of results; with it, every domain was `pq`. |
| `1` | With `--fail-on-classical`, at least one domain was `classical` or `error`. |
| `2` | The input can't be used: an unknown flag or format, an unreadable `--file`, a file with no domains, or no domains at all. It prints a message to stderr and makes no handshakes. |
| `3` | The results could not be written, for example because the disk is full. It prints a message to stderr. |

```
go run ./cmd/pq-check --file domains.txt --format md --fail-on-classical >> "$GITHUB_STEP_SUMMARY"
```

## License

MIT
