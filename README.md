# pq-check

Are your sites using post-quantum encryption yet?

## What it measures

For each domain, pq-check performs one TLS handshake to `<domain>:443` (with the domain as SNI), gives up after 10 seconds, and runs at most 10 handshakes at a time. It then reports what was negotiated:

- `pq`: the negotiated key-exchange group is a hybrid ML-KEM group, for example `X25519MLKEM768`.
- `classical`: the handshake completed with a group that is not a hybrid ML-KEM group, for example `X25519`.
- `error`: there is no handshake result (the name did not resolve, the connection was refused or timed out, the handshake failed, or the input is not a domain), with the reason.

It reports what it measured and nothing more. It never claims a site is secure, compliant or ready.

## Install

```
go install github.com/sslab-seth/pq-check/cmd/pq-check@latest
```

This needs Go 1.26 or newer.

Or download a prebuilt binary for Linux, macOS or Windows from the [GitHub Releases page](https://github.com/sslab-seth/pq-check/releases).

## Usage

### One domain

```
pq-check cloudflare.com
```

```
DOMAIN          RESULT  GROUP           TLS VERSION  CERT SIGNATURE  REASON
cloudflare.com  pq      X25519MLKEM768  TLS 1.3      ECDSA-SHA256    -
```

Each row shows the domain, the result (`pq`, `classical` or `error`), the negotiated key-exchange group, the TLS version, the certificate's signature algorithm, and for `error` the reason. Empty fields are `-`. The signature algorithm is shown for information only.

### Several domains and `--file`

```
pq-check cloudflare.com github.com
pq-check --file domains.txt
```

```
DOMAIN          RESULT     GROUP           TLS VERSION  CERT SIGNATURE  REASON
cloudflare.com  pq         X25519MLKEM768  TLS 1.3      ECDSA-SHA256    -
github.com      classical  X25519          TLS 1.3      ECDSA-SHA256    -
```

Name domains as arguments, in files with `--file`, or both. `--file` can be repeated; a file has one domain per line, and blank lines and lines starting with `#` are ignored. Rows come in the order given: arguments first, then each file in turn. One domain failing never stops the others.

A domain may be pasted as a URL, such as `https://example.com/path` or `example.com:443`: the bare domain is checked and shown. Anything else that is not a domain, such as another port, becomes an `error` row.

Results, `--help` and `--version` go to stdout. The usage line and every message about a failure go to stderr, so redirecting stdout to a file never captures them.

`--help` (or `-h`) lists every flag and exits 0.

### Output formats

`--format table|json|md` picks the output; `table` is the default. Any other value prints a message and exits with code 2 before any handshake.

`table` is the aligned table shown above.

`json` prints one object with a `results` list, one entry per domain in the same order as the table:

```
pq-check cloudflare.com github.com --format json
```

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
    },
    {
      "domain": "github.com",
      "result": "classical",
      "group": "X25519",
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
pq-check cloudflare.com github.com --format md
```

```
| DOMAIN | RESULT | GROUP | TLS VERSION | CERT SIGNATURE | REASON |
| --- | --- | --- | --- | --- | --- |
| cloudflare.com | pq | X25519MLKEM768 | TLS 1.3 | ECDSA-SHA256 | - |
| github.com | classical | X25519 | TLS 1.3 | ECDSA-SHA256 | - |
```

### In CI

`--fail-on-classical` turns the run into a CI gate: it exits 1 when any domain is `classical` or `error`. Once the domains are checked, the full output is printed in the chosen format before the process exits, whatever the exit code.

```
pq-check --file domains.txt --fail-on-classical
```

In GitHub Actions, the Markdown table can go straight into the job summary:

```
pq-check --file domains.txt --format md --fail-on-classical >> "$GITHUB_STEP_SUMMARY"
```

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | The run completed. Without `--fail-on-classical` this holds for any mix of results; with it, every domain was `pq`. |
| `1` | With `--fail-on-classical`, at least one domain was `classical` or `error`. |
| `2` | The input can't be used: an unknown flag or format, an unreadable `--file`, a file with no domains, or no domains at all. It prints a message to stderr and makes no handshakes. |
| `3` | The output (results, `--help` or `--version`) could not be written, for example because the disk is full. It prints a message to stderr. |

If stdout is a pipe whose reader goes away (for example `| head`), the process ends the usual Unix way (SIGPIPE, exit 141 on Linux and macOS).

## Ask your AI assistant

`pq-check mcp` runs pq-check as a Model Context Protocol (MCP) server over stdin and stdout, so an AI assistant can run the same checks for you.

In Claude Code:

```
claude mcp add pq-check -- pq-check mcp
```

In other MCP clients, add it to the client's server configuration:

```json
{
  "mcpServers": {
    "pq-check": {
      "command": "pq-check",
      "args": ["mcp"]
    }
  }
}
```

`pq-check` must be on your `PATH`; otherwise give the full path to the binary as the command.

The server has two tools:

| Tool | Input | Returns |
| --- | --- | --- |
| `check_domain` | `{"domain": "cloudflare.com"}` | One entry with the six fields described under [Output formats](#output-formats). |
| `check_domains` | `{"domains": ["cloudflare.com", "github.com"]}` | `{"results": [...]}`, the same as `--format json`: one entry per domain, in the order given, with at most 10 handshakes at a time. |

`check_domains` accepts 1 to 100 domains per call. Outside that range it makes no handshakes and returns an error that states the limit; split a longer list across calls.

Then ask, for example:

> Which of these domains already use post-quantum key exchange: cloudflare.com, github.com, example.org?

## How it differs

Cloudflare offers a single-site checker in the browser, and other open-source tools such as `pqready` and `pqcheck` scan source code, dependencies or certificates for post-quantum readiness. pq-check is a single Go binary focused on one question: which hybrid ML-KEM group (if any) each of many domains negotiates, with CI-friendly exit codes and output you can diff. It gives no readiness score.

## Limitations

- The result reflects what this client offered (Go's default key shares). Servers may answer other clients differently.
- One handshake per domain, on port 443 only.
- Certificate signature algorithms are shown for information only.
- It is a measurement tool, not an audit.

## How this was built

pq-check was specified in a PRD and built pull request by pull request with an AI software factory (Archon running the Dynamous community's software factory pack). Every change was reviewed, tested and approved by the owner before it landed. The PRD and design documents are in [`docs/`](docs/), and the factory settings are in [`.archon/`](.archon/).

## Acknowledgments

pq-check was planned and built with [Archon](https://github.com/coleam00/Archon), an open-source AI coding workflow engine, running the [software factory pack](https://github.com/dynamous-community/archon-software-factory) from the [Dynamous](https://dynamous.ai) community, with ideas and support from that community. Thank you to Cole Medin, Rasmus Widing and the Dynamous community for the tooling and the encouragement.

## License

MIT. See [LICENSE](LICENSE).
