# pq-check: is your site post-quantum yet?

> **Release:** first release (v0.1) · **Kind:** CLI · **Owner:** sslab-seth

## Problem

After the December 2026 government and industry warnings, people who run websites and services want to know whether their own domains already use post-quantum key exchange. The existing checkers test one site at a time in a browser, so anyone with a list of domains checks them by hand, can't put the check in CI, and can't ask an AI assistant to do it. They either skip the check or guess.

## Evidence

- 2026-12-01/02: the NSA told owners and vendors of national security systems to move to post-quantum cryptography "immediately"; on 2026-12-03 Amazon, Anthropic, Apple, Cloudflare, Google, Microsoft, OpenAI and Oracle publicly backed the push, and Cloudflare moved its fully-post-quantum target to 2027 (public reporting and the agencies' and companies' own statements).
- Cloudflare already offers a single-site checker; none of the options the owner found handles a list of domains with CI-friendly output (owner's own survey).
- On 2026-12-04, a test handshake from Go 1.27 negotiated hybrid post-quantum key exchange with cloudflare.com, google.com and example.com, and classical X25519 with github.com (owner's own spike). So real sites differ today, and the difference can be measured.
- Assumption: people will look for a tool like this while the news is fresh. Validate by the bet's visitor numbers over 30 days.

## Why build it, and why now

A bulk, scriptable, honest check fills the gap between "one site in a browser" and "nothing". Now: the warnings are this week's biggest security story, so the question is live, and a small tool that answers it is timely. For the owner, it is a public portfolio project: a tested, documented tool that shows security-minded tooling and AI integration. It is not a product or a service offer.

## Users and the job

- **Primary user:** a developer or operator who looks after a handful to a few hundred domains.
- **Job:** When I hear that I should move to post-quantum cryptography, I want to see which of my domains already negotiate it, in one run I can repeat in CI, so I know where I stand without checking each site by hand.
- **Secondary reader:** a hiring manager or engineer reading the repository, who should see a small, honest, well-tested tool.
- **Not for:** anyone looking for a security audit, a compliance verdict or "post-quantum readiness" consulting.

## The bet

- **Hypothesis:** If the owner publishes pq-check v0.1 while the news is fresh, people will find and look at it, because it answers this week's question for more than one site at a time.
- **Signal:** visitors and stars on the public repository, counted from the v0.1 tag.
- **Command:** `go run ./cmd/stats` prints one line, `since <tag date>: visitors=<n> cloners=<n> stars=<n> days_recorded=<d>`, where `visitors` and `cloners` are sums of GitHub's daily unique counts (a person on two days counts twice). GitHub keeps only 14 days of traffic, so each run saves what it saw and adds it to earlier runs. With no token or no history it prints the same line with zeros and says how to turn it on. Phase 1 builds this command.
- **Threshold:** `visitors` at least 50 and `stars` at least 5.
- **Window:** 30 days, starting the day v0.1 is tagged.
- **Wrong if:** `visitors` is under 10 at the end of the window. That means it was built but never shown to anyone.
- **Stretch (tracked by the owner, not by the command):** the owner shares the repository directly in at least 5 messages or applications within the window.

## Outcome

- `pq-check example.com` says, in one line, whether the domain negotiated post-quantum key exchange, and which group, TLS version and certificate signature algorithm it saw.
- A file of domains is checked in one run, with output as a table, JSON or Markdown.
- An opt-in flag makes the run fail when any domain is classical-only, so it can gate CI.
- A README states plainly what the tool measures, how it differs from existing checkers, and its limitations.
- v0.1 is tagged with downloadable binaries for Linux, macOS and Windows.
- Optionally, an AI assistant can run the same checks through an MCP server.

## Invariants

- It checks only the domains the user names: no discovery, no ranges, no crawling.
- Per domain it does one TLS handshake and nothing more: no HTTP request, and no retries beyond one.
- Runs are polite: a limited number of handshakes at once, and a timeout on each.
- It sends nothing anywhere else: no telemetry, no accounts.
- It reports what it measured, never more. "Post-quantum" means the negotiated key-exchange group is a hybrid ML-KEM group. It never claims a site is "secure", "compliant" or "ready".
- Every test runs offline. No test touches the network.

## Acceptance

- [ ] `pq-check` on a domain that negotiates hybrid ML-KEM reports `pq`, the group name and the TLS version; on a classical-only domain it reports `classical` and the group; on an unreachable domain it reports `error` and why, within 10 seconds.
- [ ] A file of 100 domains is checked in one run, with at most 10 handshakes at a time, and the output is valid JSON with `--format json` and a Markdown table with `--format md`.
- [ ] With `--fail-on-classical`, the exit code is non-zero when any domain is classical-only or errors, and zero when all are post-quantum.
- [ ] The README explains what is measured, how the tool differs from single-site checkers, and its limitations, and contains no em dashes.
- [ ] Pushing the v0.1 tag publishes binaries for Linux, macOS and Windows.
- [ ] One command runs every test, and CI runs it on every pull request.

## Phases

The factory files one phase at a time. Each phase leaves the tool working.

### Phase 1: Check one domain

- **Proves:** the tool can tell post-quantum from classical key exchange reliably, and the bet can be measured.
- **Outcome:** `pq-check <domain>` prints one line with the domain, the result (`pq`, `classical` or `error`), the negotiated group and the TLS version. `go run ./cmd/stats` prints the bet's line.
- **Acceptance:**
  - [ ] The tool builds and runs with one command, and checking one domain prints the result line, start to finish.
  - [ ] Offline tests against a local TLS server show `pq` when the server allows only a hybrid ML-KEM group, `classical` when it allows only a classical group, and `error` with a reason when nothing is listening; an unreachable domain gives up within 10 seconds.
  - [ ] `go run ./cmd/stats` exists and prints the bet's line, with zeros and a how-to-turn-it-on message when there is no token or history; running it twice on the same day does not double-count that day.
  - [ ] One command runs every test, and CI runs it on every pull request, on Linux and Windows.
- **Before Phase 2 is filed:** Phase 1 is merged, and running the tool on cloudflare.com and github.com reports `pq` and `classical` respectively (or whatever those sites negotiate that day, matching a separate check).

### Phase 2: Many domains, CI-ready output

- **Proves:** the tool does what single-site checkers can't: a list, in one run, in a form CI and people can read.
- **Outcome:** the user passes several domains or a file (one per line, blank lines and `#` comments ignored) and gets a table, JSON or Markdown, now including the certificate's signature algorithm. `--fail-on-classical` sets the exit code.
- **Acceptance:**
  - [ ] A file of 100 domains is checked with at most 10 handshakes at a time, and one failing domain doesn't stop the rest.
  - [ ] `--format json` prints valid JSON with one entry per domain; `--format md` prints a Markdown table; the default is a readable table.
  - [ ] `--fail-on-classical` exits non-zero when any domain is classical or errors, and zero when all are post-quantum; without the flag the exit code is zero unless the input can't be read.
- **Before Phase 3 is filed:** Phase 2 is merged, and an offline test with a mixed list of local servers produces the expected JSON and exit codes.

### Phase 3: Release v0.1

- **Proves:** someone who isn't the owner can install it, understand what it measures, and trust it.
- **Outcome:** an honest README (what it measures, install, usage, how it differs from existing checkers, limitations, MIT license), downloadable binaries built when a version tag is pushed, and v0.1 tagged.
- **Acceptance:**
  - [ ] The README covers what is measured, install, usage with examples of all three formats, the difference from single-site checkers, and a limitations section (the result reflects what this client offered; servers may answer other clients differently; certificate signatures are informational only). It contains no em dashes.
  - [ ] Pushing a `v*` tag builds and attaches binaries for Linux, macOS and Windows to a GitHub release.
  - [ ] The README's install steps work on a clean machine with only Go installed, and with only a downloaded binary.
- **Before Phase 4 is filed:** Phase 3 is merged, v0.1 is tagged, and its release shows the three binaries.

### Phase 4: Ask your AI assistant (optional)

- **Proves:** the same check works from an AI assistant, which no single-site checker offers.
- **Outcome:** an MCP server mode exposes `check_domain` and `check_domains`, returning the same results as the CLI's JSON. The README shows how to add it to Claude Code.
- **Acceptance:**
  - [ ] Started in MCP mode, the tool lists the two tools, and each returns the same fields as `--format json`.
  - [ ] The same politeness limits apply: at most 10 handshakes at a time, the same timeout.
  - [ ] An offline test drives both tools against local TLS servers.
- **Before the bet's window starts:** the window starts at the v0.1 tag (end of Phase 3); Phase 4 may ship as v0.2 inside the window.

## Non-goals

- A security audit, a compliance verdict, or any "post-quantum readiness" score or service.
- Judging certificates as post-quantum. The signature algorithm is shown for information only.
- Finding domains: no subdomain discovery, IP ranges or crawling.
- Checking anything other than TLS on port 443 by default: no SSH, VPN or mail protocols in v0.1.
- A web page or GUI.
- Telemetry or usage tracking of any kind.

## Open questions

- [ ] Confirm: the stats command keeps its history in a local, uncommitted file on the owner's machine.
- [ ] Confirm: 10 handshakes at a time and a 10-second timeout are the politeness defaults.
- [ ] Confirm: the MCP server is optional Phase 4 and may ship as v0.2, keeping v0.1 inside the spec's ~6-hour time box.
- [ ] Pinning the repository on github.com/sslab-seth and adding it to the profile README's featured table are done by the owner after v0.1, outside the factory.
