# BloodScan

Fast TCP port scanner written in [Blood](https://blood-lang.org): fast port
discovery first (connect + stateless raw SYN), then Nmap handoff, with a
long-term post-v1 ambition of broader Nmap-like coverage.

Status: **Stage 1 (v0.1 Connect engine), Stage 2a (v0.2 Raw L3 SYN engine) and
Stage 3 (v0.3 Nmap handoff + TTY banner) implemented** (see
[BENCHMARKS.md](BENCHMARKS.md)); next up: **Stage 4 hardening, profiling and
release packaging**. Raw SYN requires Linux and `CAP_NET_RAW`; on other systems
`--mode auto` falls back to connect.
Documentation lives in [docs/](docs/README.md):
[CLI & output schema](docs/schema.md),
[implementation plan](docs/implementation-plan.md),
[test plan](docs/test-plan.md),
[AI integration plan](docs/ai-integration-plan.md), and
[future ideas](docs/future-ideas.md).

## Demo

```text
$ ./bloodscan 10.10.11.5 -p 22,80,443,3306
 ▄▄▄▄     ██▓      ▒█████    ▒█████   ▓█████▄    ██████   ▄████▄    ▄▄▄        ███▄    █
▓█████▄  ▓██▒     ▒██▒  ██▒ ▒██▒  ██▒ ▒██▀ ██▌ ▒██    ▒  ▒██▀ ▀█   ▒████▄      ██ ▀█   █
▒██▒ ▄██ ▒██░     ▒██░  ██▒ ▒██░  ██▒ ░██   █▌ ░ ▓██▄    ▒▓█    ▄  ▒██  ▀█▄   ▓██  ▀█ ██▒
▒██░█▀   ▒██░     ▒██   ██░ ▒██   ██░ ░▓█▄   ▌   ▒   ██▒ ▒▓▓▄ ▄██▒ ░██▄▄▄▄██  ▓██▒  ▐▌██▒
░▓█  ▀█▓ ░██████▒ ░ ████▓▒░ ░ ████▓▒░ ░▒████▓  ▒██████▒▒ ▒ ▓███▀ ░  ▓█   ▓██▒ ▒██░   ▓██░
░▒▓███▀▒ ░ ▒░▓  ░ ░ ▒░▒░▒░  ░ ▒░▒░▒░   ▒▒▓  ▒  ▒ ▒▓▒ ▒ ░ ░ ░▒ ▒  ░  ▒▒   ▓▒█░ ░ ▒░   ▒ ▒
▒░▒   ░  ░ ░ ▒  ░   ░ ▒ ▒░    ░ ▒ ▒░   ░ ▒  ▒  ░ ░▒  ░ ░   ░  ▒      ▒   ▒▒ ░ ░ ░░   ░ ▒░
 ░    ░    ░ ░    ░ ░ ░ ▒   ░ ░ ░ ▒    ░ ░  ░  ░  ░  ░   ░           ░   ▒       ░   ░ ░
 ░           ░  ░     ░ ░       ░ ░      ░           ░   ░ ░             ░  ░          ░
      ░                                ░                 ░
Open 10.10.11.5:22
Open 10.10.11.5:80
Open 10.10.11.5:443
# 10.10.11.5: 3 open, 1 closed, 0 filtered, 0 unknown (0.42 s, connect)

Starting Nmap 7.94 ( https://nmap.org ) at 2026-12-31 15:30 UTC
Nmap scan report for 10.10.11.5
Host is up (0.012s latency).

PORT    STATE  SERVICE
22/tcp  open   ssh
80/tcp  open   http
443/tcp open   https

Nmap done: 1 IP address (1 host up) scanned in 0.52 seconds
```

Human mode prints the banner to stderr, streams `Open` lines and per-host
counts to stdout, then hands open ports to Nmap (`--json`, `--ndjson`,
`--quiet`, and `--no-nmap` skip the handoff). Add `--mode syn` on Linux with
`CAP_NET_RAW` for stateless raw L3 SYN discovery; `--mode auto` selects it when
available and otherwise falls back to connect.

Structured mode skips the banner and Nmap and emits a single JSON document (or
streams NDJSON with `--ndjson`):

```sh
./bloodscan 10.10.11.5 -p 22,80,443 --json --no-progress
```

## Requirements

- Blood 0.0.26 (pinned in `package.blood`)
- Clang 16+ (for native builds)
- Linux x86-64 or macOS 15+ Apple Silicon (arm64)

## Development

```sh
blood check
blood test
blood lint
blood build bloodscan.main -o bloodscan
```

## Roadmap

- **Stage 0.5** — feasibility spike (done — GO)
- **v0.1** — Host-pure connect engine, auto concurrency + backpressure, link-aware defaults, human/JSON/NDJSON (`-o FILE`), TTY progress, rootless netns fixtures, Linux + macOS arm64 CI, benchmarks (done)
- **v0.2** — stateless raw L3 IPv4 SYN engine (Ethernet, `tun0`, loopback; O(1) SipHash cookies; early capability drop) — implemented; optional Stage 2b AF_PACKET fast path pending
- **v0.3** — Nmap handoff (human mode only), embedded TTY banner, and CLI polish — implemented
- **v0.4** — stress hardening (C1–C6), allocation/profile audits, optional raw IPv6 SYN, packaging, and final benchmark report

## Usage Policy

Use BloodScan only on systems and networks you own or have explicit
authorization to test.

## License

[MIT](LICENSE) © 2026 Torres
