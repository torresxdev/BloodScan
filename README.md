# BloodScan

Fast TCP port scanner written in [Blood](https://blood-lang.org): fast port
discovery first (connect + stateless raw SYN), then Nmap handoff, with a
long-term post-v1 ambition of broader Nmap-like coverage.

Status: **Stage 1 (v0.1 Connect engine), Stage 2a (v0.2 Raw L3 SYN engine),
Stage 3 (v0.3 Nmap handoff + TTY banner), and Stage 4 hardening, stress suite,
profiling, SYN benchmarks and release packaging implemented** (see
[BENCHMARKS.md](BENCHMARKS.md), [security notes](docs/security.md) and
[profile notes](docs/profile-notes.md)). Physical-LAN (T3) and loss (B4/T2)
benchmarks remain pending on hardware; raw IPv6 SYN and optional Stage 2b
`AF_PACKET` are deferred post-v1. Raw SYN requires Linux and `CAP_NET_RAW`; on
other systems `--mode auto` falls back to connect.
Documentation lives in [docs/](docs/README.md):
[CLI & output schema](docs/schema.md),
[implementation plan](docs/implementation-plan.md),
[test plan](docs/test-plan.md),
[security & privileges](docs/security.md),
[profiling notes](docs/profile-notes.md),
[AI integration plan](docs/ai-integration-plan.md), and
[future ideas](docs/future-ideas.md).

## Demo

![BloodScan terminal demo: red banner, open-port results, and Nmap handoff](assets/demo.png)

The terminal screenshot shows the red truecolor banner, discovery results,
and automatic Nmap handoff from a single-IP scan. Human mode prints the banner
to stderr, streams `Open` lines and per-host counts to stdout, then hands open
ports to Nmap (`--json`, `--ndjson`, `--quiet`, and `--no-nmap` skip the
handoff). Add `--mode syn` on Linux with `CAP_NET_RAW` for stateless raw L3 SYN
discovery; `--mode auto` selects it when available and otherwise falls back to
connect.

Structured mode skips the banner and Nmap and emits a single JSON document (or
streams NDJSON with `--ndjson`):

```sh
bloodscan 10.10.11.5 -p 22,80,443 --json --no-progress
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
scripts/build-release.sh      # stripped release binary -> dist/bloodscan
bash tests/stress.sh --quick ./bloodscan
```

The stripped release binary can be installed system-wide and granted only the
raw socket capability for SYN mode:

```sh
sudo install -m 0755 dist/bloodscan /usr/local/bin/bloodscan
sudo setcap cap_net_raw+ep /usr/local/bin/bloodscan
```

See [security.md](docs/security.md) for capability caveats, unprivileged
connect mode, and Nmap handoff privileges.

## Roadmap

- **Stage 0.5** — feasibility spike (done — GO)
- **v0.1** — Host-pure connect engine, auto concurrency + backpressure, link-aware defaults, human/JSON/NDJSON (`-o FILE`), TTY progress, rootless netns fixtures, Linux + macOS arm64 CI, benchmarks (done)
- **v0.2** — stateless raw L3 IPv4 SYN engine (Ethernet, `tun0`, loopback; O(1) SipHash cookies; early capability drop) — implemented; optional Stage 2b AF_PACKET fast path deferred post-v1
- **v0.3** — Nmap handoff (human mode only), embedded TTY banner, and CLI polish — implemented
- **v0.4** — stress hardening (C1–C6), malformed-response fuzz corpus, allocation/profile audits (per-probe SYN allocation eliminated), SYN benchmarks, stripped release packaging and `setcap` security docs — implemented; T3 physical LAN and B4/T2 loss benchmarks pending hardware; raw IPv6 SYN deferred post-v1

## Usage Policy

Use BloodScan only on systems and networks you own or have explicit
authorization to test.

## License

[MIT](LICENSE) © 2026 Torres
