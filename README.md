# BloodScan

Fast TCP port scanner written in [Blood](https://blood-lang.org): fast port
discovery first, then Nmap handoff, with a long-term post-v1 ambition of
broader Nmap-like coverage.

Status: bootstrapping (Stage 0). Documentation lives in [docs/](docs/README.md):
[implementation plan](docs/implementation-plan.md),
[test plan](docs/test-plan.md),
[AI integration plan](docs/ai-integration-plan.md) and
[future ideas](docs/future-ideas.md).
Terminal UI: optional TTY-only BLOODSCAN ASCII banner (assets/banner.txt,
assets/banner_red.ans, assets/banner_red_16.ans) is planned in
[implementation plan](docs/implementation-plan.md) Section 9.

## Requirements

- Blood 0.0.26 (pinned in `package.blood`)
- Clang 16+ (for native builds)
- Linux x86-64

## Development

```sh
blood check
blood test
blood lint
blood build bloodscan.main -o bloodscan
```

## Roadmap

- **v0.1** — connect scan engine, CLI, terminal output (JSON/NDJSON, `-o FILE`), tests, benchmark baseline
- **v0.2** — raw SYN engine via a small C shim (`AF_PACKET` + BPF)
- **v0.3** — Nmap handoff and pipeline parity
- **v0.4** — IPv6/UDP, hardening, performance and packaging

## Usage Policy

Use BloodScan only on systems and networks you own or have explicit
authorization to test.

## License

[MIT](LICENSE) © 2026 Torres
