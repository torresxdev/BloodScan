# BloodScan — Future Ideas Backlog

Parked ideas and post-v1 candidates. Nothing here is part of v1 scope; v1 is
fast TCP discovery (connect + IPv4 SYN) plus Nmap handoff in human/table mode
(see [implementation-plan.md](implementation-plan.md) and
[schema.md](schema.md)). Use this list to discuss and prioritize later, not as
commitments. Includes proven features from mature scanners and original ideas.

## 1. Proven Scanner Features to Consider (Prior Art)

Implement independently from scratch (clean-room); do not copy third-party
code.

| Idea | Typical implementation in mature scanners | BloodScan adaptation |
| --- | --- | --- |
| **`--nuclei` post-scan** | Runs a subset of nuclei HTTP templates on open ports (single request, status/size/word/regex matchers, regex extractors), no nuclei binary needed, TLS certs unchecked, JSON in script output, limits (16 KB extracted text) | Start with **external nuclei handoff** after discovery: `--nuclei PATH` runs the user's `nuclei` binary/templates against open HTTP(S) ports with explicit args/timeouts/output JSONL; no bundled templates; later consider a small built-in HTTP template subset only if size/security budgets allow |
| **NSE via Nmap** | `--nse`, `--nse-args`, `--nse-path`, `--nse-list`, parse Nmap XML, pass-through `-- -oA` | Extend the v0.3 Nmap handoff with `--nse*` conveniences and optional Nmap XML parsing into JSON (using `std.SecureMap` for external strings); always delegates to installed Nmap |
| **Scripting engine** | External scripts in any language with header metadata (`tags`, `port`/`services`, `call_format`, `timeout`, placeholders `{{ip}}`, `{{port}}`, `{{each_port}}`), parallel hosts, JSON output | Lightweight post-scan hooks with header metadata/placeholders; explicit opt-in; timeouts; JSON output; sandbox/trust warnings; maybe Blood-native hook ABI later |
| **Pipes in/out** | Targets from stdin (`-a -`), `--host-port` streaming `host:port` | Parity: stdin target lists, streaming `--host-port`, NDJSON pipelines; great for chaining into `httpx`/`nmap`/`nuclei` |
| **Extra structured outputs** | CSV/XML (Nmap `-oX` compatible), `--no-overwrite` guard, `-o -` | Keep v1 table/JSON/NDJSON + atomic `-o FILE`; add `--csv`/`--xml` and `--no-overwrite` later |
| **Extended scan controls** | `--closed`, `--stop-after N`, `--interval MS`, `--host-group N`, `--scan-order serial\|random` + `--seed`, `--resolver` | v1 already covers default `1-65535`, `--timeout`, `--tries`, `--concurrency auto`, link-aware `--rate auto`, `--exclude`, `--all-addresses`, `--nmap-path`, `top100`/`top1000`. Add O(1) Feistel/LCG `--scan-order random --seed`, `--closed` (`port_states`), `--stop-after`, `--interval`, `--host-group`, and custom resolver post-v1 |
| **Adaptive timing (`--adaptive`)** | Opt-in per-host timeout shortening, retries, batch reduction, deterministic timing module | Cut from v1 to avoid complexity/contradictions; build deterministic RTT/RTO estimation + pacing + retry budget as post-v1 `--adaptive`, validated offline via `std.sim.NetEnv` and benchmarked against baseline adaptive mode |
| **SOCKS5 proxy** | `--proxy socks5://[user:pass@]host[:port]`, default batch 250, scripts skip, local DNS | Later optional `--proxy socks5://`; document DNS/script behavior |
| **UDP scan** | `--udp` reports ports that answer | Moved out of v1 Stage 4; implement post-v1 with ICMP port-unreachable classification (`closed` vs `open\|filtered`) and safe service-specific payload probes |
| **Host discovery (ICMP/ARP)** | Opt-in pre-scan liveness sweep on local subnets | Moved out of v1 Stage 4; add opt-in ARP/ICMP host discovery post-v1 without slowing explicit-target v1 scans |
| **Raw IPv6 SYN** | Raw IPv6 packet socket / raw L3 IPv6 SYN | Connect IPv6 literals ship in v1 Stage 1; raw L3 IPv6 SYN (kernel handles NDP) is a Stage 4 stretch goal or cleanly post-v1 so it never blocks v1 |
| **MCP server** | Separate optional companion MCP binary using the scanner library | Dedicated `bloodscan-mcp` workspace companion built on `pkg/mcp` (see [ai-integration-plan.md](ai-integration-plan.md)) |
| **TUI** | Optional `--tui` feature | Post-v1 separate `bloodscan-tui` consuming NDJSON; core stays terminal-first |
| **Config file** | TOML config (`~/.config/bloodscan/config.toml`), CLI wins, `--no-config`, `--config-path` | Optional `pkg/config` TOML loader later, CLI precedence, `--no-config`; keep flags-only default in v1 |
| **Accessibility/polish** | `--accessible`, `NO_COLOR`, `--no-banner`, `--no-progress`, clean warnings | `NO_COLOR`, `--no-banner`, `--no-progress`, `--mono`, width guard, and `--quiet` ship in v1; add `--accessible` mode post-v1 |

## 2. Original Future Ideas

- **Post-scan pipelines**: `--after-scan nmap|nuclei|cmd` chain with explicit
  stages, per-stage timeouts, structured combined JSON; opt-in only.
- **Better nuclei integration**: external nuclei JSONL parsing into unified
  result schema; findings summarized on terminal; template profile filters;
  never bundle templates; respect `-H`/proxy/TLS flags; warn on intrusive
  templates.
- **Nmap handoff enrichment**: parse Nmap XML/grepable output into structured
  JSON (`services`, `versions`, `scripts`), optional quick `-sV` default on
  request, timeout/exit-code handling, report passthrough (`-oX/-oA`).
- **Adaptive timing (`--adaptive`)**: deterministic RTT/RTO estimation, adaptive
  rate pacing (token bucket), retry budget, per-host saturation detection;
  offline simulation/model-checking tests (`std.sim.NetEnv` + `pkg/verify`),
  benchmarked against baseline `--adaptive`.
- **O(1) randomized port/host order (`--scan-order random --seed N`)**:
  Feistel/LCG permutation over `hosts × ports` with zero array allocation so
  bursts spread across ports/hosts cleanly.
- **UDP depth**: ICMP unreachable parsing to classify `closed` vs
  `open|filtered`; service-specific payloads; safe rate limits.
- **Evasion / filtering lab options**: source port (`--source-port 53/443/80`),
  TCP options/data length, IP fragmentation, TTL, rate/jitter, decoys; clearly
  for authorized testing; document modern stateful firewall/IDS limits.
- **Native service/version detection (very long-term)**: lightweight banner
  grabbing, TLS/HTTP/SSH probes, protocol fingerprints; eventual OS
  fingerprinting/NSE-compatible engine if we really aim to replace Nmap.
- **Result diffing**: compare two JSON/NDJSON scans (`--diff old.ndjson`) to
  show newly opened/closed ports per host; no database required.
- **Resume/checkpoint file**: optional explicit state file for long scans
  (never a database; absent by default).
- **Scope guard**: `--scope-file`/allowlist of authorized CIDRs + port ranges;
  refuse anything else; audit log.
- **Cross-platform**: macOS connect engine (already portable via `std.sys.Net` +
  `std.sys.Poll`) and BPF SYN later; Windows connect scan.
- **Terminal UI extras**: optional ASCII art animation and full-screen
  interactive dashboard (v1 already ships the static TTY banner and 4×/s
  stderr progress line; companion `bloodscan-tui` stays post-v1).
- **Plugin/extension model**: Blood-native hooks or external commands for
  post-scan actions; keep core small.

## 3. Suggested Priority (Post-v1)

| Priority | Items | Why |
| --- | --- | --- |
| **P1** | Companion `bloodscan-mcp` ([ai-integration-plan.md](ai-integration-plan.md)), `--scan-order random --seed`, `--nuclei` external handoff, NSE/Nmap XML enrichment, stdin/`--host-port` pipes, `--closed`, `--stop-after`, `--interval`, `--host-group`, CSV/XML outputs, TOML config file | High user value, modest complexity, parity with mature scanners or better |
| **P2** | `--adaptive` timing, UDP classification, ICMP/ARP host discovery, raw IPv6 SYN/NDP (if deferred from v0.4), SOCKS5 proxy, evasion lab options, result diff, scope guard, `bloodscan-tui` companion | Differentiation and depth; needs careful test/benchmark budgets |
| **P3** | Native service/version detection, OS fingerprinting, NSE-compatible engine, animated TUI, macOS/Windows SYN | Very large; only after v1 core is proven faster and lighter than the baseline scanner |

## 4. Guardrails for Every Future Feature

- Keep default v1 scan fast and lean: optional features must not add startup
  cost, binary bloat, or extra threads to normal scans; measure with D1–D3.
- Heavy features go in companion workspace binaries (`bloodscan-tui`,
  `bloodscan-ai`, `bloodscan-mcp`, nuclei engine) or explicit opt-in flags.
- No bundled NSE/nuclei templates or untrusted scripts; user supplies paths
  and accepts responsibility; never auto-run intrusive templates.
- Authorized targets only; scope/limits enforced; AI/agents cannot bypass
  validation.
- Every feature gets tests/benchmarks and a clear non-goal check before work
  starts.
