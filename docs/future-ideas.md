# BloodScan — Future Ideas Backlog

Parked ideas and post-v1 candidates. Nothing here is part of v1 scope; v1 is
fast discovery (connect + SYN) plus Nmap handoff. Use this list to discuss and
prioritize later, not as commitments. Includes proven features from mature scanners and some original ideas.

## 1. Proven Scanner Features to Consider (Prior Art)

Implement independently from scratch (clean-room); do not copy third-party
code.

| Idea | Typical implementation in mature scanners | BloodScan adaptation |
| --- | --- | --- |
| **`--nuclei` post-scan** | Runs a subset of nuclei HTTP templates on open ports (single request, status/size/word/regex matchers, regex extractors), no nuclei binary needed, TLS certs unchecked, JSON in script output, limits (16 KB extracted text) | Start with **external nuclei handoff** after discovery: `--nuclei PATH` runs the user's `nuclei` binary/templates against open HTTP(S) ports with explicit args/timeouts/output JSONL; no bundled templates; later consider a small built-in HTTP template subset only if size/security budgets allow |
| **NSE via Nmap** | `--nse`, `--nse-args`, `--nse-path`, `--nse-list`, parse Nmap XML, pass-through `-- -oA` | Extend the v0.3 Nmap handoff with `--nse*` conveniences and optional Nmap XML parsing into JSON; always delegates to installed Nmap |
| **Scripting engine** | External scripts in any language with header metadata (`tags`, `port`/`services`, `call_format`, `timeout`, placeholders `{{ip}}`, `{{port}}`, `{{each_port}}`), parallel hosts, JSON output | Lightweight post-scan hooks with header metadata/placeholders; explicit opt-in; timeouts; JSON output; sandbox/trust warnings; maybe Blood-native hook ABI later |
| **Pipes in/out** | Targets from stdin (`-a -`), `--host-port` streaming `host:port` | Parity: stdin target lists, streaming `--host-port`, NDJSON stream; great for chaining into httpx/nmap/nuclei |
| **Structured outputs** | JSONL/CSV/XML (Nmap `-oX` compatible), atomic files, refuse overwrite without `--overwrite`, `-` prints stdout | Keep terminal-first + `-o FILE`; add `--json`/`--ndjson`/`--csv`/`--xml` later with atomic writes and overwrite guard |
| **Scan controls** | `--closed`, `--stop-after N`, `--interval MS`, `--host-group N`, `--top` (top-1000 list), `--scan-order serial|random`, `--exclude-ports/addresses`, `--resolver`, `--tries`, `--timeout`, `--batch-size` | Adopt the high-value ones: random order, `--stop-after`, `--interval`, `--closed`, `--top`, `--host-group`, custom resolver; keep flags predictable |
| **Adaptive timing** | `--adaptive`: per-host timeout shortening, retries, batch reduction, deterministic timing module, opt-in | Already core in our plan; go further with adaptive v2 (RTT/RTO estimation, pacing, retry budget) and compare against the baseline's adaptive mode |
| **SOCKS5 proxy** | `--proxy socks5://[user:pass@]host[:port]`, default batch 250, scripts skip, local DNS | Later optional `--proxy socks5://`; document DNS/script behavior |
| **UDP scan** | `--udp` reports ports that answer | Later UDP with ICMP-unreachable classification (closed vs open|filtered) and payload probes — better than answer-only UDP scanning |
| **MCP server** | Separate optional companion MCP binary using the scanner library; structured scan/list/version tools with limits/timeouts | We make MCP a first-class, fast, in-process integration (see `ai-integration-plan.md`), not an optional afterthought |
| **TUI** | Optional `--tui` feature (ratatui) | Post-v1 separate `bloodscan-tui` consuming NDJSON; core stays terminal-first |
| **Config file** | TOML config (`~/.config/bloodscan/config.toml`), CLI wins, `--no-config`, `--config-path` | Optional TOML config later, CLI precedence, no-config flag; keep flags-only default |
| **Accessibility/polish** | `--accessible`, `NO_COLOR`, `--no-banner`, clean warnings | Adopt from start: NO_COLOR, plain output, accessible mode later |

## 2. Original Future Ideas

- **Post-scan pipelines**: `--after-scan nmap|nuclei|cmd` chain with explicit
  stages, per-stage timeouts, structured combined JSON; e.g.
  `bloodscan --nuclei nuclei-templates/http ...` or `-- nse`; opt-in only.
- **Better nuclei integration**: external nuclei JSONL parsing into unified
  result schema; findings summarized on terminal; template profile filters;
  never bundle templates; respect `-H`/proxy/TLS flags; warn on intrusive
  templates.
- **Nmap handoff enrichment**: parse Nmap XML/grepable output into structured
  JSON (`services`, `versions`, `scripts`), optional quick `-sV` default on
  request, timeout/exit-code handling, report passthrough (`-oX/-oA`).
- **Adaptive timing v2**: deterministic RTT/RTO estimation, adaptive rate
  pacing (token bucket), retry budget, per-host saturation detection; offline
  simulation/model checking tests (`verify`), benchmarked against
  `--adaptive`.
- **UDP depth**: ICMP unreachable parsing to classify closed vs open|filtered;
  service-specific payloads; safe rate limits.
- **Evasion / filtering lab options**: source port (`--source-port 53/443/80`),
  TCP options/data length, IP fragmentation, TTL, rate/jitter, decoys; clearly
  for authorized testing; document that modern stateful firewalls/IDS limit
  these. Mature scanners rarely expose them.
- **Native service/version detection (very long-term)**: lightweight banner
  grabbing, TLS/HTTP/SSH probes, protocol fingerprints; eventual OS
  fingerprinting/NSE-compatible engine if we really aim to replace Nmap.
- **Result diffing**: compare two JSON scans (`--diff old.ndjson`) to show
  newly opened/closed ports per host; no database required.
- **Resume/checkpoint file**: optional explicit state file for long scans
  (never a database; absent by default).
- **Scope guard**: `--scope-file`/allowlist of authorized CIDRs + port ranges;
  refuse anything else; stronger default rate limiting; audit log.
- **Cross-platform**: macOS connect engine (BPF for SYN later), Windows
  connect scan; IPv6 parity.
- **Terminal UI extras**: optional progress line/spinner and ASCII art
  animation (never in v1; companion TUI later).
- **Plugin/extension model**: Blood-native hooks or external commands for
  post-scan actions; keep core small.

## 3. Suggested Priority (Post-v1)

| Priority | Items | Why |
| --- | --- | --- |
| **P1** | AI/MCP integration (`ai-integration-plan.md`), `--nuclei` external handoff, NSE/Nmap handoff enrichment, scripting hooks, stdin/`--host-port` pipes, output formats, `--closed`, `--stop-after`, `--interval`, `--top`, `--scan-order`, config file | High user value, modest complexity, parity with mature scanners or better |
| **P2** | UDP classification, SOCKS5 proxy, adaptive v2, evasion options, result diff, scope guard, TUI companion | Differentiation and depth; needs care/test budgets |
| **P3** | Native service/version detection, OS fingerprinting, NSE-compatible engine, full TUI art/animation, macOS/Windows SYN | Very large; only after core is proven better than the baseline scanner |

## 4. Guardrails for Every Future Feature

- Keep default v1 scan fast and lean: optional features must not add startup
  cost, binary bloat or extra threads to normal scans; measure with D1–D3.
- Heavy features go in companion binaries/workspaces (TUI, AI assistant, MCP
  if it grows, nuclei engine) or explicit opt-in flags.
- No bundled NSE/nuclei templates or untrusted scripts; user supplies paths
  and accepts responsibility; never auto-run intrusive templates.
- Authorized targets only; scope/limits enforced; AI/agents cannot bypass
  validation.
- Every feature gets tests/benchmarks and a clear non-goal check before work
  starts.
