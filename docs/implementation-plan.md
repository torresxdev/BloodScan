# BloodScan — Implementation Plan

Related: [test-plan.md](test-plan.md), [ai-integration-plan.md](ai-integration-plan.md),
[future-ideas.md](future-ideas.md).

BloodScan is a fast TCP port scanner written in Blood, Linux-first, with an
unprivileged connect engine and a raw SYN engine, a CLI that prints results
to the terminal (with an optional `-o/--output FILE` flag), and Nmap handoff
for service detection. No TUI, database, native service
detection, nuclei, or scripting engine in v1.

## 1. Goals

- Correctly classify TCP ports (open, closed, filtered) against a test matrix
  that matches reference tools.
- Beat the reference baseline scanner's port-discovery phase on a defined, reproducible
  benchmark (65,535 TCP ports, same host, kernel, NIC and limits), comparing
  like-for-like engines (connect vs connect, SYN vs SYN).
- Keep the fast-discovery-then-service-detection workflow: hand open ports to
  `nmap` (with user arguments after `--`) for service detection. `--no-nmap`
  skips the handoff for pure discovery.
- Keep the hot path allocation-free and batch syscalls; no GC, no runtime
  dependency beyond libc/Clang.
- Be safe by default: explicit targets only, conservative default rate,
  no setuid, clear capability diagnostics, documented authorization
  requirements.
- Ship a single static-ish native binary (`bloodscan`) with table, JSON and
  NDJSON output.

## 2. Non-Goals (v1)

- Native service/version detection, OS fingerprinting, NSE-compatible engine,
  nuclei templates, custom scripting engine, TUI, MCP, database/session
  store. These are post-v1 ideas only (see Section 9).
- Exploitation, brute force, or vulnerability checks.
- Wi-Fi, BLE, or other non-IP transports.
- Scanning without explicit authorization.

## 3. Constraints and Decisions

| Topic | Decision |
| --- | --- |
| Language | Blood `0.0.26`, pinned in `package.blood` (`toolchain: "0.0.26"`) |
| Platform | Linux x86-64 first; keep portable seams for macOS later |
| Native engine | C shim only for kernel interfaces (`AF_PACKET`, rings, BPF); packet codec and state machine in Blood |
| Privileges | `CAP_NET_RAW` for SYN scan; never setuid; connect scan needs no privileges |
| Service detection | Nmap handoff: after discovery run `nmap -Pn -p <open ports> <target>` plus args after `--`; `--no-nmap` skips handoff; native probes/nuclei/scripting are post-v1 |
| Output | Terminal-first: human table (TTY), JSON/NDJSON; `-o/--output FILE` writes results to a file; stable schema from v0.1 |
| Tooling | `blood check`, `blood test`, `blood lint` gates; benchmark scripts in `bench/` |

## 4. Architecture

```
main.blood                 entry point, wiring
cli.blood                  argument parsing, usage, exit codes
targets.blood              IPv4/CIDR/host expansion, exclusions
ports.blood                port expressions and top-port tables
scan/
  plan.blood               ScanPlan, ScanEvent, Shared types
  connect.blood            epoll/poll connect engine (no FFI)
  syn.blood                raw SYN engine (FFI, Linux)
  state.blood              compact per-port state tables (bitmaps)
net/
  packet.blood             Ethernet/IPv4/TCP encode/decode
  checksum.blood           IPv4/TCP checksums
  af_packet.blood          bindings to csrc/ shim
output/
  table.blood              human-readable tables
  json.blood               JSON/NDJSON writers
  file.blood               -o/--output FILE writer
  report.blood             summaries and stats
csrc/
  af_packet.c/.h           socket setup, TX/RX rings or sendmmsg/recvmmsg, BPF attach
ui/
  banner.blood             optional TTY-only ASCII banner (assets/ variants)
assets/banner*.ans/.txt    BloodScan wordmark (mono / truecolor / 16-color)
tests/                     integration fixtures, netns scripts
bench/                     benchmark harness + recorded results
```

Shared abstractions:

- `ScanPlan`: ordered targets x ports, resolved interface/source address.
- `Scanner`: consumes a plan, emits `ScanEvent` (`PortOpen`, `PortClosed`,
  `PortFiltered`, `Progress`, `Done`).
- Engines are selectable (`--mode auto|connect|syn`); `auto` uses SYN when
  `CAP_NET_RAW` is available and falls back to connect otherwise.
- All network state is local to the engine; results stream to output sinks.

## 5. Stages

### Stage 0 — Bootstrap (done)

- `blood new BloodScan --name bloodscan`.
- Pin toolchain `0.0.26`; verify `blood check`, `blood test`, `blood lint`,
  `blood build`.
- Write `README.md` and this plan; initialize git history.

Acceptance: scaffold builds and tests pass; repository has a clean initial
commit.

### Stage 1 — v0.1 Connect engine (no FFI)

Tasks:

1. CLI: `bloodscan <target...> -p <ports> [--mode connect] [--json]
   [--ndjson] [-o|--output FILE] [--timeout MS] [--concurrency N]
   [--rate PPS] [--exclude LIST] [--no-nmap]`.
   Exit codes: 0 = completed, 1 = runtime error, 2 = usage error.
   Default output goes to the terminal; `-o/--output FILE` writes the same
   result output to a file.
2. Target parsing: IPv4 and IPv6 literals, CIDR, comma lists, exclusions;
   hostname resolution (std DNS if available, otherwise resolve before scan).
3. Port parsing: `80`, `1-1024`, comma lists, `top100`/`top1000` static
   tables; validation errors reported with the offending token.
4. Scanner: non-blocking connects via `std.os.tcp_connect_start` +
   `tcp_connect_finish`, epoll/poll loop, bounded in-flight, timeout and
   retry rules; one source of truth for state transitions.
5. Output: TTY table, JSON, NDJSON; stream results as they complete;
   `-o/--output FILE` mirrors the result output to a file without changing
   the default terminal behavior.
6. Tests: parser unit/property tests; CIDR expansion; local fixture servers
   on loopback; timeout/filtered simulation; no root required.
7. Benchmark: `bench/compare_baseline.sh` (requires a pinned baseline binary), protocol in
   `bench/README.md`; record baseline in `BENCHMARKS.md`.

Acceptance:

- Scanning `127.0.0.1` over all 65,535 ports completes and matches a Python
  reference scanner used in tests.
- Open/closed/filtered classification correct on the fixture matrix.
- `blood check`, `blood lint`, `blood test` clean; release build produces
  `bloodscan`.
- Baseline numbers against the reference scanner recorded with hardware/kernel notes.

### Stage 2 — v0.2 Raw SYN engine (Linux FFI)

Tasks:

1. C shim in `csrc/af_packet.c`:
   - `AF_PACKET`/`SOCK_RAW` socket, bind to interface, capability check.
   - TX: `sendmmsg` batches; RX: `PACKET_RX_RING` (TPACKET_V3) or
     `recvmmsg`, non-blocking.
   - BPF filter for inbound TCP responses (SYN-ACK, RST) and ICMP.
   - Interface index/MAC lookup.
   - C ABI exported to Blood; errors mapped to typed Blood failures.
2. Blood codec: Ethernet/IPv4/TCP headers, IPv4 + TCP checksums (test
   vectors and property tests), TCP flags, options.
3. State machine: compact bitmaps per port (unscanned, in-flight, open,
   closed, filtered, retry); source-port mapping; timeout/retransmit
   scheduler; token-bucket rate limiter and batch TX loop.
4. Kernel interference handling: netns/veth test harness, suppress local
   RST collisions via BPF/firewall rules, document requirements.
5. Privileges and fallback: detect `CAP_NET_RAW`, clear error, `--mode auto`
   falls back to connect; no setuid.
6. Tests: golden packets, checksum vectors, truncated/malformed parser fuzz
   cases, netns integration, load/race tests.
7. Benchmark: pps and full 65k scans on localhost and LAN vs the reference baseline;
   record methodology and numbers.

Acceptance:

- Results identical to the connect engine on the test matrix.
- Works with only `CAP_NET_RAW` (non-root user); explicit error otherwise.
- No panics/traps on the fuzz corpus; no leaks under repeated scans.
- Documented speedup over the reference baseline on the defined LAN benchmark.

### Stage 3 — v0.3 Nmap handoff and pipeline parity

Tasks:

1. Nmap handoff:
   - After discovery on each host, run `nmap -Pn -p <open_ports> <target>`
     via `std.sys.Process` (`run`/`spawn_io`); forward user arguments after
     `--` verbatim (e.g. `-- -sV`, `-- -sC`, `-- -oX report.xml`).
   - `--no-nmap` gives discovery-only output; `-g`/quiet mode and
     `--host-port` do not spawn Nmap.
   - If `nmap` is missing, warn on stderr and still print open ports.
   - No embedded templates, NSE engine, scripting runtime, or TLS stack.
2. Output: `-o/--output FILE` for persisting discovery results; scan stats and
   timing summary on the terminal. No TUI, no SQLite, no session store.
3. Optional terminal ASCII art banner (Section 9): static frame first on TTY
   only; never on piped/machine output.
4. Tests: fake `nmap` stub on PATH to assert exact argv and passthrough;
   real-nmap comparison test optional/guarded on fixture ports; verify
   `-o FILE` matches terminal output format.

Acceptance:

- Handoff command and argument passthrough match direct nmap on fixture ports.
- Missing-nmap path warns and exits cleanly; `--no-nmap` never spawns nmap.
- JSON/NDJSON schemas documented; `-o FILE` produces the same results.
- All gates green.

### Stage 4 — v0.4 Coverage and hardening

Tasks:

1. IPv6 parity on both engines; NDP-safe raw SYN design if not finished in
   Stages 1–2.
2. UDP scan basics (UDP probe + ICMP port-unreachable classification).
3. Host discovery (ICMP/ARP where useful for local subnets), opt-in.
4. Hardening: drop capabilities after socket setup where possible, fd and
   memory limits, target expansion caps, signal-safe cleanup, no crash on
   malformed responses.
5. Performance: `blood profile` and `blood bench`; allocation audits
   (`@budget(max_heap_allocs: 0)` on hot paths where applicable), buffer
   reuse, worker scaling.
6. Packaging: build script/Makefile, release binary, docs for Fedora
   capabilities (`setcap cap_net_raw+ep`), security notes.

Acceptance:

- IPv6/UDP coverage validated against fixtures.
- Documented cap/limits behavior; graceful handling of SIGINT/SIGTERM.
- Final benchmark report and release checklist complete.

### Stage 5 — v1.0 (after stabilization)

- Stable CLI and output schema, versioned docs, reproducible builds,
  release tarballs, optional macOS BPF backend, fuzz/CI automation.
- Only after Blood reaches a stable enough toolchain; otherwise stay on the
  pinned pre-alpha line.

## 6. Benchmark Protocol

See `test-plan.md` for the full protocol (pinned baseline scanner, like-for-like
engines, paired ABBA runs, bootstrap CI, noise floor). Summary:

- Record `uname -a`, CPU model, NIC/driver, kernel sysctls, and whether
  scanning loopback, veth/netns, or physical LAN.
- Target: 65,535 TCP ports on one host; also sparse open-port sets.
- Compare connect-vs-connect, SYN-vs-SYN, adaptive-vs-adaptive; keep service
  detection (Nmap handoff) as a separate phase. Never compare BloodScan
  discovery against baseline+nmap as one number.
- Metrics: wall time, ports/sec, open ports found (must match), CPU%, RSS,
  dropped/retransmitted packets.
- Scripts under `bench/`; results committed in `BENCHMARKS.md`.

## 7. Risks and Mitigations

| Risk | Mitigation |
| --- | --- |
| Blood pre-alpha API/toolchain churn | Pin toolchain, isolate FFI, keep tests; use `blood rewrite` when upgrading |
| Raw socket/kernel portability | Small C shim; Linux first; connect fallback; netns tests |
| Kernel TCP stack interference (RST/SYN-ACK races) | BPF filtering, netns harness, documented firewall rules |
| False positives under load | Retry/confirmation pass for ambiguous states; distinguish filtered vs closed |
| Benchmark fairness | Fixed protocol, scripts, recorded environment, separate phases |
| Safety/abuse | Explicit targets, conservative defaults, target caps, docs; no setuid |
| Scope creep toward Nmap | v1 = discovery + Nmap handoff only; native detection/scripting explicitly post-v1 |

## 8. Immediate Next Step

Start Stage 1 with the CLI skeleton, target/port parsing, tests, and the
connect scanner loop; then add the local benchmark harness and record the
first baseline against the reference scanner.

## 9. Terminal UI and ASCII Art

Assets in the repo (`assets/`), the BLOODSCAN ASCII wordmark:
- `assets/banner.txt` — plain monochrome banner (10 lines, 89 cols).
- `assets/banner_red.ans` — truecolor red variant.
- `assets/banner_red_16.ans` — 16-color ANSI red variant.

Use these as the default interactive TTY splash, selecting the variant by
terminal color support (truecolor > 16-color > mono).

UI rules for the scanner:
- Terminal-first and fast: the banner is written to **stderr**, only when
  stderr is an interactive TTY; stdout (table/JSON/NDJSON/`-o FILE`) stays
  clean and machine-parseable. Never print it when piped, in CI, or with
  `--json` / `--ndjson` / `--quiet` / `--no-banner`.
- Flags (planned): `--no-banner`, `--banner`, `--mono`; respect `NO_COLOR`.
  Default: static banner on interactive TTY.
- Embed the banner text/ANSI variants in the binary (or load the `assets/`
  files); no Python/runtime dependency. Keep the added binary footprint tiny
  (the three files total ~5.3 KB; measure with D1) and startup unaffected.
- Banner is disabled during benchmarks and whenever output is non-interactive.
- No animation or full-screen UI in v1; larger UI experiments stay post-v1.
- Tests: golden banner output, variant selection (truecolor/16-color/mono),
  `NO_COLOR`, non-TTY silence, JSON/NDJSON cleanliness, zero impact when
  disabled.

Placement: static banner in Stage 3 (after the speed core works).

## 10. Post-v1 Direction (Long-Term, Not Committed)

Once the discovery core is demonstrably better than the baseline scanner and the tool is
stable, we can consider growing toward a fuller Nmap-like scanner: native
service/version detection, OS fingerprinting, NSE-compatible scripting,
lightweight UDP depth, filtering analysis and optional evasion options. This
is a long, hard road; it must not delay or bloat the v1 fast-discovery scope.
