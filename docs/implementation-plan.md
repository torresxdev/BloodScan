# BloodScan — Implementation Plan

Related: [schema.md](schema.md), [test-plan.md](test-plan.md),
[ai-integration-plan.md](ai-integration-plan.md),
[future-ideas.md](future-ideas.md).

BloodScan is a fast TCP port scanner written in Blood, Linux-first, with an
unprivileged connect engine and a stateless raw SYN engine, a CLI that streams
results to the terminal (with an optional `-o/--output FILE` flag), and Nmap
handoff for service detection. No TUI, database, full adaptive timing, UDP
scanning, host discovery, native service detection, nuclei, MCP, or scripting
engine in v1.

## 1. Mission: Measurably Better Than the Reference Baseline

The objective is not parity — it is to **beat the pinned reference baseline
scanner** on the things users feel: wall time on real networks (filtered
ports, VPNs), correctness, footprint, and machine-friendly output. Every claim
below is a **target to validate** under [test-plan.md](test-plan.md), never a
marketing assumption.

| Area | Baseline behavior (published medians / observed design) | BloodScan v1 target |
| --- | --- | --- |
| All-filtered host, 65,535 ports, **defaults** | ~22.6 s (connect and SYN; timeout-bound) | SYN **≤ 3 s** on Ethernet/LAN (stateless, 65k in-flight); connect **≤ 17 s** (auto concurrency with `ulimit -n ≥ 4160`) |
| Same machine, 65,535 ports, connect | ~2.1 s | ≤ 2.0 s with lower variance |
| Same machine, 65,535 ports, SYN | ~1.8 s | ≤ 1.0 s |
| VPN / `tun0` (CTF labs) | Ethernet-oriented raw path; no link-aware pacing | SYN works on `tun0`/`lo`/Ethernet; link-aware default rate; 100 % accuracy at 2 % loss with `--tries 2` |
| fd / ephemeral exhaustion | user must tune ulimit/batch; errors can surface mid-scan | auto concurrency cap + backpressure halving; **never loses or misclassifies a port** |
| Closed vs filtered visibility | open-only by default | per-state counts (open/closed/filtered/unknown) in every output mode |
| Footprint | async runtime, multi-MB static binary | ≤ 50 % of baseline binary size, < 5 ms startup, lower peak RSS |
| Machine output | file-oriented JSON/CSV/XML | streaming NDJSON + JSON contract with stable exit codes ([schema.md](schema.md)) |
| Feedback on long scans | minimal | TTY progress line (rate, ETA, open count) on stderr |

If a target is missed, the benchmark report says so honestly and the plan is
adjusted; no target is dropped silently.

## 2. Goals

- Correctly classify TCP ports (open, closed, filtered) against fixture ground
  truth; correctness is a hard gate for every benchmark.
- Hit the targets in Section 1 on the reproducible protocol of
  [test-plan.md](test-plan.md), comparing like-for-like engines (connect vs
  connect, SYN vs SYN) for both defaults and tuned runs.
- Keep the fast-discovery-then-service-detection workflow: hand open ports to
  `nmap` (with user arguments after `--`) in human mode. `--no-nmap`, `--quiet`,
  `--json`, and `--ndjson` skip handoff.
- Allocation-free hot path, batched syscalls, no GC, no runtime dependency
  beyond libc/Clang.
- Safe by default: explicit targets only, target caps, link-aware rate
  defaults, no setuid, capability dropped right after raw socket setup, clear
  diagnostics, documented authorization requirements.
- Single native binary (`bloodscan`) with human, JSON and NDJSON output
  conforming to [schema.md](schema.md).

## 3. Non-Goals (v1)

- Full adaptive timing (`--adaptive` RTT/RTO estimation), UDP scanning,
  ICMP/ARP host discovery, randomized scan order (`--scan-order`/`--seed`),
  stdin target lists (`-`), `--host-port`, `--closed`, TOML config files,
  SOCKS5 proxy.
- Native service/version detection, OS fingerprinting, NSE-compatible engine,
  nuclei templates, scripting engine, TUI, MCP server, AI assistant,
  database/session store (see [future-ideas.md](future-ideas.md) and
  [ai-integration-plan.md](ai-integration-plan.md)).
- Exploitation, brute force, or vulnerability checks.
- Non-IP transports. Scanning without explicit authorization.

## 4. Constraints and Decisions

| Topic | Decision |
| --- | --- |
| Language | Blood 0.0.26, pinned in `package.blood` (`toolchain: "0.0.26"`) |
| Platform | Linux x86-64 first; portable `std.sys.*` seams for macOS later |
| Connect engine | Host-pure: `std.sys.Net` + `std.sys.Poll` + `std.sys.TimerHeap` + `std.sys.Clock`; no `std.os.Libc` anywhere in Stage 1, so the engine runs deterministically under `std.sim.NetEnv` |
| Kernel limits & link type | Read via `std.sys.Fs` from `/proc` and `/sys` (Host-pure, `MemFs`-testable): `/proc/self/limits`, `/proc/sys/net/ipv4/ip_local_port_range`, `/proc/net/route`, `/proc/net/ipv6_route`, `/sys/class/net/<if>/type` |
| SYN engine | Stage 2a: raw **L3** sockets (`AF_INET`/`SOCK_RAW` + `IP_HDRINCL`) via a small C shim — kernel does routing/ARP, works on Ethernet, `tun0`, and `lo`. Stage 2b: optional `AF_PACKET` fast path for Ethernet only if benchmarks justify it |
| SYN state | Stateless SipHash cookies (Section 6); per-port state in packed arrays; no per-probe heap allocation |
| Privileges | `CAP_NET_RAW` for SYN, verified by an actual socket probe; capability dropped immediately after socket setup (Stage 2a); never setuid; default `--mode auto` works unprivileged |
| Service detection | Nmap handoff in human mode only, argv built with `std.sys.command` + `std.sys.arg` (never a shell); structured output never spawns Nmap |
| Output | stdout = results only; stderr = banner/progress/warnings/errors; `-o FILE` tees exact result bytes; contract in [schema.md](schema.md) |
| Top ports | `top100`/`top1000` from a clean-room, permissively licensed source with provenance recorded in `ports.blood` docs; **no data copied from GPL/NPSL-licensed scanner databases** |
| Tooling | `blood check`/`test`/`lint` gates in CI from Stage 1; `@budget(max_heap_allocs: 0)` test wrappers; `bench/` harness |

## 5. Architecture

```text
main.blood                 entry, Host wiring, signals/SIGPIPE, limits, link detection
cli.blood                  @derive(cli.Command) parsing, usage, exit codes
targets.blood              literals, IPv4 CIDR, exclusions, DNS, address selection, caps
ports.blood                port expressions, default 1-65535, top100/top1000 tables
sysinfo.blood              /proc + /sys parsers: nofile, ephemeral range, routes, link type, conntrack
scan/
  plan.blood               ScanPlan, ScanOptions, ScanEvent, probe iterator (Section 7)
  classify.blood           pure errno/packet -> state classifier
  connect.blood            std.sys.Net + std.sys.Poll + TimerHeap engine (SimNet-testable)
  syn.blood                stateless SYN engine (cookies, retransmit, validation)
  state.blood              packed per-port states, dense in-flight slots
  limiter.blood            allocation-free token bucket + backpressure controller
net/
  packet.blood             IPv4/TCP/ICMP encode/decode (+ Ethernet for Stage 2b)
  checksum.blood           IPv4/TCP checksums
  cookie.blood             SipHash SYN cookie encode/validate
  raw_sock.blood           extern service bindings to csrc/
output/
  human.blood              streaming "Open ip:port" lines + per-host summary
  json.blood               JSON/NDJSON writers (schema.md)
  file.blood               -o FILE tee writer
  progress.blood           TTY-only progress line on stderr
  nmap.blood               Nmap argv builder, range compression, handoff
csrc/
  raw_sock.c/.h            raw L3 TX/RX, source-IP lookup, BPF attach, sendmmsg, cap drop (2a); AF_PACKET (2b)
ui/
  banner.blood             TTY-only banner (embedded consts, width/color detection)
assets/                    banner source files (89 cols)
tests/                     rootless netns fixtures (unshare), integration tests
bench/                     benchmark harness and results
.github/workflows/         CI: check/test/lint + rootless netns job
```

Shared abstractions:

- `ScanPlan`: resolved, deduplicated, cap-checked hosts × ports, effective
  options (concurrency, rate, timeout, tries), and per-host link type.
- `Scanner`: consumes a `ScanPlan`, emits `ScanEvent` (`PortOpen`,
  `PortClosed`, `PortFiltered`, `Warning`, `HostDone`, `Progress`, `Done`).
  Connect mode needs only `{ std.sys.Net, std.sys.Poll, std.sys.Clock }`.
- `--mode auto` (default) selects once globally: syn when `CAP_NET_RAW` is
  available and all hosts are IPv4, else connect; the actual `engine` is
  always reported.

## 6. Stateless SYN Cookie Scheme

- Per scan: random `SipKey` from `std.crypto.SipKey.random()` (requires
  `std.sys.Random` at the SYN engine boundary; accepts an injected fixed
  `SipKey` in tests for deterministic vectors). *Security note:* Blood's
  `std.crypto` is pre-alpha and unaudited; this is acceptable here strictly
  for ephemeral per-scan anti-spoof probe cookies (never persistent secrets).
- Source-port block: `B = tries` consecutive ports (`--tries <= 8`) chosen at
  random **outside** `ip_local_port_range` and above 1023 with
  `base <= 65535 - tries + 1` (guarantees `base + tries - 1 <= 65535`, no `u16`
  overflow; e.g. within 61000–65535 on default kernels), skipping ports with
  listening sockets in `/proc/net/tcp{,6}`.
- Attempt `k` (`0 <= k < tries`) uses `src_port = base + k`.
- `iss = trunc_u32(SipKey.hash13(key, src_ip || dst_ip || dst_port || src_port))`.
- Validation is **O(1), one hash per packet**:
  - SYN-ACK / RST+ACK: `k = reply.dst_port - base` must be `< tries`;
    `reply.ack - 1 == iss(src_ip, reply.src_ip, reply.src_port, reply.dst_port)`.
  - ICMP destination-unreachable: validate the quoted inner TCP header
    (`seq == iss`, ports in block).
- The destination IP is part of the hash, so multi-host scans never collide;
  validation never relies on MAC addresses.
- Kernel RST on our unsolicited SYN-ACKs is expected and benign: it tears down
  the target's half-open connection.

## 7. Scheduling Model

- **Probe order**: port-major, host-interleaved — for each port in ascending
  order, one probe per host. Load per host is concurrency / hosts, which
  avoids hammering one target and spreads per-host rate limits.
- **In-flight pool**: one global pool bounded by effective `--concurrency`;
  `HostDone` is emitted when all of a host's ports are concluded.
- **Pacing**: token bucket at effective `--rate` (0 = unbounded, still capped
  by concurrency).
- **Backpressure controller** (connect): on `EMFILE`/`ENFILE`/`EADDRNOTAVAIL`/
  `ENOBUFS`/`EAGAIN`, requeue the port, halve the in-flight cap (min 1), emit
  `backpressure` once, and recover additively (+1 per 100 clean completions)
  up to the configured cap. If the cap stays at 1 and errors persist for 5 s,
  abort with exit 1. Ports are never lost or misclassified.
- **Defaults** (exact formulas in [schema.md](schema.md#3-effective-limits-and-defaults)):
  ports 1-65535, `--concurrency auto`, `--rate auto` (link-aware),
  `--timeout 1000`, `--tries 1`.

## 8. Stages

### Stage 0 — Bootstrap (done)

- `blood new`, toolchain pinned to 0.0.26, gates verified, docs and banner
  assets written, initial commit pushed (`b62bc5e`).

### Stage 0.5 — Feasibility spike (done — GO)

All 4 assumptions validated in isolated scratch packages (see
[BENCHMARKS.md](../BENCHMARKS.md)):

1. **Connect 65k loopback vs baseline (reference baseline scanner, ABBA × 6, c=4096, t=1000):**
   1,157.8 ms median vs 2,376.2 ms (**0.487× — 2.05× faster**), peak RSS
   **2.1 MB** vs 308.9 MB (147× lower), binary **412.7 KiB** vs 4.39 MB,
   100 % accuracy on 5 fixture ports.
2. **`std.sim.NetEnv`:** 29/29 tests passing in 0.56 s wall time covering
   open (immediate + delayed), `ECONNREFUSED`, filtered timeout/partition with
   `SimClock`, IPv6 ::1, and `EMFILE`/`EADDRNOTAVAIL` via a thin forwarding
   `Net.Faults` test layer.
3. **C FFI + raw L3 + cap drop:** `blood build` links `csrc/raw_probe.c` cleanly
   (163.9 KiB, libc-only, zero libcap); `AF_INET`/`SOCK_RAW`/`IPPROTO_RAW` +
   `IP_HDRINCL` succeeds in rootless netns (`unshare --user --map-root-user --net`),
   clears bit 13 (`CAP_NET_RAW`) via `SYS_capget`/`SYS_capset`, and fails with
   `EPERM` immediately after drop.
4. **`POLL_BATCH`:** `std.sys.Poll.batch_capacity()` on Linux is **512**
   (`epoll_wait_512`), scanning 65,535 ports in **128 `poll_wait` calls** — no
   custom `PollBackend` FFI seam required for Stage 1.

**Verdict: GO directly to Stage 1 with Host-pure `std.sys.Poll`.**

### Stage 1 — v0.1 Connect engine (Host-pure — done)

Tasks:

0. **Contract**: [schema.md](schema.md) is the source of truth; golden tests
   for human/JSON/NDJSON output (normalizing timestamps/durations) and for exit
   codes/stderr.
1. **CLI** (`@derive(cli.Command)`): all v1 flags from
   [schema.md](schema.md#1-cli-flags-and-defaults). `--mode syn` returns
   exit 2 (`unsupported_mode`) until Stage 2a; `--no-nmap` is accepted as a
   no-op until Stage 3. `std.sys.Signals.open` (`SIGINT`/`SIGTERM`) registered
   in the poller; `std.sys.ignore_sigpipe_scoped` for clean broken pipes.
2. **Targets**: IPv4/IPv6 literals, IPv4 CIDR (host bits normalized), comma
   lists, exclusions before expansion, dedup per canonical IP, `--max-targets`
   cap; **IPv6 CIDR always rejected** (exit 2, `invalid_target`). Hostnames
   resolved up front via `std.sys.Dns.resolve` + `SocketAddr.from_dns`; first
   IPv4 (else first IPv6) by default, `--all-addresses` for every unique
   address. Any resolution failure aborts before scanning (exit 1,
   `resolve_failed`).
3. **Ports**: default 1-65535; 80, 1-1024, comma lists, `top100`,
   `top1000` (clean-room data); offending token reported (exit 2).
4. **System info (`sysinfo.blood`)**: Host-pure parsers for nofile, ephemeral
   range, IPv4/IPv6 routes, interface link type (`ARPHRD`: Ethernet 1,
   loopback 772, none 65534, PPP 512), and conntrack count/max, all
   with fallbacks and `MemFs` tests.
5. **Connect engine**: `connect_start` handling both `Connected` (inline) and
   `InProgress` (poll + `connect_finish`); `wait_timers` + `TimerHeap` for
   timeouts/retries; dense slot table + packed states; Section 7 scheduler,
   limiter and backpressure controller; pure classifier per
   [schema.md](schema.md#4-classification-and-retry-semantics).
   `SO_LINGER` stays out (revisit only if C2/S3 show TIME_WAIT pressure).
6. **Output**: streaming human output, JSON, NDJSON, `-o FILE` tee, TTY
   progress line (Section 11), partial results with `complete: false` on
   interrupt in every mode.
7. **Tests**: `std.sim.NetEnv` engine tests (refusals, timeouts, retries,
   backpressure halving/recovery, cancellation, IPv6 ::1); parser/property
   tests; classifier and sysinfo tests; `@budget(max_heap_allocs: 0)` hot-loop
   wrapper; rootless netns fixtures (`unshare --user --map-root-user --net`)
   for S1–S5 on loopback and veth.
8. **CI**: GitHub Actions installing the pinned toolchain (checksum verified),
   running `blood check`, `blood test`, `blood lint`, plus a rootless netns job.
9. **Benchmark**: `bench/` harness, pinned `BASELINE_BIN`, first B1/B2/B9
   connect results in `BENCHMARKS.md`.

Acceptance:

- Fixture ground truth matched for S1–S5 (IPv4 and ::1), including counts.
- All-filtered host (B9, connect defaults) within target or gap documented.
- `SIGINT` exits 130 with partial results and `complete: false`; broken pipe
  exits cleanly; `ulimit -n 256` scan completes with zero lost ports.
- Gates green locally and in CI; hot-loop `@budget` test passes.

### Stage 2a — v0.2 Stateless SYN over raw L3 (IPv4) (done)

Tasks:

1. **C shim (`csrc/raw_sock.c`)**:
   - TX: `AF_INET`/`SOCK_RAW`/`IPPROTO_RAW` + `IP_HDRINCL`, batched with
     `sendmmsg`.
   - RX: `AF_INET`/`SOCK_RAW`/`IPPROTO_TCP` and `IPPROTO_ICMP` sockets with
     classic BPF (`SO_ATTACH_FILTER`) keeping only inbound replies (`dst_port`
     in `[base, base + tries)` and TCP SYN+ACK or RST, plus ICMP
     dest-unreachable), which also drops our own outgoing SYNs and kernel RSTs
     on `lo` (whose `src_port`, not `dst_port`, is in the block); non-blocking,
     drained with `recvmmsg`.
   - Source IP per target via the kernel route lookup (connected UDP socket +
     `getsockname`), no netlink needed.
   - Capability probe & early drop: open the raw sockets at startup when
     `--mode syn` or `--mode auto` is requested (`EPERM`/`EACCES` →
     `cap_net_raw_required` for syn, fallback for auto), and **drop
     `CAP_NET_RAW` (`capset`) immediately** before DNS resolution, packet
     parsing, or Nmap handoff (if auto later selects connect, e.g. for IPv6
     targets, simply close the unused raw fds). Also set `PR_SET_NO_NEW_PRIVS`
     when Nmap handoff will not run (`--no-nmap`, `--json`, `--ndjson`,
     `--quiet`) so file capabilities on `/usr/bin/nmap` remain usable when the
     user explicitly relies on them.
2. **Codec**: IPv4/TCP/ICMP encode/decode; default SYN options (MSS,
   SACK-permitted, window scale); software checksums; ICMP quoted-header
   parsing.
3. **Engine**: Section 6 cookies, Section 7 scheduler, `TimerHeap`
   retransmits per [schema.md](schema.md#4-classification-and-retry-semantics),
   link-aware `--rate auto`, SYN `--concurrency auto` (stateless in-flight up to
   65,536).
4. **Conntrack awareness**: raw L3 traffic traverses netfilter; read
   `nf_conntrack_count`/`nf_conntrack_max` and emit `conntrack_pressure` when
   the scan would exceed ~80 % of headroom.
5. **Mode selection**: `--mode syn` without capability → exit 1;
   `--mode auto` falls back to connect silently (no warning).
6. **Tests**: golden packets, checksum and cookie vectors, fuzz corpus
   (truncated/malformed/duplicate/out-of-order/forged-cookie packets), rootless
   netns veth + TUN + loopback fixtures, multi-host test.
7. **Benchmark**: B2/B3/B9 on T0/T1/T1-tun/T3.

Acceptance:

- Identical results to the connect engine across S1–S5 on T0, T1 and T1-tun.
- Works on Ethernet, `tun0` and `lo` with only `CAP_NET_RAW`; capability is no
  longer held after setup (verified via `/proc/self/status`).
- Zero traps on the fuzz corpus; forged cookies never produce results.
- B9 SYN target (≤ 3 s all-filtered) met or gap documented.

### Stage 2b — v0.2.x Optional `AF_PACKET` fast path (Ethernet only)

Build only if B6/B9 show raw L3 limits (netfilter/conntrack overhead or pps
ceiling):

- netlink route/neighbor lookup (`RTM_GETROUTE`/`RTM_GETNEIGH`, active ARP on
  miss), Ethernet framing, `sendmmsg` TX, `TPACKET_V2` or `recvmmsg` RX (avoid
  `TPACKET_V3` block-retire latency unless `tp_retire_blk_tov` ≤ 2 ms proves
  harmless on B1/B3), `PACKET_IGNORE_OUTGOING`.
- Selected automatically for `ARPHRD_ETHER` when available; raw L3 remains the
  universal fallback. Same codec, cookies and state machine.
- Acceptance: higher pps or lower CPU than 2a on T1/T3 with no regression on
  B1/B3 and bounded ring RSS (D2).

### Stage 3 — v0.3 Nmap handoff, banner and polish (done)

1. **Nmap handoff** (`output/nmap.blood`): human mode only; skipped for
   `--no-nmap`, `--quiet`, `--json`, `--ndjson`. Per host in target order,
   skip hosts with zero open ports. Argv via `std.sys.command(nmap_path)` +
   `std.sys.arg(mut cmd, a)`: `-Pn [-6] -p <compressed ranges> <ip>` plus user
   args after `--` verbatim. `--nmap-path` (default `nmap` from `PATH`).
   Nmap runs with the user's normal privileges (BloodScan never elevates Nmap;
   privileged Nmap flags after `--` such as `-sS` or `-O` require running as
   root or granting capabilities to `nmap` itself).
   Missing nmap → `nmap_missing`, exit 0; nmap non-zero → `nmap_failed`, exit 1.
2. **Banner** (Section 11) embedded as consts, TTY/width/color guarded.
3. **Tests**: fake-nmap stub (argv incl. `-6`, ranges, passthrough, skips,
   missing/non-zero), optional real-nmap parity, banner goldens, `-o FILE`
   byte equality with stdout.

Acceptance: handoff matches direct nmap on fixtures (IPv4/IPv6); structured
modes never spawn nmap; gates green.

### Stage 4 — v0.4 Hardening, performance, packaging (implemented; T3/B4 pending hardware)

1. Stress suite C1–C6, malformed-response resilience, signal cleanup,
   `std.SecureMap` audit for attacker-controlled keys. Implemented in
   `tests/stress.sh` + `tests/raw_responder.py`; deterministic malformed/odd
   packet, cookie and JSON escaping tests added; no attacker-controlled
   `SecureMap` insertions exist.
2. `blood profile --alloc --heap-live`, `blood bench`, ring/RSS sizing,
   decision on `SO_LINGER` from S3/C2 data. Recorded in
   [profile-notes.md](profile-notes.md); the per-probe SYN packet allocation was
   removed via `build_syn_into` + a reused scratch buffer; C2 soak found and
   fixed `/proc/net/tcp` scan-state RSS growth; TIME_WAIT does not justify
   `SO_LINGER`.
3. Raw IPv6 SYN (raw L3 makes this mostly codec work; no NDP needed) — deferred
   post-v1; `--mode auto` continues to use connect for IPv6 targets.
4. Packaging: stripped release binary via `scripts/build-release.sh`
   (`--release --opt=z` + format-aware strip), `setcap cap_net_raw+ep` and
   security notes in [security.md](security.md), update/release workflows and
   Stage 4 measurements in [BENCHMARKS.md](../BENCHMARKS.md). Physical-LAN T3
   and B4/T2 loss benchmarks remain pending on hardware; T1 veth/T1-tun SYN
   results and D1/D2 are recorded.

### Stage 5 — v1.0

Stable CLI and schema, versioned docs, reproducible builds, release tarballs,
fuzz automation in CI; optional macOS backend. Only on a sufficiently stable
Blood toolchain.

## 9. Benchmark Protocol (summary)

Full protocol in [test-plan.md](test-plan.md): pinned baseline, like-for-like
engines, ABBA interleaving, bootstrap CI, noise floor, open-only redirected
output, `--no-banner --no-progress`, defaults and tuned sweeps reported
separately, service detection measured as its own phase. B9 (all-filtered
host) is the headline real-world benchmark.

## 10. Risks and Mitigations

| Risk | Mitigation |
| --- | --- |
| Blood pre-alpha churn / unknown performance | Stage 0.5 spike with go/no-go; pinned toolchain; FFI isolated in `csrc/` |
| `Poll` 64-event batch limits throughput | Measured in Stage 0.5; optional `PollBackend` seam |
| fd / ephemeral exhaustion | Auto concurrency + backpressure halving; never loses ports |
| Conntrack table exhaustion (raw L3 and connect) | `conntrack_pressure` warning; Stage 2b `AF_PACKET` bypass if needed |
| Packet loss from over-aggressive sending | Link-aware `--rate auto`, `--tries`, loss benchmarks (B4) |
| Kernel RST / forged replies | Stateless cookies validated per packet; kernel RST treated as benign |
| Licensing of data/code | Clean-room only; top-ports provenance recorded; no GPL/NPSL data |
| Safety/abuse | Explicit targets, `--max-targets`, IPv6 CIDR rejected, cap drop after setup, no setuid |
| Scope creep | v1 = discovery + Nmap handoff; everything else post-v1 or companion binaries |

## 11. Terminal UX

**Human output (stdout)** — see [schema.md](schema.md#5-human-output): one
`Open <ip>:<port>` line per open port as soon as it is found, then one summary
line per host.

**Progress (stderr)** — only when stderr is a TTY and not `--quiet`/
`--no-progress`/`--json`/`--ndjson`: a single line redrawn at most 4×/s, e.g.
`41% 26870/65535 ports · 3 open · 18.4k pps · ETA 2s`. Before writing an `Open`
line to stdout the progress line is cleared (`\r\x1b[K` on stderr) so the two
never interleave. Cleared on completion.

**Banner (stderr)** — assets `assets/banner.txt`, `banner_red.ans`,
`banner_red_16.ans` (10 lines, 89 cols):

- Embedded as `const` strings in `ui/banner.blood` (Blood 0.0.26 has no
  `@embed`), with a test asserting byte parity with `assets/`.
- Shown by default in human mode, even on a single-IP scan, without a TTY, or
  with `TERM=dumb`; suppressed by `--json`, `--ndjson`, `--quiet`, and
  `--no-banner`. `--banner` is accepted for explicitness. Non-TTY output and
  `TERM=dumb` render mono (no ANSI escapes).
- Width: open `/dev/tty` with `std.sys.Fs.open` → `std.sys.Tty.winsize(fd)`
  (takes a `std.os.Fd`, not an `i32`) → close; fall back to `COLUMNS`. Width
  < 89 → one compact header line; unknown width → full art.
- Color: `--mono`/`NO_COLOR` → mono; `COLORTERM=truecolor|24bit` → truecolor;
  color-capable `TERM` → 16-color; else mono.
- Tests: widths 79/80/89, all variants, `NO_COLOR`, `TERM=dumb`/empty/unset
  mono fallback, non-TTY mono visibility, stdout cleanliness.

## 12. Immediate Next Steps

1. Run the pending hardware benchmarks: T3 physical-LAN B2/B6/B9 and B4/T2
   loss/delay accuracy (`--tries 2`), then append them to `BENCHMARKS.md`.
2. Move into **Stage 5 (v1.0)**: stable CLI/schema, reproducible release
   verification, fuzz automation in CI, and final packaging/docs polish;
   optional raw IPv6 SYN and Stage 2b `AF_PACKET` remain post-v1 unless new
   benchmark data justifies them.

## 13. Post-v1 Direction

From [future-ideas.md](future-ideas.md) and
[ai-integration-plan.md](ai-integration-plan.md): companion `bloodscan-mcp`,
full `--adaptive`, randomized order, UDP, external nuclei/NSE handoff, and —
much later — native service/OS probes. None may slow down or bloat the v1
binary.
