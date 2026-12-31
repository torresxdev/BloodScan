# BloodScan — Test and Comparison Plan

Related: [schema.md](schema.md), [implementation-plan.md](implementation-plan.md).

Goal: prove with reproducible measurements whether BloodScan beats a pinned,
state-of-the-art **reference baseline scanner** on the targets in
[implementation-plan.md](implementation-plan.md#1-mission-measurably-better-than-the-reference-baseline)
— wall time (especially filtered hosts and VPNs), stress resilience, and
lightness — while staying 100 % accurate. Correctness is a hard gate: a faster
wrong result is a failed run. The baseline binary is an external reference tool
(path passed via `BASELINE_BIN`), pinned by version and SHA-256 in
`environment.json`; its exact command lines live in `bench/` scripts, not here.

## 1. Comparison Principles (fair play)

- **Compare equivalent phases.** Discovery only: baseline discovery-only mode
  (open ports only, no Nmap/scripts) vs BloodScan discovery-only JSON/NDJSON
  (`--json` or `--ndjson`, `--no-banner --no-progress`, open ports + counts
  only). Service detection (Nmap handoff) is measured separately: baseline
  default (with Nmap) vs BloodScan human default Nmap handoff.
- **Compare like-for-like engines:** connect vs connect, SYN vs SYN, using
  fixed non-adaptive modes (full `--adaptive` is post-v1 and excluded from v1
  comparisons).
- **Same environment:** identical fixture, host, kernel, CPU affinity
  (`taskset`), limits, timeout semantics, and redirected minimal output (no TTY
  rendering, no 65k per-port dumps) for both tools.
- **Report defaults and tuned best separately:** compare out-of-the-box
  defaults head-to-head (testing BloodScan's `--concurrency auto` and
  link-aware `--rate auto` against baseline defaults), and separately compare
  tuned sweeps (concurrency/batch, ulimit, timeout, tries, rate).
- **Interleaved ABBA** on an idle machine; record every run, no cherry-picking.
- Only claim a win when the delta exceeds the measured noise floor (Section 5).

## 2. Environment Matrix

Record per session: `uname -a`, CPU (`lscpu`), memory, NIC/driver, governor,
kernel sysctls (`nf_conntrack_max`, `nf_conntrack_count`,
`ip_local_port_range`, rmem/wmem, somaxconn), `ulimit -n`, Blood version,
Clang version, baseline scanner version/SHA-256, and fixture commit.

Topologies:

| ID | Topology | Purpose | Engines |
| --- | --- | --- | --- |
| T0 | loopback 127.0.0.1 / ::1 | fastest path, kernel shortcuts | connect (IPv4/IPv6), syn (IPv4 raw L3) |
| T1 | rootless netns + veth pair (`unshare --user --map-root-user --net`), no tc | realistic L2/L3 Ethernet path without root or noise | connect, syn (L3 2a & `AF_PACKET` 2b) |
| T1-tun | rootless netns + TUN pair (`ARPHRD_NONE`) | VPN/CTF L3 path (tun0/WireGuard-like) | connect, syn (raw L3) |
| T2 | T1 or T1-tun + `tc netem` delay/jitter/loss | latency and loss conditions | connect, syn |
| T3 | physical LAN (own hosts/VMs) | real NIC path, 1GbE/2.5GbE if available | connect, syn |
| T4 | T2 with 100 ms RTT | WAN-like conditions (optional) | connect, syn |

Target states (ground truth defined by fixture config):

| ID | State | Fixture |
| --- | --- | --- |
| S1 | all closed | no listeners |
| S2 | sparse open | e.g. 12 listeners, rest closed |
| S3 | dense open | synthetic responder with 64 open ports in CI e2e (`tests/netns.sh e2e`); 300+ ports in optional C2 stress (checks TIME_WAIT pressure) |
| S4 | all filtered | nftables DROP rule; functional runs use 1,000 ports or 100–200 ms timeout; full 65,535-port run is benchmark **B9** |
| S5 | mixed | open + closed + filtered; functional runs use 1,000 ports or 100–200 ms timeout |

## 3. Functional and Correctness Suite

Run before any benchmark; any failure blocks benchmarking. Runs in CI without
sudo via `std.sim.NetEnv` and rootless `unshare --user --map-root-user --net`.

1. **Deterministic unit & simulation tests (no real sockets):**
   - Targets: IPv4/IPv6 literals, IPv4 CIDR host-bit normalization, exclusions
     before expansion, canonical IP dedup, `--max-targets` cap (exit 2),
     **IPv6 CIDR always rejected** (exit 2), hostname multi-A/AAAA selection
     (default first IPv4 else first IPv6 vs `--all-addresses`), fail-before-scan
     on any unresolved host (exit 1, `resolve_failed`).
   - Ports: default 1-65535, single/range/comma lists, `top100`/`top1000`
     (clean-room provenance verified), offending token on error (exit 2).
   - `sysinfo.blood` under `std.sys.MemFs`: `/proc/self/limits`,
     `/proc/sys/net/ipv4/ip_local_port_range`, `/proc/net/route`,
     `/proc/net/ipv6_route`, `/sys/class/net/<if>/type`,
     `nf_conntrack_{count,max}`, fallbacks, `ephemeral_safe_cap`, and link-aware
     `--rate auto` (including mixed-link `min_rate(0, 10000) == 10000`) /
     `--concurrency auto` formulas.
   - Connect engine under `std.sim.NetEnv`: immediate `Connected`,
     `InProgress` + `connect_finish`, forced refusals/timeouts, `--tries`
     retries, port-major host-interleaved scheduling, backpressure halving and
     additive recovery (`EMFILE`/`EADDRNOTAVAIL`/`ENOBUFS`) with zero lost
     ports, `backpressure_abort`, `SIGINT`/`SIGTERM` cancellation with unknown
     counts, IPv6 ::1.
   - Pure classifier table ([schema.md](schema.md#4-classification-and-retry-semantics)).
   - SYN codec & cookies: IPv4/TCP/ICMP encode/decode, checksum vectors,
     O(1) SipHash cookie encode/validate with injected fixed `SipKey`,
     `try_idx` src-port block encoding (`base + tries - 1 <= 65535` boundary),
     forged-cookie rejection, multi-host collision isolation.
   - Hot-loop `@budget(max_heap_allocs: 0)` private test wrapper after warmup.
2. **Fixture truth matrix (rootless netns):**
   - S1–S3 (including full 65,535-port runs) and S4–S5 (1,000-port set or
     100–200 ms timeout) across T0 (connect IPv4/IPv6 + syn L3), T1
     (connect + syn), T1-tun (connect + syn L3), and T2 without loss.
   - Implemented commands: `tests/netns.sh smoke`, `syn-smoke` (SYN S1/S2/
     S4/S5 on T0), `veth-smoke --require-veth` (connect + SYN on T1),
     `tun-smoke --require-tun` (connect + SYN on T1-tun), and `e2e`.
   - Exact open-port set and `counts` (open/closed/filtered/unknown)
     must match fixture ground truth.
3. **Cross-engine parity:** connect and syn produce identical port sets and
   counts on every T0/T1/T1-tun/T2 fixture.
4. **Error, privilege, signal, and pipe handling:**
   - Bad/conflicting flags (exit 2), `--mode syn` with IPv6 targets
     (exit 2, `unsupported_mode`), missing `CAP_NET_RAW` with `--mode syn`
     (exit 1, `cap_net_raw_required`), `--mode auto` fallback
     (exit 0, silent engine switch).
   - Capability drop verified via `/proc/self/status` (`CapEff` zeroed after
     raw socket open, before DNS/Nmap).
   - `SIGINT` (exit 130) and `SIGTERM` (exit 143) emit partial results with
     `complete: false` and unknown counts in human, JSON, and NDJSON modes.
   - Broken pipe (`--ndjson | head -n 2`) exits cleanly with code 0 without
     panic.
5. **Parser fuzzing:** truncated, malformed, duplicate, out-of-order, weird-flag,
   and forged-cookie TCP/ICMP packets; no trap, no hang, bounded memory.
6. **Output, progress, banner, and Nmap handoff validation:**
   - Golden tests for human output (`Open <ip>:<port>` + `#` summary), JSON,
     and NDJSON (with `--no-progress`, normalizing timestamps/durations);
     `-o FILE` byte equality with uncolored stdout discovery output.
   - TTY progress line (`Stdio.Capture.set_tty`): cleared cleanly before `Open`
     lines, suppressed on non-TTY / `--quiet` / `--no-progress` / `--json` /
     `--ndjson`.
   - Banner goldens: embedded const parity with `assets/banner*`, widths
     79/80/89, truecolor/16-color/mono, `NO_COLOR`, `TERM=dumb`/empty/unset
     mono fallback, non-TTY mono visibility, stdout cleanliness.
   - Fake-nmap stub (`fake_nmap.sh`) asserting exact argv via `std.sys.command`
     + `std.sys.arg`, `-6` on IPv6, compressed port ranges, `--` passthrough,
     `--nmap-path`, zero-open skip, missing-nmap warning (exit 0), non-zero
     nmap (exit 1), and silence under `--json`/`--ndjson`/`--no-nmap`/
     `--quiet`.

## 4. Speed Benchmark Suite

Measurements: wall time in nanoseconds around the subprocess, split into
startup (1-port scan) and full scan; median, min, p95, stddev. Validate open
port set against fixture ground truth on every run.

| ID | Benchmark | Matrix | Notes |
| --- | --- | --- | --- |
| B1 | Startup/launch overhead | T0, 1 port, 30 runs | measured via `bench/microbench.c` (`posix_spawn` + `CLOCK_MONOTONIC_RAW`) or `hyperfine` (calibrated against `/bin/true` noise floor), not Python `subprocess`; target < 5 ms |
| B2 | Full 65,535-port discover | T0, T1, T1-tun, T3 × S1/S2 | connect-vs-connect, SYN-vs-SYN (defaults and tuned separately) |
| B3 | Sparse / top-1,000 ports | T0, T1, S2 | verifies low tail latency (`recvmmsg`/`TPACKET_V2`) |
| B4 | Latency/loss (VPN & WAN) | T1-tun & T2: RTT 1/20/50 ms, loss 0/2/5% | `--tries 1` and `--tries 2`, accuracy + wall time reported |
| B5 | Multi-host /24 | T1 fixture, 1,000 ports/host | tests port-major host-interleaved scheduler & cookie isolation |
| B6 | SYN rate sweep | T1 S1: 10k/100k/500k/1M pps | achieved pps, drops, conntrack impact; decides whether Stage 2b (`AF_PACKET`) is needed |
| B7 | Nmap handoff | T0/T1 S2 | baseline default (Nmap) vs BloodScan human default handoff; `--no-nmap` excluded |
| B8 | CPU-limited | T1, `taskset -c 0` | single-core throughput |
| **B9** | **All-filtered 65,535 ports (headline)** | **T1 & T1-tun, S4, defaults** | **head-to-head default wall time: SYN target ≤ 3 s (T1), connect target ≤ 17 s (ulimit ≥ 4160)** |

Configuration classes to record and sweep (exact baseline flags pinned in
`bench/README.md` with the baseline version):

- Baseline: discovery-only open-port output (Nmap/scripts disabled), stdout
  redirected; connect and SYN (where available); defaults first, then tuned
  batch/ulimit/timeout/tries sweeps.
- BloodScan: defaults (`-p 1-65535`, `--concurrency auto`, `--rate auto`,
  `--timeout 1000`, `--tries 1`) with `--mode connect|syn`, `--json` or
  `--ndjson`, `--no-banner --no-progress`; then tuned sweeps.

## 5. Statistics and Win Definition

- Noise floor: run the same binary 30× on B1/B2 before comparing; record the
  spread.
- Sample size: 30 runs for micro benchmarks (B1, B3), 10 for B2/B4/B7/B9,
  5–10 for stress; interleaved order (A,B,B,A) per block.
- Report median, min, p95, stddev, and 95 % bootstrap CI (10,000 resamples) of
  the median difference; optionally Mann-Whitney U.
- **Speed win**: CI of median difference excludes 0 **and**
  |median diff| ≥ 1 ms (absolute), with 100 % correctness. Otherwise report
  "tie" or "slower" with the actual delta.
- **Lightness win**: peak RSS or binary size lower by ≥ 1 MB (or ≥ 1 % when
  below 1 MB) with stable repeated measurement; startup latency lower beyond
  the noise floor.
- **Stress pass**: 0 crashes/hangs, 100 % accuracy on the fixture, bounded
  RSS/fd counts, clean exit on signals.
- Never report a win from a single run or an unsynchronized environment.

## 6. Stress and Robustness Suite

| ID | Test | Pass Criteria |
| --- | --- | --- |
| C1 | Concurrency/ulimit sweep (65k ports; `ulimit -n` 256/1024/8192/65535) | completes with **zero lost or misclassified ports**; auto-caps with `concurrency_capped` warning and backpressure halving/recovery |
| C2 | Soak/repeated scans (100 × 65k or 1 h, including S3 dense open) | no RSS/fd growth, stable timing; measures whether TIME_WAIT justifies optional `SO_LINGER` |
| C3 | Adversarial raw responder (duplicates, malformed, weird flags, ICMP unreachable, forged cookies, router-MAC replies) | no crash/trap, zero forged-cookie false positives, exact classification |
| C4 | Fault injection (netem loss 5/10 %, delay spikes, link flap) | completes within timeout budget, accuracy reported |
| C5 | Limited resources (`ulimit -v`, busy sibling CPU, `SIGINT`/`SIGTERM`, broken pipe) | clean exit (130/143/pipe), partial results emitted, no zombies, no panic |
| C6 | Scale (/24 × 1,024 ports in rootless netns) | bounded memory, `--max-targets` cap enforced cleanly |

Implemented in `tests/stress.sh` (`--quick` default / `--full`, optional
`--suites C1,...` and tunables; Python stdlib adversarial responder in
`tests/raw_responder.py`). C2 reports RSS/fd/time stability and TIME_WAIT;
the `SO_LINGER` verdict is recorded from those results. Suites needing
missing tools (`tc`, `nft`) report SKIP explicitly rather than silently passing.

## 7. Lightness Suite

| ID | Metric | Method |
| --- | --- | --- |
| D1 | Binary size | stripped/unstripped `stat`, `size` sections; pinned baseline release binary vs BloodScan (including ~5.3 KB banner assets; excluding companion `bloodscan-mcp`) |
| D2 | Peak memory | `wait4` rusage `ru_maxrss` for startup, 1-port, and 65k scans (including RX ring RSS if Stage 2b is built); `/proc/<pid>/smaps_rollup` PSS reserved for long/soak runs (C2) to avoid short-process races |
| D3 | CPU and syscalls | user/sys CPU time from rusage; `strace -c` if available; context switches |
| D4 | Dependencies | `ldd`, shared libraries, external processes; baseline discovery-only vs BloodScan; Nmap reported separately |

## 8. Harness and Artifacts

Planned files under `bench/` and `tests/`:

- `bench/harness.py` — Python 3 stdlib (type hints, zero third-party deps):
  orchestrates full-scan benchmarks (B2–B9) pinned with `taskset`,
  measures wall time/rusage, alternates A/B, validates output against fixture
  ground truth, writes JSONL + markdown summary. Supports
  `--mode connect|syn|both`, `--topology loopback|veth|tun`, strict `CAP_NET_RAW`
  preflight, engine-field verification, and input-hook nftables B9 fixtures.
- `bench/microbench.c` — tiny C runner (`posix_spawn` + `CLOCK_MONOTONIC_RAW` +
  `wait4`/`ru_maxrss`) for B1 startup (< 5 ms) and `/bin/true` noise-floor
  calibration (or `hyperfine` when installed).
- `tests/netns.sh` — rootless `unshare --user --map-root-user --net` fixtures
  (veth, TUN, tc netem, nftables DROP) exposing ground truth; reusable by CI
  and `bench/`.
- `tests/fixture_server.py` — opens known IPv4/IPv6 listener ports inside the
  fixture.
- `tests/fake_nmap.sh` — nmap stub capturing argv for handoff tests.
- `tests/stress.sh` — rootless C1–C6 stress/robustness runner (`--quick`/`--full`).
- `tests/raw_responder.py` — rootless AF_PACKET SYN capture and raw
  TCP/ICMP adversarial injection helper for C3.
- `scripts/build-release.sh` — reproducible stripped release binary builder
  (`--release --opt=z`, format-aware strip, size/SHA-256/version summary).
- `docs/security.md` — privilege model, `setcap cap_net_raw+ep`, Nmap handoff.
- `docs/profile-notes.md` — `blood profile --alloc --heap-live` audit notes.
- `bench/README.md` — pinned baseline version/SHA-256 and exact discovery-only
  vs handoff command lines.
- `bench/results/<date>-<host>/` — `environment.json`, `runs.jsonl`,
  `summary.md`.
- `BENCHMARKS.md` — curated conclusions against the Section 1 mission targets,
  exact commands, raw data path.

CI runs unit, `NetEnv` simulation, and rootless netns functional tests on every
PR; performance benchmarks run manually on a quiet machine.

## 9. Execution Order

1. Run Stage 0.5 feasibility spike (connect 65k on T0 vs baseline, `SimNet`,
   FFI link, `POLL_BATCH = 64` check).
2. Build rootless netns fixtures (S1–S5) and ground-truth harness.
3. Measure noise floor (same binary 30×).
4. Run B1, B2, B3, B9 and D1–D4 as soon as v0.1 (connect) exists.
5. Repeat B1–B6, B9 and D1–D4 on v0.2 (syn raw L3); use B6/B9 data to decide
   whether Stage 2b (`AF_PACKET`) is needed.
6. Run B7 (Nmap handoff) on v0.3 and C1–C6 stress suite on v0.4.
7. Publish results in `BENCHMARKS.md` with exact hardware, flags and raw data.
   Only publish claims that meet Section 5 criteria.

## 10. Threats to Validity and Mitigations

- CPU frequency/thermal drift → pinned CPU, performance governor, interleaved
  ABBA, medians, report variance.
- Loopback shortcuts → test T1 (veth), T1-tun (L3 TUN), and T3
  (physical LAN) alongside T0.
- Baseline spawning Nmap/scripts → discovery uses discovery-only mode; verify
  child processes are absent; service benchmark is separate.
- Different limits/defaults → report defaults head-to-head **and** tuned-equal
  sweeps separately; record `ulimit -n` and `nf_conntrack_max`.
- Terminal/render overhead → redirect output and pass `--no-banner
  --no-progress`.
- Tiny differences lost in noise → noise-floor runs, bootstrap CI; call ties
  honestly.
- Environment changes → record `environment.json`; keep all raw runs.

## 11. Reporting Template

For each scenario row: scenario, tool, flags/config, median, min, p95, pps,
peak RSS, binary size, accuracy, verdict. Required boilerplate: hardware,
kernel, toolchain, commit hashes, date, exact commands.

## 12. Hypotheses to Validate (not assumptions)

- **B9 all-filtered defaults:** stateless SYN (65k in-flight) should beat
  fixed-batch baseline SYN by > 5× (~2 s vs ~22 s); connect with auto
  concurrency should beat or match baseline connect (~16 s vs ~22 s when
  `ulimit -n` ≥ 4160).
- **T1-tun (VPN):** raw L3 SYN + link-aware 10k pps default should scan cleanly
  with higher accuracy under loss than Ethernet-only or unpaced raw scanners.
- **Same-machine B2:** connect vs connect likely close; raw L3 SYN vs baseline
  SYN must be measured honestly (and Stage 2b `AF_PACKET` triggered if raw L3
  netfilter overhead holds us back).
- **Lightness (B1/D1–D4):** no async runtime and single native Blood binary
  should deliver measurable binary-size, startup, and RSS wins.
- **Service detection (B7):** Nmap-dominated; expect a tie in wall time.
