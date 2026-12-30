# BloodScan — Test and Comparison Plan

Goal: prove with reproducible measurements whether BloodScan can beat a pinned,
state-of-the-art **reference baseline scanner** on speed, stress behavior and
lightness — even by 1 ms or 1 MB — while staying correct. Correctness is a hard
gate: a faster wrong result is a failed run. The baseline binary is an external
reference tool (path passed via `BASELINE_BIN`), pinned by version and SHA-256
and recorded in `environment.json`; its exact command lines live in `bench/`
scripts, not in this document.

## 1. Comparison Principles (fair play)

- Compare equivalent phases. Port discovery only: baseline discovery-only mode
  (open ports only, no Nmap/scripts) vs BloodScan discovery-only JSON/NDJSON
  (`--no-nmap`). Service detection (Nmap handoff) is a separate comparison:
  baseline default (with Nmap) vs BloodScan default Nmap handoff.
- Compare like-for-like engines: connect vs connect, SYN vs SYN, adaptive vs
  adaptive (if the baseline supports that mode).
- Same fixture, host, kernel, CPU affinity, limits, timeout semantics and
  output handling (redirected, no TTY rendering) for both tools.
- Same port sets: all 65,535 ports, top 1,000, sparse custom.
- Tune both: baseline batch/ulimit/timeout/tries sweeps; BloodScan
  concurrency/rate/timeout sweeps. Report defaults and tuned-best runs
  separately.
- Run interleaved (ABBA) on an idle machine, pinned with `taskset`; record
  every run, no cherry-picking.
- Only claim a win when the delta exceeds measurement noise (see Section 5).

## 2. Environment Matrix

Record per session: `uname -a`, CPU (`lscpu`), memory, NIC/driver, governor,
kernel sysctls (`nf_conntrack_max`, `ip_local_port_range`, rmem/wmem, somaxconn),
Blood version, Clang version, baseline scanner version/SHA-256, fixture commit.

Topologies:

| ID | Topology | Purpose |
| --- | --- | --- |
| T0 | loopback `127.0.0.1` | fastest path, kernel shortcuts |
| T1 | netns + veth pair, no tc | realistic L2/L3 without noise |
| T2 | T1 + `tc netem` delay/jitter/loss | latency and loss conditions |
| T3 | physical LAN (own hosts/VMs) | real NIC path, 1GbE/2.5GbE if available |
| T4 | T2 with 100 ms RTT | WAN-like conditions (optional) |

Target states (ground truth known from fixture config):

| ID | State | Fixture |
| --- | --- | --- |
| S1 | all closed | no listeners |
| S2 | sparse open | e.g. 12 listeners, rest closed |
| S3 | dense open | synthetic responder with many open ports (optional) |
| S4 | filtered | nftables/iptables DROP rule |
| S5 | mixed | open + closed + filtered |

## 3. Functional and Correctness Suite

Run before any benchmark; a failure blocks benchmarking.

1. Unit/property tests: target/CIDR expansion, port expressions, IPv4/IPv6/TCP
   checksums, packet encode/decode, state table transitions.
2. Fixture truth matrix: S1–S5 across T0/T1/T2 without loss, both engines
   (`connect`, `syn`); exact open-port set must match ground truth.
3. Cross-engine parity: connect and SYN results identical on every fixture.
4. Error handling: bad args, missing `CAP_NET_RAW`, scanning without
   permission, invalid CIDR/port, target cap exceeded, `SIGINT` during scan.
5. Parser fuzzing: truncated/malformed/duplicate/out-of-order packets; no
   trap, no hang, bounded memory.
6. Output validation: terminal table, JSON/NDJSON schema, exit codes,
   deterministic ordering of results where claimed; `-o/--output FILE`
   produces the same results as terminal output.

## 4. Speed Benchmark Suite

Measurements: wall time in nanoseconds around the subprocess, split into
startup (1-port scan) and full scan; median, min, p95, stddev. Validate open
port set on every run.

| ID | Benchmark | Matrix | Notes |
| --- | --- | --- | --- |
| B1 | Startup/launch overhead | T0, 1 port, 30 runs | exposes runtime/dependency startup |
| B2 | Full 65,535-port discover | T0, T1, T3 × S1/S2 | connect-vs-connect, SYN-vs-SYN, adaptive-vs-adaptive |
| B3 | Sparse / top-1,000 ports | T0, T1, S2 | avoids full-sweep saturation effects |
| B4 | Latency/loss | T2: RTT 0.1/1/10/50 ms, loss 0/1/5% | timeouts tuned per tool, accuracy reported |
| B5 | Multi-host /24 | T1 fixture, 1,000 ports/host | optional scale test |
| B6 | SYN rate sweep | T1 S1: 10k/100k/500k/1M pps | achieved pps, drops, accuracy curve |
| B7 | Nmap handoff | T0/T1 S2 | baseline default (Nmap) vs BloodScan default handoff; `--no-nmap` excluded |
| B8 | CPU-limited | T1, `taskset -c 0` | single-core throughput |

Baseline configuration classes to record and sweep (exact flag spellings
pinned in `bench/README.md` with the baseline version):

- Discovery-only open-port output (Nmap/scripts disabled), stdout redirected.
- Scan engine: connect and SYN (raw) where available; adaptive on/off.
- Concurrency/limits: batch-size (default and large in-flight), descriptor
  limit (connect only), timeout, tries, scan order.
- BloodScan: `--mode connect|syn`, `--concurrency`, `--rate`, `--timeout`,
  `--tries`, `--json`/quiet output.

## 5. Statistics and Win Definition

- Noise floor: run the same binary 30x on B1/B2 before comparing; record the
  spread.
- Sample size: 30 runs for micro benchmarks (B1, B3), 10 for B2/B4/B7,
  5–10 for stress; interleaved order (A,B,B,A) per block.
- Report median, min, p95, stddev, and 95% bootstrap CI (10,000 resamples)
  of the median difference; optionally Mann-Whitney U.
- **Speed win**: CI of median difference excludes 0 **and**
  `|median diff| >= 1 ms` (absolute), with correctness 100%. Otherwise
  report "tie" or "slower" with the actual delta.
- **Lightness win**: peak RSS or binary size lower by >= 1 MB (or >= 1% when
  below 1 MB) with stable repeated measurement; startup latency lower beyond
  the noise floor.
- **Stress pass**: 0 crashes/hangs, 100% accuracy on the fixture, RSS/fd
  counts bounded, clean exit on signals.
- Never report a win from a single run or from an unsynchronized environment.

## 6. Stress and Robustness Suite

| ID | Test | Pass Criteria |
| --- | --- | --- |
| C1 | Concurrency/ulimit sweep (65k ports; ulimit 1024/8192/65535) | completes, accurate, explicit failure when unsupported |
| C2 | Soak/repeated scans (100 × 65k or 1 h) | no RSS/fd growth, stable timing |
| C3 | Adversarial responder (duplicates, malformed, weird flags, ICMP unreachable) | no crash/trap, correct classification |
| C4 | Fault injection (netem loss 5/10%, delay spikes, link flap) | completes within timeout budget, accuracy reported |
| C5 | Limited resources (`ulimit -v`, busy sibling CPU, `SIGINT`) | clean exit, no zombies, no panic |
| C6 | Scale (e.g. /24 × 1,024 ports in netns) | bounded memory, target cap enforced |

## 7. Lightness Suite

| ID | Metric | Method |
| --- | --- | --- |
| D1 | Binary size | stripped/unstripped `stat`, `size` sections; pinned baseline release binary vs BloodScan |
| D2 | Peak memory | `wait4` rusage `ru_maxrss`, `/proc/<pid>/smaps_rollup` PSS during startup, 1-port and 65k scans |
| D3 | CPU and syscalls | user/sys CPU time from rusage; `strace -c` if available; context switches |
| D4 | Dependencies | `ldd`, shared libraries, external processes; baseline discovery-only vs BloodScan; Nmap reported separately |

Total install footprint note: compare discovery-only deployments (a single
BloodScan binary) against the baseline alone, and separately against
baseline + Nmap when service detection is included.

## 8. Harness and Artifacts

Planned files under `bench/`:

- `harness.py` — Python 3 stdlib (type hints, no third-party deps): runs
  commands pinned with `taskset`, measures wall time/rusage, alternates A/B,
  validates output against fixture truth, writes JSONL + markdown summary.
- `netns.sh` — creates netns/veth/tc/nftables fixtures, exposes ground truth.
- `fixture_server.py` — opens known listener ports inside the fixture.
- `fake_nmap.sh` — nmap stub that captures argv for handoff tests.
- `README.md` — pinned baseline version/SHA-256 and exact command lines.
- `results/<date>-<host>/` — `environment.json`, `runs.jsonl`, `summary.md`.
- `BENCHMARKS.md` — curated conclusions, exact commands, raw data path.

CI/smoke: functional tests only (no root, loopback); performance runs are
manual on a quiet machine.

## 9. Execution Order

1. Build fixtures (S1–S5) and ground-truth oracle.
2. Measure noise floor (same tool 30×).
3. Run B1 and D1–D4 as soon as v0.1 exists.
4. Run B2/B3 with the connect engine; repeat the same matrix with SYN.
5. Run B4/B6 (latency/loss, pps sweep) for SYN.
6. Run C1–C6 stress suite.
7. Publish results in `BENCHMARKS.md` with exact hardware, flags and raw data.
   Only publish claims that meet Section 5 criteria.

## 10. Threats to Validity and Mitigations

- CPU frequency/thermal drift -> pinned CPU, performance governor,
  interleaved ABBA, medians, report variance.
- Loopback shortcuts -> also test veth/netns and physical LAN.
- Baseline spawning Nmap/scripts -> discovery uses discovery-only mode;
  verify child processes are absent; service benchmark is separate.
- Different limits/defaults -> equalize ulimit, timeout and output mode; sweep
  and report each tool's best and defaults.
- Terminal/render overhead -> redirect output for both.
- Tiny differences lost in noise -> noise-floor runs, bootstrap CI; call ties
  honestly; 1 ms/1 MB wins only when reproducible.
- Environment changes -> record environment JSON; reruns only with a stated
  rule; keep all raw runs.

## 11. Reporting Template

For each scenario row: scenario, tool, flags/config, median, min, p95, pps,
peak RSS, binary size, accuracy, verdict. Required boilerplate: hardware,
kernel, toolchain, commit hashes, date, exact commands.

## 12. Hypotheses to Validate (not assumptions)

- SYN vs baseline SYN on 65k/LAN: the baseline may also implement a Linux
  SYN engine (raw packet socket + ring); opportunity is a leaner
  scheduler/state table and better retries, not merely "raw vs connect".
  Compare fairly.
- Connect vs connect: likely close; assume nothing, test honestly.
- Adaptive vs baseline adaptive: baseline adaptive may be opt-in, stateless
  and can slow down under rate limits/loss; our deterministic RTT/pacing
  scheduler must be measured against it.
- Startup/lightness: possible 1 ms/1 MB wins from no async runtime overhead
  and single-binary design; the baseline may already be lean, so measure.
- Service detection: both become Nmap-dominated; expect a tie in wall time.
- Realistic places for a measurable win: SYN throughput, startup latency,
  peak RSS, binary size, and zero external dependencies for discovery.
