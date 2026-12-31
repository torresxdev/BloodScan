# BloodScan — Benchmarks & Test Measurements

Living benchmark and validation log, updated at every stage following
[docs/test-plan.md](docs/test-plan.md). All measurements below are recorded
with exact hardware, kernel, toolchain, and baseline hashes.

## Reference Environment

| Field | Value |
| --- | --- |
| Date | 2026-12-30 |
| OS / Kernel | Linux 7.3.10-200.fc44.x86_64 (PREEMPT_DYNAMIC) |
| CPU | 11th Gen Intel Core i7-11700F @ 2.50 GHz (16 threads) |
| Blood toolchain | Blood 0.0.26 (#9278c48e, store vintage #33f2e756) |
| C compiler | Clang 22.1.8 (Fedora 22.1.8-4.fc44) |
| Kernel limits | ephemeral ports 32768–60999, conntrack max 262,144, ulimit -n 1,048,576 |
| Pinned baseline (4.0.1) | reference baseline 4.0.1 — 6.35 MB, SHA-256 `8d61cd616407d796...1148d240` |
| Previous local baseline | earlier baseline 2.4.1 — 4.29 MB, SHA-256 `45094252eba821d3...486732` |

---

## Stage 1 — v0.1 Connect Engine (2026-12-30)

Full Host-pure BloodScan v0.1 binary (1.08 MB stripped ELF, linked only against
libc, 112/112 unit + SimNet tests passing, loopback self-connect guard enabled
with 0 phantom ports across 5 × 65,535 loopback sweeps).

### vs Pinned Baseline: reference baseline 4.0.1

Measured with `bench/harness.py` (`bench/microbench.c` `--stdout-file` capture,
CLOCK_MONOTONIC_RAW + `wait4` peak RSS for B1, B2, B3; direct wall clock for
B9), interleaved ABBA with paired ABBA-block bootstrap CIs (10,000 resamples) in
a clean rootless network namespace (`unshare --user --map-root-user --net`),
fixture listeners via `tests/fixture_server.py`, and 100 % open-port accuracy
validated on every timed run. Both tools run connect discovery with 1,000 ms
timeout and default concurrency (BloodScan `--concurrency auto` = 4096;
reference baseline 4.0.1 default `-b 4500`, `-n -g -t 1000 --ulimit 5000`; B3 passes the
identical 1,000-port set explicitly via `-p` because reference baseline 4.0.1 falls back
to all 65,535 ports under `-n --top`). Following [docs/test-plan.md](docs/test-plan.md)
§5, wall-time wins require the 95 % CI to exclude 0 and an absolute difference
of at least 1 ms; smaller deltas are reported honestly as wall-time ties.

| Benchmark | Tool / Config | Median | p95 (paired 95 % CI) | Peak RSS | Binary | Accuracy | Verdict |
| --- | --- | --- | --- | --- | --- | --- | --- |
| B1 floor | `/usr/bin/true` (30 runs) | 0.256 ms | p95 0.309 ms | — | — | — | Timer floor |
| B1 1-port (T0) | **BloodScan v0.1** (ABBA × 30) | **0.680 ms** | p95 1.350 ms (CI -0.218 to -0.157 ms) | **2.9 MB** | **1.08 MB** | 100 % | **Wall-time tie (< 1 ms rule), 2.02× less RAM, 5.91× smaller** |
| B1 1-port (T0) | reference baseline 4.0.1 (ABBA × 30) | 0.873 ms | p95 2.596 ms | 5.8 MB | 6.35 MB | 100 % | Baseline |
| B3 1,000p (T0) | **BloodScan v0.1** (ABBA × 30) | **9.689 ms** | p95 12.042 ms (CI -1.185 to +0.541 ms) | **2.9 MB** | 1.08 MB | 100 % | **Wall-time tie (< 1 ms rule), 2.33× less RAM** |
| B3 1,000p (T0) | reference baseline 4.0.1 (ABBA × 30) | 10.059 ms | p95 11.371 ms | 6.7 MB | 6.35 MB | 100 % | Baseline |
| B2 65k (T0) | **BloodScan v0.1** (ABBA × 10) | **821.6 ms** | p95 931.0 ms (CI -92.1 to -51.1 ms) | **3.0 MB** | 1.08 MB | 100 % | **1.08× faster (-62.8 ms paired), 2.66× less RAM** |
| B2 65k (T0) | reference baseline 4.0.1 (ABBA × 10) | 886.5 ms | p95 970.2 ms | 8.0 MB | 6.35 MB | 100 % | Baseline |
| B2 65k (T1 veth) | **BloodScan v0.1** (ABBA × 6) | **852.3 ms** | p95 864.3 ms (CI -53.0 to -38.4 ms) | **3.0 MB** | 1.08 MB | 100 % | **1.06× faster (-46.6 ms paired), 2.74× less RAM** |
| B2 65k (T1 veth) | reference baseline 4.0.1 (ABBA × 6) | 899.9 ms | p95 918.8 ms | 8.2 MB | 6.35 MB | 100 % | Baseline |
| B9 65k filtered (S4) | BloodScan v0.1 (auto=4096, ABBA × 2) | 16.17 s | 16.17–16.18 s (CI +1.09 to +1.11 s) | — | 1.08 MB | 100 % | Meets ≤ 17 s connect target (+1.10 s vs 4500 batch) |
| B9 65k filtered (S4) | reference baseline 4.0.1 (default 4500, ABBA × 2) | 15.08 s | 15.07–15.08 s | — | 6.35 MB | 100 % | Baseline (Stage 2 SYN targets ≤ 3 s) |

### Historical Reference: Initial v0.1 vs earlier baseline 2.4.1

Same protocol before updating the local baseline from 2.4.1 to 4.0.1.

| Benchmark | Tool / Config | Median | Peak RSS | Binary | Verdict |
| --- | --- | --- | --- | --- | --- |
| B1 1-port | **BloodScan v0.1** (30 runs) | **0.557 ms** | **2.9 MB** | **1.06 MB** | **1.76× faster, 4.03× smaller** |
| B1 1-port | earlier baseline 2.4.1 (30 runs) | 0.980 ms | 5.3 MB | 4.29 MB | Baseline |
| B3 1,000p | **BloodScan v0.1** (ABBA × 10) | **15.00 ms** | **2.8 MB** | 1.06 MB | **5.73× faster, 27.8× less RAM** |
| B3 1,000p | earlier baseline 2.4.1 (ABBA × 10) | 86.01 ms | 78.8 MB | 4.29 MB | Baseline |
| B2 65k (T0) | **BloodScan v0.1** (defaults, ABBA × 6) | **1,206.7 ms** | **2.9 MB** | 1.06 MB | **2.05× faster, 105.9× less RAM** |
| B2 65k (T0) | earlier baseline 2.4.1 (4096 / 1s, ABBA × 6) | 2,468.7 ms | 308.9 MB | 4.29 MB | Baseline |

### Functional, Rootless Netns & Stress Checks (v0.1)

| Check | Result |
| --- | --- |
| `blood check` + `blood test` + `blood lint` | **PASS** — 112/112 tests (SimNet, MemFs, zero-alloc `@budget`, self-connect guard, interrupt/`TERM=dumb`/excluded-target coverage), 0 lint warnings |
| Loopback self-connect (5 × 65,535 runs vs `ss -ltnH`) | **PASS** — 0 phantom ports across all 5 full sweeps |
| `tests/netns.sh smoke ./bloodscan` | **PASS** — S1 all-closed (v4/v6), S2 sparse open (v4/v6), S4 100 filtered (nftables DROP), S5 mixed |
| `tests/netns.sh veth-smoke ./bloodscan` | **PASS** — T1 veth (10.77.0.2), 3 open / 17 closed |
| C1 stress (`ulimit -n 256`, 65,535 ports, `--concurrency 4096`) | **PASS** — exit 0, auto-capped to 192, `concurrency_capped` warning, 0 lost ports, 1,366 ms |
| Broken pipe (`--ndjson \| head -n 2`, pipefail) | **PASS** — exit 0 |

---

## Stage 2a + Stage 3 — SYN engine, Nmap handoff, banner (2026-12-30)

Local validation of the new raw L3 SYN engine, Nmap handoff and embedded TTY
banner (before commit/release):

| Check | Result |
| --- | --- |
| `blood check` + `blood test` + `blood lint` + `blood build` | **PASS** — 156/156 tests, lint exit 0 (2 pre-existing advice notes in `output/json.blood`), build succeeds |
| `tests/netns.sh smoke ./bloodscan` | **PASS** — connect S1/S2/S4/S5 on loopback v4/v6 + nftables |
| `tests/netns.sh syn-smoke ./bloodscan` | **PASS** — SYN S1/S2/S4/S5 on 127.0.0.1 (loopback) |
| `tests/netns.sh e2e ./bloodscan` | **PASS** — formats/tee, S3 dense-open, signals, pacing, quiet/TERM=dumb, excluded targets, fake-Nmap handoff (argv, ranges, IPv4/IPv6, passthrough, missing/non-zero, `-o` excludes Nmap) |
| `tests/netns.sh veth-smoke --require-veth ./bloodscan` | **PASS** — T1 veth connect + SYN (3 open, 17 closed) |
| `tests/netns.sh tun-smoke --require-tun ./bloodscan` | **PASS** — T1-tun `ARPHRD_NONE` connect + SYN (3 open, 17 closed) |
| **B9 loopback SYN all-filtered 65,535 ports (defaults)** | **1.806 s wall / `duration_ms=1804`**, counts `filtered=65535`, `engine=syn`, concurrency 65,536, rate 100,000 pps — **meets ≤3 s loopback target** (physical LAN/veth benchmark pending) |
| Non-capable `--mode syn` | exit 1, `cap_net_raw_required`; `--mode auto` falls back to connect with `syn_fallback_connect` warning |
| Banner | embedded consts byte-equal to `assets/`; TTY/width/color/NO_COLOR/TERM=dumb/`--banner` rules covered by unit + PTY tests; structured modes stdout clean |

## Stage 0.5 — Feasibility Spike (2026-12-30) — Verdict: GO

Throwaway spikes run in isolated packages before starting Stage 1.

### 1. Connect Spike & Poll Batch Check (T0 Loopback, 65,535 Ports)

| Scenario | Tool / Config | Median | Min – Max | Peak RSS | Binary | Verdict |
| --- | --- | --- | --- | --- | --- | --- |
| B1 floor | `/usr/bin/true` (20 runs) | 0.256 ms | — | — | — | Timer floor |
| B2 65k (T0) | **spike_connect** (4096 / 1s, ABBA × 6) | **1,157.8 ms** | 1,114.7 – 1,240.3 ms | **2.1 MB** | **413 KiB** | **2.05× faster (0.487×), 147× less RAM** |
| B2 65k (T0) | earlier baseline 2.4.1 (4096 / 1s, ABBA × 6) | 2,376.2 ms | 2,312.5 – 2,641.6 ms | 308.9 MB | 4.29 MB | Baseline |
| B2 65k (T0) | **spike_connect** (960 / 1s, 3 runs) | **1,126.7 ms** | 1,105.2 – 1,151.5 ms | **2.0 MB** | 413 KiB | Even at ulimit 1024 cap |

- **Poll batch finding:** Although the compile-time constant `POLL_BATCH` is 64, Linux runtime `Poll.batch_capacity()` is **512** (`epoll_wait_512`). Scanning 65,535 ports took only 128 `poll_wait` calls (127 × 512 + 511). No custom FFI poller seam is needed for Stage 1.

### 2. C FFI, Raw L3 Socket & Capability Drop (spike_ffi)

- **Build & size:** Compiled `csrc/raw_probe.c` via `extern service` with 0 lint findings; stripped binary is **164 KiB**, linked only against `libc.so.6` (no libcap).
- **Unprivileged (uid 1000):** `probe_add(40, 2) = 42`; raw L3 probe cleanly returned -1 (EPERM).
- **Rootless netns (`unshare --user --map-root-user --net`):** Raw L3 socket opened (`fd=3`), `SYS_capget`/`SYS_capset` cleared bit 13 (`CAP_NET_RAW`: `000001ffffffffff` → `000001ffffffdfff`), and a second raw L3 probe failed with -1 (EPERM).

### 3. Deterministic Simulation (spike_simnet)

- **29/29 tests passing in 0.56 s** wall time while simulating 5 ms–10 s virtual delays with `SimClock` (zero real sleeping).
- Verified immediate and delayed open ports, ECONNREFUSED, filtered timeouts and partitions, IPv6 ::1, and EMFILE/EADDRNOTAVAIL injection via a 5-line Blood forwarding layer (`layer Net.Faults`).
- Captured two Stage 1 rules: always use `connect_start` + `Poll` + `connect_finish` (not blocking `Net.connect`), and always deregister fds on completion while closing linear `Fd` on every error branch.
