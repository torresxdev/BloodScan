# BloodScan — Benchmarks & Test Measurements Log

Living benchmark and validation log, updated at every stage following
[docs/test-plan.md](docs/test-plan.md). All measurements below are recorded
verbatim with exact hardware, kernel, toolchain, and baseline hashes.

---

## Reference Environment

| Field | Value |
| --- | --- |
| Date | 2026-12-30 |
| OS / Kernel | `Linux <hostname> 7.3.10-200.fc44.x86_64 #1 SMP PREEMPT_DYNAMIC` |
| CPU | `11th Gen Intel(R) Core(TM) i7-11700F @ 2.50GHz` (16 logical CPUs) |
| Blood toolchain | `blood 0.0.26 (#9278c48e, store vintage #33f2e756)` |
| C compiler | `clang version 22.1.8 (Fedora 22.1.8-4.fc44)` |
| Sysctls / limits | `ip_local_port_range = 32768 60999`, `nf_conntrack_max = 262144`, `ulimit -n = 1048576` |
| Baseline binary (pinned `4.0.1`) | `$HOME/.cargo/bin/baseline` (`4.0.1`, SHA-256 `8d61cd616407d7963b0567cd4b02433bc1e3f8bef724931d6770b3751148d240`, `6,663,656` bytes) |
| Previous local baseline (Stage 0.5 / initial v0.1) | `baseline 2.4.1` (SHA-256 `45094252eba821d358fe3cd5ec1431d992567c9a190c976da2b72816ee486732`, `4,493,712` bytes) |

---

## Stage 0.5 — Feasibility Spike (2026-12-30)

Throwaway validation spikes run in isolated scratch packages before Stage 1.

### 1. Connect Engine & `POLL_BATCH` Check (`T0` Loopback, 65,535 Ports, 5 Open Fixture Listeners)

Measured with a C micro-timer (`posix_spawn` + `CLOCK_MONOTONIC_RAW` +
`wait4`/`ru_maxrss`), interleaved ABBA (6 runs each after 1 warmup), stdout/stderr
redirected to `/dev/null`, accuracy verified against 5 known loopback listeners
(`19101–19105`) before timing.

| Scenario | Tool / Config | Median | Min | Max | Peak RSS (`ru_maxrss`) | Binary Size | Accuracy | Verdict |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| B1 floor | `/usr/bin/true` (20 runs) | `0.256 ms` | — | — | — | — | — | timer floor |
| B1 1-port | baseline `2.4.1` (`-p 19101 -g -t 500`, 15 runs) | `0.915 ms` | — | — | `5,340 KiB` | `4,388.4 KiB` | 100 % | baseline |
| B2 65k (`T0`) | `spike_connect` (`c=4096, t=1000`, ABBA × 6) | **`1,157.8 ms`** | `1,114.7 ms` | `1,240.3 ms` | **`2,144 KiB`** | **`412.7 KiB`** | 100 % | **2.05× faster (`0.487×`), 147× less RSS** |
| B2 65k (`T0`) | baseline `2.4.1` (`-g -b 4096 -t 1000 --ulimit 5000`, ABBA × 6) | `2,376.2 ms` | `2,312.5 ms` | `2,641.6 ms` | `316,282 KiB` | `4,388.4 KiB` | 100 % | baseline |
| B2 65k (`T0`) | `spike_connect` (`c=960, t=1000`, 3 runs) | **`1,126.7 ms`** | `1,105.2 ms` | `1,151.5 ms` | **`1,996 KiB`** | `412.7 KiB` | 100 % | even at `ulimit=1024` cap |
| B2 65k (`T0`) | baseline `2.4.1` (defaults `-g`, 3 runs) | `2,398.4 ms` | `2,358.8 ms` | `2,501.5 ms` | `346,904 KiB` | `4,388.4 KiB` | 100 % | baseline |

**`POLL_BATCH` finding (Task 4):**
- Compile-time constant `std.sys.POLL_BATCH = 64`, but Linux runtime
  `std.sys.Poll.batch_capacity()` is **`512`** (`epoll_wait_512`).
- Scanning all 65,535 ports required only **`128` `poll_wait` calls**
  (`127 × 512 + 1 × 511 = 65,535` events, `max_events_in_one_wait = 512`,
  `backpressure_retries = 0`).
- **Decision:** No custom `PollBackend` FFI seam needed for Stage 1; pure
  `std.sys.Poll` already saturates at 512 events/wait and clears the `≤ 1.15×`
  go gate at **`0.487×`**.

### 2. C FFI, Raw L3 Socket & Capability Drop (`spike_ffi`, Task 3)

| Check | Result |
| --- | --- |
| Build (`blood build`, `csrc/raw_probe.c` via `ffi: Ffi { linux: Link { c_sources } }`) | PASS (`0` lint findings) |
| Stripped binary size / deps | `167,792` bytes (`163.9 KiB`), `ldd`: only `libc.so.6` + `ld-linux` (zero `libcap`) |
| Unprivileged (`uid=1000`) | `probe_add(40, 2) = 42`; `raw_l3_before_drop = -1 (EPERM)` |
| Rootless netns (`unshare --user --map-root-user --net`) | `raw_l3_before_drop = fd 3 (OK)`; `CapEff` `000001ffffffffff` → `000001ffffffdfff` (bit 13 `CAP_NET_RAW` cleared via `SYS_capget`/`SYS_capset`); `raw_l3_after_drop = -1 (EPERM)` |

### 3. Deterministic Simulation (`spike_simnet`, Task 2)

| Check | Result |
| --- | --- |
| Wiring (`provide { SimClockStore, SimNetStore, SimTapeStore, NetEnv }`) | PASS (`29/29` tests passing in `~0.56 s` wall time simulating `5 ms–10 s` virtual delays, zero wall-clock sleep) |
| (a) Open port (immediate `.Connected` & delayed `.InProgress` → `Poll` → `connect_finish`) | PASS (`SimPoll` auto-advances `SimClock` to packet delivery time) |
| (b) Closed port (`ECONNREFUSED` sync & mid-flight listener close) | PASS (`IoKind.Other { code: 111 }`) |
| (c) Filtered port (`NetFaults { base_delay_ns }` & `Env.partition`) | PASS (`IoKind.TimedOut` via `connect_start` + `Poll` + `connect_finish`) |
| (d) Backpressure (`EMFILE` / `EADDRNOTAVAIL`) | Verified via 5-line Blood forwarding layer `layer Net.Faults(...): std.sys.Net needs { std.sys.Net } { .. }` (native `SimNet` has `eagain_one_in` / `reset_one_in` / `short_io`, no fd cap) |
| (e) IPv6 `::1` (`SocketAddr.localhost_v6`) | PASS (listen, immediate/delayed open, refused, poll) |

**Stage 1 gotchas captured from Task 2:**
- Always use `connect_start` + `Poll` + `connect_finish` (blocking `Net.connect` ignores `base_delay_ns` under `SimNet`).
- Always `Poll.deregister` on completion (level-triggered poller) and close linear `Fd` on every branch including `connect_finish` error.

### Stage 0.5 Verdict: **GO (Direct to Stage 1 with `std.sys.Poll`)**

All 4 feasibility checks passed well ahead of the `≤ 1.15×` threshold (`0.487×` wall time, `147×` lower RSS, `10.6×` smaller binary, `512`-event epoll batch natively, `29/29` deterministic `SimNet` tests, `164 KiB` C FFI + `CAP_NET_RAW` drop verified in rootless netns).

---

## Stage 1 — v0.1 Connect Engine (2026-12-30)

Full `bloodscan` v0.1 Host-pure connect binary (`blood build bloodscan.main -o bloodscan`,
`1,114,848` bytes / `1,088.7 KiB`, stripped, `libc`-only, `105/105` unit + `SimNet` tests passing).

### Speed & Lightness vs Pinned Baseline `baseline 4.0.1` (`B1`, `B2`, `B3`, `D1`, `D2`)

Re-run after updating the baseline binary to `baseline 4.0.1` (`6,507.5 KiB`)
and adding the loopback TCP self-connect guard (`is_loopback_self_connect`) in
`scan/connect.blood` (`bloodscan` v0.1 binary: `1,117,288` bytes / `1,091.1 KiB`,
`106/106` tests passing, `0` phantom ports across `5 × 65,535` loopback runs).

| Scenario | Tool / Config | Median | Min | Max / p95 | Peak RSS (`ru_maxrss`) | Binary Size | Accuracy | Verdict |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| B1 floor | `/usr/bin/true` (30 runs) | `0.269 ms` | — | p95 `0.407 ms` | — | — | — | timer floor |
| B1 1-port | `bloodscan` v0.1 (`-p 19301 --json --no-banner --no-progress`, 30 runs) | **`0.536 ms`** | — | p95 `0.604 ms` | **`2,984 KiB`** | **`1,091.1 KiB`** | 100 % | **1.28× faster, 2.02× less RSS, 5.96× smaller binary** |
| B1 1-port | baseline `4.0.1` (`-p 19301 -g -t 500`, 30 runs) | `0.686 ms` | — | p95 `0.750 ms` | `6,018 KiB` | `6,507.5 KiB` | 100 % | baseline |
| B3 1,000p | `bloodscan` v0.1 (`-p 19001-20000 --json`, ABBA × 10) | **`13.12 ms`** | — | — | **`2,984 KiB`** | `1,091.1 KiB` | 100 % | **1.07× faster, 2.3× less RSS** |
| B3 1,000p | baseline `4.0.1` (`-r 19001-20000 -g -b 4096 -t 1000`, ABBA × 10) | `14.05 ms` | — | — | `6,796 KiB` | `6,507.5 KiB` | 100 % | baseline |
| B2 65k (`T0`) | `bloodscan` v0.1 (defaults `auto=4096, t=1000`, ABBA × 6) | **`1,100.3 ms`** | `1,096.9 ms` | max `1,170.0 ms` | **`3,114 KiB`** | `1,091.1 KiB` | 100 % (`0` self-connects) | **1.05× faster (`-53.6 ms`), 2.6× less RSS (`-5.1 MB`)** |
| B2 65k (`T0`) | baseline `4.0.1` (`-g -b 4096 -t 1000 --ulimit 5000`, ABBA × 6) | `1,153.9 ms` | `1,137.7 ms` | max `1,227.4 ms` | `8,218 KiB` | `6,507.5 KiB` | 100 % | baseline |
| B2 65k (`T0`) | baseline `4.0.1` (defaults `-g`, 3 runs) | `1,151.6 ms` | — | — | `7,972 KiB` | `6,507.5 KiB` | 100 % | baseline defaults |

### Historical Reference: Initial v0.1 vs `baseline 2.4.1` (`B1`, `B2`, `B3`, `D1`, `D2`)

Measured with `bench/microbench.c` (`posix_spawn` + `CLOCK_MONOTONIC_RAW` +
`wait4`/`ru_maxrss`), interleaved ABBA, proper accepting fixture listeners on
`127.0.0.1` (`19201–19205`), stdout/stderr redirected to `/dev/null`, accuracy
verified 100 % before timing.

| Scenario | Tool / Config | Median | Min | Max / p95 | Peak RSS (`ru_maxrss`) | Binary Size | Accuracy | Verdict |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| B1 floor | `/usr/bin/true` (30 runs) | `0.285 ms` | — | p95 `0.325 ms` | — | — | — | timer floor |
| B1 1-port | `bloodscan` v0.1 (`-p 19201 --json --no-banner --no-progress`, 30 runs) | **`0.557 ms`** | — | p95 `0.707 ms` | **`2,984 KiB`** | **`1,088.7 KiB`** | 100 % | **1.76× faster, < 5 ms target met** |
| B1 1-port | baseline `2.4.1` (`-p 19201 -g -t 500`, 30 runs) | `0.980 ms` | — | p95 `1.212 ms` | `5,382 KiB` | `4,388.4 KiB` | 100 % | baseline |
| B3 1,000p | `bloodscan` v0.1 (`-p 19001-20000 --json`, ABBA × 10) | **`15.00 ms`** | — | — | **`2,900 KiB`** | `1,088.7 KiB` | 100 % | **5.73× faster, 27.8× less RSS** |
| B3 1,000p | baseline `2.4.1` (`-r 19001-20000 -g -b 4096 -t 1000`, ABBA × 10) | `86.01 ms` | — | — | `80,694 KiB` | `4,388.4 KiB` | 100 % | baseline |
| B2 65k (`T0`) | `bloodscan` v0.1 (defaults `auto=4096, t=1000`, ABBA × 6) | **`1,206.7 ms`** | `1,192.9 ms` | max `1,249.4 ms` | **`2,986 KiB`** | `1,088.7 KiB` | 100 % | **2.05× faster (`0.489×`), 105.9× less RSS** |
| B2 65k (`T0`) | baseline `2.4.1` (`-g -b 4096 -t 1000 --ulimit 5000`, ABBA × 6) | `2,468.7 ms` | `2,429.9 ms` | max `2,782.2 ms` | `316,308 KiB` | `4,388.4 KiB` | 100 % | baseline |

### Functional, Rootless Netns & Stress Checks (v0.1)

| Check | Result |
| --- | --- |
| `blood check` + `blood test` | **PASS** (`106/106` passing, including `SimNet` + `MemFs` + `@budget(max_heap_allocs: 0)` + loopback self-connect guard) |
| Loopback self-connect accuracy (`5 × 65,535` runs vs `ss -ltnH`) | **PASS** (`0` phantom ports across all 5 full sweeps) |
| `./tests/netns.sh smoke ./bloodscan` | **PASS** (`S1` all-closed v4/v6, `S2` sparse open v4/v6, `S4` 100 filtered via `nftables DROP`, `S5` mixed open/closed/filtered) |
| `./tests/netns.sh veth-smoke ./bloodscan` | **PASS** (`T1` veth `10.77.0.2`, `3 open / 17 closed`) |
| `C1` (`ulimit -n 256`, 65,535 ports, `--concurrency 4096`) | **PASS** (`rc=0`, auto-capped to `192`, `concurrency_capped` warning, `65,535` scanned, 0 lost ports, `1,366 ms`) |
| Broken pipe (`--ndjson \| head -n 2`, `set -o pipefail`) | **PASS** (`rc=0`) |

*(Benchmarks above now pinned against `baseline 4.0.1`.)*
