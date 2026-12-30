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
| Baseline binary (Stage 0.5 local) | `$HOME/.cargo/bin/baseline` (`2.4.1`, SHA-256 `45094252eba821d358fe3cd5ec1431d992567c9a190c976da2b72816ee486732`, `4,493,712` bytes) |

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

## Stage 1 — v0.1 Connect Engine

*Pending implementation.*
