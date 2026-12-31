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

## Stage 4 — v0.4 Hardening/Performance (2026-12-31)

This section covers the Stage 4 benchmark pass for the SYN engine and the new
binary: `bench/harness.py` now supports `--mode connect|syn|both` (like-for-like
engine runs), plus `--topology loopback|veth|tun`; B9 uses an nftables **input**
DROP rule on the target (same fixture semantics as `tests/netns.sh` S4;
`nsenter` is used to install it in the child netns for veth/TUN).

### Session Environment and Build

| Field | Value |
| --- | --- |
| Date | 2026-12-31 |
| OS / Kernel | Linux 7.3.10-200.fc44.x86_64 (PREEMPT_DYNAMIC) |
| CPU | 11th Gen Intel Core i7-11700F @ 2.50 GHz (16 logical CPUs) |
| Governor | `performance` |
| Memory | 32,699,072 KiB total |
| Limits / sysctls | `ulimit -n` 1,048,576; ephemeral ports 32768–60999; `nf_conntrack_max` 262,144 (count 0); `somaxconn` 4096 |
| Blood toolchain | Blood 0.0.26 (#9278c48e, store vintage #33f2e756) |
| C compiler | Clang 22.1.8 (Fedora 22.1.8-4.fc44) |
| Python | 3.14.11 |
| BloodScan binary | `bloodscan` built with `blood build bloodscan.main -o bloodscan`; 1,228,232 bytes stripped ELF; SHA-256 `d8ef420f5a41beaafc548e07a87b3fca65badb094a93f593ae0f673c4343aeba` |
| Reference baseline | pinned 4.0.1; 6,663,656 bytes; SHA-256 `8d61cd616407d7963b0567cd4b02433bc1e3f8bef724931d6770b3751148d240` (matches pinned) |
| Baseline path note | `~/.cargo/bin/baseline` was absent; a binary matching the pinned 4.0.1 SHA-256 was present at another path under `~/.cargo/bin`, copied to `/tmp/opencode/reference-baseline`, and passed via `BASELINE_BIN`. Every run recorded the actual path, version, hash and match status in `environment.json`. |
| Netns caveat | Primary veth/TUN SYN numbers use `unshare --user --map-root-user --net --mount` + `mount -t sysfs sysfs /sys` so BloodScan's link-aware `--rate auto` resolves `ethernet` (100k pps) / `tun` (10k pps). Without remounting `/sys`, new veth/TUN interfaces resolve `unknown` (50k pps); those earlier raw runs are retained under `bench/results/stage4-t1-veth-b*` and `stage4-t1-tun-b*` (vs `*-sysfs`) and are not mixed into the tables below. |
| T3 physical LAN | **Unavailable in this environment — not run; pending.** No physical NIC/LAN measurements are claimed. |
| Hooks/loss | B4/T2 loss netem and `--tries 2` loss accuracy were **not run** in this session. |

Protocol: 1 warmup per tool, interleaved ABBA, 1,000 ms timeout, discovery-only
(`--json --no-banner --no-progress --no-nmap`; baseline `-g -n --ulimit 5000`),
100 % accuracy hard gate on every timed run. BloodScan's JSON `engine` field is
checked to equal the requested mode; B9 additionally requires BloodScan counts
`filtered == scanned == 65535` with zero open/closed/unknown. Statistics:
median, min–max, p95, stddev, peak RSS; paired ABBA-block bootstrap 95 % CI on
median paired difference (10,000 resamples; base seed 1337). Verdict uses
test-plan §5: CI excludes 0 **and** |paired median difference| ≥ 1 ms;
otherwise tie. Raw artifacts (ignored by git):
`bench/results/stage4-t0-b123/`, `stage4-t0-b9/`,
`stage4-t1-veth-b{2,9}-sysfs/`, `stage4-t1-tun-b{2,9}-sysfs/`,
`stage4-b6-rate-sweep.json`.

Exact harness commands (run from the repository root inside the rootless netns;
`$BS=./bloodscan`, `$BASE=/tmp/opencode/reference-baseline`):

```sh
# T0 loopback: B1/B2/B3 connect + SYN (defaults: B1=30, B2=10, B3=30; warmup 1)
unshare --user --map-root-user --net bash -c '
  set -euo pipefail; ip link set lo up
  export BLOODSCAN_BIN="$PWD/bloodscan" BASELINE_BIN=/tmp/opencode/reference-baseline
  python3 bench/harness.py --bench B1,B2,B3 --mode both \
    --results-dir bench/results/stage4-t0-b123
'

# T0 loopback: B9 connect + SYN (3 measured runs/tool, warmup 1)
unshare --user --map-root-user --net bash -c '
  set -euo pipefail; ip link set lo up
  export BLOODSCAN_BIN="$PWD/bloodscan" BASELINE_BIN=/tmp/opencode/reference-baseline
  python3 bench/harness.py --bench B9 --mode both --runs 3 --warmup 1 \
    --results-dir bench/results/stage4-t0-b9
'

# T1 veth and T1-tun: SYN B2 (default 10 runs/tool) and B9 (3 runs/tool), sysfs remounted
unshare --user --map-root-user --net --mount bash -c '
  set -euo pipefail; mount -t sysfs sysfs /sys; ip link set lo up
  export BLOODSCAN_BIN="$PWD/bloodscan" BASELINE_BIN=/tmp/opencode/reference-baseline
  python3 bench/harness.py --topology veth --bench B2 --mode syn \
    --results-dir bench/results/stage4-t1-veth-b2-sysfs
  python3 bench/harness.py --topology veth --bench B9 --mode syn --runs 3 --warmup 1 \
    --results-dir bench/results/stage4-t1-veth-b9-sysfs
  python3 bench/harness.py --topology tun --bench B2 --mode syn \
    --results-dir bench/results/stage4-t1-tun-b2-sysfs
  python3 bench/harness.py --topology tun --bench B9 --mode syn --runs 3 --warmup 1 \
    --results-dir bench/results/stage4-t1-tun-b9-sysfs
'
```

### T0 Loopback — Connect vs Connect

| Benchmark | Tool / config | Median ms (min–max) | p95 ms | Peak RSS KiB | Accuracy | Verdict |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| B1 1-port | **BloodScan v0.4 connect** (ABBA × 30) | **0.920** (0.694–1.938) | 1.588 | **2,944** | 100 % | **Tie** vs baseline (<1 ms rule); CI `[-0.457, -0.143]` ms, paired −0.291 ms |
| B1 1-port | reference baseline 4.0.1 connect (ABBA × 30) | 1.202 (0.974–2.394) | 1.682 | 5,586 | 100 % | Baseline |
| B2 65,535p S2 | **BloodScan v0.4 connect** (ABBA × 10) | **834.075** (759.713–1,163.849) | 1,163.849 | **3,072** | 100 % | **Tie**; CI `[-56.390, +77.256]` ms includes 0 (paired −37.275 ms) |
| B2 65,535p S2 | reference baseline 4.0.1 connect (ABBA × 10) | 813.676 (779.260–1,236.756) | 1,236.756 | 7,754 | 100 % | Baseline |
| B3 top-1,000 S2 | **BloodScan v0.4 connect** (ABBA × 30) | **8.587** (7.959–9.957) | 9.473 | **2,940** | 100 % | **Faster**; CI `[-1.219, -0.514]` ms, paired −1.055 ms (median delta −0.739 ms) |
| B3 top-1,000 S2 | reference baseline 4.0.1 connect (ABBA × 30) | 9.326 (8.928–10.144) | 10.064 | 6,412 | 100 % | Baseline |
| B9 65,535p S4 | BloodScan v0.4 connect (ABBA × 3) | 16,205.989 (16,195.881–16,244.532) | 16,244.532 | n/a (D2 single-run 2,876) | 100 % | **Slower** by +1,130.804 ms paired; CI `[1,093.633, 1,151.353]` ms; absolute target ≤ 17 s met |
| B9 65,535p S4 | reference baseline 4.0.1 connect (ABBA × 3) | 15,072.630 (15,065.078–15,112.356) | 15,112.356 | n/a (D2 single-run 15,940) | 100 % | Baseline |

### T0 Loopback — SYN vs SYN

| Benchmark | Tool / config | Median ms (min–max) | p95 ms | Peak RSS KiB | Accuracy | Verdict |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| B1 1-port | **BloodScan v0.4 syn** (ABBA × 30) | **4.193** (3.442–5.671) | 5.249 | **4,220** | 100 % | **Faster**; CI `[-28.554, -24.776]` ms, paired −27.236 ms |
| B1 1-port | reference baseline 4.0.1 syn (ABBA × 30) | 30.976 (23.104–41.856) | 38.651 | 9,484 | 100 % | Baseline |
| B2 65,535p S2 | BloodScan v0.4 syn (ABBA × 10) | 854.114 (809.970–956.973) | 956.973 | **4,764** | 100 % | **Slower** by +613.136 ms paired; CI `[609.082, 618.856]` ms (3.97×) |
| B2 65,535p S2 | **reference baseline 4.0.1 syn** (ABBA × 10) | **214.968** (201.181–250.156) | 250.156 | 13,230 | 100 % | Faster baseline on closed-port loopback |
| B3 top-1,000 S2 | **BloodScan v0.4 syn** (ABBA × 30) | **16.127** (15.342–25.932) | 19.579 | **4,608** | 100 % | **Faster**; CI `[-16.206, -12.062]` ms, paired −14.915 ms |
| B3 top-1,000 S2 | reference baseline 4.0.1 syn (ABBA × 30) | 31.109 (21.132–42.521) | 39.207 | 9,742 | 100 % | Baseline |
| B9 65,535p S4 | **BloodScan v0.4 syn** (ABBA × 3) | **1,847.673** (1,824.958–1,856.898) | 1,856.898 | n/a (D2 single-run 7,164) | 100 % | **Faster**; CI `[-13,220.599, -13,215.667]` ms, paired −13,215.667 ms (8.15×); ≤ 3 s target met on loopback |
| B9 65,535p S4 | reference baseline 4.0.1 syn (ABBA × 3) | 15,063.340 (15,057.871–15,065.183) | 15,065.183 | n/a (D2 single-run 12,756) | 100 % | Baseline |

### T1 veth and T1-tun — SYN vs SYN (S2 B2 and S4 B9)

| Topology / benchmark | Tool / config | Median ms (min–max) | p95 ms | Peak RSS KiB | Accuracy | Verdict |
| --- | --- | ---: | ---: | ---: | ---: | --- |
| T1 veth B2 65,535p S2 | BloodScan v0.4 syn (ABBA × 10) | 834.151 (828.475–853.169) | 853.169 | **4,628** | 100 % | **Slower** by +602.951 ms paired; CI `[591.299, 623.263]` ms |
| T1 veth B2 65,535p S2 | **reference baseline 4.0.1 syn** (ABBA × 10) | **230.248** (210.392–271.488) | 271.488 | 12,836 | 100 % | Baseline |
| T1 veth B9 65,535p S4 | **BloodScan v0.4 syn** (ABBA × 3) | **1,828.117** (1,822.379–1,847.258) | 1,847.258 | n/a | 100 % | **Faster**; CI `[-13,229.240, -13,228.591]` ms, paired −13,229.240 ms (8.24×); **≤ 3 s T1 target met** |
| T1 veth B9 65,535p S4 | reference baseline 4.0.1 syn (ABBA × 3) | 15,064.983 (15,051.618–15,067.575) | 15,067.575 | n/a | 100 % | Baseline |
| T1-tun B2 65,535p S2 | BloodScan v0.4 syn (ABBA × 10) | 6,798.223 (6,763.973–6,959.327) | 6,959.327 | **3,318** | 100 % | **Slower** by +5,684.196 ms paired; CI `[5,677.729, 5,695.720]` ms; TUN link-aware 10k pps pacing |
| T1-tun B2 65,535p S2 | **reference baseline 4.0.1 syn** (ABBA × 10) | **1,115.105** (1,104.192–1,120.280) | 1,120.280 | 13,224 | 100 % | Baseline |
| T1-tun B9 65,535p S4 | **BloodScan v0.4 syn** (ABBA × 3) | **7,786.260** (7,738.345–7,846.245) | 7,846.245 | n/a | 100 % | **Faster**; CI `[-7,276.789, -7,276.119]` ms, paired −7,276.119 ms (1.94×); > 3 s due to 10k pps TUN pacing (target stated for T1) |
| T1-tun B9 65,535p S4 | reference baseline 4.0.1 syn (ABBA × 3) | 15,068.317 (15,062.379–15,069.851) | 15,069.851 | n/a | 100 % | Baseline |

### B6 SYN Rate Sweep (small pilot, T1 veth S1 all closed)

2 measured runs per requested rate, no warmup, `-p 1-65535 --mode syn --timeout 1000`
in the sysfs-remounted rootless veth netns (BloodScan only; S1 = no listeners,
all 65,535 ports closed, every run accuracy PASS). `achieved pps` uses BloodScan
JSON `duration_ms`; drops are deltas from parent `bsv0` `tx_dropped` and child
`bsv1` `rx_dropped`; conntrack count stayed 0 before/after every run.

| Requested pps | Median duration ms | Median achieved pps | Accuracy (runs) | Drops | Conntrack |
| ---: | ---: | ---: | --- | --- | --- |
| 10,000 | 6,832.5 | 9,591.7 | 2/2 closed=65,535 | 0 | 0 → 0 |
| 100,000 | 861.5 | 76,070.8 | 2/2 closed=65,535 | 0 | 0 → 0 |
| 500,000 | 252.0 | 260,059.5 | 2/2 closed=65,535 | 0 | 0 → 0 |
| 1,000,000 | 251.0 | 261,095.6 | 2/2 closed=65,535 | 0 | 0 → 0 |

Small pilot only (not a full 30-run B6 study): achieved rate saturates around
~260k pps on veth in this environment, with zero observed drops and no conntrack
use. Together with the 1.828 s T1 B9 SYN result, this does **not** trigger the
optional Stage 2b `AF_PACKET` fast path for v0.4.

### D1/D2 Lightness (new binary vs reference baseline)

| Metric | BloodScan v0.4 | reference baseline 4.0.1 | Delta / verdict |
| --- | ---: | ---: | --- |
| D1 binary size (stripped, `stat`) | **1,228,232 B (1.17 MiB)** | 6,663,656 B (6.35 MiB) | **−5,435,424 B (−5.18 MiB, 5.43× smaller, 18.4 % of baseline)** — meets ≤ 50 % target |
| D1 release script (`scripts/build-release.sh`) | **904,880 B (0.86 MiB)** | 6,663,656 B (6.35 MiB) | **13.6 % of baseline (7.36× smaller)**; `--release --opt=z` + strip, SHA-256 `ece365d8…e57016` |
| D1 `.text` (`size`) | 1,219,566 B | 6,536,670 B | 5.36× smaller |
| D4 shared libs (`ldd`) | `libc.so.6` only | `libc.so.6`, `libm.so.6`, `libgcc_s.so.1` | Fewer dependencies |
| D2 peak RSS B1 1-port connect / syn | **2,944 / 4,220 KiB** | 5,586 / 9,484 KiB | 1.90× / 2.25× lower |
| D2 peak RSS B2 65k T0 connect / syn | **3,072 / 4,764 KiB** | 7,754 / 13,230 KiB | 2.52× / 2.78× lower |
| D2 peak RSS B2 65k T1 veth / TUN syn | **4,628 / 3,318 KiB** | 12,836 / 13,224 KiB | 2.77× / 3.99× lower |
| D2 peak RSS B3 1,000p connect / syn | **2,940 / 4,608 KiB** | 6,412 / 9,742 KiB | 2.18× / 2.11× lower |
| D2 peak RSS B9 65k filtered (single `microbench` run) connect / syn | **2,876 / 7,164 KiB** | 15,940 / 12,756 KiB | 5.54× / 1.78× lower |

### Stage 4 Stress, Hardening and Packaging Validation (2026-12-31)

| Check | Result |
| --- | --- |
| `blood check` + `blood test` + `blood lint` | **PASS** — **169/169** tests (parser/cookie/JSON fuzz corpus, SYN flag/ICMP hardening, allocation-free SYN builder, bounded `/proc/net/tcp` listener scan, connect cleanup, banner gates); lint exit 0 with only the 2 pre-existing `output/json.blood` advice diagnostics |
| `tests/netns.sh smoke`, `syn-smoke`, `e2e`, `veth-smoke --require-veth`, `tun-smoke --require-tun` | **PASS** — all fixture matrices; connect + SYN |
| `tests/stress.sh --full ./bloodscan` | **PASS** — C1 ulimit sweep (0 lost/misclassified), C2 100 iterations/200 scans (accuracy exact, fds stable, connect RSS ~3.0–3.2 MiB, SYN RSS ~4.5–4.7 MiB with 28,630 TIME_WAIT; `SO_LINGER` not justified), C3 adversarial raw responder (697–700 injected + replays, forged cookies never accepted), C4 netem loss/delay/link flap, C5 ulimit -v/SIGINT/SIGTERM/EPIPE no zombies or traps, C6 /24 × 1,024 ports (262,144 probes; cap checks) |
| SYN allocation audit | Per-probe `build_syn` allocation eliminated (`build_syn_into` into reused 52-byte buffer); 1,000-port SYN profile: 129–141 allocs, 0 live heap bytes at exit; `/proc/net/tcp{,6}` now streamed via C helper (no whole-file text/lines allocation) |
| `scripts/build-release.sh` | **PASS** — stripped `--release --opt=z` ELF **904,880 B**, `libc.so.6` only, deterministic repeated build; `./bloodscan --version` = `0.1.0` |
| `blood profile --alloc --heap-live` | Recorded in [docs/profile-notes.md](docs/profile-notes.md); `blood bench` has no package `bench_*` functions (external harness used) |
| Security docs / CI | [docs/security.md](docs/security.md) added; macOS CI job now runs on every push/PR with portable raw-socket stubs; release publish passes `--repo "$GITHUB_REPOSITORY"` |

D1/D2 method: `stat -c %s`, `size`, `ldd`; B1–B3 peak RSS is the median of
`wait4` `ru_maxrss` over all ABBA measured runs (30/10/30 per tool and engine);
B9 RSS is a separate single-run `bench/microbench.c --stdout-file` capture under
the same nftables input-DROP fixture, so treat it as indicative rather than a
30-run sample.

### Stage 4 Verdicts vs Section 1 Targets

Accuracy gate: **PASS** — 432 harness warmup+measured runs (all engines and
topologies) plus 8 B6 sweep runs exited 0 with exact fixture ground truth
(open-port sets, JSON engine match, B9 all-filtered counts); no misclassified
port occurred.

| Section 1 target | Result | Verdict |
| --- | --- | --- |
| All-filtered 65,535 ports, defaults: SYN ≤ 3 s on Ethernet/LAN | T0 loopback **1.848 s** (8.15× faster than baseline); T1 veth **1.828 s** (8.24× faster); T1-tun 7.786 s with 10k pps link-aware pacing | **PASS on T1/loopback**; T1-tun slower than 3 s by design of 10k pps VPN pacing (still 1.94× faster than baseline) |
| All-filtered 65,535 ports, defaults: connect ≤ 17 s | T0 **16.206 s** (baseline 15.073 s) | **PASS absolute target**; head-to-head **slower** (+1.13 s paired CI excludes 0) |
| Same machine, 65,535 ports connect ≤ 2.0 s with lower variance | T0 **0.834 s** median; p95 1.164 s, stddev 159 ms (baseline 0.814 s median, p95 1.237 s, stddev 205 ms) | **PASS absolute + lower variance**; median head-to-head **tie** (CI includes 0) |
| Same machine, 65,535 ports SYN ≤ 1.0 s | T0 **0.854 s**, T1 veth **0.834 s** | **PASS absolute target**; head-to-head **slower** than baseline SYN (0.215 s / 0.230 s on closed-port fixtures) |
| VPN/`tun0`: SYN works, link-aware default rate, 100 % accuracy at 2 % loss with `--tries 2` | SYN works at 100 % accuracy on TUN with link-aware 10k pps (`link=tun`, verified in JSON options); loss/B4 not run | **Partial — link-aware + accuracy PASS; 2 % loss test pending** |
| Footprint: ≤ 50 % baseline binary size, < 5 ms startup, lower peak RSS | Binary **18.4 %** of baseline; startup connect **0.920 ms**, SYN **4.193 ms**; peak RSS 1.78×–5.54× lower across B1/B2/B3/B9 | **PASS / lightness win** |
| Closed vs filtered visibility; never lose/misclassify a port | B9 counts `filtered=65535` validated; connect/SYN counts sums validated; 100 % accuracy across all benchmark runs; `tests/stress.sh --full` passes C1–C6 (including C6 262,144 probes) | **PASS** |
| Physical T3 LAN and B4 loss/T2 netem | Not run in this environment | **Pending — not claimed** |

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
| Non-capable `--mode syn` | exit 1, `cap_net_raw_required`; `--mode auto` falls back to connect silently |
| Banner | embedded consts byte-equal to `assets/`; human mode shows banner even on single-IP/non-TTY/`TERM=dumb` scans (mono without ANSI off-TTY); structured modes stdout clean |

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
