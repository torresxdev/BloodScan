# BloodScan Stage 4 Profiling and Allocation Notes

Factual record of the Stage 4 `blood profile --alloc --heap-live` audit and
`blood bench` attempt. Measurements below were taken on the date shown with
Blood 0.0.26; values are from the profile tool's instrumented build, not from a
release benchmark run.

## Environment

- Date: 2026-12-31
- Host: Linux 7.3.10-200.fc44.x86_64 x86_64, 11th Gen Intel Core i7-11700F,
  16 logical CPUs, 31932 MiB RAM
- Toolchain: Blood 0.0.26 (`#9278c48e`, store vintage `#33f2e756`), Clang
  22.1.8 (Fedora 22.1.8-4.fc44)
- Process: UID 1000, `ulimit -n` 1048576,
  `/proc/sys/net/ipv4/ip_local_port_range` = `32768 60999`,
  `nf_conntrack_max` = 262144
- Profile header from every run: `cpu=intel-f6m167 mode=hybrid def=5a364c12
  std=default (ok)`
- SYN and filtered-loopback runs used a rootless network namespace:
  `unshare --user --map-root-user --net`, with `ip link set lo up`. Filtered
  fixtures added an nftables rule dropping TCP destination ports 20001-20100
  on the input hook.
- Every profile run used: `--alloc --heap-live --no-checksum --runs 3 --warmup 1`.
  `--no-checksum` was required because `--json` output contains timestamps and
  durations; `--runs 3 --warmup 1` keeps the audit short and is reported here
  explicitly instead of the tool's default 6-run median. Commands ran from the
  repository root with `PATH="$HOME/.blood/bin:$PATH"`.

## Commands

Host namespace, connect engine:

```sh
blood profile bloodscan.main --alloc --heap-live --no-checksum --runs 3 --warmup 1 -- \
  127.0.0.1 -p 80 --mode connect --json --no-progress
blood profile bloodscan.main --alloc --heap-live --no-checksum --runs 3 --warmup 1 -- \
  127.0.0.1 -p 1-1000 --mode connect --json --no-progress
blood profile bloodscan.main --alloc --heap-live --no-checksum --runs 3 --warmup 1 -- \
  127.0.0.1 -p 1-65535 --mode connect --json --no-progress
```

Rootless netns, SYN engine, unfiltered loopback:

```sh
unshare --user --map-root-user --net bash -c '
  set -euo pipefail
  ip link set lo up
  blood profile bloodscan.main --alloc --heap-live --no-checksum --runs 3 --warmup 1 -- \
    127.0.0.1 -p 80 --mode syn --json --no-progress
'
unshare --user --map-root-user --net bash -c '
  set -euo pipefail
  ip link set lo up
  blood profile bloodscan.main --alloc --heap-live --no-checksum --runs 3 --warmup 1 -- \
    127.0.0.1 -p 1-1000 --mode syn --json --no-progress
'
```

Rootless netns, 100 filtered loopback ports (`--mode connect` and `--mode syn`):

```sh
unshare --user --map-root-user --net bash -c '
  set -euo pipefail
  ip link set lo up
  nft add table ip filter
  nft "add chain ip filter input { type filter hook input priority 0; policy accept; }"
  nft add rule ip filter input tcp dport 20001-20100 drop
  blood profile bloodscan.main --alloc --heap-live --no-checksum --runs 3 --warmup 1 -- \
    127.0.0.1 -p 20001-20100 --mode connect --timeout 150 --concurrency 100 --json --no-progress
'
unshare --user --map-root-user --net bash -c '
  set -euo pipefail
  ip link set lo up
  nft add table ip filter
  nft "add chain ip filter input { type filter hook input priority 0; policy accept; }"
  nft add rule ip filter input tcp dport 20001-20100 drop
  blood profile bloodscan.main --alloc --heap-live --no-checksum --runs 3 --warmup 1 -- \
    127.0.0.1 -p 20001-20100 --mode syn --timeout 150 --concurrency 100 --json --no-progress
'
```

`blood bench` from the repository root:

```sh
blood bench
```

## Results

All runs completed with `HEAP LIVE (at exit): count 0 bytes 0B`, i.e. the
profile tool reported no live allocations at exit. `buf-copies` stayed at 2-3
per run regardless of port count. The "peak" column is the tool's
`HEAP LIVE peak` value, not process RSS.

| Case | Engine | Scenario | Wall (median) | Allocs | Alloc bytes | Heap peak | Buf copies |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: |
| `connect_1port` | connect | 127.0.0.1:80 (closed) | 0.63 ms | 107 | 177.4 KiB | 138.1 KiB | 3 |
| `connect_1000ports` | connect | 127.0.0.1 ports 1-1000 (4 open: 22, 80, 443, 631) | 20.36 ms | 134 | 235.5 KiB | 167.5 KiB | 3 |
| `connect_full65535` | connect | 127.0.0.1 ports 1-65535 | 1112.47 ms | 145 | 608.2 KiB | 355.9 KiB | 3 |
| `connect_filtered100_netns` | connect | netns nft DROP 20001-20100, timeout 150 ms, concurrency 100 | 151.09 ms | 123 | 62.1 KiB | 17.2 KiB | 2 |
| `syn_1port_netns` | syn | netns 127.0.0.1:80 (closed) | 2.97 ms | 129 | 3.9 MiB | 3.9 MiB | 2 |
| `syn_1000ports_netns` | syn | netns 127.0.0.1 ports 1-1000 (closed) | 17.19 ms | 1.1K | 4.0 MiB | 3.9 MiB | 2 |
| `syn_filtered100_netns` | syn | netns nft DROP 20001-20100, timeout 150 ms, concurrency 100 | 154.98 ms | 247 | 85.1 KiB | 21.6 KiB | 2 |

PMU counters reported by the profile tool (same runs):

| Case | Instructions | Cycles | IPC | Branch misses | L1D accesses | LLC misses |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `connect_1port` | 609.8K | 611.5K | 1.00 | 6.7K | 6.2K | 107 |
| `connect_1000ports` | 2.25M | 3.84M | 0.58 | 17.9K | 60.1K | 2.0K |
| `connect_full65535` | 100.37M | 144.31M | 0.70 | 688.3K | 4.07M | 49.9K |
| `connect_filtered100_netns` | 681.5K | 1.05M | 0.65 | 8.1K | 8.7K | 993 |
| `syn_1port_netns` | 951.1K | 1.26M | 0.75 | 6.6K | 7.0K | 363 |
| `syn_1000ports_netns` | 4.65M | 5.24M | 0.89 | 20.1K | 63.9K | 1.5K |
| `syn_filtered100_netns` | 920.7K | 1.35M | 0.68 | 9.6K | 17.0K | 1.6K |

## Hotspots and Findings

1. **SYN hot path allocated once per probe (fixed).** In the initial
   `syn_1000ports_netns` run, the runtime site
   `std.Vec.with_capacity (std/vec.blood:172) <- bloodscan_bloodscan.net.build_syn`
   accounted for `1000x` allocations (62.5 KiB, 64 B each). The 100-port
   filtered SYN run showed the same site at `100x` (6.3 KiB). This was
   `net/packet.blood`, where `build_syn` created `Vec.with_capacity(SYN_PACKET_LEN)`
   for every SYN packet. **Fixed in Stage 4:** `build_syn_into` writes the
   52-byte packet into a caller-owned scratch buffer reused by `run_syn`, with a
   `@budget(max_heap_allocs: 0)` hot-loop test. Re-profiling the same
   `127.0.0.1 -p 1-1000 --mode syn` case after the fix reported **141 allocs,
   736.9 KiB total, 680.4 KiB heap peak, 0 live allocations at exit, and no
   per-probe `build_syn` runtime allocation site** (wall median 16.82 ms).
2. **Connect showed no per-port allocation scaling.** Connect totals were 107
   allocations for 1 port, 134 for 1,000 ports, and 145 for 65,535 ports.
   Growth came from setup/amortized capacity paths rather than per-port probe
   sites: `parse_ports` grew a `Vec<u16>` (`ports.blood:170`) to 256.1 KiB
   across 14 allocations at 65,535 ports (4.1 KiB across 8 allocations at
   1,000), `TimerHeap.set` grew its arrays 9-11 times, and `SlotPool.new`
   allocated fixed arrays sized to configured concurrency. The profile's
   runtime-site list has no site whose allocation count equals the number of
   scanned ports for connect.
3. **SlotPool/concurrency sizing dominates SYN peak heap and total bytes.**
   Auto concurrency on loopback is 65,536 for SYN (rate 100000 pps,
   timeout 1000 ms), so `SlotPool.new` allocates arrays for 65,536 slots even
   for a one-port scan; this accounts for the ~3.9 MiB heap peak and ~4.0 MiB
   total allocation in both unfiltered SYN runs. With explicit
   `--concurrency 100` in the filtered SYN run, heap peak dropped to 21.6 KiB
   and total allocation to 85.1 KiB. Connect's auto concurrency is 4,096,
   giving a fixed 128 KiB SlotPool allocation; the filtered run with
   `--concurrency 100` had a 17.2 KiB heap peak.
4. **Other runtime sites are bounded/startup-oriented.** Across cases the
   tool listed 15 runtime allocation sites and 15 static alloc relocs. Fixed
   setup sites included `SlotPool.new` (scan/state.blood:202-208), an 8 KiB
   `std.sys.linux_alloc_batch` box, `std.bytes.Bytes.grow` (7-11 calls),
   `std.text.lines`/`trim` in `parse_nofile_soft` (15/9 calls), CLI flag parsing
   (`cli.hit`), and command argv reservation (`Command_for_Args`). TimerHeap
   growth was 4-40 KiB in the smaller runs and 160 KiB at 65,535 ports; this is
   capacity growth, not one allocation per timer.
5. **Static profile findings (unchanged source).** The tool reported 15 total
   findings (55 objects). Top static functions: `bloodscan.scan.run_connect`
   (17095 B, frame 3704 B, 727 spills, 48 traps) and
   `bloodscan.scan.run_syn` (16093 B, frame 6152 B, 687 spills, 31 traps). Top
   loop traps: `run_connect` 25 integer-overflow and 23 bounds traps,
   `run_syn` 21 bounds traps, plus `std.merge_idx_bidir` 19 bounds traps.
6. **`blood bench` had no benchmarks to run.** Running `blood bench` printed:
   `bench: no benchmark functions found (expected bench_* with signature fn
   <name>(mut b: std.perf.Bencher) -> u64)`. No `bench_*` functions exist in
   the package at this commit; the external `bench/` harness was not run as
   part of this packaging/profile task because it requires the pinned external
   baseline binary and is owned by the benchmark workstream.

## Limitations

- Wall times and PMU counts are from instrumented `blood profile` builds
  (the tool reported `text 1.0MiB`, `stripped 1.2MiB` for its build), not the
  stripped `--release --opt=z` release artifact; do not use them as release
  benchmark numbers.
- Measurements cover loopback only (host namespace and rootless netns), with
  nftables DROP for filtered states. No physical NIC, veth, TUN, VPN, or
  packet-loss runs were measured here.
- `--runs 3 --warmup 1` was used rather than the tool default; medians are
  over three measured runs after one warmup.
- `blood profile --heap-live` tracks the tool's heap instrumentation; its
  "instrumentation rss" (2.9-4.8 MiB) includes profile instrumentation and is
  not a production RSS measurement.
- The allocation-fix re-profile used the same 3-run/1-warmup settings against
  the hardened source; only the `build_syn` allocation site was compared, not a
  full repeat of the PMU table.
- The follow-up streaming `/proc/net/tcp{,6}` listener scan was verified by the
  full C2 soak (100 iterations / 200 scans, 28,630 client TIME_WAIT entries):
  connect RSS stayed ~3.0–3.2 MiB and SYN RSS stayed ~4.5–4.7 MiB with no
  growth; SYN reported 129 allocs and 0 live heap bytes at exit in the
  1,000-port profile.
