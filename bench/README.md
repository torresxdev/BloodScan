# BloodScan Benchmark Harness

Reproducible, interleaved ABBA benchmarks comparing BloodScan against the
pinned reference baseline. Correctness is a hard gate: every timed run is
validated against fixture ground truth (open ports must match exactly and the
process must exit 0). Any mismatch aborts the run.

All scripts use Python 3 stdlib only (zero third-party dependencies).

## Environment Variables

| Variable | Required | Meaning |
| --- | --- | --- |
| `BLOODSCAN_BIN` | yes | Path to the BloodScan binary under test |
| `BASELINE_BIN` | yes | Path to the pinned baseline binary |
| `MICROBENCH_BIN` | no | Prebuilt `bench/microbench.c` binary (compiled automatically with clang if unset) |

Example:

```sh
export BLOODSCAN_BIN="$PWD/bloodscan"
export BASELINE_BIN="$HOME/.cargo/bin/baseline"
```

## Pinned Baseline Protocol

- **Binary:** reference baseline 4.0.1 (6.35 MB, SHA-256 `8d61cd616407d7963b0567cd4b02433bc1e3f8bef724931d6770b3751148d240`). The baseline binary is external and not vendored in this repo; pass its path via `BASELINE_BIN`.
- The harness records the actual path, version, SHA-256, and match status in `environment.json`.
- **Discovery-only mode:** Both tools run open-port discovery without Nmap or scripts (`--json --no-banner --no-progress --no-nmap` for BloodScan; `-g -n` for reference baseline) with stdout captured and stderr discarded.
- **Like-for-like engines:** Connect vs connect and SYN vs SYN (`--mode connect|syn`, or `--mode both` to run both engines back-to-back). Both use equal 1000 ms timeout and redirected output; defaults and tuned sweeps are reported separately. SYN runs need `CAP_NET_RAW`; the harness verifies the capability up front and refuses to silently fall back (the reference baseline otherwise falls back to connect without `CAP_NET_RAW`). BloodScan's JSON `engine` field is also checked against the requested mode on every timed run.
- **Filtered fixture (B9):** nftables drops `tcp dport 1-65535` on the target's **input** hook (same as `tests/netns.sh` S4). For veth/TUN the rule is installed in the target child netns with `nsenter`. An output-hook DROP in the scanner netns would make raw-socket `sendto()` return `EPERM` on filtered probes rather than model a target that silently drops them.
- **Topologies:** `--topology loopback` (T0), `--topology veth` (T1, rootless netns), `--topology tun` (T1-tun `ARPHRD_NONE` pair, rootless netns with `/dev/net/tun`). veth and tun default to targets `10.77.0.2` and `10.88.0.2`.
- **Rootless netns + `/sys`:** `unshare --net` without a mount namespace still exposes the host `/sys`, so `/sys/class/net/<iface>/type` is missing for interfaces created inside the new netns. BloodScan then resolves the egress link as `unknown` (SYN rate auto = 50k pps instead of Ethernet 100k or TUN 10k). For link-aware veth/TUN benchmark runs use `unshare --user --map-root-user --net --mount` and `mount -t sysfs sysfs /sys` before launching the harness (see examples below). Loopback is unaffected because `127.0.0.0/8` maps to loopback without sysfs.

Baseline argv:

```text
# Connect: B1 (1 port)
$BASELINE_BIN -a <target> -n -p 19101 -g -t 1000 --ulimit 5000

# Connect: B2 and B9 (all 65,535 ports)
$BASELINE_BIN -a <target> -n -r 1-65535 -g -t 1000 --ulimit 5000

# Connect: B3 (top 1,000 ports; pass the exact same list as B3_TOP1000_SPEC in bench/harness.py)
$BASELINE_BIN -a <target> -n -p <B3_TOP1000_SPEC> -g -t 1000 --ulimit 5000

# SYN: append --scan-type syn to any of the above
$BASELINE_BIN -a <target> -n -r 1-65535 -g -t 1000 --ulimit 5000 --scan-type syn
```

BloodScan argv:

```text
# B1
$BLOODSCAN_BIN <target> -p 19101 --mode connect --timeout 1000 --json --no-banner --no-progress --no-nmap

# B2 and B9
$BLOODSCAN_BIN <target> -p 1-65535 --mode connect --timeout 1000 --json --no-banner --no-progress --no-nmap

# SYN: replace --mode connect with --mode syn on any of the above
$BLOODSCAN_BIN <target> -p 1-65535 --mode syn --timeout 1000 --json --no-banner --no-progress --no-nmap

# B3
$BLOODSCAN_BIN <target> -p top1000 --mode connect --timeout 1000 --json --no-banner --no-progress --no-nmap
```

## Microbench Runner

`bench/microbench.c` is a small C11 runner using `posix_spawn`,
CLOCK_MONOTONIC_RAW, and `wait4` peak RSS. With `--stdout-file FILE` it captures
the child's stdout for the accuracy gate on the timed run, redirects stderr to
`/dev/null`, and prints a single JSON summary line.

Build and sanity-check:

```sh
clang -O2 -Wall -Wextra -std=c11 bench/microbench.c -o /tmp/bloodscan-microbench
/tmp/bloodscan-microbench 10 /usr/bin/true
```

## Benchmarks

| ID | Scenario | Fixture ground truth | Default runs/tool |
| --- | --- | --- | --- |
| B1 | Startup / launch overhead (T0 loopback, 1 port) | Port 19101 open | 30 |
| B2 | Full 65,535-port discovery (T0 loopback, T1 veth, or T1-tun, S2) | Ports 19101–19105 open | 10 |
| B3 | Sparse / top-1,000 ports (S2) | Ports 3306, 5432, 6379, 8080, 8443, 27017 open | 30 |
| B9 | All-filtered 65,535 ports (S4, nftables input DROP) | No open ports | 10 (`--runs N` overrides; record exact n in BENCHMARKS.md) |

Each benchmark starts `tests/fixture_server.py`, verifies the ready JSON before
scanning, runs 1 warmup per tool, and executes interleaved ABBA blocks. With
`--mode both`, each engine gets its own fixture, accuracy gate, ABBA block and
report in `summary.md`; results are never mixed across engines.

## Running Reproducibly

Build the release binary first:

```sh
blood build bloodscan.main -o bloodscan
```

Run B1, B2, and B3 on loopback (connect; no root required):

```sh
BLOODSCAN_BIN="$PWD/bloodscan" \
BASELINE_BIN="$HOME/.cargo/bin/baseline" \
python3 bench/harness.py --bench B1,B2,B3
```

Run both connect and SYN engines on loopback (SYN needs `CAP_NET_RAW`, so run
inside a rootless netns):

```sh
unshare --user --map-root-user --net bash -c '
  set -euo pipefail
  ip link set lo up
  export BLOODSCAN_BIN="'"$PWD"'/bloodscan"
  export BASELINE_BIN="'"$HOME"'/.cargo/bin/baseline"
  python3 bench/harness.py --bench B1,B2,B3,B9 --mode both
'
```

Run SYN over T1 veth inside a rootless netns (remount `/sys` so link-aware
rate auto sees the Ethernet veth):

```sh
unshare --user --map-root-user --net --mount bash -c '
  set -euo pipefail
  mount -t sysfs sysfs /sys
  ip link set lo up
  export BLOODSCAN_BIN="'"$PWD"'/bloodscan"
  export BASELINE_BIN="'"$HOME"'/.cargo/bin/baseline"
  python3 bench/harness.py --topology veth --bench B2,B9 --mode syn
'
```

Run SYN over T1-tun (`ARPHRD_NONE`) inside a rootless netns with `/dev/net/tun`
(remount `/sys` so link-aware rate auto resolves TUN to 10k pps):

```sh
unshare --user --map-root-user --net --mount bash -c '
  set -euo pipefail
  mount -t sysfs sysfs /sys
  ip link set lo up
  export BLOODSCAN_BIN="'"$PWD"'/bloodscan"
  export BASELINE_BIN="'"$HOME"'/.cargo/bin/baseline"
  python3 bench/harness.py --topology tun --bench B2,B9 --mode syn
'
```

Run B9 all-filtered 65,535 ports inside a rootless netns (requires `nft`, plus
`nsenter` for veth/TUN; add `--mode syn` or `--mode both` for SYN too):

```sh
unshare --user --map-root-user --net bash -c '
  set -euo pipefail
  ip link set lo up
  export BLOODSCAN_BIN="'"$PWD"'/bloodscan"
  export BASELINE_BIN="'"$HOME"'/.cargo/bin/baseline"
  python3 bench/harness.py --bench B9
'
```

## Output and Statistics

Results are written to `bench/results/<YYYY-MM-DD>-<hostname>/`:

- `environment.json` — host, kernel, CPU, limits, versions, SHA-256 hashes, topology, and seed.
- `runs.jsonl` — one JSON object per warmup and measured run.
- `summary.md` — median, min, p95, max, stddev, peak RSS, accuracy gate, and verdict.

Comparison rule (from [docs/test-plan.md](../docs/test-plan.md)):
difference is median(BloodScan) − median(baseline) in ms (negative favors
BloodScan), with a 95 % percentile bootstrap CI (10,000 resamples). A win
requires the CI to exclude 0 and an absolute difference of at least 1 ms;
otherwise it is reported as a tie.
