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
- **Like-for-like engines:** Connect vs connect (v0.1), and SYN vs SYN once Stage 2a lands. Both use equal 1000 ms timeout and redirected output; defaults and tuned sweeps are reported separately.

Baseline argv:

```text
# B1 (1 port)
$BASELINE_BIN -a <target> -n -p 19101 -g -t 1000 --ulimit 5000

# B2 and B9 (all 65,535 ports)
$BASELINE_BIN -a <target> -n -r 1-65535 -g -t 1000 --ulimit 5000

# B3 (top 1,000 ports; pass the exact same list as B3_TOP1000_SPEC in bench/harness.py)
$BASELINE_BIN -a <target> -n -p <B3_TOP1000_SPEC> -g -t 1000 --ulimit 5000
```

BloodScan argv:

```text
# B1
$BLOODSCAN_BIN <target> -p 19101 --mode connect --timeout 1000 --json --no-banner --no-progress --no-nmap

# B2 and B9
$BLOODSCAN_BIN <target> -p 1-65535 --mode connect --timeout 1000 --json --no-banner --no-progress --no-nmap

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
| B2 | Full 65,535-port discovery (T0 loopback or T1 veth, S2) | Ports 19101–19105 open | 10 |
| B3 | Sparse / top-1,000 ports (S2) | Ports 3306, 5432, 6379, 8080, 8443, 27017 open | 30 |
| B9 | All-filtered 65,535 ports (S4, nftables DROP) | No open ports | 10 (`--runs N` overrides; record exact n in BENCHMARKS.md) |

Each benchmark starts `tests/fixture_server.py`, verifies the ready JSON before
scanning, runs 1 warmup per tool, and executes interleaved ABBA blocks.

## Running Reproducibly

Build the release binary first:

```sh
blood build bloodscan.main -o bloodscan
```

Run B1, B2, and B3 on loopback (no root required):

```sh
BLOODSCAN_BIN="$PWD/bloodscan" \
BASELINE_BIN="$HOME/.cargo/bin/baseline" \
python3 bench/harness.py --bench B1,B2,B3
```

Run B2 over T1 veth inside a rootless netns:

```sh
unshare --user --map-root-user --net bash -c '
  set -euo pipefail
  ip link set lo up
  export BLOODSCAN_BIN="'"$PWD"'/bloodscan"
  export BASELINE_BIN="'"$HOME"'/.cargo/bin/baseline"
  python3 bench/harness.py --topology veth --bench B2
'
```

Run B9 all-filtered 65,535 ports inside a rootless netns (requires `nft`):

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
