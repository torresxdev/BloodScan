# BloodScan Benchmark Harness

Reproducible, interleaved ABBA benchmarks comparing BloodScan against the
pinned reference baseline. Correctness is a hard gate: every timed run is
validated against fixture ground truth (`open_ports` must match exactly and
the process must exit `0`). Any mismatch aborts the benchmark run with a
non-zero harness exit code.

All scripts use Python 3 stdlib only (zero third-party dependencies).

## Environment Variables

| Variable | Required | Meaning |
| --- | --- | --- |
| `BLOODSCAN_BIN` | yes | Path to the BloodScan binary under test |
| `BASELINE_BIN` | yes | Path to the pinned baseline binary |
| `MICROBENCH_BIN` | no | Prebuilt `bench/microbench.c` binary; if unset the harness compiles it into a temporary directory with `clang`/`cc` |

Example:

```sh
export BLOODSCAN_BIN=/tmp/bs-wt-w2c/bloodscan
export BASELINE_BIN=$HOME/.cargo/bin/baseline
```

## Pinned Baseline Binary Protocol

- **Binary**: reference baseline `2.4.1`, pinned by version and SHA-256
  `45094252eba821d358fe3cd5ec1431d992567c9a190c976da2b72816ee486732`
  (`4,493,712` bytes; the local reference path is
  `$HOME/.cargo/bin/baseline`). The baseline binary is external and is
  not vendored in this repository; pass its path via `BASELINE_BIN`.
- The harness records the actual path, `--version`, SHA-256, pinned values and
  `sha256_matches_pinned` in `environment.json`.
- **Discovery-only mode** (open ports only, no Nmap/scripts): `-g` greppable
  output, `-n` to ignore any user reference baseline config, stdin closed, stdout
  captured, stderr discarded. Parsed stdout form is `IP -> [p1,p2,...]` or
  empty; stderr is not part of the contract.
- **Like-for-like engines**: both tools use the unprivileged TCP connect
  engine. BloodScan runs `--mode connect` with defaults (`--concurrency auto`,
  `--rate auto`, `--tries 1`). Both use equal `--timeout 1000` / `-t 1000`
  and redirect/disable terminal rendering (`--json --no-banner --no-progress
  --no-nmap` for BloodScan; `-g` for reference baseline). Baseline uses `--ulimit 5000`
  so its 65,535-port runs are not artificially cut short.
- **Exact baseline argv** emitted by the harness:

```text
# B1 (1 port)
$BASELINE_BIN -a <target> -n -p 19101 -g -t 1000 --ulimit 5000

# B2 and B9 (full 65,535 ports)
$BASELINE_BIN -a <target> -n -r 1-65535 -g -t 1000 --ulimit 5000

# B3 (top-1000 ports)
$BASELINE_BIN -a <target> -n --top -g -t 1000 --ulimit 5000
```

- **Exact BloodScan argv** emitted by the harness:

```text
# B1
$BLOODSCAN_BIN <target> -p 19101 --mode connect --timeout 1000 --json --no-banner --no-progress --no-nmap

# B2 and B9
$BLOODSCAN_BIN <target> -p 1-65535 --mode connect --timeout 1000 --json --no-banner --no-progress --no-nmap

# B3
$BLOODSCAN_BIN <target> -p top1000 --mode connect --timeout 1000 --json --no-banner --no-progress --no-nmap
```

## Microbench Build Command (`bench/microbench.c`)

`bench/microbench.c` is a small C11 runner using `posix_spawn`,
`CLOCK_MONOTONIC_RAW` and `wait4`/`ru_maxrss`. It redirects the child's
stdout/stderr to `/dev/null` and prints one JSON line:

```json
{"runs":10,"median_ms":...,"min_ms":...,"p95_ms":...,"max_ms":...,"median_rss_kib":...,"exit_codes":[0,...]}
```

Build and sanity-check it with:

```sh
clang -O2 -Wall -Wextra -std=c11 bench/microbench.c -o /tmp/bloodscan-microbench
/tmp/bloodscan-microbench 10 /usr/bin/true
```

Usage for arbitrary commands: `/tmp/bloodscan-microbench <runs> <command> [args...]`.
For B1, the harness invokes the microbench with `runs=1` for each timed sample
in ABBA order and performs a captured validation run of the same scanner argv
for that sample so `open_ports` is checked against ground truth on every run.

## Benchmarks

| ID | Scenario | Fixture ground truth | Default runs/tool |
| --- | --- | --- | --- |
| B1 | Startup / launch overhead, T0 loopback, 1 port | Port `19101` open | 30 |
| B2 | Full 65,535-port discover, T0 loopback or T1 veth, S2 | Ports `19101-19105` open | 10 |
| B3 | Sparse / top-1000 ports, S2 | Ports `3306,5432,6379,8080,8443,27017` open | 30 |
| B9 | All-filtered 65,535 ports, S4 (nftables DROP) | No open ports | 10 |

Each benchmark starts its own `tests/fixture_server.py` with the ground-truth
port set, verifies the ready JSON before scanning, and stops the fixture
afterward. B1–B3 default to loopback (`127.0.0.1`). For B2/B3 over T1 veth,
use `--topology veth` (default target `10.77.0.2`, harness creates the veth
pair and a child target netns with `unshare --net`; requires CAP_NET_ADMIN
inside a rootless user+network namespace).

Each benchmark runs a warmup (default 1 per tool, recorded in `runs.jsonl`
with `"kind":"warmup"`) followed by interleaved ABBA blocks (`A,B,B,A` where A
is `bloodscan` and B is `baseline`). Defaults are 30 runs/tool for B1/B3 and
10 runs/tool for B2/B9, per `docs/test-plan.md`.

## Running Reproducibly

Link / build the binary first (the `bloodscan` binary is not committed):

```sh
blood build bloodscan.main -o bloodscan
```

Run B1, B2 and B3 on loopback (no root required):

```sh
BLOODSCAN_BIN="$PWD/bloodscan" \
BASELINE_BIN=$HOME/.cargo/bin/baseline \
python3 bench/harness.py --bench B1,B2,B3
```

Run a single benchmark or adjust sample size/seed:

```sh
BLOODSCAN_BIN="$PWD/bloodscan" BASELINE_BIN=$HOME/.cargo/bin/baseline \
python3 bench/harness.py --bench B1 --runs 30
BLOODSCAN_BIN="$PWD/bloodscan" BASELINE_BIN=$HOME/.cargo/bin/baseline \
python3 bench/harness.py --bench B3 --runs 30 --seed 1337
```

Run B2 over T1 veth inside a rootless netns:

```sh
unshare --user --map-root-user --net bash -c '
  set -euo pipefail
  ip link set lo up
  export BLOODSCAN_BIN="'"$PWD"'/bloodscan"
  export BASELINE_BIN=$HOME/.cargo/bin/baseline
  python3 bench/harness.py --topology veth --bench B2
'
```

Run B9 all-filtered 65,535 ports (headline) inside a rootless netns. This uses
`nft` to install an output-chain DROP rule for all TCP ports and removes the
table automatically afterward; the rule and table are unique to the harness
PID:

```sh
unshare --user --map-root-user --net bash -c '
  set -euo pipefail
  ip link set lo up
  export BLOODSCAN_BIN="'"$PWD"'/bloodscan"
  export BASELINE_BIN=$HOME/.cargo/bin/baseline
  python3 bench/harness.py --bench B9
'
```

`nftables` (`nft`) must be installed for B9. If rootless nftables is blocked
by the kernel, the harness fails with a clear error instead of recording a
misleading result.

## Output and Statistics

Results are written to `bench/results/<YYYY-MM-DD>-<hostname>/` (override with
`--results-dir` for scratch runs):

- `environment.json` — timestamp, `uname`, CPU, memory, `nofile`, sysctls,
  clang/tool versions, fixture server and binary SHA-256 hashes, topology,
  target, requested benchmarks, seed and bootstrap settings.
- `runs.jsonl` — one JSON object per warmup and measured run, including
  benchmark, tool, ABBA `order_index`, `duration_ms`, `exit_code`, `rss_kib`,
  expected/actual `open_ports`, `accuracy_ok`, command and timing backend.
- `summary.md` — per-benchmark median, min, p95, max, sample stddev, median
  RSS (where measured, e.g. B1 via `microbench.c`), accuracy gate, and the
  comparison verdict.

Comparison statistics:

- Difference is defined as `median(bloodscan) - median(baseline)` in ms
  (negative favors BloodScan).
- 95% confidence interval is a percentile bootstrap CI of the median
  difference using **10,000 resamples** with a deterministic per-benchmark
  seed derived from `--seed`.
- Verdict follows `docs/test-plan.md`: a win requires the CI to exclude 0
  **and** `|median diff| >= 1 ms`; otherwise the result is reported as `tie`.
