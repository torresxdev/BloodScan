#!/usr/bin/env bash
# BloodScan Stage 4 stress/robustness suite (C1-C6).
#
# Rootless: everything runs inside `unshare --user --map-root-user --net`
# (zero sudo, no persistent host changes).  Fast/quick profile is the default
# for CI; use --full for the longer soak and full /24 scale runs.
#
#   tests/stress.sh [--quick|--full] [--suites C1,C2,...] [--iterations N]
#                   [--c6-hosts N] [--c1-ulimits "256 1024 8192 65535"]
#                   <bloodscan_bin>
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_PATH="$SCRIPT_DIR/$(basename -- "${BASH_SOURCE[0]}")"
FIXTURE_SERVER="$SCRIPT_DIR/fixture_server.py"
RAW_RESPONDER="$SCRIPT_DIR/raw_responder.py"
STRESS_NFT_TABLE="bloodscan_stress"

BG_PIDS=()
TMPDIR_NET=""
STRESS_RESULTS_FILE=""

log() {
  printf '[stress] %s\n' "$*" >&2
}

die() {
  printf '[stress] ERROR: %s\n' "$*" >&2
  exit 1
}

usage() {
  cat >&2 <<'EOF'
Usage:
  tests/stress.sh [options] <bloodscan_bin>

Profiles:
  --quick                 Fast CI profile (default): 20 C2 iterations, 16-host C6
  --full                  Full profile: 100 C2 iterations, 256-host (/24) C6

Options:
  --suites LIST           Comma-separated suites to run: C1,C2,C3,C4,C5,C6
                          (default: all)
  --iterations N          C2 iteration override
  --c6-hosts N            C6 host count, power of two in 2..256
  --c1-ulimits "LIST"     C1 ulimit -n sweep values (default: 256 1024 8192 65535)
  --help                  Show this help

Suites:
  C1  ulimit sweep on 65,535 ports (concurrency_capped + exact counts)
  C2  soak/repeated scans with RSS/fd/TIME_WAIT measurement (SO_LINGER report)
  C3  adversarial raw responder (forged/malformed/duplicate TCP + ICMP)
  C4  fault injection (tc netem loss/delay, link flap; skips netem if missing)
  C5  limited resources, signals (SIGINT/SIGTERM), broken pipe, no zombies
  C6  scale (CIDR x 1,024 ports) bounded memory + --max-targets cap
EOF
}

resolve_bin() {
  local raw="$1"
  local resolved=""
  if [[ "$raw" == */* ]]; then
    [ -e "$raw" ] || die "binary does not exist: $raw"
    [ -x "$raw" ] || die "binary is not executable: $raw"
    resolved="$(readlink -f -- "$raw" 2>/dev/null || printf '%s' "$raw")"
  else
    resolved="$(command -v -- "$raw" 2>/dev/null || true)"
    [ -n "$resolved" ] || die "binary not found in PATH: $raw"
  fi
  [ -x "$resolved" ] || die "binary is not executable: $resolved"
  printf '%s\n' "$resolved"
}

normalize_suites() {
  local raw="$1"
  local part out=""
  local IFS=','
  for part in $raw; do
    part="$(printf '%s' "$part" | tr '[:lower:]' '[:upper:]' | tr -d '[:space:]')"
    [ -n "$part" ] || continue
    case "$part" in
      C1|C2|C3|C4|C5|C6)
        case ",$out," in
          *",$part,"*) ;;
          *) out="${out:+$out,}$part" ;;
        esac
        ;;
      *)
        die "unknown suite: $part (expected C1..C6)"
        ;;
    esac
  done
  [ -n "$out" ] || die "--suites must list at least one suite"
  printf '%s\n' "$out"
}

validate_positive_int() {
  local value="$1"
  local name="$2"
  case "$value" in
    ''|*[!0-9]*) die "$name must be a positive integer: $value" ;;
  esac
  [ "$value" -gt 0 ] || die "$name must be > 0: $value"
}

parse_args() {
  PROFILE="quick"
  SUITES="C1,C2,C3,C4,C5,C6"
  ITERATIONS=""
  C6_HOSTS=""
  C1_ULIMITS="256 1024 8192 65535"
  BIN_ARG=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --quick)
        PROFILE="quick"
        ;;
      --full)
        PROFILE="full"
        ;;
      --suites)
        [ "$#" -ge 2 ] || die "--suites requires an argument"
        SUITES="$2"
        shift
        ;;
      --suites=*)
        SUITES="${1#--suites=}"
        ;;
      --iterations)
        [ "$#" -ge 2 ] || die "--iterations requires an argument"
        ITERATIONS="$2"
        shift
        ;;
      --iterations=*)
        ITERATIONS="${1#--iterations=}"
        ;;
      --c6-hosts)
        [ "$#" -ge 2 ] || die "--c6-hosts requires an argument"
        C6_HOSTS="$2"
        shift
        ;;
      --c6-hosts=*)
        C6_HOSTS="${1#--c6-hosts=}"
        ;;
      --c1-ulimits)
        [ "$#" -ge 2 ] || die "--c1-ulimits requires an argument"
        C1_ULIMITS="$2"
        shift
        ;;
      --c1-ulimits=*)
        C1_ULIMITS="${1#--c1-ulimits=}"
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      -*)
        die "unknown option: $1 (see --help)"
        ;;
      *)
        [ -z "$BIN_ARG" ] || die "only one bloodscan binary argument is allowed"
        BIN_ARG="$1"
        ;;
    esac
    shift
  done
  [ -n "$BIN_ARG" ] || { usage; die "missing <bloodscan_bin>"; }
  SUITES="$(normalize_suites "$SUITES")"
  if [ "$PROFILE" = "full" ]; then
    [ -n "$ITERATIONS" ] || ITERATIONS=100
    [ -n "$C6_HOSTS" ] || C6_HOSTS=256
  else
    [ -n "$ITERATIONS" ] || ITERATIONS=20
    [ -n "$C6_HOSTS" ] || C6_HOSTS=16
  fi
  validate_positive_int "$ITERATIONS" "--iterations"
  validate_positive_int "$C6_HOSTS" "--c6-hosts"
  case "$C6_HOSTS" in
    2|4|8|16|32|64|128|256) ;;
    *) die "--c6-hosts must be a power of two in 2..256: $C6_HOSTS" ;;
  esac
  local lim
  for lim in $C1_ULIMITS; do
    validate_positive_int "$lim" "--c1-ulimits entry"
  done
  BIN="$(resolve_bin "$BIN_ARG")"
  export STRESS_BIN="$BIN"
  export STRESS_PROFILE="$PROFILE"
  export STRESS_SUITES="$SUITES"
  export STRESS_ITERATIONS="$ITERATIONS"
  export STRESS_C6_HOSTS="$C6_HOSTS"
  export STRESS_C1_ULIMITS="$C1_ULIMITS"
}

preflight_rootless() {
  local missing=""
  local cmd
  for cmd in unshare python3 ip; do
    if ! command -v "$cmd" >/dev/null 2>&1; then
      missing="$missing $cmd"
    fi
  done
  [ -z "$missing" ] || die "required command(s) not found:$missing"
  local true_bin="/usr/bin/true"
  [ -x "$true_bin" ] || true_bin="$(command -v true)"
  if ! unshare --user --map-root-user --net "$true_bin" >/dev/null 2>&1; then
    die "unshare --user --map-root-user --net failed; rootless user/network namespaces are unavailable"
  fi
}

# ---------------------------------------------------------------------------
# Inner helpers (run inside rootless netns)
# ---------------------------------------------------------------------------

record() {
  printf '%s\n' "$*" >>"$STRESS_RESULTS_FILE"
  log "$*"
}

wait_for_file() {
  local path="$1"
  local pid="$2"
  local tries="${3:-100}"
  local i=0
  while [ ! -s "$path" ]; do
    if [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null; then
      return 1
    fi
    i=$((i + 1))
    if [ "$i" -ge "$tries" ]; then
      return 1
    fi
    sleep 0.05
  done
  return 0
}

track_bg() {
  BG_PIDS+=("$1")
}

stop_bg() {
  local pid="$1"
  kill -TERM "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
}

cleanup_suite() {
  local pid
  if [ "${#BG_PIDS[@]}" -gt 0 ]; then
    for pid in "${BG_PIDS[@]}"; do
      kill -TERM "$pid" 2>/dev/null || true
    done
    for pid in "${BG_PIDS[@]}"; do
      wait "$pid" 2>/dev/null || true
    done
    BG_PIDS=()
  fi
  if command -v tc >/dev/null 2>&1; then
    tc qdisc del dev lo root >/dev/null 2>&1 || true
  fi
  if command -v ip >/dev/null 2>&1; then
    ip link set lo up >/dev/null 2>&1 || true
  fi
  if command -v nft >/dev/null 2>&1; then
    nft delete table inet "$STRESS_NFT_TABLE" >/dev/null 2>&1 || true
  fi
}

install_suite_traps() {
  BG_PIDS=()
  trap 'rc=$?; cleanup_suite || true; exit "$rc"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
}

start_fixture() {
  local bind="$1"
  local ports="$2"
  local tag="$3"
  local dir="$4"
  local ready="$dir/ready-$tag.json"
  local err="$dir/fixture-$tag.err"
  python3 "$FIXTURE_SERVER" --bind "$bind" --ports "$ports" --ready-file "$ready" \
    >/dev/null 2>"$err" &
  local pid=$!
  track_bg "$pid"
  LAST_BG_PID="$pid"
  if ! wait_for_file "$ready" "$pid" 100; then
    cat "$err" >&2 || true
    return 1
  fi
  return 0
}

nft_available() {
  command -v nft >/dev/null 2>&1
}

nft_reset() {
  if nft_available; then
    nft delete table inet "$STRESS_NFT_TABLE" >/dev/null 2>&1 || true
  fi
}

nft_input_chain() {
  local err="$TMPDIR_NET/nft.err"
  if ! nft add table inet "$STRESS_NFT_TABLE" 2>"$err"; then
    cat "$err" >&2 || true
    return 1
  fi
  if ! nft "add chain inet $STRESS_NFT_TABLE input { type filter hook input priority 0; policy accept; }" 2>"$err"; then
    cat "$err" >&2 || true
    return 1
  fi
  return 0
}

nft_drop_ports() {
  local ports="$1"
  local err="$TMPDIR_NET/nft.err"
  if ! nft add rule inet "$STRESS_NFT_TABLE" input tcp dport "$ports" drop 2>"$err"; then
    cat "$err" >&2 || true
    return 1
  fi
  return 0
}

# ---------------------------------------------------------------------------
# C1: ulimit sweep on 65,535 ports
# ---------------------------------------------------------------------------

c1_suite() {
  install_suite_traps
  local dir="$TMPDIR_NET/C1"
  mkdir -p "$dir"
  start_fixture 127.0.0.1 "19101,19105,19113" c1 "$dir" || return 1
  log "C1 fixture open: 19101,19105,19113 on 127.0.0.1"

  local lim rc t0 t1 elapsed
  for lim in $STRESS_C1_ULIMITS; do
    rc=0
    t0=$(date +%s%N)
    (
      ulimit -n "$lim"
      exec "$STRESS_BIN" 127.0.0.1 -p 1-65535 --mode connect \
        --concurrency 999999 --timeout 500 --tries 1 \
        --json --no-banner --no-progress --no-nmap
    ) >"$dir/ulimit-$lim.json" 2>"$dir/ulimit-$lim.err" || rc=$?
    t1=$(date +%s%N)
    elapsed=$(( (t1 - t0) / 1000000 ))
    printf '%s\n' "$rc" >"$dir/ulimit-$lim.rc"
    printf '%s\n' "$elapsed" >"$dir/ulimit-$lim.ms"
  done

  # Explicit concurrency auto sanity at the lowest limit (no warning expected).
  local auto_lim
  auto_lim="$(printf '%s\n' "$STRESS_C1_ULIMITS" | awk '{print $1}')"
  rc=0
  t0=$(date +%s%N)
  (
    ulimit -n "$auto_lim"
    exec "$STRESS_BIN" 127.0.0.1 -p 1-65535 --mode connect \
      --concurrency auto --timeout 500 --tries 1 \
      --json --no-banner --no-progress --no-nmap
  ) >"$dir/auto-$auto_lim.json" 2>"$dir/auto-$auto_lim.err" || rc=$?
  t1=$(date +%s%N)
  printf '%s\n' "$rc" >"$dir/auto-$auto_lim.rc"
  printf '%s\n' "$(( (t1 - t0) / 1000000 ))" >"$dir/auto-$auto_lim.ms"

  python3 - "$dir" "$STRESS_C1_ULIMITS" "$auto_lim" <<'PY'
import json
import sys
from pathlib import Path

dir_p = Path(sys.argv[1])
limits = sys.argv[2].split()
auto_lim = sys.argv[3]
expected_opens = [19101, 19105, 19113]

try:
    lo, hi = map(int, Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split())
except Exception:
    lo, hi = (32768, 60999)
ephemeral_cap = min((hi - lo + 1) // 2, 4096)

errors: list[str] = []
bp_seen: list[str] = []
skipped: list[str] = []

def validate(path: Path, lim: int, label: str, expect_capped: bool) -> None:
    rc = int((path.parent / (path.stem + ".rc")).read_text().strip())
    ms = int((path.parent / (path.stem + ".ms")).read_text().strip())
    if rc != 0:
        err = (path.parent / (path.stem + ".err")).read_text(errors="replace")
        errors.append(f"{label}: exit={rc} stderr={err[:300]!r}")
        return
    try:
        doc = json.loads(path.read_text())
    except Exception as exc:
        errors.append(f"{label}: invalid JSON: {exc}")
        return
    if doc.get("complete") is not True:
        errors.append(f"{label}: complete={doc.get('complete')!r}")
    if doc.get("engine") != "connect" or doc.get("requested_mode") != "connect":
        errors.append(f"{label}: engine={doc.get('engine')!r} requested={doc.get('requested_mode')!r}")
    hosts = doc.get("hosts") or []
    if len(hosts) != 1 or hosts[0].get("ip") != "127.0.0.1":
        errors.append(f"{label}: bad hosts {hosts!r}")
        return
    host = hosts[0]
    counts = host.get("counts")
    want_counts = {"scanned": 65535, "open": 3, "closed": 65532, "filtered": 0, "unknown": 0}
    if counts != want_counts:
        errors.append(f"{label}: counts={counts!r} != {want_counts!r}")
    if host.get("open_ports") != expected_opens:
        errors.append(f"{label}: open_ports={host.get('open_ports')!r} != {expected_opens!r}")
    summary = doc.get("summary")
    want_summary = {"hosts": 1, "ports_scanned": 65535, "open": 3, "closed": 65532, "filtered": 0, "unknown": 0}
    if summary != want_summary:
        errors.append(f"{label}: summary={summary!r} != {want_summary!r}")
    eff_cap = min(max(1, lim - 64), ephemeral_cap)
    got_cap = (doc.get("options") or {}).get("concurrency")
    if got_cap != eff_cap:
        errors.append(f"{label}: effective concurrency={got_cap!r} != expected {eff_cap}")
    codes = [w.get("code") for w in doc.get("warnings") or []]
    if expect_capped:
        if "concurrency_capped" not in codes:
            errors.append(f"{label}: missing concurrency_capped warning (codes={codes!r})")
        if not any(
            w.get("code") == "concurrency_capped" and "capped concurrency" in (w.get("message") or "")
            for w in doc.get("warnings") or []
        ):
            errors.append(f"{label}: concurrency_capped warning missing message")
    else:
        if "concurrency_capped" in codes:
            errors.append(f"{label}: unexpected concurrency_capped for auto concurrency")
    if "backpressure" in codes:
        bp_seen.append(label)
    if "backpressure_abort" in codes:
        errors.append(f"{label}: backpressure_abort emitted")
    if doc.get("errors"):
        errors.append(f"{label}: errors={doc.get('errors')!r}")
    status = "ok"
    print(
        f"C1 {label} ulimit={lim} rc=0 ms={ms} concurrency={got_cap} "
        f"counts={counts} warnings={codes} {status}",
        file=sys.stderr,
    )

for lim_s in limits:
    lim = int(lim_s)
    path = dir_p / f"ulimit-{lim}.json"
    rc_file = dir_p / f"ulimit-{lim}.rc"
    if not path.exists() or not rc_file.exists():
        errors.append(f"ulimit={lim}: missing result files")
        continue
    if "cannot modify limit" in (dir_p / f"ulimit-{lim}.err").read_text(errors="replace") and int(rc_file.read_text().strip()) != 0:
        skipped.append(f"ulimit={lim}")
        print(f"SKIP C1 ulimit={lim}: shell cannot raise/set rlimit", file=sys.stderr)
        continue
    validate(path, lim, f"ulimit={lim}", True)

auto_path = dir_p / f"auto-{auto_lim}.json"
if auto_path.exists():
    validate(auto_path, int(auto_lim), f"auto-ulimit={auto_lim}", False)
else:
    errors.append(f"auto-ulimit={auto_lim}: missing result file")

if errors:
    for err in errors:
        print(f"C1 FAIL: {err}", file=sys.stderr)
    sys.exit(1)
print(
    f"C1 summary: limits={limits} backpressure_warning_seen={bp_seen or 'none'} "
    f"skipped={skipped or 'none'}",
    file=sys.stderr,
)
PY
  record "PASS C1 ulimit sweep ($STRESS_C1_ULIMITS) 65,535 ports exact, concurrency_capped verified"
}

# ---------------------------------------------------------------------------
# C2: soak / repeated scans with RSS, fd and TIME_WAIT measurement
# ---------------------------------------------------------------------------

start_dense_accept_server() {
  local base="$1"
  local count="$2"
  local ready="$3"
  local err="$4"
  python3 - "$base" "$count" "$ready" >/dev/null 2>"$err" <<'PY' &
import json
import os
import selectors
import signal
import socket
import sys

base = int(sys.argv[1])
count = int(sys.argv[2])
ready = sys.argv[3]
sel = selectors.DefaultSelector()
listeners = []
accepted = 0
for port in range(base, base + count):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", port))
    sock.listen(128)
    sock.setblocking(False)
    sel.register(sock, selectors.EVENT_READ, data="listen")
    listeners.append(sock)
tmp = f"{ready}.{os.getpid()}.tmp"
with open(tmp, "w", encoding="utf-8") as handle:
    json.dump({"bind": "127.0.0.1", "open_ports": list(range(base, base + count))}, handle)
os.replace(tmp, ready)
running = True

def stop(*_args: object) -> None:
    global running
    running = False

signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)
while running:
    for key, _mask in sel.select(0.02):
        if key.data == "listen":
            try:
                conn, _addr = key.fileobj.accept()
            except OSError:
                continue
            conn.setblocking(False)
            sel.register(conn, selectors.EVENT_READ, data="conn")
            accepted += 1
        else:
            try:
                data = key.fileobj.recv(4096)
                if not data:
                    sel.unregister(key.fileobj)
                    key.fileobj.close()
            except OSError:
                try:
                    sel.unregister(key.fileobj)
                except Exception:
                    pass
                key.fileobj.close()
for key in list(sel.get_map().values()):
    try:
        key.fileobj.close()
    except OSError:
        pass
PY
  local pid=$!
  track_bg "$pid"
  LAST_BG_PID="$pid"
  wait_for_file "$ready" "$pid" 100
}

c2_suite() {
  install_suite_traps
  local dir="$TMPDIR_NET/C2"
  mkdir -p "$dir"
  local base=22001
  local open_count=300
  local dense_end=24000
  local full_every=5
  if [ "$STRESS_PROFILE" = "full" ]; then
    full_every=10
  fi
  log "C2 starting dense accepting server ($open_count open in $base-$((base+open_count-1)), scanned range $base-$dense_end)"
  if ! start_dense_accept_server "$base" "$open_count" "$dir/ready.json" "$dir/server.err"; then
    cat "$dir/server.err" >&2 || true
    return 1
  fi
  python3 - "$STRESS_BIN" "$dir" "$base" "$open_count" "$dense_end" "$STRESS_ITERATIONS" "$full_every" <<'PY'
import json
import os
import shutil
import statistics
import subprocess
import sys
import time
from pathlib import Path

bin_path = sys.argv[1]
dir_p = Path(sys.argv[2])
base = int(sys.argv[3])
open_count = int(sys.argv[4])
dense_end = int(sys.argv[5])
iterations = int(sys.argv[6])
full_every = int(sys.argv[7])
expected_opens = list(range(base, base + open_count))

time_bin = "/usr/bin/time" if os.access("/usr/bin/time", os.X_OK) else None

def read_status_int(pid: int, key: str) -> int:
    try:
        for line in Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith(key + ":"):
                return int(line.split()[1])
    except OSError:
        return 0
    return 0

def count_sockets() -> tuple[int, int, int]:
    total = 0
    client = 0
    server = 0
    try:
        lo_s, hi_s = Path("/proc/sys/net/ipv4/ip_local_port_range").read_text().split()
        lo, hi = int(lo_s), int(hi_s)
    except Exception:
        lo, hi = 32768, 60999
    for proc in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            lines = Path(proc).read_text().splitlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 4 or parts[3] != "06":
                continue
            total += 1
            try:
                local_port = int(parts[1].split(":")[1], 16)
            except Exception:
                continue
            if lo <= local_port <= hi:
                client += 1
            else:
                server += 1
    return total, client, server

def run_monitored(label: str, args: list[str]) -> dict[str, object]:
    out_path = dir_p / f"{label}.json"
    err_path = dir_p / f"{label}.err"
    time_path = dir_p / f"{label}.time"
    cmd = [bin_path, *args]
    if time_bin:
        cmd = [time_bin, "-f", "%M", "-o", str(time_path), bin_path, *args]
    t0 = time.monotonic()
    child_pid = None
    max_fd = 0
    max_vmhwm = 0
    max_vmrss = 0
    samples = 0
    with open(out_path, "wb") as fo, open(err_path, "wb") as fe:
        proc = subprocess.Popen(cmd, stdout=fo, stderr=fe)
        while proc.poll() is None:
            if time_bin and child_pid is None:
                try:
                    kids = Path(f"/proc/{proc.pid}/task/{proc.pid}/children").read_text().split()
                    if kids:
                        child_pid = int(kids[0])
                except OSError:
                    pass
            target = child_pid if child_pid is not None else proc.pid
            try:
                fd_count = len(os.listdir(f"/proc/{target}/fd"))
                if fd_count > max_fd:
                    max_fd = fd_count
                status = Path(f"/proc/{target}/status").read_text()
                for line in status.splitlines():
                    if line.startswith("VmHWM:"):
                        max_vmhwm = max(max_vmhwm, int(line.split()[1]))
                    elif line.startswith("VmRSS:"):
                        max_vmrss = max(max_vmrss, int(line.split()[1]))
                samples += 1
            except OSError:
                pass
            time.sleep(0.0005)
        rc = proc.wait()
    elapsed_ms = (time.monotonic() - t0) * 1000.0
    peak_rss = None
    if time_bin and time_path.exists():
        try:
            peak_rss = int(time_path.read_text().strip())
        except Exception:
            peak_rss = None
    if peak_rss is None:
        peak_rss = max_vmhwm or max_vmrss
    try:
        doc = json.loads(out_path.read_text())
    except Exception as exc:
        raise SystemExit(f"C2 {label}: invalid JSON (rc={rc}): {exc}; stderr={err_path.read_text(errors='replace')[:300]!r}")
    err_text = err_path.read_text(errors="replace")
    if "panic" in err_text.lower() or "trap" in err_text.lower():
        raise SystemExit(f"C2 {label}: panic/trap in stderr: {err_text[:300]!r}")
    return {
        "label": label,
        "rc": rc,
        "elapsed_ms": elapsed_ms,
        "peak_rss_kb": peak_rss,
        "max_fd": max_fd,
        "samples": samples,
        "doc": doc,
        "err": err_text,
    }

def proc_tcp_bytes() -> int:
    # procfs files report st_size == 0; read them to measure actual text size.
    total = 0
    for proc in ("/proc/net/tcp", "/proc/net/tcp6"):
        try:
            total += len(Path(proc).read_bytes())
        except OSError:
            pass
    return total

start_tw, start_tw_cli, start_tw_srv = count_sockets()
start_proc_bytes = proc_tcp_bytes()
records: list[dict[str, object]] = []
tw_series: list[dict[str, object]] = []
correctness_errors: list[str] = []
rss_errors: list[str] = []
fd_errors: list[str] = []
timing_errors: list[str] = []

for idx in range(iterations):
    kind = "full" if idx % full_every == 0 else "dense"
    ports_spec = "1-65535" if kind == "full" else f"{base}-{dense_end}"
    want_scanned = 65535 if kind == "full" else (dense_end - base + 1)
    want_open = open_count
    want_closed = want_scanned - want_open
    for engine in ("connect", "syn"):
        label = f"i{idx:03d}-{kind}-{engine}"
        args = [
            "127.0.0.1", "-p", ports_spec, "--mode", engine,
            "--timeout", "500", "--tries", "1",
            "--json", "--no-banner", "--no-progress", "--no-nmap",
        ]
        if engine == "connect":
            args += ["--concurrency", "256"]
        rec = run_monitored(label, args)
        doc = rec["doc"]
        if rec["rc"] != 0:
            correctness_errors.append(f"{label}: rc={rec['rc']} stderr={rec['err'][:200]!r}")
        if doc.get("complete") is not True:
            correctness_errors.append(f"{label}: complete={doc.get('complete')!r}")
        hosts = doc.get("hosts") or []
        if len(hosts) != 1 or hosts[0].get("ip") != "127.0.0.1":
            correctness_errors.append(f"{label}: bad hosts")
        else:
            host = hosts[0]
            counts = host.get("counts")
            want_counts = {
                "scanned": want_scanned,
                "open": want_open,
                "closed": want_closed,
                "filtered": 0,
                "unknown": 0,
            }
            if counts != want_counts:
                correctness_errors.append(f"{label}: counts={counts!r} != {want_counts!r}")
            if host.get("open_ports") != expected_opens:
                correctness_errors.append(
                    f"{label}: open_ports mismatch found={len(host.get('open_ports') or [])} want={want_open}"
                )
        codes = [w.get("code") for w in doc.get("warnings") or []]
        if "backpressure_abort" in codes:
            correctness_errors.append(f"{label}: backpressure_abort")
        if doc.get("errors"):
            correctness_errors.append(f"{label}: errors={doc.get('errors')!r}")
        rec["engine"] = engine
        rec["kind"] = kind
        rec["warnings"] = codes
        tw_total, tw_cli, tw_srv = count_sockets()
        rec["tw_total"] = tw_total
        rec["tw_client"] = tw_cli
        rec["tw_server"] = tw_srv
        tw_series.append({
            "idx": idx,
            "engine": engine,
            "kind": kind,
            "total": tw_total,
            "client": tw_cli,
            "server": tw_srv,
        })
        records.append(rec)
        del doc
    if iterations >= 20 and (idx + 1) % 10 == 0:
        print(f"C2 progress: {idx + 1}/{iterations} iterations ({len(records)} scans)", file=sys.stderr)

if not records:
    raise SystemExit("C2: no records")

# Per-series analysis (engine x kind)
series_map: dict[tuple[str, str], list[dict[str, object]]] = {}
for rec in records:
    series_map.setdefault((str(rec["engine"]), str(rec["kind"])), []).append(rec)

for key, recs in sorted(series_map.items()):
    times = [float(r["elapsed_ms"]) for r in recs]
    rss = [int(r["peak_rss_kb"]) for r in recs]
    fds = [int(r["max_fd"]) for r in recs]
    n = len(recs)
    med = statistics.median(times)
    half = max(1, n // 2)
    first_med = statistics.median(times[:half])
    second_med = statistics.median(times[half:]) if len(times[half:]) else first_med
    quart = max(1, n // 4)
    rss_first = max(rss[:quart])
    rss_last = max(rss[-quart:])
    fd_vals_first = [f for f in fds[:quart] if f > 0]
    fd_vals_last = [f for f in fds[-quart:] if f > 0]
    fd_first = max(fd_vals_first) if fd_vals_first else 0
    fd_last = max(fd_vals_last) if fd_vals_last else 0
    max_fd = max(fds)
    engine, kind = key
    fd_bound = 256 + 96 if engine == "connect" else 64
    print(
        f"C2 series {engine}/{kind}: n={n} ms median={med:.1f} min={min(times):.1f} "
        f"max={max(times):.1f} first_half={first_med:.1f} second_half={second_med:.1f} "
        f"peak_rss_kb first={rss_first} last={rss_last} max={max(rss)} "
        f"max_fd first={fd_first} last={fd_last} max={max_fd}",
        file=sys.stderr,
    )
    if rss_last > rss_first + 4096:
        rss_errors.append(
            f"C2 {engine}/{kind}: RSS growth first_quartile_max={rss_first}KiB last={rss_last}KiB (>4MiB)"
        )
    if max(rss) > 65536:
        rss_errors.append(f"C2 {engine}/{kind}: peak RSS {max(rss)}KiB exceeds 64MiB")
    if n >= 4 and fd_first > 0 and fd_last > fd_first + 16:
        fd_errors.append(f"C2 {engine}/{kind}: fd growth first={fd_first} last={fd_last}")
    if max_fd > fd_bound:
        fd_errors.append(f"C2 {engine}/{kind}: max_fd={max_fd} exceeds bound {fd_bound}")
    if n >= 4 and second_med > max(first_med * 3.0, first_med + 500.0):
        timing_errors.append(
            f"C2 {engine}/{kind}: timing drift first_half_median={first_med:.1f}ms "
            f"second_half_median={second_med:.1f}ms"
        )

final_tw, final_cli, final_srv = count_sockets()
final_proc_bytes = proc_tcp_bytes()
max_tw = max(int(t["total"]) for t in tw_series) if tw_series else final_tw
connect_scans = sum(1 for r in records if r["engine"] == "connect")
bp = [r["label"] for r in records if "backpressure" in r["warnings"]]
all_errors = correctness_errors + rss_errors + fd_errors + timing_errors
if correctness_errors or bp or fd_errors or timing_errors:
    verdict = "SO_LINGER mitigation may be justified (accuracy/fd/backpressure/timing anomaly observed)"
elif rss_errors:
    verdict = (
        "SO_LINGER not required for accuracy/fd/backpressure; TIME_WAIT growth correlates with "
        "peak-RSS growth (e.g. /proc/net/tcp scan-state parsing); optimize proc reads or expire TW"
    )
else:
    verdict = (
        "SO_LINGER not justified: no lost/misclassified ports, no backpressure, "
        "bounded RSS/fd, stable timing"
    )
print(
    f"C2 TIME_WAIT: start={start_tw} final={final_tw} max={max_tw} "
    f"client_side_final={final_cli} server_side_final={final_srv} "
    f"proc_tcp_bytes start={start_proc_bytes} final={final_proc_bytes} "
    f"connect_scans={connect_scans} backpressure_scans={len(bp)}",
    file=sys.stderr,
)
print(f"C2 SO_LINGER verdict: {verdict}", file=sys.stderr)
print(
    f"C2 summary: iterations={iterations} scans={len(records)} "
    f"errors={len(all_errors)} (correctness={len(correctness_errors)} rss={len(rss_errors)} "
    f"fd={len(fd_errors)} timing={len(timing_errors)}) "
    f"peak_rss_kb={max(int(r['peak_rss_kb']) for r in records)}",
    file=sys.stderr,
)
if all_errors:
    for err in all_errors[:30]:
        print(f"C2 FAIL: {err}", file=sys.stderr)
    if len(all_errors) > 30:
        print(f"C2 FAIL: ... {len(all_errors) - 30} more", file=sys.stderr)
    sys.exit(1)
PY
  record "PASS C2 soak (${STRESS_ITERATIONS} iterations, RSS/fd bounded, accuracy exact, TIME_WAIT/SO_LINGER reported)"
}

# ---------------------------------------------------------------------------
# C3: adversarial raw responder
# ---------------------------------------------------------------------------

c3_suite() {
  install_suite_traps
  local dir="$TMPDIR_NET/C3"
  mkdir -p "$dir"
  if [ ! -x "$RAW_RESPONDER" ]; then
    log "SKIP C3 raw_responder.py missing or not executable"
    return 0
  fi
  local failed=0
  local forged_ran=0
  local icmp_ran=0

  # 1. Exact SYN classification under adversarial noise + genuine duplicates.
  if ! start_fixture 127.0.0.1 "19101,19105,19113" c3 "$dir"; then
    return 1
  fi
  python3 "$RAW_RESPONDER" --mode exact --ports 19101-19120 \
    --ready-file "$dir/exact.ready" --summary-file "$dir/exact.summary" \
    >/dev/null 2>"$dir/exact.err" &
  local rpid=$!
  track_bg "$rpid"
  if ! wait_for_file "$dir/exact.ready" "$rpid" 100; then
    cat "$dir/exact.err" >&2 || true
    return 1
  fi
  local rc=0
  timeout 20 "$STRESS_BIN" 127.0.0.1 -p 19101-19120 --mode syn \
    --timeout 400 --rate 100 --json --no-banner --no-progress --no-nmap \
    >"$dir/exact.out" 2>"$dir/exact.scan.err" || rc=$?
  stop_bg "$rpid"
  python3 - "$dir/exact.out" "$dir/exact.scan.err" "$dir/exact.summary" "$rc" <<'PY'
import json
import sys
from pathlib import Path
out_p, err_p, summary_p, rc = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), int(sys.argv[4])
if rc != 0:
    raise SystemExit(f"C3 exact: rc={rc} stderr={err_p.read_text(errors='replace')[:300]!r}")
doc = json.loads(out_p.read_text())
host = doc["hosts"][0]
assert doc["complete"] is True, doc
assert doc["engine"] == "syn", doc
assert host["open_ports"] == [19101, 19105, 19113], host["open_ports"]
assert host["counts"] == {"scanned": 20, "open": 3, "closed": 17, "filtered": 0, "unknown": 0}, host["counts"]
summary = json.loads(summary_p.read_text())
assert summary["probes_seen"] == 20, summary
assert summary["packets_sent"] > 100, summary
assert summary["forged_sent"] > 0 and summary["malformed_sent"] > 0, summary
assert summary["genuine_replayed"] >= 10, summary
assert summary["send_errors"] == 0, summary
print(
    f"C3 exact: open={host['open_ports']} counts={host['counts']} "
    f"injected={summary['packets_sent']} genuine_replayed={summary['genuine_replayed']}",
    file=sys.stderr,
)
PY

  if ! nft_available; then
    record "SKIP C3 forged/ICMP substeps: nftables unavailable"
    record "PASS C3 partial (exact SIM only; forged/ICMP skipped)"
    return 0
  fi

  # 2. Forged-cookie rejection on nftables-DROP ports: must stay filtered
  #    for the full timeout (no early conclusion from forged SYN-ACK/RST/ICMP).
  nft_reset
  if ! nft_input_chain || ! nft_drop_ports "20201-20220"; then
    record "SKIP C3 forged substep: nftables DROP setup failed"
  else
    python3 "$RAW_RESPONDER" --mode forged --ports 20201-20220 \
      --ready-file "$dir/forged.ready" --summary-file "$dir/forged.summary" \
      >/dev/null 2>"$dir/forged.err" &
    rpid=$!
    track_bg "$rpid"
    if wait_for_file "$dir/forged.ready" "$rpid" 100; then
      rc=0
      local t0 t1 ms
      t0=$(date +%s%N)
      timeout 20 "$STRESS_BIN" 127.0.0.1 -p 20201-20220 --mode syn \
        --timeout 500 --tries 1 --json --no-banner --no-progress --no-nmap \
        >"$dir/forged.out" 2>"$dir/forged.scan.err" || rc=$?
      t1=$(date +%s%N)
      ms=$(( (t1 - t0) / 1000000 ))
      stop_bg "$rpid"
      forged_ran=1
      python3 - "$dir/forged.out" "$dir/forged.scan.err" "$dir/forged.summary" "$rc" "$ms" <<'PY'
import json
import sys
from pathlib import Path
out_p, err_p, summary_p, rc, ms = (
    Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]),
)
if rc != 0:
    raise SystemExit(f"C3 forged: rc={rc} stderr={err_p.read_text(errors='replace')[:300]!r}")
doc = json.loads(out_p.read_text())
host = doc["hosts"][0]
assert doc["complete"] is True, doc
assert host["open_ports"] == [], host["open_ports"]
assert host["counts"] == {"scanned": 20, "open": 0, "closed": 0, "filtered": 20, "unknown": 0}, host["counts"]
assert ms >= 350, f"forged-cookie scan concluded too early ({ms} ms < 350 ms); forged reply accepted?"
assert ms < 8000, f"forged-cookie scan exceeded budget: {ms} ms"
summary = json.loads(summary_p.read_text())
assert summary["probes_seen"] == 20, summary
assert summary["packets_sent"] > 100, summary
assert summary["malformed_sent"] > 0 and summary["forged_sent"] > 0, summary
assert summary["send_errors"] == 0, summary
print(
    f"C3 forged-cookie rejection: filtered=20 elapsed_ms={ms} "
    f"injected={summary['packets_sent']} (forged={summary['forged_sent']}, malformed={summary['malformed_sent']})",
    file=sys.stderr,
)
PY
    else
      cat "$dir/forged.err" >&2 || true
      failed=1
    fi
  fi

  # 3. Valid ICMP destination-unreachable quotes conclude filtered early.
  nft_reset
  if ! nft_input_chain || ! nft_drop_ports "20301-20310"; then
    record "SKIP C3 icmp-valid substep: nftables DROP setup failed"
  else
    python3 "$RAW_RESPONDER" --mode icmp-valid --ports 20301-20310 \
      --ready-file "$dir/icmp.ready" --summary-file "$dir/icmp.summary" \
      >/dev/null 2>"$dir/icmp.err" &
    rpid=$!
    track_bg "$rpid"
    if wait_for_file "$dir/icmp.ready" "$rpid" 100; then
      rc=0
      local t0 t1 ms
      t0=$(date +%s%N)
      timeout 20 "$STRESS_BIN" 127.0.0.1 -p 20301-20310 --mode syn \
        --timeout 1000 --tries 1 --json --no-banner --no-progress --no-nmap \
        >"$dir/icmp.out" 2>"$dir/icmp.scan.err" || rc=$?
      t1=$(date +%s%N)
      ms=$(( (t1 - t0) / 1000000 ))
      stop_bg "$rpid"
      icmp_ran=1
      python3 - "$dir/icmp.out" "$dir/icmp.scan.err" "$dir/icmp.summary" "$rc" "$ms" <<'PY'
import json
import sys
from pathlib import Path
out_p, err_p, summary_p, rc, ms = (
    Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), int(sys.argv[4]), int(sys.argv[5]),
)
if rc != 0:
    raise SystemExit(f"C3 icmp-valid: rc={rc} stderr={err_p.read_text(errors='replace')[:300]!r}")
doc = json.loads(out_p.read_text())
host = doc["hosts"][0]
assert doc["complete"] is True, doc
assert host["open_ports"] == [], host["open_ports"]
assert host["counts"] == {"scanned": 10, "open": 0, "closed": 0, "filtered": 10, "unknown": 0}, host["counts"]
assert ms < 850, f"valid ICMP did not conclude early (elapsed {ms} ms vs 1000 ms timeout)"
summary = json.loads(summary_p.read_text())
assert summary["probes_seen"] == 10, summary
assert summary["icmp_sent"] >= 20, summary
print(
    f"C3 valid-ICMP early-filter: filtered=10 elapsed_ms={ms} "
    f"icmp_sent={summary['icmp_sent']} injected={summary['packets_sent']}",
    file=sys.stderr,
)
PY
    else
      cat "$dir/icmp.err" >&2 || true
      failed=1
    fi
  fi
  nft_reset

  # 4. Connect-engine sanity under malformed/forged raw junk (reuse fixture).
  python3 "$RAW_RESPONDER" --mode junk --ports 19101-19120 \
    --ready-file "$dir/junk.ready" --summary-file "$dir/junk.summary" \
    >/dev/null 2>"$dir/junk.err" &
  rpid=$!
  track_bg "$rpid"
  if ! wait_for_file "$dir/junk.ready" "$rpid" 100; then
    cat "$dir/junk.err" >&2 || true
    return 1
  fi
  rc=0
  timeout 20 "$STRESS_BIN" 127.0.0.1 -p 19101-19120 --mode connect \
    --timeout 300 --json --no-banner --no-progress --no-nmap \
    >"$dir/junk.out" 2>"$dir/junk.scan.err" || rc=$?
  stop_bg "$rpid"
  python3 - "$dir/junk.out" "$dir/junk.scan.err" "$dir/junk.summary" "$rc" <<'PY'
import json
import sys
from pathlib import Path
out_p, err_p, summary_p, rc = Path(sys.argv[1]), Path(sys.argv[2]), Path(sys.argv[3]), int(sys.argv[4])
if rc != 0:
    raise SystemExit(f"C3 connect-junk: rc={rc} stderr={err_p.read_text(errors='replace')[:300]!r}")
doc = json.loads(out_p.read_text())
host = doc["hosts"][0]
assert doc["complete"] is True, doc
assert host["open_ports"] == [19101, 19105, 19113], host["open_ports"]
assert host["counts"] == {"scanned": 20, "open": 3, "closed": 17, "filtered": 0, "unknown": 0}, host["counts"]
summary = json.loads(summary_p.read_text())
assert summary["packets_sent"] > 0, summary
print(
    f"C3 connect-junk: open=3 closed=17 injected={summary['packets_sent']}",
    file=sys.stderr,
)
PY

  if [ "$failed" -ne 0 ]; then
    record "FAIL C3 adversarial responder (some substeps failed)"
    return 1
  fi
  if [ "$forged_ran" -eq 1 ] && [ "$icmp_ran" -eq 1 ]; then
    record "PASS C3 adversarial raw responder (exact, forged-cookie, valid-ICMP, connect-junk)"
  else
    record "PASS C3 partial (exact+connect-junk; forged_ran=$forged_ran icmp_ran=$icmp_ran; see SKIP lines)"
  fi
}

# ---------------------------------------------------------------------------
# C4: fault injection (tc netem loss/delay, link flap)
# ---------------------------------------------------------------------------

c4_run_scan() {
  # $1=label $2=mode $3=timeout_ms $4=tries $5=extra rate (empty ok)
  local label="$1" mode="$2" timeout_ms="$3" tries="$4" rate="${5:-}"
  local dir="$TMPDIR_NET/C4"
  local extra=()
  if [ -n "$rate" ]; then
    extra=(--rate "$rate")
  fi
  local rc=0 t0 t1 ms
  t0=$(date +%s%N)
  timeout 30 "$STRESS_BIN" 127.0.0.1 -p 19101-19200 --mode "$mode" \
    --timeout "$timeout_ms" --tries "$tries" ${extra[@]+"${extra[@]}"} \
    --json --no-banner --no-progress --no-nmap \
    >"$dir/$label.out" 2>"$dir/$label.err" || rc=$?
  t1=$(date +%s%N)
  ms=$(( (t1 - t0) / 1000000 ))
  printf '%s\n' "$rc" >"$dir/$label.rc"
  printf '%s\n' "$ms" >"$dir/$label.ms"
}

c4_suite() {
  install_suite_traps
  local dir="$TMPDIR_NET/C4"
  mkdir -p "$dir"
  start_fixture 127.0.0.1 "19101,19102,19103,19104,19105,19106,19107,19108,19109,19110" c4 "$dir" || return 1
  local expected_opens="19101,19102,19103,19104,19105,19106,19107,19108,19109,19110"

  local netem_ok=0
  local netem_reason="tc not found"
  if command -v tc >/dev/null 2>&1; then
    netem_reason="tc netem qdisc unavailable in rootless netns"
    if tc qdisc add dev lo root netem delay 1ms >/dev/null 2>"$dir/netem-probe.err"; then
      tc qdisc del dev lo root >/dev/null 2>&1 || true
      netem_ok=1
    fi
  fi

  if [ "$netem_ok" -eq 1 ]; then
    # Control
    c4_run_scan base-connect connect 500 2
    c4_run_scan base-syn syn 500 2
    # Loss 5% + 5ms delay
    tc qdisc add dev lo root netem loss 5% delay 5ms >/dev/null 2>"$dir/netem.err" || die "netem add failed"
    c4_run_scan loss5-connect connect 500 2
    c4_run_scan loss5-syn syn 500 3
    tc qdisc del dev lo root >/dev/null 2>&1 || true
    # Loss 10%
    tc qdisc add dev lo root netem loss 10% >/dev/null 2>"$dir/netem.err" || die "netem add failed"
    c4_run_scan loss10-connect connect 800 2
    c4_run_scan loss10-syn syn 800 3
    tc qdisc del dev lo root >/dev/null 2>&1 || true
    # Delay spikes
    tc qdisc add dev lo root netem delay 80ms 20ms >/dev/null 2>"$dir/netem.err" || die "netem add failed"
    c4_run_scan delay-connect connect 800 1
    c4_run_scan delay-syn syn 800 1
    tc qdisc del dev lo root >/dev/null 2>&1 || true
  else
    record "SKIP C4 netem loss/delay: $netem_reason"
  fi

  # Link flap during a rate-paced scan so the flap hits mid-scan.
  local flap_out="$dir/flap-connect"
  local rc=0 t0 t1 ms
  t0=$(date +%s%N)
  (
    sleep 0.3
    ip link set lo down || exit 0
    sleep 0.2
    ip link set lo up || exit 0
  ) &
  local flap_pid=$!
  timeout 30 "$STRESS_BIN" 127.0.0.1 -p 19101-19600 --mode connect \
    --timeout 500 --tries 1 --rate 400 \
    --json --no-banner --no-progress --no-nmap \
    >"$flap_out.out" 2>"$flap_out.err" || rc=$?
  wait "$flap_pid" 2>/dev/null || true
  ip link set lo up >/dev/null 2>&1 || true
  t1=$(date +%s%N)
  ms=$(( (t1 - t0) / 1000000 ))
  printf '%s\n' "$rc" >"$flap_out.rc"
  printf '%s\n' "$ms" >"$flap_out.ms"

  python3 - "$dir" "$expected_opens" "$netem_ok" <<'PY'
import json
import sys
from pathlib import Path

dir_p = Path(sys.argv[1])
expected_opens = {int(x) for x in sys.argv[2].split(",")}
netem_ok = int(sys.argv[3])
errors: list[str] = []

def check(name: str, scanned: int, require_exact: bool, budget_ms: int, allow_filtered: bool) -> None:
    rc = int((dir_p / f"{name}.rc").read_text().strip())
    ms = int((dir_p / f"{name}.ms").read_text().strip())
    err = (dir_p / f"{name}.err").read_text(errors="replace")
    if rc != 0:
        errors.append(f"{name}: rc={rc} stderr={err[:250]!r}")
        return
    try:
        doc = json.loads((dir_p / f"{name}.out").read_text())
    except Exception as exc:
        errors.append(f"{name}: invalid JSON: {exc}")
        return
    if doc.get("complete") is not True:
        errors.append(f"{name}: complete={doc.get('complete')!r}")
    host = (doc.get("hosts") or [{}])[0]
    counts = host.get("counts") or {}
    if counts.get("scanned") != scanned:
        errors.append(f"{name}: scanned={counts.get('scanned')} != {scanned}")
    total = sum(int(counts.get(k, 0)) for k in ("open", "closed", "filtered", "unknown"))
    if total != scanned:
        errors.append(f"{name}: counts do not sum to scanned ({counts})")
    if counts.get("unknown", 0) != 0:
        errors.append(f"{name}: unknown={counts.get('unknown')} != 0")
    opens = set(int(p) for p in host.get("open_ports") or [])
    false_pos = sorted(opens - expected_opens)
    if false_pos:
        errors.append(f"{name}: false open ports {false_pos[:8]}")
    found = len(opens & expected_opens)
    missing = sorted(expected_opens - opens)
    if missing and require_exact:
        errors.append(f"{name}: missing expected open ports {missing}")
    if require_exact and counts.get("filtered", 0) != 0:
        errors.append(f"{name}: filtered={counts.get('filtered')} expected 0")
    if not allow_filtered and counts.get("filtered", 0) != 0:
        errors.append(f"{name}: filtered={counts.get('filtered')} unexpected")
    if ms > budget_ms:
        errors.append(f"{name}: elapsed={ms}ms exceeds budget {budget_ms}ms")
    accuracy = (found + (counts.get("closed", 0))) / scanned
    print(
        f"C4 {name}: rc=0 ms={ms} counts={counts} open_recall={found}/{len(expected_opens)} "
        f"false_opens={len(false_pos)} exact_accuracy={accuracy:.2f} budget_ms={budget_ms}",
        file=sys.stderr,
    )

if netem_ok:
    check("base-connect", 100, True, 8000, False)
    check("base-syn", 100, True, 8000, False)
    check("loss5-connect", 100, False, 8000, True)
    check("loss5-syn", 100, False, 8000, True)
    # Under 10% loss, accuracy is reported (losses may turn closed/open into
    # filtered timeouts); still require valid complete results and no false opens.
    check("loss10-connect", 100, False, 12000, True)
    check("loss10-syn", 100, False, 12000, True)
    check("delay-connect", 100, True, 8000, False)
    check("delay-syn", 100, True, 8000, False)

# Link flap scan has 500 ports; link down may cause filtered ports.
flap_rc = int((dir_p / "flap-connect.rc").read_text().strip())
flap_ms = int((dir_p / "flap-connect.ms").read_text().strip())
if flap_rc != 0:
    errors.append(f"flap-connect: rc={flap_rc} stderr={(dir_p / 'flap-connect.err').read_text(errors='replace')[:250]!r}")
else:
    doc = json.loads((dir_p / "flap-connect.out").read_text())
    host = doc["hosts"][0]
    counts = host["counts"]
    if doc.get("complete") is not True:
        errors.append("flap-connect: complete != true")
    if counts.get("scanned") != 500:
        errors.append(f"flap-connect: scanned={counts.get('scanned')} != 500")
    if sum(int(counts.get(k, 0)) for k in ("open", "closed", "filtered", "unknown")) != 500:
        errors.append(f"flap-connect: counts do not sum to 500 ({counts})")
    if counts.get("unknown", 0) != 0:
        errors.append(f"flap-connect: unknown={counts.get('unknown')} != 0")
    opens = set(int(p) for p in host["open_ports"])
    false_pos = sorted(opens - expected_opens)
    if false_pos:
        errors.append(f"flap-connect: false open ports {false_pos[:8]}")
    if flap_ms > 15000:
        errors.append(f"flap-connect: elapsed={flap_ms}ms exceeds budget 15000ms")
    print(
        f"C4 flap-connect: rc=0 ms={flap_ms} counts={counts} "
        f"open_recall={len(opens & expected_opens)}/{len(expected_opens)} false_opens={len(false_pos)}",
        file=sys.stderr,
    )

if errors:
    for err in errors:
        print(f"C4 FAIL: {err}", file=sys.stderr)
    sys.exit(1)
PY

  if [ "$netem_ok" -eq 1 ]; then
    record "PASS C4 fault injection (netem loss 5/10%, delay 80±20ms, link flap; accuracy reported)"
  else
    record "PASS C4 partial (link flap only; SKIP netem: $netem_reason)"
  fi
}

# ---------------------------------------------------------------------------
# C5: limited resources, busy sibling CPU, signals, broken pipe
# ---------------------------------------------------------------------------

c5_suite() {
  install_suite_traps
  local dir="$TMPDIR_NET/C5"
  mkdir -p "$dir"
  start_fixture 127.0.0.1 "19101,19105,19113" c5 "$dir" || return 1

  # 1. ulimit -v (64 MiB) scans, connect and syn.
  local mode rc
  for mode in connect syn; do
    rc=0
    timeout 20 bash -c 'ulimit -v 65536; exec "$1" 127.0.0.1 -p 19101-19200 --mode "$2" --timeout 300 --tries 1 --concurrency 256 --json --no-banner --no-progress --no-nmap' _ "$STRESS_BIN" "$mode" \
      >"$dir/ulimit-v-$mode.out" 2>"$dir/ulimit-v-$mode.err" || rc=$?
    printf '%s\n' "$rc" >"$dir/ulimit-v-$mode.rc"
  done
  python3 - "$dir" <<'PY'
import json
import sys
from pathlib import Path
dir_p = Path(sys.argv[1])
for mode in ("connect", "syn"):
    rc = int((dir_p / f"ulimit-v-{mode}.rc").read_text().strip())
    err = (dir_p / f"ulimit-v-{mode}.err").read_text(errors="replace")
    assert rc == 0, f"C5 ulimit-v/{mode}: rc={rc} stderr={err[:300]!r}"
    doc = json.loads((dir_p / f"ulimit-v-{mode}.out").read_text())
    assert doc["complete"] is True, doc
    host = doc["hosts"][0]
    assert host["open_ports"] == [19101, 19105, 19113], host["open_ports"]
    assert host["counts"] == {"scanned": 100, "open": 3, "closed": 97, "filtered": 0, "unknown": 0}, host["counts"]
print("C5 ulimit -v 64MiB connect+syn: exact", file=sys.stderr)
PY

  # 2. Busy sibling CPU (optional). Spawn a spinner and require exactness.
  local spinner_pid=""
  python3 -c 'while True: pass' >/dev/null 2>&1 &
  spinner_pid=$!
  track_bg "$spinner_pid"
  rc=0
  timeout 20 "$STRESS_BIN" 127.0.0.1 -p 19101-19200 --mode connect \
    --timeout 300 --json --no-banner --no-progress --no-nmap \
    >"$dir/busy.out" 2>"$dir/busy.err" || rc=$?
  stop_bg "$spinner_pid"
  printf '%s\n' "$rc" >"$dir/busy.rc"

  # 3. Signals: SIGINT (130) and SIGTERM (143), partial results, no zombies.
  #    Also exercise --mode syn interruption.
  python3 - "$STRESS_BIN" "$dir" <<'PY'
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

bin_path, dir_p = sys.argv[1], Path(sys.argv[2])

# Busy CPU result verification.
rc = int((dir_p / "busy.rc").read_text().strip())
assert rc == 0, f"C5 busy-cpu: rc={rc} stderr={(dir_p / 'busy.err').read_text(errors='replace')[:250]!r}"
doc = json.loads((dir_p / "busy.out").read_text())
host = doc["hosts"][0]
assert doc["complete"] is True, doc
assert host["open_ports"] == [19101, 19105, 19113], host["open_ports"]
assert host["counts"] == {"scanned": 100, "open": 3, "closed": 97, "filtered": 0, "unknown": 0}, host["counts"]
print("C5 busy sibling CPU connect scan: exact", file=sys.stderr)
PY

  local signal_ran=0
  local signal_skip_reason=""
  if ! nft_available; then
    signal_skip_reason="nftables unavailable"
    record "SKIP C5 signal substep: $signal_skip_reason"
  else
    nft_reset
    if ! nft_input_chain || ! nft_drop_ports "20201-20400"; then
      signal_skip_reason="nftables DROP setup failed"
      record "SKIP C5 signal substep: $signal_skip_reason"
    else
      signal_ran=1
      python3 - "$STRESS_BIN" "$dir" <<'PY'
import json
import os
import re
import signal
import subprocess
import sys
import time
from pathlib import Path

bin_path, dir_p = sys.argv[1], Path(sys.argv[2])

def spawn(args: list[str]) -> subprocess.Popen[bytes]:
    proc = subprocess.Popen(
        [bin_path, *args],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
    )
    return proc

def check_partial_json(out: bytes, err: bytes, rc: int, expected_rc: int, label: str) -> None:
    assert rc == expected_rc, f"C5 {label}: rc={rc} != {expected_rc} stderr={err[:300]!r}"
    assert b"panic" not in err.lower() and b"trap" not in err.lower(), f"C5 {label}: panic/trap in stderr={err[:300]!r}"
    doc = json.loads(out)
    assert doc.get("complete") is False, f"C5 {label}: complete != false"
    counts = doc["hosts"][0]["counts"]
    assert sum(int(counts[k]) for k in ("open", "closed", "filtered", "unknown")) == 200, counts
    assert counts["unknown"] > 0, f"C5 {label}: expected unknown > 0, got {counts}"
    assert doc["summary"]["unknown"] > 0, doc["summary"]
    assert doc.get("errors") == [] or doc.get("errors") is None, doc.get("errors")

cases = [
    ("SIGINT-json-connect", signal.SIGINT, 130, "connect", ["--json"]),
    ("SIGTERM-json-connect", signal.SIGTERM, 143, "connect", ["--json"]),
    ("SIGINT-json-syn", signal.SIGINT, 130, "syn", ["--json"]),
]
for label, sig, expected_rc, mode, extra in cases:
    args = [
        "127.0.0.1", "-p", "20201-20400", "--mode", mode,
        "--timeout", "5000", "--no-banner", "--no-progress", "--no-nmap", *extra,
    ]
    proc = spawn(args)
    time.sleep(0.25)
    if proc.poll() is not None:
        out, err = proc.communicate(timeout=5)
        raise AssertionError(
            f"C5 {label}: exited before signal rc={proc.returncode} stdout={out[:200]!r} stderr={err[:200]!r}"
        )
    os.kill(proc.pid, sig)
    try:
        out, err = proc.communicate(timeout=8)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.communicate()
        raise AssertionError(f"C5 {label}: hung after {sig.name}")
    check_partial_json(out, err, proc.returncode, expected_rc, label)
    # No zombie/lingering process.
    try:
        os.kill(proc.pid, 0)
        raise AssertionError(f"C5 {label}: process still exists after wait")
    except ProcessLookupError:
        pass
    print(f"C5 {label}: rc={proc.returncode} partial JSON complete=false unknown>0", file=sys.stderr)

# Human SIGINT partial results.
proc = spawn([
    "127.0.0.1", "-p", "20201-20400", "--mode", "connect",
    "--timeout", "5000", "--no-banner", "--no-progress", "--no-nmap",
])
time.sleep(0.25)
if proc.poll() is not None:
    out, err = proc.communicate(timeout=5)
    raise AssertionError(f"C5 SIGINT-human exited early rc={proc.returncode} err={err[:200]!r}")
os.kill(proc.pid, signal.SIGINT)
out, err = proc.communicate(timeout=8)
assert proc.returncode == 130, f"C5 SIGINT-human: rc={proc.returncode} err={err[:300]!r}"
assert b"panic" not in err.lower() and b"trap" not in err.lower(), err[:300]
text = out.decode("utf-8", errors="replace")
assert "[interrupted]" in text, f"C5 SIGINT-human: missing [interrupted]\n{text[:300]}"
assert re.search(r"unknown", text), f"C5 SIGINT-human: missing unknown summary\n{text[:300]}"
print("C5 SIGINT-human: rc=130 partial summary [interrupted]", file=sys.stderr)
PY
    fi
  fi
  nft_reset

  # 4. Broken pipe with small pipe buffer on dense-open human + NDJSON output.
  python3 "$FIXTURE_SERVER" --bind 127.0.0.1 --base-port 22001 --dense-count 300 \
    --ready-file "$dir/ready-dense.json" >/dev/null 2>"$dir/fixture-dense.err" &
  local dense_pid=$!
  track_bg "$dense_pid"
  if ! wait_for_file "$dir/ready-dense.json" "$dense_pid" 100; then
    cat "$dir/fixture-dense.err" >&2 || true
    return 1
  fi
  python3 - "$STRESS_BIN" "$dir" <<'PY'
import fcntl
import json
import os
import subprocess
import sys
import time
from pathlib import Path

bin_path, dir_p = sys.argv[1], Path(sys.argv[2])
F_SETPIPE_SZ = 1031

for label, extra in (("human", []), ("ndjson", ["--ndjson"])):
    r_fd, w_fd = os.pipe()
    fcntl.fcntl(w_fd, F_SETPIPE_SZ, 4096)
    err_path = dir_p / f"pipe-{label}.err"
    with open(err_path, "wb") as err_file:
        proc = subprocess.Popen(
            [
                bin_path, "127.0.0.1", "-p", "22001-22300", "--mode", "connect",
                "--timeout", "300", "--concurrency", "256",
                "--no-banner", "--no-progress", "--no-nmap", *extra,
            ],
            stdout=w_fd,
            stderr=err_file,
            close_fds=True,
        )
        os.close(w_fd)
        # Read only two lines then close the read end to force EPIPE.
        data = os.fdopen(r_fd, "rb", buffering=0)
        lines = []
        try:
            for _ in range(2):
                line = data.readline()
                if not line:
                    break
                lines.append(line)
        finally:
            data.close()
        try:
            rc = proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
            raise AssertionError(f"C5 broken-pipe/{label}: hung after closing pipe")
    err = err_path.read_text(errors="replace")
    assert rc == 0, f"C5 broken-pipe/{label}: rc={rc} != 0 stderr={err[:300]!r}"
    assert "panic" not in err.lower() and "trap" not in err.lower() and "epipe" not in err.lower(), (
        f"C5 broken-pipe/{label}: unexpected stderr={err[:300]!r}"
    )
    assert len(lines) >= 2, f"C5 broken-pipe/{label}: too few stdout lines before close: {lines!r}"
    print(f"C5 broken-pipe/{label}: rc=0 clean EPIPE exit", file=sys.stderr)
PY

  # 5. No zombies/leftover children and no panic/trap strings in any C5 log.
  python3 - "$dir" "$$" <<'PY'
import os
import sys
from pathlib import Path
dir_p = Path(sys.argv[1])
shell_pid = int(sys.argv[2])
for path in dir_p.glob("*.err"):
    text = path.read_text(errors="replace").lower()
    if "panic" in text or "trap" in text or "segmentation" in text:
        raise SystemExit(f"C5 FAIL: panic/trap marker in {path.name}: {text[:200]!r}")
# Any zombie children of this test shell?
try:
    children = Path(f"/proc/{shell_pid}/task/{shell_pid}/children").read_text().split()
except OSError:
    children = []
zombies = []
for pid_s in children:
    try:
        state = Path(f"/proc/{pid_s}/stat").read_text().split(") ", 1)[1].split()[0]
        if state == "Z":
            zombies.append(pid_s)
    except (OSError, IndexError):
        pass
if zombies:
    raise SystemExit(f"C5 FAIL: zombie children found: {zombies}")
print("C5 cleanup: no zombies, no panic/trap markers", file=sys.stderr)
PY

  if [ "$signal_ran" -eq 1 ]; then
    record "PASS C5 limited resources (ulimit -v 64MiB, busy CPU, SIGINT 130, SIGTERM 143, broken pipe 0, no zombies)"
  else
    record "PASS C5 partial (ulimit -v, busy CPU, broken pipe, no zombies; SKIP signals: $signal_skip_reason)"
  fi
}

# ---------------------------------------------------------------------------
# C6: scale (CIDR x 1,024 ports) and --max-targets cap
# ---------------------------------------------------------------------------

c6_suite() {
  install_suite_traps
  local dir="$TMPDIR_NET/C6"
  mkdir -p "$dir"
  local hosts="$STRESS_C6_HOSTS"
  local prefix=24
  case "$hosts" in
    2) prefix=31 ;;
    4) prefix=30 ;;
    8) prefix=29 ;;
    16) prefix=28 ;;
    32) prefix=27 ;;
    64) prefix=26 ;;
    128) prefix=25 ;;
    256) prefix=24 ;;
    *) die "unsupported --c6-hosts: $hosts" ;;
  esac
  local cidr="127.0.0.0/$prefix"
  start_fixture 127.0.0.1 "20001,20002,20003" c6 "$dir" || return 1
  log "C6 scale: $cidr ($hosts hosts) x 1024 ports (20001-21024)"

  # Monitored scans (connect + syn).
  python3 - "$STRESS_BIN" "$dir" "$cidr" "$hosts" <<'PY'
import json
import os
import subprocess
import sys
import time
from pathlib import Path

bin_path, dir_p, cidr, hosts_s = sys.argv[1], Path(sys.argv[2]), sys.argv[3], sys.argv[4]
hosts = int(hosts_s)
want_scanned = hosts * 1024
errors: list[str] = []

def run_scan(mode: str) -> None:
    out_path = dir_p / f"scale-{mode}.json"
    err_path = dir_p / f"scale-{mode}.err"
    t0 = time.monotonic()
    max_fd = 0
    max_vmhwm = 0
    with open(out_path, "wb") as fo, open(err_path, "wb") as fe:
        proc = subprocess.Popen(
            [
                bin_path, cidr, "-p", "20001-21024", "--mode", mode,
                "--timeout", "500", "--tries", "1",
                "--json", "--no-banner", "--no-progress", "--no-nmap",
            ],
            stdout=fo,
            stderr=fe,
        )
        while proc.poll() is None:
            try:
                fd_count = len(os.listdir(f"/proc/{proc.pid}/fd"))
                if fd_count > max_fd:
                    max_fd = fd_count
                for line in Path(f"/proc/{proc.pid}/status").read_text().splitlines():
                    if line.startswith("VmHWM:"):
                        max_vmhwm = max(max_vmhwm, int(line.split()[1]))
            except OSError:
                pass
            time.sleep(0.0005)
        rc = proc.wait()
    elapsed = time.monotonic() - t0
    err = err_path.read_text(errors="replace")
    if rc != 0:
        errors.append(f"C6 {mode}: rc={rc} stderr={err[:250]!r}")
        return
    try:
        doc = json.loads(out_path.read_text())
    except Exception as exc:
        errors.append(f"C6 {mode}: invalid JSON: {exc}")
        return
    if doc.get("complete") is not True:
        errors.append(f"C6 {mode}: complete={doc.get('complete')!r}")
    if doc.get("engine") != mode:
        errors.append(f"C6 {mode}: engine={doc.get('engine')!r}")
    hosts_list = doc.get("hosts") or []
    if len(hosts_list) != hosts:
        errors.append(f"C6 {mode}: host count {len(hosts_list)} != {hosts}")
    summary = doc.get("summary") or {}
    want_summary = {
        "hosts": hosts,
        "ports_scanned": want_scanned,
        "open": 3,
        "closed": want_scanned - 3,
        "filtered": 0,
        "unknown": 0,
    }
    if summary != want_summary:
        errors.append(f"C6 {mode}: summary={summary!r} != {want_summary!r}")
    open_hosts = []
    for host in hosts_list:
        if host.get("ip") == "127.0.0.1":
            if host.get("open_ports") != [20001, 20002, 20003]:
                errors.append(f"C6 {mode}: fixture host open_ports={host.get('open_ports')!r}")
        elif host.get("open_ports"):
            open_hosts.append((host.get("ip"), host.get("open_ports")))
        counts = host.get("counts") or {}
        if counts.get("scanned") != 1024:
            errors.append(f"C6 {mode}: host {host.get('ip')} scanned={counts.get('scanned')} != 1024")
            break
    if open_hosts:
        errors.append(f"C6 {mode}: unexpected open hosts {open_hosts[:5]!r}")
    concurrency = (doc.get("options") or {}).get("concurrency") or 0
    fd_bound = (int(concurrency) + 128) if mode == "connect" else 64
    if max_fd > fd_bound:
        errors.append(f"C6 {mode}: max_fd={max_fd} exceeds bound {fd_bound}")
    rss_limit_kb = 32768  # 32 MiB
    if max_vmhwm > rss_limit_kb:
        errors.append(f"C6 {mode}: peak RSS {max_vmhwm}KiB exceeds {rss_limit_kb}KiB")
    if elapsed > 60.0:
        errors.append(f"C6 {mode}: elapsed {elapsed:.2f}s exceeds 60s budget")
    print(
        f"C6 {mode}: hosts={len(hosts_list)} ports={want_scanned} elapsed={elapsed:.2f}s "
        f"peak_rss_kb={max_vmhwm} max_fd={max_fd} concurrency={concurrency} summary={summary}",
        file=sys.stderr,
    )

for mode in ("connect", "syn"):
    run_scan(mode)
if errors:
    for err in errors:
        print(f"C6 FAIL: {err}", file=sys.stderr)
    sys.exit(1)
PY

  # --max-targets cap enforcement (exit 2, target_cap_exceeded, never truncated).
  python3 - "$STRESS_BIN" "$dir" <<'PY'
import json
import subprocess
import sys
from pathlib import Path

bin_path, dir_p = sys.argv[1], Path(sys.argv[2])

def run_cap(max_targets: int, label: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [
            bin_path, "127.0.0.0/24", "-p", "80", "--mode", "connect",
            "--timeout", "200", "--max-targets", str(max_targets),
            "--json", "--no-banner", "--no-progress", "--no-nmap",
        ],
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )

over = run_cap(10, "over")
assert over.returncode == 2, f"C6 cap: expected exit 2, got {over.returncode} stderr={over.stderr[:200]!r}"
assert "target_cap_exceeded" in over.stderr, f"C6 cap: missing target_cap_exceeded in {over.stderr!r}"
assert over.stdout == "", f"C6 cap: stdout not empty on cap error: {over.stdout[:200]!r}"

edge_over = run_cap(255, "edge-over")
assert edge_over.returncode == 2, f"C6 cap 255: expected exit 2, got {edge_over.returncode}"
assert "target_cap_exceeded" in edge_over.stderr, edge_over.stderr[:200]

edge_ok = run_cap(256, "edge-ok")
assert edge_ok.returncode == 0, f"C6 cap 256: expected exit 0, got {edge_ok.returncode} stderr={edge_ok.stderr[:200]!r}"
doc = json.loads(edge_ok.stdout)
assert doc.get("complete") is True, doc
assert len(doc["hosts"]) == 256, len(doc["hosts"])
assert doc["summary"] == {
    "hosts": 256, "ports_scanned": 256, "open": 0, "closed": 256, "filtered": 0, "unknown": 0
}, doc["summary"]
print("C6 max-targets: /24 cap=10/255 -> exit 2 target_cap_exceeded; cap=256 -> 256 hosts exact", file=sys.stderr)
PY

  record "PASS C6 scale (${cidr} x 1024 ports connect+syn bounded RSS/fd; --max-targets cap enforced)"
}

# ---------------------------------------------------------------------------
# Inner runner
# ---------------------------------------------------------------------------

inner_main() {
  TMPDIR_NET="$(mktemp -d "${TMPDIR:-/tmp}/bloodscan-stress.XXXXXX")"
  STRESS_RESULTS_FILE="$TMPDIR_NET/results.log"
  : >"$STRESS_RESULTS_FILE"
  cleanup_outer() {
    local pid
    if command -v nft >/dev/null 2>&1; then
      nft delete table inet "$STRESS_NFT_TABLE" >/dev/null 2>&1 || true
    fi
    if command -v tc >/dev/null 2>&1; then
      tc qdisc del dev lo root >/dev/null 2>&1 || true
    fi
    if command -v ip >/dev/null 2>&1; then
      ip link set lo up >/dev/null 2>&1 || true
    fi
    if [ "${STRESS_KEEP_TMP:-0}" = "1" ]; then
      log "keeping temp dir $TMPDIR_NET"
    else
      rm -rf -- "$TMPDIR_NET" || true
    fi
  }
  trap 'rc=$?; cleanup_outer || true; exit "$rc"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM

  if ! ip link set lo up 2>"$TMPDIR_NET/lo.err"; then
    cat "$TMPDIR_NET/lo.err" >&2 || true
    die "failed to bring loopback up in rootless netns"
  fi

  local failed=0
  run_one() {
    local id="$1"
    local fn="$2"
    case ",$STRESS_SUITES," in
      *",$id,"*) ;;
      *)
        log "SKIP $id (not selected)"
        return 0
        ;;
    esac
    log "=== $id ==="
    local rc=0
    set +e
    ( set -euo pipefail; "$fn" )
    rc=$?
    set -e
    if [ "$rc" -eq 0 ]; then
      record "SUITE $id PASS"
    else
      record "SUITE $id FAIL (rc=$rc)"
      failed=1
    fi
  }

  run_one C1 c1_suite
  run_one C2 c2_suite
  run_one C3 c3_suite
  run_one C4 c4_suite
  run_one C5 c5_suite
  run_one C6 c6_suite

  log "===== stress summary ====="
  while IFS= read -r line; do
    log "$line"
  done <"$STRESS_RESULTS_FILE"
  log "=========================="

  if [ "$failed" -ne 0 ]; then
    exit 1
  fi
  exit 0
}

main() {
  if [ "${1:-}" = "__inner" ]; then
    shift
    inner_main
    return
  fi
  parse_args "$@"
  preflight_rootless
  unshare --user --map-root-user --net bash "$SCRIPT_PATH" __inner
}

main "$@"
