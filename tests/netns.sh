#!/usr/bin/env bash
# Rootless network-namespace fixture runner for BloodScan.
#
# Zero sudo: every test runs inside `unshare --user --map-root-user --net`.
# Subcommands:
#   smoke <bloodscan_bin>                         S1 (all closed), S2 (sparse open v4/v6),
#                                                 S4/S5 (nftables DROP on 20001-20100, timeout 150 ms)
#   syn-smoke <bloodscan_bin>                     IPv4 SYN fixture matrix (S1/S2/S4/S5)
#   e2e <bloodscan_bin>                           E2E suite: human/JSON/NDJSON output & -o FILE tee,
#                                                 SIGINT (130) & SIGTERM (143) across all formats,
#                                                 --rate pacing, --quiet, TERM=dumb (PTY),
#                                                 S3 dense-open (64 ports), excluded-target warning.
#   veth-smoke [--require-veth] <bloodscan_bin>   T1 S2 over a veth pair between two child netns;
#                                                 fails loudly when --require-veth, CI=true, or
#                                                 REQUIRE_VETH=1 is set and veth fails; otherwise
#                                                 prints a loud WARNING before loopback fallback.
#   tun-smoke [--require-tun] <bloodscan_bin>     T1-tun S2 over a rootless TUN pair (ARPHRD_NONE)
#                                                 bridged in userspace between a scanner netns and
#                                                 a target child netns; fails loudly when
#                                                 --require-tun, CI=true, or REQUIRE_TUN=1 is set
#                                                 and TUN fails; otherwise prints a loud WARNING
#                                                 before loopback fallback.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_PATH="$SCRIPT_DIR/$(basename -- "${BASH_SOURCE[0]}")"
FIXTURE_SERVER="$SCRIPT_DIR/fixture_server.py"

NFT_TABLE="bloodscan_netns"
VETH_PARENT="veth0"
VETH_PEER="veth1"
VETH_TARGET="10.77.0.2"
VETH_PARENT_IP="10.77.0.1/24"
TUN_PARENT="bstun0"
TUN_PEER="bstun1"
TUN_TARGET="10.88.0.2"
TUN_PARENT_IP="10.88.0.1/24"

S1_RANGE="19101-19120"
S2_RANGE="19101-19120"
S2_PORTS="19101,19105,19113"
S2_OPENS="19101,19105,19113"
S3_BASE_PORT="21001"
S3_DENSE_COUNT="64"
S3_SCAN_RANGE="21001-21100"
FILTER_RANGE="20001-20100"
SIGNAL_DROP_RANGE="20001-20200"
S5_PORTS="20001,20005,20011,20021"
S5_OPENS="20001,20005,20011,20021"
S5_FILTER_RANGE="20061-20080"
HANDOFF_RANGE="19301-19310"
HANDOFF_V4_PORTS="19301,19302,19303,19305"
HANDOFF_V6_PORTS="19302,19308"

FIXTURE_PIDS=()
CHILD_PID=""
VETH_CREATED=0
TUN_BRIDGE_PID=""
TUN_CHILD_PID=""
TUN_CREATED=0
TMPDIR_NET=""

log() {
  printf '[netns] %s\n' "$*" >&2
}

die() {
  printf '[netns] ERROR: %s\n' "$*" >&2
  exit 1
}

usage() {
  cat >&2 <<'EOF'
Usage:
  tests/netns.sh smoke <bloodscan_bin>
  tests/netns.sh syn-smoke <bloodscan_bin>
  tests/netns.sh e2e <bloodscan_bin>
  tests/netns.sh veth-smoke [--require-veth] <bloodscan_bin>
  tests/netns.sh tun-smoke [--require-tun] <bloodscan_bin>
EOF
}

require_cmd() {
  command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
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

preflight_rootless() {
  require_cmd unshare
  require_cmd python3
  local true_bin="/usr/bin/true"
  [ -x "$true_bin" ] || true_bin="$(command -v true)"
  if ! unshare --user --map-root-user --net "$true_bin" >/dev/null 2>&1; then
    die "unshare --user --map-root-user --net failed; rootless user/network namespaces are unavailable"
  fi
}

cleanup_resources() {
  local pid
  if [ "${#FIXTURE_PIDS[@]}" -gt 0 ]; then
    for pid in "${FIXTURE_PIDS[@]}"; do
      kill -TERM "$pid" 2>/dev/null || true
    done
    for pid in "${FIXTURE_PIDS[@]}"; do
      wait "$pid" 2>/dev/null || true
    done
    FIXTURE_PIDS=()
  fi
  stop_veth || true
  stop_tun || true
  if command -v nft >/dev/null 2>&1; then
    nft delete table inet "$NFT_TABLE" >/dev/null 2>&1 || true
  fi
  if [ -n "$TMPDIR_NET" ] && [ -d "$TMPDIR_NET" ]; then
    rm -rf -- "$TMPDIR_NET" || true
  fi
  TMPDIR_NET=""
  return 0
}

install_inner_trap() {
  trap 'rc=$?; cleanup_resources || true; exit "$rc"' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
}

nft_reset() {
  if command -v nft >/dev/null 2>&1; then
    nft delete table inet "$NFT_TABLE" >/dev/null 2>&1 || true
  fi
}

run_nft() {
  local err="$TMPDIR_NET/nft.err"
  if ! nft "$@" 2>"$err"; then
    cat "$err" >&2 || true
    die "nft $* failed (rootless nftables unavailable or restricted?)"
  fi
}

nft_input_chain() {
  nft_reset
  run_nft add table inet "$NFT_TABLE"
  run_nft "add chain inet $NFT_TABLE input { type filter hook input priority 0; policy accept; }"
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

stop_fixtures() {
  local pid
  if [ "${#FIXTURE_PIDS[@]}" -gt 0 ]; then
    for pid in "${FIXTURE_PIDS[@]}"; do
      kill -TERM "$pid" 2>/dev/null || true
    done
    for pid in "${FIXTURE_PIDS[@]}"; do
      wait "$pid" 2>/dev/null || true
    done
    FIXTURE_PIDS=()
  fi
}

start_fixture() {
  local bind="$1"
  local ports="$2"
  local tag="$3"
  local ready="$TMPDIR_NET/ready-$tag.json"
  local err="$TMPDIR_NET/fixture-$tag.err"
  python3 "$FIXTURE_SERVER" --bind "$bind" --ports "$ports" --ready-file "$ready" \
    >/dev/null 2>"$err" &
  local pid=$!
  FIXTURE_PIDS+=("$pid")
  if ! wait_for_file "$ready" "$pid" 100; then
    cat "$err" >&2 || true
    die "fixture_server did not become ready for $bind ports=$ports"
  fi
}

run_bloodscan() {
  local bin="$1"
  local out="$2"
  local err="$3"
  shift 3
  local rc=0
  "$bin" "$@" >"$out" 2>"$err" || rc=$?
  if [ "$rc" -ne 0 ]; then
    cat "$out" >&2 || true
    cat "$err" >&2 || true
    die "bloodscan exited with status $rc: $*"
  fi
  if [ ! -s "$out" ]; then
    cat "$err" >&2 || true
    die "bloodscan produced no stdout: $*"
  fi
}

verify_json() {
  local file="$1"
  shift
  python3 - "$file" "$@" <<'PY'
import json
import sys

path = sys.argv[1]
specs = sys.argv[2:]
try:
    with open(path, encoding="utf-8") as handle:
        doc = json.load(handle)
except Exception as exc:
    print(f"verify_json: invalid JSON in {path}: {exc}", file=sys.stderr)
    sys.exit(1)

errors: list[str] = []
if doc.get("schema_version") != 1:
    errors.append(f"schema_version={doc.get('schema_version')!r} (expected 1)")
if doc.get("kind") != "bloodscan.scan":
    errors.append(f"kind={doc.get('kind')!r} (expected 'bloodscan.scan')")
if doc.get("complete") is not True:
    errors.append(f"complete={doc.get('complete')!r} (expected true)")

hosts = doc.get("hosts")
if not isinstance(hosts, list):
    errors.append("hosts is not a list")
    hosts = []

by_ip: dict[str, dict] = {}
for host in hosts:
    if not isinstance(host, dict):
        errors.append("non-object host entry")
        continue
    ip = host.get("ip")
    if not isinstance(ip, str):
        errors.append(f"host ip is not a string: {ip!r}")
        continue
    if ip in by_ip:
        errors.append(f"duplicate host entry for {ip}")
    by_ip[ip] = host

expected_ips: set[str] = set()
summary_expected = {
    "hosts": 0,
    "ports_scanned": 0,
    "open": 0,
    "closed": 0,
    "filtered": 0,
    "unknown": 0,
}

for spec in specs:
    parts = spec.split("|")
    if len(parts) != 6:
        print(f"verify_json: bad spec {spec!r}", file=sys.stderr)
        sys.exit(1)
    ip, opens_raw, closed_raw, filtered_raw, unknown_raw, scanned_raw = parts
    expected_ips.add(ip)
    expected_open = sorted(int(p) for p in opens_raw.split(",") if p)
    closed = int(closed_raw)
    filtered = int(filtered_raw)
    unknown = int(unknown_raw)
    scanned = int(scanned_raw)
    if len(expected_open) + closed + filtered + unknown != scanned:
        errors.append(f"{ip}: expected counts do not sum to scanned={scanned}")

    host = by_ip.get(ip)
    if host is None:
        errors.append(f"{ip}: missing from hosts")
        continue
    actual_open = host.get("open_ports")
    if actual_open != expected_open:
        errors.append(f"{ip}: open_ports={actual_open!r} != expected {expected_open!r}")
    counts = host.get("counts")
    if not isinstance(counts, dict):
        errors.append(f"{ip}: missing counts object")
        continue
    expected_counts = {
        "scanned": scanned,
        "open": len(expected_open),
        "closed": closed,
        "filtered": filtered,
        "unknown": unknown,
    }
    for key, want in expected_counts.items():
        if counts.get(key) != want:
            errors.append(f"{ip}: counts.{key}={counts.get(key)!r} != expected {want}")

    summary_expected["hosts"] += 1
    summary_expected["ports_scanned"] += scanned
    summary_expected["open"] += len(expected_open)
    summary_expected["closed"] += closed
    summary_expected["filtered"] += filtered
    summary_expected["unknown"] += unknown

if set(by_ip) != expected_ips:
    errors.append(f"host set {sorted(by_ip)} != expected {sorted(expected_ips)}")

summary = doc.get("summary")
if not isinstance(summary, dict):
    errors.append("missing summary object")
else:
    for key, want in summary_expected.items():
        if summary.get(key) != want:
            errors.append(f"summary.{key}={summary.get(key)!r} != expected {want}")

if errors:
    print(f"verify_json: {path} FAILED:", file=sys.stderr)
    for item in errors:
        print(f"  - {item}", file=sys.stderr)
    sys.exit(1)
print(f"verify_json: OK {path}: " + "; ".join(specs), file=sys.stderr)
PY
}

run_s1() {
  local bin="$1"
  local out="$TMPDIR_NET/s1.json"
  local err="$TMPDIR_NET/s1.err"
  log "S1 all-closed on 127.0.0.1 and ::1 ($S1_RANGE, timeout 150 ms)"
  run_bloodscan "$bin" "$out" "$err" 127.0.0.1 ::1 \
    -p "$S1_RANGE" --mode connect --timeout 150 --json --no-banner --no-progress --no-nmap
  verify_json "$out" \
    "127.0.0.1||20|0|0|20" \
    "::1||20|0|0|20"
  log "OK S1 all-closed"
}

run_s2_loopback() {
  local bin="$1"
  local out="$TMPDIR_NET/s2.json"
  local err="$TMPDIR_NET/s2.err"
  log "S2 sparse open on 127.0.0.1 and ::1 (open: $S2_OPENS in $S2_RANGE)"
  start_fixture 127.0.0.1 "$S2_PORTS" v4
  start_fixture ::1 "$S2_PORTS" v6
  run_bloodscan "$bin" "$out" "$err" 127.0.0.1 ::1 \
    -p "$S2_RANGE" --mode connect --timeout 150 --json --no-banner --no-progress --no-nmap
  verify_json "$out" \
    "127.0.0.1|$S2_OPENS|17|0|0|20" \
    "::1|$S2_OPENS|17|0|0|20"
  stop_fixtures
  log "OK S2 sparse open"
}

run_s4() {
  local bin="$1"
  local out="$TMPDIR_NET/s4.json"
  local err="$TMPDIR_NET/s4.err"
  log "S4 all-filtered on 127.0.0.1 ($FILTER_RANGE via nftables DROP, timeout 150 ms)"
  nft_input_chain
  run_nft add rule inet "$NFT_TABLE" input tcp dport "$FILTER_RANGE" drop
  run_bloodscan "$bin" "$out" "$err" 127.0.0.1 \
    -p "$FILTER_RANGE" --mode connect --timeout 150 --json --no-banner --no-progress --no-nmap
  verify_json "$out" "127.0.0.1||0|100|0|100"
  log "OK S4 all-filtered"
}

run_s5() {
  local bin="$1"
  local out="$TMPDIR_NET/s5.json"
  local err="$TMPDIR_NET/s5.err"
  log "S5 mixed on 127.0.0.1 ($FILTER_RANGE, open: $S5_OPENS, drop: $S5_FILTER_RANGE)"
  nft_input_chain
  run_nft add rule inet "$NFT_TABLE" input tcp dport "$S5_FILTER_RANGE" drop
  start_fixture 127.0.0.1 "$S5_PORTS" s5
  run_bloodscan "$bin" "$out" "$err" 127.0.0.1 \
    -p "$FILTER_RANGE" --mode connect --timeout 150 --json --no-banner --no-progress --no-nmap
  verify_json "$out" "127.0.0.1|$S5_OPENS|76|20|0|100"
  stop_fixtures
  log "OK S5 mixed"
}

run_s1_syn() {
  local bin="$1"
  local out="$TMPDIR_NET/s1-syn.json"
  local err="$TMPDIR_NET/s1-syn.err"
  log "SYN S1 all-closed on 127.0.0.1 ($S1_RANGE, timeout 150 ms)"
  run_bloodscan "$bin" "$out" "$err" 127.0.0.1 \
    -p "$S1_RANGE" --mode syn --timeout 150 --json --no-banner --no-progress --no-nmap
  verify_json "$out" "127.0.0.1||20|0|0|20"
  log "OK SYN S1 all-closed"
}

run_s2_syn() {
  local bin="$1"
  local out="$TMPDIR_NET/s2-syn.json"
  local err="$TMPDIR_NET/s2-syn.err"
  log "SYN S2 sparse open on 127.0.0.1 (open: $S2_OPENS in $S2_RANGE)"
  start_fixture 127.0.0.1 "$S2_PORTS" syn-v4
  run_bloodscan "$bin" "$out" "$err" 127.0.0.1 \
    -p "$S2_RANGE" --mode syn --timeout 150 --json --no-banner --no-progress --no-nmap
  verify_json "$out" "127.0.0.1|$S2_OPENS|17|0|0|20"
  stop_fixtures
  log "OK SYN S2 sparse open"
}

run_s4_syn() {
  local bin="$1"
  local out="$TMPDIR_NET/s4-syn.json"
  local err="$TMPDIR_NET/s4-syn.err"
  log "SYN S4 all-filtered on 127.0.0.1 ($FILTER_RANGE via nftables DROP, timeout 150 ms)"
  nft_input_chain
  run_nft add rule inet "$NFT_TABLE" input tcp dport "$FILTER_RANGE" drop
  run_bloodscan "$bin" "$out" "$err" 127.0.0.1 \
    -p "$FILTER_RANGE" --mode syn --timeout 150 --json --no-banner --no-progress --no-nmap
  verify_json "$out" "127.0.0.1||0|100|0|100"
  log "OK SYN S4 all-filtered"
}

run_s5_syn() {
  local bin="$1"
  local out="$TMPDIR_NET/s5-syn.json"
  local err="$TMPDIR_NET/s5-syn.err"
  log "SYN S5 mixed on 127.0.0.1 ($FILTER_RANGE, open: $S5_OPENS, drop: $S5_FILTER_RANGE)"
  nft_input_chain
  run_nft add rule inet "$NFT_TABLE" input tcp dport "$S5_FILTER_RANGE" drop
  start_fixture 127.0.0.1 "$S5_PORTS" s5-syn
  run_bloodscan "$bin" "$out" "$err" 127.0.0.1 \
    -p "$FILTER_RANGE" --mode syn --timeout 150 --json --no-banner --no-progress --no-nmap
  verify_json "$out" "127.0.0.1|$S5_OPENS|76|20|0|100"
  stop_fixtures
  log "OK SYN S5 mixed"
}

syn_smoke_inner() {
  local bin="$1"
  [ -x "$bin" ] || die "bloodscan binary is not executable: $bin"
  require_cmd ip
  require_cmd nft
  TMPDIR_NET="$(mktemp -d "${TMPDIR:-/tmp}/bloodscan-syn.XXXXXX")"
  install_inner_trap
  ip link set lo up || die "failed to bring loopback up in rootless netns"
  run_s1_syn "$bin"
  run_s2_syn "$bin"
  run_s4_syn "$bin"
  run_s5_syn "$bin"
  log "SYN-SMOKE PASS (S1, S2, S4, S5)"
}

start_dense_fixture() {
  local bind="$1"
  local base_port="$2"
  local count="$3"
  local tag="$4"
  local ready="$TMPDIR_NET/ready-$tag.json"
  local err="$TMPDIR_NET/fixture-$tag.err"
  python3 "$FIXTURE_SERVER" --bind "$bind" --base-port "$base_port" --dense-count "$count" --ready-file "$ready" \
    >/dev/null 2>"$err" &
  local pid=$!
  FIXTURE_PIDS+=("$pid")
  if ! wait_for_file "$ready" "$pid" 100; then
    cat "$err" >&2 || true
    die "dense fixture_server did not become ready for $bind base=$base_port count=$count"
  fi
}

run_e2e_formats_and_tee() {
  local bin="$1"
  log "E2E human/JSON/NDJSON format and -o FILE tee verification"
  start_fixture 127.0.0.1 "$S2_PORTS" e2e-v4
  start_fixture ::1 "$S2_PORTS" e2e-v6

  local human_out="$TMPDIR_NET/e2e-human.out"
  local human_tee="$TMPDIR_NET/e2e-human.tee"
  local human_err="$TMPDIR_NET/e2e-human.err"
  run_bloodscan "$bin" "$human_out" "$human_err" 127.0.0.1 ::1 \
    -p "$S2_RANGE" --mode connect --timeout 150 --no-banner --no-progress --no-nmap -o "$human_tee"

  local json_out="$TMPDIR_NET/e2e-json.out"
  local json_tee="$TMPDIR_NET/e2e-json.tee"
  local json_err="$TMPDIR_NET/e2e-json.err"
  run_bloodscan "$bin" "$json_out" "$json_err" 127.0.0.1 ::1 \
    -p "$S2_RANGE" --mode connect --timeout 150 --json --no-banner --no-progress --no-nmap -o "$json_tee"
  verify_json "$json_out" \
    "127.0.0.1|$S2_OPENS|17|0|0|20" \
    "::1|$S2_OPENS|17|0|0|20"

  local ndjson_out="$TMPDIR_NET/e2e-ndjson.out"
  local ndjson_tee="$TMPDIR_NET/e2e-ndjson.tee"
  local ndjson_err="$TMPDIR_NET/e2e-ndjson.err"
  run_bloodscan "$bin" "$ndjson_out" "$ndjson_err" 127.0.0.1 ::1 \
    -p "$S2_RANGE" --mode connect --timeout 150 --ndjson --no-banner --no-progress --no-nmap -o "$ndjson_tee"

  python3 - "$human_out" "$human_tee" "$json_out" "$json_tee" "$ndjson_out" "$ndjson_tee" <<'PY'
import json
import re
import sys

human_out_p, human_tee_p, json_out_p, json_tee_p, ndjson_out_p, ndjson_tee_p = sys.argv[1:7]

def read_bytes(path: str) -> bytes:
    with open(path, "rb") as f:
        return f.read()

# 1. Byte-identical -o FILE tee verification across all 3 output modes
for label, out_p, tee_p in [
    ("human", human_out_p, human_tee_p),
    ("json", json_out_p, json_tee_p),
    ("ndjson", ndjson_out_p, ndjson_tee_p),
]:
    b_out = read_bytes(out_p)
    b_tee = read_bytes(tee_p)
    if b_out != b_tee:
        print(f"FAIL tee mismatch in {label}: stdout={len(b_out)}B != file={len(b_tee)}B", file=sys.stderr)
        sys.exit(1)

# 2. Human output format verification (rows + summary, IPv4 & IPv6, no ANSI)
human_raw = read_bytes(human_out_p)
if b"\x1b" in human_raw:
    print("FAIL human redirected stdout contains ESC byte", file=sys.stderr)
    sys.exit(1)

human_lines = human_raw.decode("utf-8").splitlines()
open_v4: set[int] = set()
open_v6: set[int] = set()
summaries: dict[str, str] = {}
re_v4 = re.compile(r"^Open 127\.0\.0\.1:(\d+)$")
re_v6 = re.compile(r"^Open \[::1\]:(\d+)$")
re_sum = re.compile(
    r"^# (127\.0\.0\.1|::1): 3 open, 17 closed, 0 filtered, 0 unknown \(\d+\.\d{2} s, connect\)$"
)

for line in human_lines:
    m = re_v4.match(line)
    if m:
        open_v4.add(int(m.group(1)))
        continue
    m = re_v6.match(line)
    if m:
        open_v6.add(int(m.group(1)))
        continue
    m = re_sum.match(line)
    if m:
        host = m.group(1)
        if host in summaries:
            print(f"FAIL duplicate human summary for {host}", file=sys.stderr)
            sys.exit(1)
        summaries[host] = line
        continue
    print(f"FAIL unexpected human output line: {line!r}", file=sys.stderr)
    sys.exit(1)

expected_ports = {19101, 19105, 19113}
assert open_v4 == expected_ports, f"human v4 open={open_v4} != {expected_ports}"
assert open_v6 == expected_ports, f"human v6 open={open_v6} != {expected_ports}"
assert set(summaries) == {"127.0.0.1", "::1"}, f"human summaries={set(summaries)}"
assert len(human_lines) == 8, f"expected 8 human lines, got {len(human_lines)}"

# 3. NDJSON output format verification
ndjson_lines = read_bytes(ndjson_out_p).decode("utf-8").splitlines()
assert len(ndjson_lines) >= 4, f"too few NDJSON lines: {len(ndjson_lines)}"
events = [json.loads(line) for line in ndjson_lines]
for idx, ev in enumerate(events):
    assert ev.get("schema_version") == 1, f"line {idx}: bad schema_version {ev}"
    assert ev.get("kind") == "bloodscan.event", f"line {idx}: bad kind {ev}"
    assert isinstance(ev.get("type"), str), f"line {idx}: missing type {ev}"

start_ev = events[0]
assert start_ev["type"] == "scan_start", f"first event not scan_start: {start_ev}"
assert start_ev["tool"]["name"] == "bloodscan" and isinstance(start_ev["tool"]["version"], str) and start_ev["tool"]["version"]
assert start_ev["engine"] == "connect"
assert start_ev["requested_mode"] == "connect"
assert isinstance(start_ev["started_at"], str) and "T" in start_ev["started_at"]
assert start_ev["targets"] == ["127.0.0.1", "::1"]
assert len(start_ev["hosts"]) == 2
for h in start_ev["hosts"]:
    for key in ("ip", "family", "link", "hostnames"):
        assert key in h, f"scan_start host missing {key}: {h}"
for key in ("ports", "timeout_ms", "tries", "concurrency", "rate_pps", "exclude", "all_addresses"):
    assert key in start_ev["options"], f"scan_start options missing {key}: {start_ev['options']}"

open_events: set[tuple[str, int]] = set()
host_done_events: dict[str, dict] = {}
for ev in events[1:-1]:
    etype = ev["type"]
    if etype == "open_port":
        assert ev.get("state") == "open", f"bad open_port state: {ev}"
        assert isinstance(ev.get("ip"), str) and isinstance(ev.get("port"), int)
        open_events.add((ev["ip"], ev["port"]))
    elif etype == "host_done":
        ip = ev.get("ip")
        assert isinstance(ip, str) and ip not in host_done_events, f"bad/dup host_done: {ev}"
        assert isinstance(ev.get("duration_ms"), int) and ev["duration_ms"] >= 0
        assert ev.get("counts") == {"scanned": 20, "open": 3, "closed": 17, "filtered": 0, "unknown": 0}, ev
        host_done_events[ip] = ev
    elif etype == "progress":
        print(f"FAIL unexpected progress event with --no-progress: {ev}", file=sys.stderr)
        sys.exit(1)

expected_ndjson_opens = {(ip, p) for ip in ("127.0.0.1", "::1") for p in expected_ports}
assert open_events == expected_ndjson_opens, f"ndjson open_port={open_events} != {expected_ndjson_opens}"
assert set(host_done_events) == {"127.0.0.1", "::1"}, f"ndjson host_done={set(host_done_events)}"

end_ev = events[-1]
assert end_ev["type"] == "scan_end", f"last event not scan_end: {end_ev}"
assert isinstance(end_ev.get("duration_ms"), int) and end_ev["duration_ms"] >= 0
assert end_ev.get("complete") is True, end_ev
assert end_ev.get("interrupted") is False, end_ev
assert end_ev.get("summary") == {
    "hosts": 2,
    "ports_scanned": 40,
    "open": 6,
    "closed": 34,
    "filtered": 0,
    "unknown": 0,
}, end_ev
PY

  stop_fixtures
  log "OK E2E formats & -o FILE tee"
}

run_e2e_s3_dense() {
  local bin="$1"
  local out="$TMPDIR_NET/e2e-s3.json"
  local err="$TMPDIR_NET/e2e-s3.err"
  local ready="$TMPDIR_NET/ready-s3.json"
  log "E2E S3 dense-open fixture ($S3_DENSE_COUNT simultaneous listeners in $S3_SCAN_RANGE)"
  start_dense_fixture 127.0.0.1 "$S3_BASE_PORT" "$S3_DENSE_COUNT" s3
  run_bloodscan "$bin" "$out" "$err" 127.0.0.1 \
    -p "$S3_SCAN_RANGE" --mode connect --timeout 150 --json --no-banner --no-progress --no-nmap

  python3 - "$ready" "$out" "$S3_BASE_PORT" "$S3_DENSE_COUNT" <<'PY'
import json
import sys

ready_path, out_path, base_s, count_s = sys.argv[1:5]
base = int(base_s)
count = int(count_s)
expected = list(range(base, base + count))

with open(ready_path, encoding="utf-8") as f:
    truth = json.load(f)
assert truth["open_ports"] == expected, f"fixture ready mismatch: {len(truth['open_ports'])} ports"

with open(out_path, encoding="utf-8") as f:
    doc = json.load(f)
assert doc["complete"] is True, doc
assert len(doc["hosts"]) == 1, doc
host = doc["hosts"][0]
assert host["ip"] == "127.0.0.1"
assert host["open_ports"] == expected, (
    f"S3 open_ports mismatch: found {len(host['open_ports'])}, "
    f"missing={sorted(set(expected) - set(host['open_ports']))}, "
    f"extra={sorted(set(host['open_ports']) - set(expected))}"
)
assert host["counts"] == {
    "scanned": 100,
    "open": count,
    "closed": 100 - count,
    "filtered": 0,
    "unknown": 0,
}, host["counts"]
assert doc["summary"] == {
    "hosts": 1,
    "ports_scanned": 100,
    "open": count,
    "closed": 100 - count,
    "filtered": 0,
    "unknown": 0,
}, doc["summary"]
PY

  stop_fixtures
  log "OK E2E S3 dense-open ($S3_DENSE_COUNT/64, 0 FP)"
}

run_e2e_signals() {
  local bin="$1"
  log "E2E SIGINT (130) & SIGTERM (143) interruption across human/JSON/NDJSON"
  nft_input_chain
  run_nft add rule inet "$NFT_TABLE" input tcp dport "$SIGNAL_DROP_RANGE" drop

  python3 - "$bin" "$SIGNAL_DROP_RANGE" <<'PY'
import json
import os
import re
import signal
import subprocess
import sys
import time

bin_path, drop_range = sys.argv[1:3]
re_human_int = re.compile(
    r"^# 127\.0\.0\.1: (\d+) open, (\d+) closed, (\d+) filtered, (\d+) unknown "
    r"\(\d+\.\d{2} s, connect\) \[interrupted\]$",
    re.MULTILINE,
)

for sig, expected_rc, sig_name in [
    (signal.SIGINT, 130, "SIGINT"),
    (signal.SIGTERM, 143, "SIGTERM"),
]:
    for mode_name, extra_args in [
        ("human", []),
        ("json", ["--json"]),
        ("ndjson", ["--ndjson"]),
    ]:
        cmd = [
            bin_path,
            "127.0.0.1",
            "-p",
            drop_range,
            "--mode",
            "connect",
            "--timeout",
            "5000",
            "--no-banner",
            "--no-progress",
            "--no-nmap",
            *extra_args,
        ]
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            start_new_session=True,
        )
        time.sleep(0.25)
        if proc.poll() is not None:
            out_b, err_b = proc.communicate(timeout=5)
            raise AssertionError(
                f"{sig_name}/{mode_name}: exited before signal with rc={proc.returncode}, "
                f"stdout={out_b!r}, stderr={err_b!r}"
            )
        os.kill(proc.pid, sig)
        out_b, err_b = proc.communicate(timeout=5)
        out = out_b.decode("utf-8", errors="replace")
        err = err_b.decode("utf-8", errors="replace")
        assert proc.returncode == expected_rc, (
            f"{sig_name}/{mode_name}: rc={proc.returncode} != {expected_rc}\n"
            f"stdout={out!r}\nstderr={err!r}"
        )

        if mode_name == "human":
            m = re_human_int.search(out)
            assert m is not None, (
                f"{sig_name}/human: missing [interrupted] summary line\nstdout={out!r}"
            )
            o, c, f_cnt, u = (int(m.group(i)) for i in range(1, 5))
            assert u > 0, f"{sig_name}/human: expected unknown > 0, got {u}\nstdout={out!r}"
            assert o + c + f_cnt + u == 200, (
                f"{sig_name}/human: counts sum {o+c+f_cnt+u} != 200\nstdout={out!r}"
            )
        elif mode_name == "json":
            doc = json.loads(out)
            assert doc.get("complete") is False, f"{sig_name}/json: complete != false: {doc}"
            assert doc["summary"]["unknown"] > 0, f"{sig_name}/json: summary.unknown <= 0: {doc}"
            assert doc["hosts"][0]["counts"]["unknown"] > 0, f"{sig_name}/json: host unknown <= 0"
            counts = doc["hosts"][0]["counts"]
            assert counts["open"] + counts["closed"] + counts["filtered"] + counts["unknown"] == 200
        else:
            lines = [ln for ln in out.splitlines() if ln.strip()]
            assert len(lines) >= 3, f"{sig_name}/ndjson: too few lines: {lines!r}"
            events = [json.loads(ln) for ln in lines]
            assert events[0]["type"] == "scan_start", events[0]
            host_dones = [e for e in events if e.get("type") == "host_done"]
            assert len(host_dones) == 1, f"{sig_name}/ndjson: expected 1 host_done, got {host_dones}"
            assert host_dones[0]["counts"]["unknown"] > 0, host_dones[0]
            end_ev = events[-1]
            assert end_ev["type"] == "scan_end", end_ev
            assert end_ev.get("complete") is False, end_ev
            assert end_ev.get("interrupted") is True, end_ev
            assert end_ev["summary"]["unknown"] > 0, end_ev
PY

  nft_reset
  log "OK E2E SIGINT/SIGTERM across human, JSON, NDJSON"
}

run_e2e_rate_pacing() {
  local bin="$1"
  log "E2E --rate 200 pacing on 100 dropped ports ($FILTER_RANGE, timeout 100 ms)"
  nft_input_chain
  run_nft add rule inet "$NFT_TABLE" input tcp dport "$FILTER_RANGE" drop

  python3 - "$bin" "$FILTER_RANGE" <<'PY'
import json
import subprocess
import sys
import time

bin_path, port_range = sys.argv[1:3]
t0 = time.monotonic()
proc = subprocess.run(
    [
        bin_path,
        "127.0.0.1",
        "-p",
        port_range,
        "--mode",
        "connect",
        "--timeout",
        "100",
        "--rate",
        "200",
        "--json",
        "--no-banner",
        "--no-progress",
        "--no-nmap",
    ],
    capture_output=True,
    text=True,
    check=False,
)
elapsed = time.monotonic() - t0
assert proc.returncode == 0, f"rate pacing rc={proc.returncode} stderr={proc.stderr!r}"
doc = json.loads(proc.stdout)
assert doc["complete"] is True, doc
assert doc["options"]["rate_pps"] == 200, doc["options"]
assert doc["hosts"][0]["counts"] == {
    "scanned": 100,
    "open": 0,
    "closed": 0,
    "filtered": 100,
    "unknown": 0,
}, doc["hosts"][0]["counts"]
# 100 probes at 200 pps requires 99 * 5 ms = 0.495 s launch spread (+ 0.10 s timeout)
assert elapsed >= 0.35, f"--rate 200 pacing too fast: elapsed={elapsed:.3f}s (expected >= 0.35s)"
print(f"[netns] rate pacing verified: 100 dropped ports @ 200 pps took {elapsed:.3f}s", file=sys.stderr)
PY

  nft_reset
  log "OK E2E --rate pacing"
}

run_e2e_quiet_and_term_dumb() {
  local bin="$1"
  log "E2E --quiet minimal output and TERM=dumb (PTY) zero-ANSI verification"
  start_fixture 127.0.0.1 "$S2_PORTS" e2e-qt

  python3 - "$bin" "$S2_RANGE" <<'PY'
import errno
import os
import pty
import select
import subprocess
import sys

bin_path, port_range = sys.argv[1:3]

# 1. Verify warning is emitted without --quiet, and completely suppressed with --quiet
noisy = subprocess.run(
    [
        bin_path,
        "127.0.0.1",
        "-p",
        port_range,
        "--mode",
        "connect",
        "--timeout",
        "150",
        "--concurrency",
        "999999",
        "--no-banner",
        "--no-progress",
        "--no-nmap",
    ],
    capture_output=True,
    text=True,
    check=False,
)
assert noisy.returncode == 0, noisy.stderr
assert "concurrency_capped" in noisy.stderr, f"expected concurrency_capped warning on stderr, got: {noisy.stderr!r}"

quiet = subprocess.run(
    [
        bin_path,
        "127.0.0.1",
        "-p",
        port_range,
        "--mode",
        "connect",
        "--timeout",
        "150",
        "--concurrency",
        "999999",
        "--quiet",
    ],
    capture_output=True,
    text=True,
    check=False,
)
assert quiet.returncode == 0, quiet.stderr
assert quiet.stderr == "", f"--quiet must suppress all stderr, got: {quiet.stderr!r}"
assert "\x1b" not in quiet.stdout, f"--quiet stdout contained ESC: {quiet.stdout!r}"
for port in (19101, 19105, 19113):
    assert f"Open 127.0.0.1:{port}" in quiet.stdout, quiet.stdout
assert "# 127.0.0.1: 3 open, 17 closed, 0 filtered, 0 unknown" in quiet.stdout, quiet.stdout

# 2. Verify TERM=dumb disables ANSI escapes even when stdout is a real PTY
def run_in_pty(term_value: str) -> tuple[int, bytes, bytes]:
    master_fd, slave_fd = pty.openpty()
    env = dict(os.environ)
    env.pop("NO_COLOR", None)
    env["TERM"] = term_value
    proc = subprocess.Popen(
        [
            bin_path,
            "127.0.0.1",
            "-p",
            port_range,
            "--mode",
            "connect",
            "--timeout",
            "150",
            "--no-banner",
            "--no-progress",
            "--no-nmap",
        ],
        stdin=subprocess.DEVNULL,
        stdout=slave_fd,
        stderr=subprocess.PIPE,
        env=env,
        close_fds=True,
    )
    os.close(slave_fd)
    chunks: list[bytes] = []
    try:
        while True:
            r, _, _ = select.select([master_fd], [], [], 5.0)
            if not r:
                if proc.poll() is not None:
                    break
                raise TimeoutError(f"timed out reading PTY for TERM={term_value}")
            try:
                data = os.read(master_fd, 4096)
            except OSError as exc:
                if exc.errno == errno.EIO:
                    break
                raise
            if not data:
                break
            chunks.append(data)
    finally:
        os.close(master_fd)
    err_b = proc.stderr.read() if proc.stderr is not None else b""
    rc = proc.wait(timeout=5)
    return rc, b"".join(chunks), err_b

rc_color, out_color, err_color = run_in_pty("xterm-256color")
assert rc_color == 0, f"PTY xterm-256color failed rc={rc_color} err={err_color!r}"
assert b"\x1b[1;32mOpen\x1b[0m " in out_color, (
    f"PTY positive control failed: expected ANSI color under TERM=xterm-256color, got {out_color!r}"
)

rc_dumb, out_dumb, err_dumb = run_in_pty("dumb")
assert rc_dumb == 0, f"PTY TERM=dumb failed rc={rc_dumb} err={err_dumb!r}"
assert b"\x1b[" not in out_dumb and b"\x1b" not in out_dumb, (
    f"TERM=dumb emitted ANSI escape sequence: {out_dumb!r}"
)
dumb_text = out_dumb.decode("utf-8", errors="replace").replace("\r\n", "\n")
for port in (19101, 19105, 19113):
    assert f"Open 127.0.0.1:{port}" in dumb_text, dumb_text
assert "# 127.0.0.1: 3 open, 17 closed, 0 filtered, 0 unknown" in dumb_text, dumb_text

# 3. Human scan shows the banner even when stderr is not a TTY / TERM=dumb,
# and default auto->connect fallback emits no warning.
banner_env = dict(os.environ)
banner_env.pop("NO_COLOR", None)
banner_env.pop("COLORTERM", None)
banner_env["TERM"] = "dumb"
banner_env["COLUMNS"] = "100"
banner = subprocess.run(
    [
        bin_path,
        "127.0.0.1",
        "-p",
        port_range,
        "--timeout",
        "150",
        "--no-progress",
        "--no-nmap",
    ],
    capture_output=True,
    text=True,
    env=banner_env,
    check=False,
)
assert banner.returncode == 0, banner.stderr
assert banner.stderr.startswith(" ▄▄▄▄"), f"missing mono banner: {banner.stderr!r}"
assert "\x1b" not in banner.stderr, f"non-TTY banner emitted ANSI: {banner.stderr!r}"
assert "warning" not in banner.stderr, f"unexpected auto fallback warning: {banner.stderr!r}"
for port in (19101, 19105, 19113):
    assert f"Open 127.0.0.1:{port}" in banner.stdout, banner.stdout
PY

  stop_fixtures
  log "OK E2E --quiet & TERM=dumb"
}

run_e2e_excluded_target_warning() {
  local bin="$1"
  log "E2E excluded-target warning verification (localhost excluded via --exclude 127.0.0.1,::1)"

  python3 - "$bin" <<'PY'
import json
import subprocess
import sys

bin_path = sys.argv[1]
base_args = [
    bin_path,
    "localhost",
    "-p",
    "19101",
    "--mode",
    "connect",
    "--timeout",
    "150",
    "--exclude",
    "127.0.0.1,::1",
    "--no-banner",
    "--no-progress",
    "--no-nmap",
]

# Human mode: must emit target_excluded warning on stderr instead of silent drop
h = subprocess.run(base_args, capture_output=True, text=True, check=False)
assert h.returncode == 0, f"excluded-target human rc={h.returncode} stderr={h.stderr!r}"
assert "target_excluded" in h.stderr and "localhost" in h.stderr, (
    f"expected target_excluded warning mentioning localhost on stderr, got: {h.stderr!r}"
)

# JSON mode: must include target_excluded in warnings[]
j = subprocess.run([*base_args, "--json"], capture_output=True, text=True, check=False)
assert j.returncode == 0, f"excluded-target json rc={j.returncode} stderr={j.stderr!r}"
doc = json.loads(j.stdout)
assert doc["complete"] is True, doc
assert doc["hosts"] == [], f"expected 0 hosts after full exclusion, got {doc['hosts']}"
assert any(
    w.get("code") == "target_excluded" and w.get("target") == "localhost"
    for w in doc["warnings"]
), f"expected target_excluded warning for localhost in JSON warnings[], got: {doc['warnings']}"

# NDJSON mode: must emit a target_excluded warning event
n = subprocess.run([*base_args, "--ndjson"], capture_output=True, text=True, check=False)
assert n.returncode == 0, f"excluded-target ndjson rc={n.returncode} stderr={n.stderr!r}"
events = [json.loads(ln) for ln in n.stdout.splitlines() if ln.strip()]
warn_events = [e for e in events if e.get("type") == "warning"]
assert any(
    w.get("code") == "target_excluded" and w.get("target") == "localhost"
    for w in warn_events
), f"expected target_excluded NDJSON warning for localhost, got: {warn_events}"

# Literal IP exclusion warning check as well
lit = subprocess.run(
    [
        bin_path,
        "127.0.0.1",
        "-p",
        "19101",
        "--mode",
        "connect",
        "--timeout",
        "150",
        "--exclude",
        "127.0.0.1",
        "--json",
        "--no-banner",
        "--no-progress",
        "--no-nmap",
    ],
    capture_output=True,
    text=True,
    check=False,
)
assert lit.returncode == 0, f"excluded literal IP rc={lit.returncode} stderr={lit.stderr!r}"
lit_doc = json.loads(lit.stdout)
assert lit_doc["hosts"] == [], lit_doc["hosts"]
assert any(
    w.get("code") == "target_excluded" and w.get("target") == "127.0.0.1"
    for w in lit_doc["warnings"]
), f"expected target_excluded warning for 127.0.0.1, got: {lit_doc['warnings']}"
PY

  log "OK E2E excluded-target warning"
}

run_e2e_nmap_handoff() {
  local bin="$1"
  log "E2E Nmap handoff (fake nmap argv, IPv4/IPv6 ranges, passthrough, skips, missing/nonzero, -o tee)"
  local fake="$SCRIPT_DIR/fake_nmap.sh"
  [ -x "$fake" ] || die "fake nmap stub is not executable: $fake"
  start_fixture 127.0.0.1 "$HANDOFF_V4_PORTS" handoff-v4
  start_fixture ::1 "$HANDOFF_V6_PORTS" handoff-v6

  python3 - "$bin" "$fake" "$HANDOFF_RANGE" "$TMPDIR_NET" <<'PY'
import json
import os
import subprocess
import sys

bin_path, fake_nmap, port_range, tmpdir = sys.argv[1:5]


def capture_records(path: str) -> list[list[str]]:
    if not os.path.exists(path):
        return []
    with open(path, encoding="utf-8") as handle:
        return [json.loads(line) for line in handle if line.strip()]


def run_scan(
    args: list[str],
    capture: str,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = dict(os.environ)
    env["FAKE_NMAP_CAPTURE"] = capture
    env["FAKE_NMAP_EXIT"] = "0"
    if extra_env:
        env.update(extra_env)
    if os.path.exists(capture):
        os.remove(capture)
    return subprocess.run(
        [bin_path, *args],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )


# 1. Human mode runs fake nmap per host in target order, with -Pn/-6,
#    compressed ranges, and verbatim passthrough args; -o FILE has only
#    discovery results (never nmap output).
main_cap = os.path.join(tmpdir, "handoff-main.capture")
main_tee = os.path.join(tmpdir, "handoff-main.tee")
h = run_scan(
    [
        "127.0.0.1",
        "::1",
        "-p",
        port_range,
        "--mode",
        "connect",
        "--timeout",
        "150",
        "--no-banner",
        "--no-progress",
        "--nmap-path",
        fake_nmap,
        "-o",
        main_tee,
        "--",
        "-sV",
        "--script",
        "banner",
        "--",
        "literal arg",
    ],
    main_cap,
)
assert h.returncode == 0, f"human handoff rc={h.returncode} stderr={h.stderr!r}"
expected_calls = [
    [
        "-Pn",
        "-p",
        "19301-19303,19305",
        "127.0.0.1",
        "-sV",
        "--script",
        "banner",
        "--",
        "literal arg",
    ],
    [
        "-Pn",
        "-6",
        "-p",
        "19302,19308",
        "::1",
        "-sV",
        "--script",
        "banner",
        "--",
        "literal arg",
    ],
]
calls = capture_records(main_cap)
assert calls == expected_calls, f"nmap argv mismatch:\n got={calls!r}\nwant={expected_calls!r}"
assert "fake-nmap stdout: -Pn -p 19301-19303,19305 127.0.0.1" in h.stdout, h.stdout
assert "fake-nmap stdout: -Pn -6 -p 19302,19308 ::1" in h.stdout, h.stdout
assert "fake-nmap stderr: -Pn -p 19301-19303,19305 127.0.0.1" in h.stderr, h.stderr
assert "nmap_missing" not in h.stderr and "nmap_failed" not in h.stderr, h.stderr
assert "Open 127.0.0.1:19301" in h.stdout, h.stdout
assert "Open [::1]:19308" in h.stdout, h.stdout

with open(main_tee, "rb") as handle:
    tee_bytes = handle.read()
tee_text = tee_bytes.decode("utf-8")
assert b"\x1b" not in tee_bytes, "tee file contains ANSI escapes"
assert "fake-nmap" not in tee_text, f"nmap output leaked into -o FILE: {tee_text!r}"
human_lines = [
    line
    for line in h.stdout.splitlines(keepends=True)
    if line.startswith("Open ") or line.startswith("# ")
]
assert "".join(human_lines) == tee_text, "tee file differs from discovery stdout lines"

# 2. Structured modes, --no-nmap, and --quiet never spawn nmap.
for label, flags in [
    ("json", ["--json"]),
    ("ndjson", ["--ndjson"]),
    ("no-nmap", ["--no-nmap"]),
    ("quiet", ["--quiet"]),
]:
    cap = os.path.join(tmpdir, f"handoff-skip-{label}.capture")
    r = run_scan(
        [
            "127.0.0.1",
            "-p",
            port_range,
            "--mode",
            "connect",
            "--timeout",
            "150",
            "--no-banner",
            "--no-progress",
            "--nmap-path",
            fake_nmap,
            *flags,
        ],
        cap,
    )
    assert r.returncode == 0, f"{label}: rc={r.returncode} stderr={r.stderr!r}"
    assert not os.path.exists(cap), f"{label}: nmap was spawned"
    assert "fake-nmap" not in r.stdout and "fake-nmap" not in r.stderr, (
        f"{label}: nmap output present stdout={r.stdout!r} stderr={r.stderr!r}"
    )
    if label == "json":
        doc = json.loads(r.stdout)
        assert doc["hosts"][0]["open_ports"] == [19301, 19302, 19303, 19305], doc
    elif label == "ndjson":
        events = [json.loads(line) for line in r.stdout.splitlines() if line.strip()]
        opens = {e["port"] for e in events if e.get("type") == "open_port"}
        assert opens == {19301, 19302, 19303, 19305}, opens
    elif label == "no-nmap":
        assert "Open 127.0.0.1:19301" in r.stdout, r.stdout
        assert "# 127.0.0.1:" in r.stdout, r.stdout
    else:
        assert r.stderr == "", f"--quiet stderr not empty: {r.stderr!r}"
        assert "Open 127.0.0.1:19301" in r.stdout, r.stdout

# 3. Hosts with zero open ports are skipped; no zero_open_ports warning when
#    another host has open ports. Port 19308 is open only on ::1 here.
skip_cap = os.path.join(tmpdir, "handoff-skips-zero-host.capture")
s = run_scan(
    [
        "127.0.0.1",
        "::1",
        "-p",
        "19308",
        "--mode",
        "connect",
        "--timeout",
        "150",
        "--no-banner",
        "--no-progress",
        "--nmap-path",
        fake_nmap,
    ],
    skip_cap,
)
assert s.returncode == 0, f"skip-zero-host: rc={s.returncode} stderr={s.stderr!r}"
assert capture_records(skip_cap) == [["-Pn", "-6", "-p", "19308", "::1"]], capture_records(skip_cap)
assert "zero_open_ports" not in s.stderr, s.stderr
assert "Open [::1]:19308" in s.stdout and "Open 127.0.0.1:" not in s.stdout, s.stdout

# 4. Missing nmap binary warns nmap_missing, still prints results, exits 0.
missing_cap = os.path.join(tmpdir, "handoff-missing.capture")
missing = run_scan(
    [
        "127.0.0.1",
        "-p",
        "19301",
        "--mode",
        "connect",
        "--timeout",
        "150",
        "--no-banner",
        "--no-progress",
        "--nmap-path",
        os.path.join(tmpdir, "no-such-nmap-binary"),
    ],
    missing_cap,
)
assert missing.returncode == 0, f"missing nmap rc={missing.returncode} stderr={missing.stderr!r}"
assert "Open 127.0.0.1:19301" in missing.stdout, missing.stdout
assert "# 127.0.0.1:" in missing.stdout, missing.stdout
assert "nmap_missing" in missing.stderr, missing.stderr
assert not os.path.exists(missing_cap), "missing nmap unexpectedly ran capture stub"

# 5. Non-zero nmap exit reports nmap_failed and exits 1.
fail_cap = os.path.join(tmpdir, "handoff-nonzero.capture")
failed = run_scan(
    [
        "127.0.0.1",
        "-p",
        "19301",
        "--mode",
        "connect",
        "--timeout",
        "150",
        "--no-banner",
        "--no-progress",
        "--nmap-path",
        fake_nmap,
    ],
    fail_cap,
    extra_env={"FAKE_NMAP_EXIT": "7"},
)
assert failed.returncode == 1, f"nonzero nmap rc={failed.returncode} stderr={failed.stderr!r}"
assert "nmap_failed" in failed.stderr and "7" in failed.stderr, failed.stderr
assert "Open 127.0.0.1:19301" in failed.stdout, failed.stdout
assert "fake-nmap stdout:" in failed.stdout, failed.stdout
assert "fake-nmap stderr:" in failed.stderr, failed.stderr
assert len(capture_records(fail_cap)) == 1, capture_records(fail_cap)

# 6. All hosts with zero open ports warn zero_open_ports and skip nmap.
zero_cap = os.path.join(tmpdir, "handoff-zero.capture")
zero = run_scan(
    [
        "127.0.0.1",
        "-p",
        "19311-19315",
        "--mode",
        "connect",
        "--timeout",
        "150",
        "--no-banner",
        "--no-progress",
        "--nmap-path",
        fake_nmap,
    ],
    zero_cap,
)
assert zero.returncode == 0, f"zero-open rc={zero.returncode} stderr={zero.stderr!r}"
assert "zero_open_ports" in zero.stderr, zero.stderr
assert "Open " not in zero.stdout, zero.stdout
assert "# 127.0.0.1: 0 open, 5 closed, 0 filtered, 0 unknown" in zero.stdout, zero.stdout
assert not os.path.exists(zero_cap), "zero-open scan unexpectedly spawned nmap"

# 7. Default nmap path resolves `nmap` from PATH.
nmap_bin_dir = os.path.join(tmpdir, "nmap-bin")
os.makedirs(nmap_bin_dir, exist_ok=True)
nmap_link = os.path.join(nmap_bin_dir, "nmap")
if os.path.lexists(nmap_link):
    os.remove(nmap_link)
os.symlink(fake_nmap, nmap_link)
path_cap = os.path.join(tmpdir, "handoff-path.capture")
by_path = run_scan(
    [
        "127.0.0.1",
        "-p",
        "19301",
        "--mode",
        "connect",
        "--timeout",
        "150",
        "--no-banner",
        "--no-progress",
    ],
    path_cap,
    extra_env={"PATH": nmap_bin_dir + os.pathsep + os.environ.get("PATH", "")},
)
assert by_path.returncode == 0, f"PATH nmap rc={by_path.returncode} stderr={by_path.stderr!r}"
assert capture_records(path_cap) == [["-Pn", "-p", "19301", "127.0.0.1"]], capture_records(path_cap)
PY

  stop_fixtures
  log "OK E2E Nmap handoff"
}

e2e_inner() {
  local bin="$1"
  [ -x "$bin" ] || die "bloodscan binary is not executable: $bin"
  require_cmd ip
  require_cmd nft
  TMPDIR_NET="$(mktemp -d "${TMPDIR:-/tmp}/bloodscan-e2e.XXXXXX")"
  install_inner_trap
  ip link set lo up || die "failed to bring loopback up in rootless netns"
  run_e2e_formats_and_tee "$bin"
  run_e2e_s3_dense "$bin"
  run_e2e_signals "$bin"
  run_e2e_rate_pacing "$bin"
  run_e2e_quiet_and_term_dumb "$bin"
  run_e2e_excluded_target_warning "$bin"
  run_e2e_nmap_handoff "$bin"
  log "E2E PASS (formats, -o tee, S3 dense, SIGINT/SIGTERM, --rate, --quiet, TERM=dumb, excluded-target, nmap handoff)"
}

smoke_inner() {
  local bin="$1"
  [ -x "$bin" ] || die "bloodscan binary is not executable: $bin"
  require_cmd ip
  require_cmd nft
  TMPDIR_NET="$(mktemp -d "${TMPDIR:-/tmp}/bloodscan-smoke.XXXXXX")"
  install_inner_trap
  ip link set lo up || die "failed to bring loopback up in rootless netns"
  run_s1 "$bin"
  run_s2_loopback "$bin"
  run_s4 "$bin"
  run_s5 "$bin"
  log "SMOKE PASS (S1, S2, S4, S5)"
}

stop_veth() {
  if [ -n "$CHILD_PID" ]; then
    kill -TERM "$CHILD_PID" 2>/dev/null || true
    wait "$CHILD_PID" 2>/dev/null || true
    CHILD_PID=""
  fi
  if [ "$VETH_CREATED" -eq 1 ]; then
    if command -v ip >/dev/null 2>&1; then
      ip link del "$VETH_PARENT" >/dev/null 2>&1 || true
    fi
    VETH_CREATED=0
  fi
}

veth_child() {
  local entered="$1"
  local ready="$2"
  local fixture="$3"
  local ports="$4"
  local target="$5"
  printf 'entered\n' >"$entered"
  require_cmd ip
  ip link set lo up >/dev/null 2>&1 || true
  local i=0
  while ! ip link show "$VETH_PEER" >/dev/null 2>&1; do
    i=$((i + 1))
    if [ "$i" -ge 100 ]; then
      die "veth peer $VETH_PEER did not appear in target netns"
    fi
    sleep 0.05
  done
  ip addr add "$target/24" dev "$VETH_PEER" || die "failed to assign $target/24 to $VETH_PEER"
  ip link set "$VETH_PEER" up || die "failed to bring $VETH_PEER up"
  exec python3 "$fixture" --bind "$target" --ports "$ports" --ready-file "$ready"
}

veth_fallback_or_die() {
  local bin="$1"
  local require_veth="$2"
  local detail="$3"
  if [ "$require_veth" -eq 1 ]; then
    die "veth required (--require-veth / CI=true / REQUIRE_VETH=1) but unavailable: $detail"
  fi
  printf '[netns] WARNING: veth unavailable, falling back to loopback (%s)\n' "$detail" >&2
  run_s2_loopback "$bin"
  log "VETH-SMOKE PASS (WARNING: fallback loopback S2)"
  return 0
}

veth_inner() {
  local bin="$1"
  local require_veth="${2:-0}"
  [ -x "$bin" ] || die "bloodscan binary is not executable: $bin"
  require_cmd ip
  require_cmd unshare
  TMPDIR_NET="$(mktemp -d "${TMPDIR:-/tmp}/bloodscan-veth.XXXXXX")"
  install_inner_trap
  ip link set lo up || die "failed to bring loopback up in rootless netns"

  if ! ip link add "$VETH_PARENT" type veth peer name "$VETH_PEER" 2>"$TMPDIR_NET/veth.err"; then
    local reason
    reason="$(cat "$TMPDIR_NET/veth.err" 2>/dev/null || true)"
    veth_fallback_or_die "$bin" "$require_veth" "${reason:-veth creation failed}"
    return $?
  fi
  VETH_CREATED=1

  unshare --net bash "$SCRIPT_PATH" __veth_child \
    "$TMPDIR_NET/veth-entered" "$TMPDIR_NET/ready.json" "$FIXTURE_SERVER" \
    "$S2_PORTS" "$VETH_TARGET" >/dev/null 2>"$TMPDIR_NET/child.err" &
  CHILD_PID=$!

  if ! wait_for_file "$TMPDIR_NET/veth-entered" "$CHILD_PID" 100; then
    local reason
    reason="$(cat "$TMPDIR_NET/child.err" 2>/dev/null || true)"
    stop_veth
    veth_fallback_or_die "$bin" "$require_veth" "${reason:-nested unshare --net failed}"
    return $?
  fi

  if ! ip link set "$VETH_PEER" netns "$CHILD_PID" 2>"$TMPDIR_NET/veth-move.err"; then
    local reason
    reason="$(cat "$TMPDIR_NET/veth-move.err" 2>/dev/null || true)"
    stop_veth
    veth_fallback_or_die "$bin" "$require_veth" "${reason:-moving veth peer into child netns failed}"
    return $?
  fi

  ip addr add "$VETH_PARENT_IP" dev "$VETH_PARENT" || die "failed to assign $VETH_PARENT_IP to $VETH_PARENT"
  ip link set "$VETH_PARENT" up || die "failed to bring $VETH_PARENT up"

  if ! wait_for_file "$TMPDIR_NET/ready.json" "$CHILD_PID" 100; then
    cat "$TMPDIR_NET/child.err" >&2 || true
    die "fixture_server in veth target netns did not become ready"
  fi

  local out="$TMPDIR_NET/veth-s2.json"
  local err="$TMPDIR_NET/veth-s2.err"
  log "T1 S2 sparse open over veth (target $VETH_TARGET, open: $S2_OPENS in $S2_RANGE)"
  run_bloodscan "$bin" "$out" "$err" "$VETH_TARGET" \
    -p "$S2_RANGE" --mode connect --timeout 150 --json --no-banner --no-progress --no-nmap
  verify_json "$out" "$VETH_TARGET|$S2_OPENS|17|0|0|20"
  log "OK T1 veth S2 (connect)"
  local syn_out="$TMPDIR_NET/veth-s2-syn.json"
  local syn_err="$TMPDIR_NET/veth-s2-syn.err"
  log "T1 veth S2 sparse open --mode syn (target $VETH_TARGET)"
  run_bloodscan "$bin" "$syn_out" "$syn_err" "$VETH_TARGET" \
    -p "$S2_RANGE" --mode syn --timeout 150 --json --no-banner --no-progress --no-nmap
  verify_json "$syn_out" "$VETH_TARGET|$S2_OPENS|17|0|0|20"
  log "OK T1 veth S2 (syn)"
  log "VETH-SMOKE PASS"
}

stop_tun() {
  if [ -n "$TUN_CHILD_PID" ]; then
    kill -TERM "$TUN_CHILD_PID" 2>/dev/null || true
    wait "$TUN_CHILD_PID" 2>/dev/null || true
    TUN_CHILD_PID=""
  fi
  if [ -n "$TUN_BRIDGE_PID" ]; then
    kill -TERM "$TUN_BRIDGE_PID" 2>/dev/null || true
    wait "$TUN_BRIDGE_PID" 2>/dev/null || true
    TUN_BRIDGE_PID=""
  fi
  if [ "$TUN_CREATED" -eq 1 ]; then
    if command -v ip >/dev/null 2>&1; then
      ip link del "$TUN_PARENT" >/dev/null 2>&1 || true
      ip link del "$TUN_PEER" >/dev/null 2>&1 || true
    fi
    TUN_CREATED=0
  fi
}

tun_child() {
  local entered="$1"
  local ready="$2"
  local fixture="$3"
  local ports="$4"
  local target="$5"
  printf 'entered\n' >"$entered"
  require_cmd ip
  ip link set lo up >/dev/null 2>&1 || true
  local i=0
  while ! ip link show "$TUN_PEER" >/dev/null 2>&1; do
    i=$((i + 1))
    if [ "$i" -ge 200 ]; then
      die "TUN peer $TUN_PEER did not appear in target netns"
    fi
    sleep 0.05
  done
  if ! ip -d link show dev "$TUN_PEER" 2>/dev/null | grep -q 'link/none'; then
    die "TUN peer $TUN_PEER is not ARPHRD_NONE (expected link/none)"
  fi
  ip addr add "$target/24" dev "$TUN_PEER" || die "failed to assign $target/24 to $TUN_PEER"
  ip link set "$TUN_PEER" up || die "failed to bring $TUN_PEER up"
  exec python3 "$fixture" --bind "$target" --ports "$ports" --ready-file "$ready"
}

tun_fallback_or_die() {
  local bin="$1"
  local require_tun="$2"
  local detail="$3"
  if [ "$require_tun" -eq 1 ]; then
    die "TUN required (--require-tun / CI=true / REQUIRE_TUN=1) but unavailable: $detail"
  fi
  printf '[netns] WARNING: TUN unavailable, falling back to loopback (%s)\n' "$detail" >&2
  run_s2_loopback "$bin"
  log "TUN-SMOKE PASS (WARNING: fallback loopback S2)"
  return 0
}

tun_inner() {
  local bin="$1"
  local require_tun="${2:-0}"
  local reason=""
  [ -x "$bin" ] || die "bloodscan binary is not executable: $bin"
  require_cmd ip
  require_cmd python3
  TMPDIR_NET="$(mktemp -d "${TMPDIR:-/tmp}/bloodscan-tun.XXXXXX")"
  install_inner_trap
  ip link set lo up || die "failed to bring loopback up in rootless netns"

  if [ ! -c /dev/net/tun ]; then
    tun_fallback_or_die "$bin" "$require_tun" "/dev/net/tun is missing or not a character device"
    return $?
  fi

  log "T1-tun setting up TUN pair ($TUN_PARENT <-> $TUN_PEER, target $TUN_TARGET ARPHRD_NONE)"
  if ! ip tuntap add dev "$TUN_PARENT" mode tun 2>"$TMPDIR_NET/tun-add-parent.err"; then
    reason="$(cat "$TMPDIR_NET/tun-add-parent.err" 2>/dev/null || true)"
    tun_fallback_or_die "$bin" "$require_tun" "/dev/net/tun or ip tuntap unavailable in rootless userns (ip tuntap add $TUN_PARENT failed: ${reason:-unknown error})"
    return $?
  fi
  TUN_CREATED=1
  if ! ip tuntap add dev "$TUN_PEER" mode tun 2>"$TMPDIR_NET/tun-add-peer.err"; then
    reason="$(cat "$TMPDIR_NET/tun-add-peer.err" 2>/dev/null || true)"
    stop_tun
    tun_fallback_or_die "$bin" "$require_tun" "ip tuntap add $TUN_PEER failed: ${reason:-unknown error}"
    return $?
  fi

  python3 - "$TMPDIR_NET/tun-bridge-ready" "$TUN_PARENT" "$TUN_PEER" >/dev/null 2>"$TMPDIR_NET/tun-bridge.err" <<'PYBRIDGE' &
import fcntl
import os
import select
import struct
import sys

TUNSETIFF = 0x400454CA
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000

ready_path, parent_name, peer_name = sys.argv[1:4]


def attach(name: str) -> int:
    fd = os.open("/dev/net/tun", os.O_RDWR)
    try:
        ifr = struct.pack("16sH", name.encode("ascii"), IFF_TUN | IFF_NO_PI)
        fcntl.ioctl(fd, TUNSETIFF, ifr)
    except OSError:
        os.close(fd)
        raise
    return fd


parent_fd = attach(parent_name)
peer_fd = attach(peer_name)
tmp_path = f"{ready_path}.{os.getpid()}.tmp"
with open(tmp_path, "w", encoding="utf-8") as handle:
    handle.write("ready\n")
os.replace(tmp_path, ready_path)

peer_of = {parent_fd: peer_fd, peer_fd: parent_fd}
while True:
    readable, _, _ = select.select([parent_fd, peer_fd], [], [])
    for fd in readable:
        try:
            packet = os.read(fd, 65536)
        except OSError:
            continue
        if not packet:
            continue
        try:
            os.write(peer_of[fd], packet)
        except OSError:
            continue
PYBRIDGE
  TUN_BRIDGE_PID=$!

  if ! wait_for_file "$TMPDIR_NET/tun-bridge-ready" "$TUN_BRIDGE_PID" 100; then
    reason="$(cat "$TMPDIR_NET/tun-bridge.err" 2>/dev/null || true)"
    stop_tun
    tun_fallback_or_die "$bin" "$require_tun" "TUN bridge failed to attach: ${reason:-bridge did not become ready}"
    return $?
  fi

  unshare --net bash "$SCRIPT_PATH" __tun_child \
    "$TMPDIR_NET/tun-entered" "$TMPDIR_NET/ready.json" "$FIXTURE_SERVER" \
    "$S2_PORTS" "$TUN_TARGET" >/dev/null 2>"$TMPDIR_NET/tun-child.err" &
  TUN_CHILD_PID=$!

  if ! wait_for_file "$TMPDIR_NET/tun-entered" "$TUN_CHILD_PID" 100; then
    reason="$(cat "$TMPDIR_NET/tun-child.err" 2>/dev/null || true)"
    stop_tun
    tun_fallback_or_die "$bin" "$require_tun" "${reason:-nested unshare --net failed}"
    return $?
  fi

  if ! ip link set "$TUN_PEER" netns "$TUN_CHILD_PID" 2>"$TMPDIR_NET/tun-move.err"; then
    reason="$(cat "$TMPDIR_NET/tun-move.err" 2>/dev/null || true)"
    stop_tun
    tun_fallback_or_die "$bin" "$require_tun" "${reason:-moving TUN peer into child netns failed}"
    return $?
  fi

  ip addr add "$TUN_PARENT_IP" dev "$TUN_PARENT" || die "failed to assign $TUN_PARENT_IP to $TUN_PARENT"
  ip link set "$TUN_PARENT" up || die "failed to bring $TUN_PARENT up"

  if ! wait_for_file "$TMPDIR_NET/ready.json" "$TUN_CHILD_PID" 100; then
    cat "$TMPDIR_NET/tun-child.err" >&2 || true
    die "fixture_server in TUN target netns did not become ready"
  fi

  local out="$TMPDIR_NET/tun-s2.json"
  local err="$TMPDIR_NET/tun-s2.err"
  log "T1-tun S2 sparse open over TUN (target $TUN_TARGET, open: $S2_OPENS in $S2_RANGE)"
  run_bloodscan "$bin" "$out" "$err" "$TUN_TARGET" \
    -p "$S2_RANGE" --mode connect --timeout 150 --json --no-banner --no-progress --no-nmap
  verify_json "$out" "$TUN_TARGET|$S2_OPENS|17|0|0|20"
  log "OK T1-tun S2 (connect)"
  local syn_out="$TMPDIR_NET/tun-s2-syn.json"
  local syn_err="$TMPDIR_NET/tun-s2-syn.err"
  log "T1-tun S2 sparse open --mode syn (target $TUN_TARGET)"
  run_bloodscan "$bin" "$syn_out" "$syn_err" "$TUN_TARGET" \
    -p "$S2_RANGE" --mode syn --timeout 150 --json --no-banner --no-progress --no-nmap
  verify_json "$syn_out" "$TUN_TARGET|$S2_OPENS|17|0|0|20"
  log "OK T1-tun S2 (syn)"
  log "TUN-SMOKE PASS"
}

cmd_tun_smoke() {
  local require_tun=0
  if [ "${CI:-}" = "true" ] || [ "${CI:-}" = "1" ] || [ "${REQUIRE_TUN:-}" = "1" ] || [ "${REQUIRE_TUN:-}" = "true" ]; then
    require_tun=1
  fi
  local bin_arg=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --require-tun)
        require_tun=1
        ;;
      -*)
        die "unknown option for tun-smoke: $1 (usage: $0 tun-smoke [--require-tun] <bloodscan_bin>)"
        ;;
      *)
        if [ -n "$bin_arg" ]; then
          die "usage: $0 tun-smoke [--require-tun] <bloodscan_bin>"
        fi
        bin_arg="$1"
        ;;
    esac
    shift
  done
  [ -n "$bin_arg" ] || die "usage: $0 tun-smoke [--require-tun] <bloodscan_bin>"
  local bin
  bin="$(resolve_bin "$bin_arg")"
  preflight_rootless
  require_cmd ip
  unshare --user --map-root-user --net bash "$SCRIPT_PATH" __tun_inner "$bin" "$require_tun"
}

cmd_syn_smoke() {
  [ "$#" -eq 1 ] || die "usage: $0 syn-smoke <bloodscan_bin>"
  local bin
  bin="$(resolve_bin "$1")"
  preflight_rootless
  require_cmd ip
  require_cmd nft
  unshare --user --map-root-user --net bash "$SCRIPT_PATH" __syn_smoke_inner "$bin"
}

cmd_smoke() {
  [ "$#" -eq 1 ] || die "usage: $0 smoke <bloodscan_bin>"
  local bin
  bin="$(resolve_bin "$1")"
  preflight_rootless
  require_cmd ip
  require_cmd nft
  unshare --user --map-root-user --net bash "$SCRIPT_PATH" __smoke_inner "$bin"
}

cmd_e2e() {
  [ "$#" -eq 1 ] || die "usage: $0 e2e <bloodscan_bin>"
  local bin
  bin="$(resolve_bin "$1")"
  preflight_rootless
  require_cmd ip
  require_cmd nft
  unshare --user --map-root-user --net bash "$SCRIPT_PATH" __e2e_inner "$bin"
}

cmd_veth_smoke() {
  local require_veth=0
  if [ "${CI:-}" = "true" ] || [ "${CI:-}" = "1" ] || [ "${REQUIRE_VETH:-}" = "1" ] || [ "${REQUIRE_VETH:-}" = "true" ]; then
    require_veth=1
  fi
  local bin_arg=""
  while [ "$#" -gt 0 ]; do
    case "$1" in
      --require-veth)
        require_veth=1
        ;;
      -*)
        die "unknown option for veth-smoke: $1 (usage: $0 veth-smoke [--require-veth] <bloodscan_bin>)"
        ;;
      *)
        if [ -n "$bin_arg" ]; then
          die "usage: $0 veth-smoke [--require-veth] <bloodscan_bin>"
        fi
        bin_arg="$1"
        ;;
    esac
    shift
  done
  [ -n "$bin_arg" ] || die "usage: $0 veth-smoke [--require-veth] <bloodscan_bin>"
  local bin
  bin="$(resolve_bin "$bin_arg")"
  preflight_rootless
  require_cmd ip
  unshare --user --map-root-user --net bash "$SCRIPT_PATH" __veth_inner "$bin" "$require_veth"
}

main() {
  local sub="${1:-}"
  case "$sub" in
    smoke)
      shift
      cmd_smoke "$@"
      ;;
    syn-smoke)
      shift
      cmd_syn_smoke "$@"
      ;;
    e2e)
      shift
      cmd_e2e "$@"
      ;;
    veth-smoke)
      shift
      cmd_veth_smoke "$@"
      ;;
    tun-smoke)
      shift
      cmd_tun_smoke "$@"
      ;;
    __smoke_inner)
      shift
      [ "$#" -eq 1 ] || die "__smoke_inner expects <bloodscan_bin>"
      smoke_inner "$1"
      ;;
    __syn_smoke_inner)
      shift
      [ "$#" -eq 1 ] || die "__syn_smoke_inner expects <bloodscan_bin>"
      syn_smoke_inner "$1"
      ;;
    __e2e_inner)
      shift
      [ "$#" -eq 1 ] || die "__e2e_inner expects <bloodscan_bin>"
      e2e_inner "$1"
      ;;
    __veth_inner)
      shift
      [ "$#" -eq 2 ] || die "__veth_inner expects <bloodscan_bin> <require_veth>"
      veth_inner "$1" "$2"
      ;;
    __veth_child)
      shift
      [ "$#" -eq 5 ] || die "__veth_child expects 5 arguments"
      veth_child "$@"
      ;;
    __tun_inner)
      shift
      [ "$#" -eq 2 ] || die "__tun_inner expects <bloodscan_bin> <require_tun>"
      tun_inner "$1" "$2"
      ;;
    __tun_child)
      shift
      [ "$#" -eq 5 ] || die "__tun_child expects 5 arguments"
      tun_child "$@"
      ;;
    *)
      usage
      exit 2
      ;;
  esac
}

main "$@"
