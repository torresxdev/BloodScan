#!/usr/bin/env bash
# Rootless network-namespace fixture runner for BloodScan.
#
# Zero sudo: every test runs inside `unshare --user --map-root-user --net`.
# Subcommands:
#   smoke <bloodscan_bin>       S1 (all closed), S2 (sparse open v4/v6),
#                               S4/S5 (nftables DROP on 20001-20100, timeout 150 ms)
#   veth-smoke <bloodscan_bin>  T1 S2 over a veth pair between two child netns;
#                               falls back to loopback S2 with a clear note if
#                               the kernel restricts veth inside userns.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
SCRIPT_PATH="$SCRIPT_DIR/$(basename -- "${BASH_SOURCE[0]}")"
FIXTURE_SERVER="$SCRIPT_DIR/fixture_server.py"

NFT_TABLE="bloodscan_netns"
VETH_PARENT="veth0"
VETH_PEER="veth1"
VETH_TARGET="10.77.0.2"
VETH_PARENT_IP="10.77.0.1/24"

S1_RANGE="19101-19120"
S2_RANGE="19101-19120"
S2_PORTS="19101,19105,19113"
S2_OPENS="19101,19105,19113"
FILTER_RANGE="20001-20100"
S5_PORTS="20001,20005,20011,20021"
S5_OPENS="20001,20005,20011,20021"
S5_FILTER_RANGE="20061-20080"

FIXTURE_PIDS=()
CHILD_PID=""
VETH_CREATED=0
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
  tests/netns.sh veth-smoke <bloodscan_bin>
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

veth_inner() {
  local bin="$1"
  [ -x "$bin" ] || die "bloodscan binary is not executable: $bin"
  require_cmd ip
  require_cmd unshare
  TMPDIR_NET="$(mktemp -d "${TMPDIR:-/tmp}/bloodscan-veth.XXXXXX")"
  install_inner_trap
  ip link set lo up || die "failed to bring loopback up in rootless netns"

  if ! ip link add "$VETH_PARENT" type veth peer name "$VETH_PEER" 2>"$TMPDIR_NET/veth.err"; then
    local reason
    reason="$(cat "$TMPDIR_NET/veth.err" 2>/dev/null || true)"
    log "NOTE: kernel restricts veth inside rootless userns (${reason:-veth creation failed}); falling back to loopback S2 smoke"
    run_s2_loopback "$bin"
    log "VETH-SMOKE PASS (fallback loopback S2)"
    return 0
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
    log "NOTE: nested rootless network namespace unavailable (${reason:-unshare --net failed}); falling back to loopback S2 smoke"
    run_s2_loopback "$bin"
    log "VETH-SMOKE PASS (fallback loopback S2)"
    return 0
  fi

  if ! ip link set "$VETH_PEER" netns "$CHILD_PID" 2>"$TMPDIR_NET/veth-move.err"; then
    local reason
    reason="$(cat "$TMPDIR_NET/veth-move.err" 2>/dev/null || true)"
    stop_veth
    log "NOTE: kernel restricts moving veth peer into child netns (${reason:-move failed}); falling back to loopback S2 smoke"
    run_s2_loopback "$bin"
    log "VETH-SMOKE PASS (fallback loopback S2)"
    return 0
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
  log "OK T1 veth S2"
  log "VETH-SMOKE PASS"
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

cmd_veth_smoke() {
  [ "$#" -eq 1 ] || die "usage: $0 veth-smoke <bloodscan_bin>"
  local bin
  bin="$(resolve_bin "$1")"
  preflight_rootless
  require_cmd ip
  unshare --user --map-root-user --net bash "$SCRIPT_PATH" __veth_inner "$bin"
}

main() {
  local sub="${1:-}"
  case "$sub" in
    smoke)
      shift
      cmd_smoke "$@"
      ;;
    veth-smoke)
      shift
      cmd_veth_smoke "$@"
      ;;
    __smoke_inner)
      shift
      [ "$#" -eq 1 ] || die "__smoke_inner expects <bloodscan_bin>"
      smoke_inner "$1"
      ;;
    __veth_inner)
      shift
      [ "$#" -eq 1 ] || die "__veth_inner expects <bloodscan_bin>"
      veth_inner "$1"
      ;;
    __veth_child)
      shift
      [ "$#" -eq 5 ] || die "__veth_child expects 5 arguments"
      veth_child "$@"
      ;;
    *)
      usage
      exit 2
      ;;
  esac
}

main "$@"
