# BloodScan — CLI, Output Schema and Error Contract

Status: **v1 contract, locked before Stage 1.** The CLI, the benchmark harness
(`bench/`) and the future `bloodscan-mcp` companion all rely on it. Changes
follow the versioning policy in Section 10.

---

## 1. CLI Flags and Defaults

```text
bloodscan <target...> [-p <ports>] [options] [-- <nmap-args...>]
```

| Flag | Default | Notes |
| --- | --- | --- |
| `<target...>` | required | IPv4/IPv6 literals, IPv4 CIDR, comma lists, hostnames. **IPv6 CIDR is always rejected in v1** (exit 2, `invalid_target`) |
| `-p, --ports <spec>` | 1-65535 | Single (80), range (1-1024), comma list, `top100`, `top1000` |
| `--mode <auto\|connect\|syn>` | auto | auto = syn when `CAP_NET_RAW` works and all hosts are IPv4, else connect. Explicit syn with an IPv6 target → exit 2 (`unsupported_mode`); syn without `CAP_NET_RAW` → exit 1 (`cap_net_raw_required`) |
| `--timeout <ms>` | 1000 | Per-attempt timeout, both engines |
| `--tries <n>` | 1 | Total attempts per port, 1..=8, both engines; only timeouts are retried |
| `--concurrency <n\|auto>` | auto | Max in-flight probes, both engines; formulas in Section 3 |
| `--rate <pps\|auto>` | auto | Probe pacing; 0 = unbounded (still capped by concurrency); link-aware formula in Section 3 |
| `--exclude <list>` | empty | IPs/CIDRs removed **before** expansion |
| `--max-targets <n>` | 1024 | Cap on scanned addresses after expansion and resolution; exceeding it → exit 2 (`target_cap_exceeded`), never silent truncation |
| `--all-addresses` | off | Scan every unique A/AAAA address of a hostname (default: first IPv4, else first IPv6) |
| `--json` | off | One JSON document on stdout; discovery only (never spawns Nmap) |
| `--ndjson` | off | NDJSON event stream on stdout; discovery only. Mutually exclusive with `--json` |
| `-o, --output <FILE>` | off | Tee the result output to FILE (Section 2); overwrites; `-o -` rejected |
| `--no-nmap` | off | Skip Nmap handoff in human mode |
| `--nmap-path <PATH>` | `nmap` | Nmap binary (looked up in `PATH` if not absolute) |
| `-q, --quiet` | off | No banner, progress or warnings on stderr; skips Nmap; never suppresses results |
| `--no-progress` | off | Disable the TTY progress line on stderr and `progress` events in `--ndjson` |
| `--no-banner` / `--banner` / `--mono` | auto | Banner rules in [implementation-plan.md](implementation-plan.md#11-terminal-ux) |

Conflicting flags (`--json` + `--ndjson`, `--tries 0`, `--tries 9`, unknown
values) → exit 2 (`invalid_option`).

## 2. Streams and Files

- **stdout**: results only (human, JSON or NDJSON).
- **stderr**: banner, progress line, warnings, errors. Nothing on stderr is part
  of the result contract except exit codes.
- **Nmap**: runs only in human mode when `--no-nmap`, `--quiet`, `--json`,
  `--ndjson` are all unset and the scan was not interrupted, per host with
  ≥ 1 open port. Its output goes to the terminal, never into `-o FILE`.
  All-zero hosts skip Nmap with a `zero_open_ports` warning; a missing nmap
  warns `nmap_missing` and exits 0; a non-zero nmap exits 1 (`nmap_failed`).
- **`-o FILE`**: receives the same result content as stdout, always without
  ANSI color (stdout may be colored when it is a TTY). JSON is written
  atomically (`std.sys.Fs.write_atomic`); human and NDJSON output stream
  line by line, flushed per line.
- **Interrupts** (`SIGINT`/`SIGTERM`): in-flight probes are closed, unconcluded
  ports are counted as unknown, and partial results are emitted in every mode
  (`complete: false`; human summary marked `[interrupted]`).
- **Broken pipe** on stdout (`EPIPE`, e.g. `--ndjson | head -n 5`): caught via
  `std.sys.SigpipeGuard`, cleans up in-flight probes, and exits cleanly with
  code 0 (pipeline/`pipefail`-friendly, no traceback).
- **Ordering**: human `Open` lines and NDJSON `open_port` events are in
  completion order (compare as sets). JSON hosts follow input order (deduplicated
  by canonical IP), `open_ports` ascending.

## 3. Effective Limits and Defaults

All inputs come from `std.sys.Fs` reads (Host-pure, `MemFs`-testable):

| Input | Source | Fallback |
| --- | --- | --- |
| `nofile_soft` | `/proc/self/limits` ("Max open files", soft) | 1024 |
| `port_range_size` | `/proc/sys/net/ipv4/ip_local_port_range` (`hi - lo + 1`) | 28232 |
| link type per host | longest-prefix route in `/proc/net/route` (`/proc/net/ipv6_route`) → `/sys/class/net/<if>/type` | unknown |
| conntrack headroom | `/proc/sys/net/netfilter/nf_conntrack_{count,max}` | check skipped |

Link types: loopback (772), ethernet (1), tun (65534, none), ppp
(512), unknown (anything else or lookup failure). Note: `link` reflects the
**local egress interface**, not downstream remote hops.

**Effective rate** (`--rate auto`): the most conservative value among the
scanned hosts' local egress links, treating 0 (unbounded) as +∞ in the
minimum (e.g. `min_rate(0, 10000) = 10000`; the result is 0 only if every
host resolves to 0):

| Link | connect | syn |
| --- | --- | --- |
| loopback, ethernet | 0 (bounded by concurrency) | 100000 pps |
| tun, ppp (VPN) | 10000 pps | 10000 pps |
| unknown | 0 | 50000 pps |

An explicit `--rate N` is used as given.

**Effective concurrency**:

- connect: `ephemeral_safe_cap = min(port_range_size / 2, 4096)`;
  `connect_cap = min(max(1, nofile_soft - 64), ephemeral_safe_cap)`.
  auto → `connect_cap`; an explicit N → `min(N, connect_cap)`.
- syn (stateless, no fds per probe): auto →
  `clamp(rate_pps * timeout_ms / 1000, 1024, 65536)`, or 65536 when the rate
  is 0; an explicit N → `min(N, 65536)`.
- Any clamp below an explicit request emits `concurrency_capped`.
- The connect backpressure controller may lower the live cap temporarily
  ([implementation-plan.md](implementation-plan.md#7-scheduling-model)); the
  reported value is the configured effective cap.

## 4. Classification and Retry Semantics

`--tries N` is the **total** attempts per port; each attempt waits up to
`--timeout` ms. Only timeouts are retried; every other outcome is terminal.

| Engine | Outcome | State |
| --- | --- | --- |
| connect | `TcpConnectStart.Connected` or `connect_finish` ok | open |
| connect | `ECONNREFUSED`, `ECONNRESET` | closed |
| connect | `ENETUNREACH`, `EHOSTUNREACH`, `EACCES`, `EPERM` | filtered |
| connect | timeout on attempt N | filtered |
| connect | `EMFILE`, `ENFILE`, `EADDRNOTAVAIL`, `ENOBUFS`, `EAGAIN` | none: requeue + backpressure, never classified |
| connect | `EINTR` | none: retry syscall |
| syn | SYN-ACK with valid cookie | open |
| syn | RST(+ACK) with valid cookie | closed |
| syn | ICMP dest-unreachable (types 3 codes 0–3, 9, 10, 13) quoting a valid probe | filtered |
| syn | no valid reply after attempt N | filtered |
| both | not concluded when the scan is interrupted or aborted | unknown |

Packets failing cookie validation are dropped silently.

## 5. Human Output

Default output on stdout:

```text
Open 10.10.11.5:22
Open 10.10.11.5:80
Open [dead:beef::1]:443
# 10.10.11.5: 2 open, 65533 closed, 0 filtered, 0 unknown (1.42 s, syn)
# dead:beef::1: 1 open, 65534 closed, 0 filtered, 0 unknown (2.10 s, connect)
```

- One `Open <ip>:<port>` line per open port, printed as soon as it is found
  (IPv6 in brackets).
- One `#` summary line per host when the host is done; ` [interrupted]` is
  appended on interrupt.
- `Open` may be colored only when stdout is a TTY and color is enabled.
- Nmap handoff output (if any) follows on the terminal after the scan.

## 6. Exit Codes

| Code | Meaning |
| --- | --- |
| 0 | Scan completed cleanly (warnings such as `nmap_missing` still exit 0), or stdout broken pipe (`EPIPE`) caught cleanly |
| 1 | Runtime error: `resolve_failed` (before scanning), `cap_net_raw_required` with `--mode syn`, `output_write_failed`, `backpressure_abort`, `nmap_failed` |
| 2 | Usage/validation error: `invalid_option`, `invalid_target`, `invalid_port`, `unsupported_mode`, `target_cap_exceeded` |
| 130 | Interrupted by `SIGINT` (partial results emitted) |
| 143 | Terminated by `SIGTERM` (partial results emitted) |

## 7. JSON Output (`--json`)

```json
{
  "schema_version": 1,
  "kind": "bloodscan.scan",
  "tool": { "name": "bloodscan", "version": "0.1.0" },
  "engine": "connect",
  "requested_mode": "auto",
  "started_at": "2026-12-30T12:00:00Z",
  "duration_ms": 1234,
  "targets": ["127.0.0.1", "box.htb"],
  "options": {
    "ports": "1-65535",
    "timeout_ms": 1000,
    "tries": 1,
    "concurrency": 4096,
    "rate_pps": 0,
    "exclude": [],
    "all_addresses": false
  },
  "hosts": [
    {
      "ip": "127.0.0.1",
      "family": "ipv4",
      "link": "loopback",
      "hostnames": [],
      "open_ports": [22, 80],
      "counts": { "scanned": 65535, "open": 2, "closed": 65533, "filtered": 0, "unknown": 0 },
      "duration_ms": 1100
    }
  ],
  "summary": { "hosts": 1, "ports_scanned": 65535, "open": 2, "closed": 65533, "filtered": 0, "unknown": 0 },
  "warnings": [],
  "errors": [],
  "complete": true,
  "truncated": false
}
```

Rules:

- `targets` = inputs exactly as given; `hosts[].ip` = scanned addresses;
  `hosts[].hostnames` = inputs that resolved to that address.
- `engine` = actual engine; `requested_mode` = `"auto"`, `"connect"`, or `"syn"`.
- `options.concurrency` and `options.rate_pps` are the **effective** values.
- `counts` always present; `open_ports` ascending; target-derived strings are
  JSON-escaped with control bytes stripped.
- `warnings`/`errors` entries: `{ "code", "message", "target" }` (`target` may
  be `null`).
- `truncated` is always `false` in the CLI (reserved for MCP size caps).
- `port_states` is reserved for a post-v1 `--closed` flag.

## 8. NDJSON Output (`--ndjson`)

Every line: `"schema_version": 1`, `"kind": "bloodscan.event"`, `"type"`.
Flushed per line.

```json
{"schema_version":1,"kind":"bloodscan.event","type":"scan_start","tool":{"name":"bloodscan","version":"0.1.0"},"engine":"syn","requested_mode":"auto","started_at":"2026-12-30T12:00:00Z","targets":["10.10.11.5"],"hosts":[{"ip":"10.10.11.5","family":"ipv4","link":"tun","hostnames":[]}],"options":{"ports":"1-65535","timeout_ms":1000,"tries":1,"concurrency":10000,"rate_pps":10000,"exclude":[],"all_addresses":false}}
{"schema_version":1,"kind":"bloodscan.event","type":"warning","code":"conntrack_pressure","message":"scan may use 80% of nf_conntrack_max (65536)","target":null}
{"schema_version":1,"kind":"bloodscan.event","type":"open_port","ip":"10.10.11.5","port":22,"state":"open"}
{"schema_version":1,"kind":"bloodscan.event","type":"progress","done":32768,"total":65535,"open":1,"pps":9980}
{"schema_version":1,"kind":"bloodscan.event","type":"host_done","ip":"10.10.11.5","duration_ms":7410,"counts":{"scanned":65535,"open":1,"closed":65534,"filtered":0,"unknown":0}}
{"schema_version":1,"kind":"bloodscan.event","type":"scan_end","duration_ms":7415,"summary":{"hosts":1,"ports_scanned":65535,"open":1,"closed":65534,"filtered":0,"unknown":0},"complete":true,"interrupted":false}
```

Event types: `scan_start`, `warning`, `error`, `open_port`, `progress` (at most
1/s; suppressed by `--no-progress` or `--quiet`), `host_done`, `scan_end`.
`scan_start` is self-contained (inputs, resolved hosts with link type, effective
options). On interrupt the stream still ends with `scan_end` (`complete: false`,
`interrupted: true`).

## 9. Warning and Error Codes

Additive-only registry:

- **Warnings**: `concurrency_capped`, `backpressure`, `syn_fallback_connect`,
  `conntrack_pressure`, `nmap_missing`, `zero_open_ports`, `target_excluded`.
- **Errors**: `invalid_option`, `invalid_target`, `invalid_port`,
  `unsupported_mode`, `target_cap_exceeded`, `resolve_failed`,
  `cap_net_raw_required`, `output_write_failed`, `backpressure_abort`,
  `nmap_failed`, `interrupted`, `io_error`.

## 10. Versioning Policy

- Adding fields, event types or codes keeps `schema_version: 1`; consumers must
  ignore unknown fields and event types.
- Renaming/removing fields or changing their meaning bumps `schema_version`.
- Human output is for people; scripts should use `--json`/`--ndjson`. The
  `Open <ip>:<port>` line format is nevertheless kept stable within v1.
