# BloodScan Security and Privilege Model

Related: [schema.md](schema.md), [implementation-plan.md](implementation-plan.md).

BloodScan is designed to run without root. Privileges are needed only for the
Linux raw-L3 SYN engine, and only `CAP_NET_RAW` is required. BloodScan is never
setuid and never elevates Nmap.

## 1. Privilege Summary

| Mode | Privilege needed | Behavior |
| --- | --- | --- |
| `--mode connect` | None | Ordinary non-blocking TCP `connect`; works for IPv4 and IPv6 without capabilities or raw sockets |
| `--mode auto` (default) | None | Uses SYN only when all targets are IPv4 and a raw-socket probe succeeds; otherwise silently falls back to connect |
| `--mode syn` | Linux + `CAP_NET_RAW` | Opens raw IPv4 transmit/receive sockets once, then clears `CAP_NET_RAW` with `capget`/`capset` before scanning and before any Nmap handoff |

- Raw SYN is Linux-only in v1. On other platforms `--mode auto` falls back to
  connect; explicit `--mode syn` fails with exit 1.
- `--mode syn` with an IPv6 target is rejected with exit 2
  (`unsupported_mode`). Auto mode uses connect for IPv6 targets.
- The raw engine opens tx/rx sockets with only `CAP_NET_RAW`; it does not need
  root, `CAP_NET_ADMIN`, `CAP_SYS_ADMIN`, or libcap.
- Target parsing and DNS resolution happen before the SYN engine opens its raw
  sockets and drops `CAP_NET_RAW`; scanning, packet processing, and Nmap handoff
  happen after the drop.

## 2. Installing `CAP_NET_RAW` with `setcap`

Prefer installing the binary first, then granting the single file capability:

```sh
sudo install -m 0755 bloodscan /usr/local/bin/bloodscan
sudo setcap cap_net_raw+ep /usr/local/bin/bloodscan
getcap /usr/local/bin/bloodscan
```

Expected `getcap` output:

```text
/usr/local/bin/bloodscan cap_net_raw=ep
```

Remove the capability before replacing or removing the binary:

```sh
sudo setcap -r /usr/local/bin/bloodscan
```

Caveats:

- `setcap` requires root or `CAP_SETFCAP`. The target filesystem must support
  `security.capability` extended attributes and must not have mount options
  that disable them (for example `nosuid`). Some container/sandbox environments
  drop capabilities or set `no_new_privs`, which prevents file capabilities
  from being gained.
- Replacing, upgrading, copying, or reinstalling the binary clears the file
  capability; re-run `setcap` after each update and verify with `getcap`.
  `install`/`cp` on a running system should be followed by `setcap`.
- Keep the binary root-owned and not writable by untrusted users. Granting
  `CAP_NET_RAW` to an untrusted binary or a writable binary is a local
  privilege-escalation risk.
- Do not grant additional capabilities. Only `cap_net_raw` is needed.
- The capability drop is performed by the SYN engine. If the binary has file
  capabilities and you run `--mode connect` (or `--mode auto` selects connect,
  for example with IPv6 targets), the SYN drop path is not entered and the
  process retains `CAP_NET_RAW` for that run. For unprivileged connect scans,
  use a binary without file capabilities.

### Never use setuid

Do **not** set the setuid bit (`chmod u+s`) or run BloodScan setuid-root. A
setuid-root binary would run the entire scanner and the Nmap handoff with root
privileges, bypassing the least-privilege model. If BloodScan is started as
root, only `CAP_NET_RAW` is cleared; other root privileges remain. Use
unprivileged connect mode or the single `CAP_NET_RAW` file capability instead.

## 3. Capability Drop, `no_new_privs`, and Nmap Handoff

- After opening its raw sockets in SYN mode, BloodScan clears `CAP_NET_RAW`
  from the effective, permitted, and inheritable sets and keeps the already
  opened socket descriptors. The capability is not held during the scan.
- In SYN mode, BloodScan also sets `PR_SET_NO_NEW_PRIVS` when Nmap handoff
  will not run: `--json`, `--ndjson`, `--quiet`, or `--no-nmap`. This prevents
  later `execve` calls from gaining privileges (including setuid/file-capability
  binaries).
- When human-mode Nmap handoff is enabled, BloodScan leaves `no_new_privs`
  unset so that capabilities the user has separately granted to Nmap can take
  effect. Connect mode does not call the SYN capability-drop path and does not
  set `no_new_privs`.
- Nmap always runs with the invoking user's UID/GID and privileges; BloodScan
  never elevates it and does not pass `CAP_NET_RAW` to it. Arguments after `--`
  are passed to Nmap verbatim as argv, never through a shell.

Nmap handoff runs only in human output mode when none of `--no-nmap`,
`--quiet`, `--json`, or `--ndjson` is set, and only for hosts with at least one
open port. Missing Nmap emits `nmap_missing` on stderr and exits 0; a non-zero
Nmap exit emits `nmap_failed` and exits 1.

Privileged Nmap options after `--` (for example `-sS` or `-O`) require running
Nmap as root or granting capabilities to Nmap itself, for example:

```sh
sudo setcap cap_net_raw,cap_net_admin+eip /usr/bin/nmap
getcap /usr/bin/nmap
```

Check your distribution's Nmap packaging first: capabilities may already be
configured or may be reset on package upgrades. Nmap's own file capabilities
are independent of BloodScan's capability and are not granted by BloodScan.

## 4. Unprivileged Operation and Auto Fallback

- `--mode connect` never opens raw sockets and requires no capabilities. It
  uses the operating system's TCP stack and remains subject to local firewall
  rules, routing, network ACLs, and normal fd/ephemeral-port limits.
- `--mode auto` (the default) probes whether a raw IPv4 socket can be opened
  and selects SYN only if all targets are IPv4 and the probe succeeds. If the
  probe fails (missing `CAP_NET_RAW`, non-Linux platform, or restricted
  sandbox), it falls back to connect silently — no warning is emitted.
- The actual engine is always reported: human summaries end with `(connect)` or
  `(syn)`, and JSON/NDJSON include `engine` alongside `requested_mode`.
- Explicit `--mode syn` without `CAP_NET_RAW` exits 1 with
  `cap_net_raw_required`; it does not fall back.

## 5. Authorization and Target Scope

Use BloodScan only on systems and networks you own or are explicitly authorized
to test. Possessing `CAP_NET_RAW` does not change this requirement: raw SYN
scans can reach hosts that would not accept connect attempts, and both engines
can be logged, rate-limited, or blocked by network defenses.

- Targets must be supplied explicitly; BloodScan does not scan default networks.
- `--max-targets` defaults to 1024 and rejects larger expansions rather than
  silently truncating them. IPv6 CIDR expansion is rejected in v1.
- Use `--exclude`, conservative `--rate`/`--timeout`/`--concurrency` values,
  and scan only authorized addresses. Do not expose BloodScan as an
  unauthenticated network service.

## 6. Output and Exit Behavior

- stdout carries results only (human, JSON, or NDJSON); stderr carries the
  banner, progress line, warnings, and errors. `-o/--output FILE` tees the
  result content without ANSI color. Nmap output goes to the terminal and never
  into `-o FILE`.
- Structured modes (`--json`, `--ndjson`) suppress the banner and Nmap handoff;
  `--quiet` suppresses banner/progress/warnings and skips Nmap; `--no-nmap`
  skips handoff explicitly.
- Exit codes:
  - `0`: clean completion, including `nmap_missing`, or a caught stdout broken
    pipe (`EPIPE`).
  - `1`: runtime error such as `cap_net_raw_required`, `resolve_failed`,
    `output_write_failed`, `backpressure_abort`, or `nmap_failed`.
  - `2`: usage/validation error such as `invalid_option`, `invalid_target`,
    `invalid_port`, `unsupported_mode`, or `target_cap_exceeded`.
  - `130` / `143`: `SIGINT` / `SIGTERM`; partial results are emitted with
    `complete: false` and unconcluded ports counted as `unknown`.
- On interrupt, in-flight probes are closed and partial results are emitted in
  every output mode. On `EPIPE`, the scan cleans up and exits 0 without a
  traceback.
