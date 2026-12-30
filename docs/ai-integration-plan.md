# BloodScan — AI Integration Plan

Related: [schema.md](schema.md), [implementation-plan.md](implementation-plan.md),
[test-plan.md](test-plan.md).

Status: **Post-v1 (except A0 prerequisites)**. Only A0 (stable JSON/NDJSON
schema + clean library boundary) belongs in v1; `bloodscan-mcp` (A1+) and
`bloodscan-ai` (A2+) live in companion binaries so the core `bloodscan` binary
keeps its lightness advantage (D1–D3).

Goal: make BloodScan easy and fast to drive from AI agents (OpenCode, Claude,
MCP clients, scripts) without slowing the core scanner or bloating the v1
binary. Blood is a strong fit here: native single binary, fast startup, no GC,
deterministic typed code, structured JSON, compile-time derives, and testable
service boundaries.

## 1. Principles

- **Core stays lean**: normal CLI scans must not load AI, HTTP, config, or MCP
  dependencies. AI and MCP live in **separate companion workspace members**
  (`bloodscan-mcp`, `bloodscan-ai`) sharing the core scanner library in-process
  (never shelling out to the CLI).
- **Machine-first contract**: stable NDJSON/JSON schema ([schema.md](schema.md)),
  deterministic exit codes, stderr for progress/banner, stdout only for results.
- **Fast startup**: MCP servers are spawned per session; startup must be a few
  milliseconds. Lazy init, no DNS/network before a tool call.
- **Explicit and safe**: AI never scans implicitly; every scan needs explicit
  targets and scope rules. AI output never bypasses deterministic validation.
- **Untrusted data**: target responses/hostnames are data, not instructions.
  Never interpret scan results as commands. Use `std.SecureMap` for any
  target/external string-keyed maps. No secrets in prompts, logs, or errors.

## 2. Integration Surfaces

### A. Companion MCP server (`bloodscan-mcp`, primary agent-facing)

Expose BloodScan directly as Model Context Protocol tools over stdio, calling
the shared scanner library in-process:

- **Packaging**: Separate workspace binary (`bloodscan-mcp`, e.g. `mcp/`
  member) from day one to keep the core `bloodscan` binary minimal (D1) and
  isolate capabilities/deps cleanly.
- **Implementation**: Reuse Blood's first-party `pkg/mcp` (`mcp.Session`,
  `mcp.Catalog`, `mcp.stdio.Runner`; re-verify exact symbol signatures against
  the pinned toolchain before starting A1) rather than hand-rolling JSON-RPC
  framing; measure startup latency and binary size (B1/D1) against budget.
- **Tools (v1 of the MCP surface)**:
  - `version` — binary/library version, schema version, and protocol version.
  - `capabilities` — connect/SYN availability (verified via socket probe),
    `nmap` path, optional `nuclei` path, and server-side limits.
  - `plan_scan` — validate/resolve targets (IP/CIDR/hostname), port specs,
    exclusions, and return expanded address/port counts and warnings without
    scanning (dry-run for AI planning).
  - `scan` — run a scan in-process with validated arguments, returning the
    structured schema from [schema.md](schema.md#7-json-output---json) (`hosts`
    with `ip`, `family`, `link`, `hostnames`, `open_ports`, `counts`,
    `duration_ms`, plus `options`, `summary`, `warnings`, `errors`, `complete`,
    `truncated`). Per-port `port_states` is omitted by default so 65k scans
    never blow up MCP responses.
  - Future (A3+): `service_scan` (Nmap handoff parsed), concurrent
    `notifications/cancelled` handling, progress notifications.
- **Privilege hygiene**: if `bloodscan-mcp` supports SYN, it follows the same
  early capability-drop rule as the CLI (open raw sockets at startup, drop
  `CAP_NET_RAW` + set `PR_SET_NO_NEW_PRIVS` before serving any tool call).
- **Limits enforced server-side**: max hosts/addresses, max ports, max duration
  (hard timeout bound in A1 before async cancellation lands in A3), max output
  size (`truncated: true` if capped), timeout bounds, tries bounds, no stdin
  targets (`-`), no arbitrary shell execution; nmap args only via explicit
  allowlisted arrays if exposed.
- **Policy guard**: optional environment/file allowlist of target CIDRs/ports
  (e.g. `BLOODSCAN_ALLOWED_TARGETS`); default allows explicit targets passed by
  the client, with tool descriptions stating authorized targets only. Never
  accept targets from stdin when running MCP (stdio is protocol).

### B. CLI as a pipe-friendly agent tool (secondary, works in v1)

Already aligned with v1 ([schema.md](schema.md)): `--json`, `--ndjson`,
`-o FILE`, deterministic exit codes (`0`/`1`/`2`/`130`/`143`), `--no-nmap`,
`--quiet`, `--no-banner`, `--no-progress`. Agents can call `bloodscan` directly
when MCP is unavailable, with guaranteed clean stdout.

### C. Optional natural-language assistant (`bloodscan-ai`)

Opt-in companion binary on top of the deterministic scanner/validator:

- Inputs: a scan JSON/NDJSON file or stdin; output: concise summary,
  risky/exposed services list, suggested next steps (Nmap/NSE/nuclei arguments)
  as text/JSON.
- NL → `scan` arguments: AI proposes JSON arguments; BloodScan validates via
  `plan_scan` rules; user/agent confirms and executes. AI never directly
  invokes raw sockets.
- Provider: OpenAI-compatible HTTP API configured via `.env`
  (`BLOODSCAN_AI_*`). Default disabled. Prefer local/loopback endpoints
  (Ollama/LM Studio or a local proxy). **TLS warning:** Blood's TLS stack is
  unaudited pre-alpha; for remote HTTPS endpoints call an external trusted
  helper (`curl`/`opencode` CLI) or document the risk until audited TLS is
  available. Never send API keys in argv or logs.
- Context hygiene: send only minimal structured scan summary (not raw banners
  unless needed), cap tokens/output; redact keys (`std.Redacted`); treat scan
  text as untrusted data (prompt-injection aware).

## 3. `.env` Configuration

`.env` is local-only and gitignored; `.env.example` is the committed template.
Variables (defaults safe, empty secrets):

```dotenv
# AI integration (opt-in; disabled by default)
BLOODSCAN_AI_ENABLED=false
BLOODSCAN_AI_PROVIDER=openai-compatible
BLOODSCAN_AI_BASE_URL=http://127.0.0.1:11434/v1
BLOODSCAN_AI_API_KEY=
BLOODSCAN_AI_MODEL=
BLOODSCAN_AI_TIMEOUT_MS=30000

# MCP/agent guardrails
BLOODSCAN_MCP_MAX_TARGETS=256
BLOODSCAN_MCP_MAX_PORTS=65535
BLOODSCAN_MCP_MAX_DURATION_SECS=300

# Optional tool overrides
BLOODSCAN_NMAP_PATH=nmap
BLOODSCAN_NUCLEI_PATH=nuclei
```

Rules: `.env` never committed; keys never logged or printed; **core `bloodscan`
never loads `.env`**; AI/MCP loaders use Blood's `pkg/config` (no shell
sourcing) only when explicitly invoked.

## 4. Performance and Size Budget

- Core `bloodscan` CLI: **zero** AI/MCP/config/HTTP/TLS dependencies or startup
  overhead; verified via [test-plan.md](test-plan.md) B1/D1–D3.
- `bloodscan-mcp` startup: target < 5 ms to first `initialize` response; lazy
  init; in-process scan (no subprocess/fork overhead).
- JSON streaming: write NDJSON incrementally; reuse buffers; cap output.
- Cancellation/timeouts: A1 enforces hard per-call duration bounds and clean
  EOF shutdown; A3 adds background scan task cancellation for MCP
  `notifications/cancelled`.

## 5. Security and Safety Checklist

- Explicit targets only; label `authorized only` in tool descriptions/docs;
  optional allowlist enforcement.
- Validation: reject malformed targets/ports, oversized lists, invalid modes,
  injection attempts in nmap args; no shell string interpolation.
- Untrusted scan data never fed into tool-call decisions automatically;
  prompt-injection warnings in docs/README; `std.SecureMap` for external keys.
- Secrets: `.env` ignored, never printed; no API key in argv/env dumps/logs;
  redaction tests (`std.Redacted`); sanitized error messages.
- Output safety: no ANSI in JSON (strip via `pkg/ansi` if external text is ever
  ingested), strip/cap target-controlled strings, stable ordering per
  [schema.md](schema.md).
- Network: no provider calls unless `BLOODSCAN_AI_ENABLED=true` and user
  invokes `bloodscan-ai`; no telemetry.

## 6. Milestones

- **A0 (prereq, in v1 Stage 1/3)**: locked [schema.md](schema.md) JSON/NDJSON
  contract, exit codes, `--no-nmap`, `--quiet`, scanner library API cleanly
  decoupled from CLI entry, deterministic fixture tests.
- **A1 (first functional AI integration, post-v1)**: `bloodscan-mcp` workspace
  companion using `pkg/mcp` (`initialize`, `tools/list`, `tools/call` for
  `version`, `capabilities`, `plan_scan`, `scan`); hard limits & duration
  bounds; JSON tests + fake scan fixture; startup latency benchmark.
- **A2**: `pkg/config` `.env` loader + `bloodscan-ai` summary/plan via loopback
  OpenAI-compatible endpoint; mock-provider tests; secret redaction tests.
- **A3**: background scan task with MCP `notifications/cancelled` + progress
  notifications, richer result metadata, agent usage docs/examples.
- **A4 (later)**: Nmap/nuclei suggestion tools, allowlist policy file, optional
  TLS-backed remote provider once audited TLS is available; MCP client config
  snippets for OpenCode/Claude.

## 7. Testing Plan

- Protocol: `initialize`, `tools/list`, `tools/call` success/error, malformed
  JSON, unknown methods, oversized args, EOF shutdown (and cancellation in A3).
- Validation: target/port/option fuzzing; limit boundaries; no-shell tests.
- Fixtures: deterministic loopback/netns scan results; golden JSON schema
  matching [schema.md](schema.md); `plan_scan` expansion tests.
- AI mode: mock loopback HTTP server for chat completions; assert requests
  contain no secrets; disabled-by-default tests; timeout/error handling.
- Performance: `bloodscan-mcp` startup median/p95, RSS, latency of `plan_scan`;
  verify core `bloodscan` CLI timing/size unchanged ([test-plan.md](test-plan.md)
  B1/D1–D3).

## 8. Risks

| Risk | Mitigation |
| --- | --- |
| `pkg/mcp` early/unstable or heavy | Measure D1/B1 on `bloodscan-mcp`; keep isolated in companion binary so core `bloodscan` is unaffected |
| Blocking MCP call cannot cancel mid-scan | Bound duration in A1; run scan on worker/poller task for `notifications/cancelled` in A3 |
| AI prompt injection via scan output | Treat output as untrusted data; validated tool args; opt-in analysis only |
| API keys/secrets leakage | `.env` gitignored, `std.Redacted`, never logged, no argv; redaction tests |
| TLS unaudited for remote APIs | Prefer loopback; external trusted helper for HTTPS; document risk |
| Scope creep / core binary bloat | Companion workspace binaries (`bloodscan-mcp`, `bloodscan-ai`); core D1–D3 budgets enforced |
| Abusive scans via agents | Server-side limits, optional allowlist, explicit-target contract, docs |
