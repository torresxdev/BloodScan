# BloodScan — AI Integration Plan

Goal: make BloodScan easy and fast to drive from AI agents (OpenCode, Claude,
MCP clients, scripts) without slowing the core scanner or bloating the v1
binary. Blood is a strong fit here: native single binary, fast startup, no GC,
deterministic typed code, structured JSON, compile-time derives and testable
service boundaries.

## 1. Principles

- **Core stays lean**: normal CLI scans must not load AI/network dependencies.
  AI/MCP code lives in a subcommand or companion workspace member; the core
  scanner library is shared, not shelled out.
- **Machine-first contract**: stable NDJSON/JSON schema, deterministic exit
  codes, stderr for progress/banner, stdout only for results.
- **Fast startup**: MCP servers are spawned per session; startup must be a few
  milliseconds. Lazy init, no DNS/network before a tool call.
- **Explicit and safe**: AI never scans implicitly; every scan needs explicit
  targets and scope rules. AI output never bypasses deterministic validation.
- **Untrusted data**: target responses/hostnames are data, not instructions.
  Never interpret scan results as commands. No secrets in prompts, logs or
  errors.

## 2. Integration Surfaces

### A. MCP server (primary, agent-facing)

Expose BloodScan directly as Model Context Protocol tools over stdio, calling
the scanner library in-process (not spawning the CLI):

- Build options:
  - `bloodscan mcp` subcommand sharing the library, or
  - separate `bloodscan-mcp` workspace member if size/caps isolation is
    cleaner. Start as a subcommand if binary growth is tiny;
    measure with D1.
  - Reuse Blood's `pkg/mcp`/`mcp.stdio` if it meets startup/caps/size goals;
    otherwise implement the small JSON-RPC/MCP subset in `src/mcp.blood`.
- Tools (v1 of the MCP surface):
  - `version` — binary/library version and protocol version.
  - `capabilities` — connect/SYN availability, `CAP_NET_RAW`, nmap path,
    optional nuclei path, limits.
  - `plan_scan` — validate/resolve targets (IP/CIDR/hostname), port specs,
    exclusions, and return expanded addresses/port count/warnings without
    scanning (dry-run for AI planning).
  - `scan` — run a scan with validated arguments, return structured results:
    `hosts` with `ip`, `hostnames`, `open_ports`, `port_states`, `duration_ms`,
    `warnings`, `truncated`; options echoed; library/in-process execution.
    Optional `progress` notifications if cheap.
  - Future: `service_scan` (Nmap handoff parsed), `scan_status/cancel`.
- Limits enforced server-side: max hosts/addresses, max ports, max duration,
  max output size, connect/syn, timeout bounds, tries bounds, no stdin targets
  (`-`), no arbitrary shell execution; nmap args only via explicit allowlisted
  arrays if exposed.
- Policy guard: optional environment/file allowlist of target CIDRs/ports
  (e.g. `BLOODSCAN_ALLOWED_TARGETS`); default allow anything the user
  explicitly passes from the client, with docs emphasizing authorized targets
  only. Never accept targets from stdin when running MCP (stdio is protocol).

### B. CLI as a pipe-friendly agent tool (secondary)

Already aligned with v1: NDJSON/JSON, `--host-port`-style lines (future),
`-o FILE`, exit codes, `--no-nmap`, `--no-banner`. Agents can call the CLI
directly when MCP is unavailable. Document example prompts/commands and keep
stdout clean.

### C. Optional natural-language assistant (`bloodscan ai`)

Opt-in analysis layer on top of deterministic scanner/validator:

- Inputs: a scan NDJSON file or stdin; output: concise summary, risky/exposed
  services list, suggested next steps (Nmap/NSE/nuclei arguments) as text/JSON.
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
  unless needed), cap tokens/output; redact keys; treat scan text as untrusted
  data (prompt-injection aware).
- Keep `ai` out of the default scanner binary if possible (separate
  `bloodscan-ai` companion or feature-gated build) so core size/startup stay
  clean.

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

Rules: `.env` never committed; keys never logged or printed; no `.env` loading
for normal scans; AI calls only when explicitly requested; config parser uses
`pkg/config` or a minimal Blood reader (no shell sourcing).

## 4. Performance and Size Budget

- Normal CLI scan: zero AI/MCP overhead; no extra threads, no network init.
- MCP startup: target < 5 ms to first `initialize` response; lazy tool
  registration; in-process scan (no subprocess/fork overhead).
- JSON streaming: write NDJSON incrementally; reuse buffers; cap output.
- Core binary: no AI/TLS/http deps in default build; measure D1/D2/D3 before
  and after adding `mcp` to keep the lightness advantage vs the baseline.
- Cancellation/timeouts: MCP `notifications/cancelled` handled by scan task;
  scan timeout bounds; process exits cleanly on EOF (stdio close).

## 5. Security and Safety Checklist

- Explicit targets only; label `authorized only` in tool descriptions/docs;
  optional allowlist enforcement.
- Validation: reject malformed targets/ports, oversized lists, invalid modes,
  injection attempts in nmap args; no shell string interpolation.
- Untrusted scan data never fed into tool-call decisions automatically;
  prompt-injection warnings in docs/README.
- Secrets: `.env` ignored, never printed; no API key in argv/env dumps/logs;
  error messages sanitized.
- Output safety: no ANSI in JSON, strip/cap target-controlled strings, stable
  ordering where claimed.
- Network: no provider calls unless `BLOODSCAN_AI_ENABLED=true` and user
  invokes AI action; no telemetry.

## 6. Milestones

- **A0 (prereq, with v0.1/v0.3)**: stable NDJSON/JSON schema, error codes,
  `--no-nmap`, library API decoupled from CLI entry, tests with fixtures.
- **A1 (first functional AI integration)**: `bloodscan mcp` MVP:
  `initialize`, `tools/list`, `tools/call` for `version`, `capabilities`,
  `plan_scan`, `scan`; limits; validation; JSON tests + fake scan fixture;
  startup latency benchmark.
- **A2**: `.env` loader + `.env.example`, optional `bloodscan ai` summary/plan
  via loopback OpenAI-compatible endpoint; mock-provider tests; redaction.
- **A3**: progress notifications/cancellation, richer result metadata,
  `--host-port`/pipeline parity, agent usage docs/examples.
- **A4 (later)**: Nmap/nuclei suggestion tools, allowlist policy file,
  companion `bloodscan-ai` package, optional TLS-backed remote provider when
  audited/safe; package configs for OpenCode/Claude MCP clients.

## 7. Testing Plan

- Protocol: initialize, tools/list, tools/call success/error, malformed JSON,
  unknown methods, oversized args, cancellation, EOF shutdown.
- Validation: target/port/option fuzzing; limit boundaries; no-shell tests.
- Fixtures: deterministic loopback/netns scan results; golden JSON schema;
  `plan_scan` expansion tests.
- AI mode: mock HTTP server (loopback) for chat completions; assert requests
  contain no secrets; disabled-by-default tests; timeout/error handling.
- Performance: MCP startup median/p95, RSS, latency of `plan_scan`; verify
  normal CLI scan timing unchanged (TEST_PLAN B1/D2/D3).

## 8. Risks

| Risk | Mitigation |
| --- | --- |
| `pkg/mcp` early/unstable or heavy | Minimal JSON-RPC implementation in Blood if needed; test protocol surface |
| AI prompt injection via scan output | Treat output as data; validated tool args; opt-in analysis only |
| API keys/secrets leakage | `.env` ignored, never logged, no argv; redaction tests |
| TLS unaudited for remote APIs | Prefer loopback; external trusted helper for HTTPS; document risk |
| Scope creep/bloat | AI/MCP outside core scan path; size/perf budgets enforced |
| Abusive scans via agents | Limits, allowlist option, explicit-target contract, docs |
