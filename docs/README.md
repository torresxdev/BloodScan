# BloodScan Documentation

| Document | Purpose |
| --- | --- |
| [schema.md](schema.md) | Locked v1 CLI flags/defaults, link-aware limits, human/JSON/NDJSON schemas, exit codes, and classification rules |
| [implementation-plan.md](implementation-plan.md) | Mission targets vs reference baseline, architecture, stateless SYN cookies, scheduler, Stages 0.5–5, risks, and terminal UX |
| [security.md](security.md) | Privilege model: Linux `CAP_NET_RAW` for SYN, `setcap` installation and caveats, Nmap handoff, unprivileged connect mode, authorization, and exit behavior |
| [profile-notes.md](profile-notes.md) | Stage 4 `blood profile --alloc --heap-live` and `blood bench` audit results, commands, environment, allocation hotspots, and findings |
| [test-plan.md](test-plan.md) | Correctness, rootless netns fixtures, stress (C1–C6), speed (B1–B9) and lightness (D1–D4) protocol |
| [ai-integration-plan.md](ai-integration-plan.md) | Post-v1 AI integration via companion `bloodscan-mcp` (`pkg/mcp`), CLI pipelines and optional `bloodscan-ai`; `.env` config and safety |
| [future-ideas.md](future-ideas.md) | Post-v1 backlog: `--adaptive`, `--scan-order`, `--nuclei`, NSE, UDP, host discovery, scripting, pipes, TUI companion |
