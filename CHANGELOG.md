# Changelog

## 1.5.0 - 2026-12-26

- Added `--write-baseline <file.json>` and `--baseline <file.json>` to `unleak scan` (`internal/baseline`): stores deterministic non-reversible SHA-256 fingerprints of `(file, rule, redacted_line_shape)` so reviewed historical findings are suppressed without ever storing raw secret values while newly added secrets still fail CI.
- Added explicit `permissions: contents: read` in `.github/workflows/ci.yml`.

## 1.4.0 - 2026-12-26

- Added path- and rule-scoped `[[allowlist_rules]]` (`paths`, `rules`, `pattern`) in `.unleak.toml` and `Detector.MaskStringForPath` so test fixtures and docs can be allowlisted without suppressing checks in production paths.
- Added `unleak scan --history [--commits 50]` to audit added lines across recent git commits and multi-path `unleak scan <paths...>` support.
- Hardened the exfiltration sink guard against JSON-escaped URLs (`https:\/\/...`) inside serialized tool calls and SSE deltas.
- Added `wrap-mcp` and `audit-log` to shell completion scripts (`unleak completion bash|zsh|fish`) and switched CI to dogfood `./unleak scan --exit-code .` via repo `.unleak.toml`.

## 1.3.0 - 2026-12-26

- Added `unleak wrap-mcp` (`--config`, `--client local|cursor|claude-desktop`, `--lockfile`, `--unwrap`, `--dry-run`) to idempotently wrap stdio entries in standard `mcp.json` configs through `unleak mcp --`.
- Added credential rules (with literal prefilters) for kubeconfig inline `client-key-data:`, `.npmrc` `_authToken=`, and WireGuard `PrivateKey =`.
- Added `./unleak scan --exit-code .` dogfood check and `workflow_dispatch` trigger in CI.

## 1.2.1 - 2026-12-26

- Set `ReadHeaderTimeout: 10 * time.Second` on `unleak proxy`, `unleak mcp --upstream`, and `unleak run` HTTP servers (caught via `unhack code`).

## 1.2.0 - 2026-12-26

- Added zero-CDN localhost console at `/_unleak/ui` polling `/_unleak/stats` every 2s.
- Added Streamable HTTP/SSE MCP proxy (`unleak mcp --upstream <url>`) sharing the stdio firewall engine.
- Added `install-hooks --agent git|cursor`, `.pre-commit-hooks.yaml`, and GitHub Action (`action.yml`).
- Added fuzz tests (`FuzzMaskString`, `FuzzCheckExfilSink`, `FuzzMaskRestoreJSON`) and fixed a UTF-8 case-folding slice panic in `internal/stream/exfil.go`.

## 1.1.0 - 2026-12-26

- Expanded exfiltration sink guard to cover DNS commands (`dig`/`nslookup`/`host`/`ping`), bash `/dev/tcp/` & `/dev/udp/`, `nc`/`socat`, HTML/CSS URL sinks, and remote URLs with embedded credentials.
- Added Cloudflare, Vercel, Fly.io, PlanetScale, Tailscale, 1Password, Age, Azure SAS, and crates.io token rules.
- Added persistent MCP tool-schema pinning (`--lockfile`), `--allow-tool`/`--deny-tool` policy enforcement, and `resources/read` + `prompts/get` sanitization.
- Added `unleak scan --staged`, `unleak scan --sarif`, and `unleak audit-log <file.jsonl>`.

## 1.0.0 - 2026-12-26

- Byte-level Aho-Corasick `.env` matcher (`internal/ac`), exfiltration sink guard, stdio MCP JSON-RPC firewall, Claude Code hooks, lock-free hot reload, `filter`/`stats`/`doctor`/`completion`, Dockerfile, launchd/systemd units, and Homebrew formula.

## 0.1.0 - 2026-12-26

Initial release: ephemeral local HTTP/SSE proxy with session-scoped HMAC-SHA256 format-preserving placeholders across Anthropic, OpenAI, and Gemini streaming APIs.
