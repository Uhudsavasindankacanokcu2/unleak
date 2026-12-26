# Changelog

## [1.2.1] - 2026-12-26

- **Slow-header DoS hardening:** sets `ReadHeaderTimeout: 10 * time.Second` on all `http.Server` instances (`unleak proxy`, `unleak mcp --upstream`, and `unleak run`), caught while dogfooding `unhack code`.

## [1.2.0] - 2026-12-26

- **Live localhost console (`/_unleak/ui`):** zero-CDN dark-mode dashboard polling `/_unleak/stats` every 2s for masked/restored/exfil counts, category bars, and metadata-only request logs.
- **Streamable HTTP/SSE MCP proxy:** adds `unleak mcp --upstream <http://...> [--listen 127.0.0.1:4950]` sharing the exact JSON-RPC firewall engine (schema pinning, policy, Unicode strip, masking, exfil guard).
- **Ecosystem integrations:** adds `install-hooks --agent git|cursor`, `.pre-commit-hooks.yaml`, and reusable GitHub Action (`action.yml`).
- **Fuzzing & real bug fix:** adds `FuzzMaskString`, `FuzzCheckExfilSink`, and `FuzzMaskRestoreJSON`; fixed a real UTF-8 case-folding slice bounds panic in `internal/stream/exfil.go` using `lastIndexASCIIFold` (163k+ fuzz execs clean).
- **CI modernization:** upgraded GitHub Actions workflows to Node 24 with `timeout-minutes: 10` and `ruby -c` formula checks.

## v1.1.0 - 2026-12-26

- **Exfiltration sink guard v1.1:** blocks DNS exfiltration (`dig`/`nslookup`/`host`/`ping`), bash `/dev/tcp/` & `/dev/udp/` redirects, raw `nc`/`ncat`/`netcat`/`socat` sockets, HTML/CSS URL sinks (`<img src>`, `<a href>`, `url()`), and remote `git push`/`clone`/`scp`/`rsync` URLs with embedded credentials.
- **Expanded detection coverage:** adds Cloudflare (`cfat_`), Vercel (`vercel_`), Fly.io (`fm2_`/`fo1_`), PlanetScale (`pscale_tkn_`/`pscale_pw_`), Tailscale (`tskey-auth-`/`tskey-api-`), 1Password (`ops_eyJ`), Age secret keys (`AGE-SECRET-KEY-1`), Azure SAS signatures, and crates.io tokens (`cio`).
- **MCP firewall v1.1:** adds persistent cross-session tool-schema pinning (`--lockfile`), glob-based tool allow/deny policy enforcement (`--allow-tool`, `--deny-tool`, returning JSON-RPC `-32001`), and Unicode/injection sanitization on `resources/read` and `prompts/get`.
- **Hardened hooks & CI scanning:** Claude Code hook blocks `/dev/tcp/`, `/dev/udp/`, `$IFS` obfuscation, `gh gist create`, and encoded-pipe exfiltration; adds `unleak scan --staged`, `unleak scan --sarif`, and `unleak audit-log <file.jsonl>`.

## v1.0.0 - 2026-12-26

Production release adding full deterministic protection across HTTP/SSE, MCP stdio, and Claude Code hooks:

- Zero-dependency byte-level Aho-Corasick automaton (`internal/ac`) for single-pass `.env` matching (`44.12 us` for 500 patterns over 5 KB payloads).
- Deterministic Exfiltration Sink Guard (`exfil_guard = true` by default) blocking secret restoration into markdown image/link URLs, raw external HTTP/HTTPS URLs, and outbound shell egress commands across chunk splits (`[UNLEAK_EXFIL_BLOCKED]`).
- Stdio MCP JSON-RPC 2.0 firewall (`unleak mcp -- <server>`) with bidirectional secret masking and argument restoration, exfil sink blocking, hidden Unicode stripping, injection marker warnings, and SHA-256 tool-schema rug-pull pinning.
- Deterministic Claude Code hook engine (`unleak hook claude-code`, `unleak install-hooks`) blocking shell commands that pair sensitive credential paths or `env`/`printenv` dumps with network tools, optional `Read` file protection (`--protect-files`), and `PostToolUse` output masking.
- Lock-free hot reload (`atomic.Pointer[detect.Detector]` + `internal/watch`) automatically reloading `.env*` and `.unleak.toml` edits without dropping connections or clearing the session vault.
- New CLI commands: `filter`, `stats` (with `--watch`), `doctor` (checks agents, `.env*` counts, `git ls-files` safety, upstream chains, daemon health), and `completion <bash|zsh|fish>`.
- Expanded `unleak test` offline self-test covering HTTP/SSE proxy, exfil sink guard, MCP firewall, and Claude Code hook guard.
- Added `Dockerfile` (`scratch` non-root), `Formula/unleak.rb`, `deploy/systemd/unleak.service`, and `deploy/launchd/com.unleak.proxy.plist`.

## v0.1.1 - 2026-12-26

- Added lossless literal substring prefilters across detector rules and removed redundant double regex scans (`BenchmarkMaskRequest` improved from `4.01 ms` to `1.06 ms` on ~5 KB payloads; `unleak test` down from `10.7 ms` to `7.6 ms`).
- Disabled `actions/setup-go` module caching in CI/Release workflows since `go.sum` does not exist for zero-dependency builds.

## v0.1.0 - 2026-12-26

Initial public release.

- Zero-dependency Go local proxy (`unleak run`, `unleak proxy`, `unleak scan`, `unleak env`, `unleak test`).
- Session-scoped HMAC-SHA256 format-preserving vault (prompt-cache compatible across turns, key zeroed on exit).
- Automatic `.env` secret harvesting with base64, base64url, and URL-encoded variant detection.
- 35+ secret rules (AWS, GCP, GitHub, GitLab, Stripe, OpenAI, Anthropic, Slack, Discord, npm, PyPI, PEM private keys, JWTs, DB/broker DSNs, inline auth headers) plus context-aware high-entropy detection and opt-in PII rules (`--pii`).
- Chunk-boundary-safe streaming SSE restorer for Anthropic Messages (`text_delta`, `thinking_delta`, `input_json_delta`), OpenAI Chat Completions (`content`, `reasoning_content`, `tool_calls`), OpenAI Responses API, and Gemini SSE.
- Upstream base-URL chaining so `unleak` composes cleanly in front of existing routers and gateways.
- Metadata-only audit ring buffer and optional JSONL log (`--audit`).
