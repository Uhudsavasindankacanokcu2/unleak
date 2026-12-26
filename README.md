<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
  <img alt="unleak" src="assets/logo-light.svg" width="460">
</picture>

Local secret, PII, and MCP firewall for AI coding agents. Replaces `.env` values, provider keys, PEM blocks, DSNs, kubeconfig keys, and optional PII with session-scoped HMAC-SHA256 placeholders before traffic leaves localhost, then restores them across streaming responses. Single Go stdlib binary.

[![CI](https://github.com/Uhudsavasindankacanokcu2/unleak/actions/workflows/ci.yml/badge.svg)](https://github.com/Uhudsavasindankacanokcu2/unleak/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Uhudsavasindankacanokcu2/unleak?style=flat)](https://github.com/Uhudsavasindankacanokcu2/unleak/releases)
[![Downloads](https://img.shields.io/github/downloads/Uhudsavasindankacanokcu2/unleak/total?style=flat)](https://github.com/Uhudsavasindankacanokcu2/unleak/releases)
[![Go](https://img.shields.io/badge/go-1.22%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[Security advisories](https://github.com/Uhudsavasindankacanokcu2/unleak/security/advisories/new) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Sponsor](https://github.com/sponsors/Uhudsavasindankacanokcu2)

<p align="center">
  <img src="assets/terminal.svg" alt="Verbatim unleak test output and wrap-mcp dry-run" width="880">
</p>

## Why format-preserving masking matters

Stripping secrets with `[REDACTED]` breaks tool calls and ruins prompt caching when placeholders change between turns. `unleak` sits on `127.0.0.1` between your agent and the upstream API:

1. **HTTP/SSE proxy (`unleak run` / `unleak proxy`):** swaps secrets with deterministic HMAC-SHA256 placeholders preserving shape (`sk_live_`, `AKIA`, `ghp_`, JWT headers, PEM markers, DSN host/port/db). Restores placeholders across arbitrary SSE chunk splits for Anthropic, OpenAI Chat/Responses, and Gemini. Atomic `.env*` and `.unleak.toml` hot reload keeps the session vault intact.
2. **Exfiltration sink guard:** maintains a rolling 256-byte window across chunks and blocks restoring secrets into markdown image/link URLs, raw external HTTP/HTTPS URLs, HTML/CSS URL sinks, DNS commands (`dig`/`nslookup`), bash `/dev/tcp/`, `nc`/`socat`, or credential-bearing remote URLs (`[UNLEAK_EXFIL_BLOCKED]`).
3. **MCP firewall (`unleak mcp` & `unleak wrap-mcp`):** wraps stdio or Streamable HTTP/SSE MCP servers. Masks `tools/call`, `resources/read`, and `prompts/get` output, restores vault tokens inside arguments (with exfil checks), strips hidden bidi/zero-width/tag Unicode, pins tool schemas by SHA-256 (`--lockfile`), and enforces `--allow-tool` / `--deny-tool`. Use `unleak wrap-mcp` to wrap or `--unwrap` existing `mcp.json` configs idempotently.
4. **Hooks & scanner (`unleak hook claude-code`, `unleak scan`):** deterministic `PreToolUse` / `PostToolUse` guardrails (exit `2` on credential + egress combinations, optional `--protect-files`), plus staged git diff, git history (`--history --commits 50`), SARIF 2.1.0, and path-scoped `[[allowlist_rules]]` scanning.

<p align="center">
  <img src="assets/console.svg" alt="unleak localhost firewall console preview at /_unleak/ui" width="880">
</p>

## Install

```sh
brew install Uhudsavasindankacanokcu2/tap/unleak
```

```sh
curl -fsSL https://raw.githubusercontent.com/Uhudsavasindankacanokcu2/unleak/main/scripts/install.sh | sh
```

```sh
go install github.com/Uhudsavasindankacanokcu2/unleak/cmd/unleak@latest
```

Systemd and launchd unit templates live in [deploy/](deploy/). A scratch non-root `Dockerfile` (`65532:65532`) is included for container runs.

## Quick usage

```sh
# Ephemeral loopback proxy wrapping your agent (vault key zeroed on exit)
unleak run -- claude
unleak run --pii -- opencode

# Standalone daemon with live metadata-only console at http://127.0.0.1:4949/_unleak/ui
unleak proxy --listen 127.0.0.1:4949 --audit ~/.local/state/unleak.jsonl

# Idempotently wrap/unwrap stdio servers in .mcp.json, Cursor, or Claude Desktop
unleak wrap-mcp --config .mcp.json --lockfile .unleak-mcp.lock --dry-run
unleak wrap-mcp --client cursor --lockfile ~/.config/unleak/mcp.lock
unleak wrap-mcp --config .mcp.json --unwrap

# Streamable HTTP/SSE MCP proxy
unleak mcp --upstream http://127.0.0.1:9000/mcp --listen 127.0.0.1:4950

# Install git pre-commit, Cursor, or Claude Code hooks
unleak install-hooks --agent git
unleak install-hooks --agent claude-code --protect-files

# Audit working tree, staged diff, recent git history, or suppress reviewed baseline
unleak scan --exit-code .
unleak scan --staged --exit-code
unleak scan --history --commits 50 --sarif
unleak scan --write-baseline .unleak-baseline.json .
unleak scan --baseline .unleak-baseline.json --exit-code .

# Offline verification and environment check
unleak test
unleak doctor
```

## GitHub Action & pre-commit

```yaml
- uses: Uhudsavasindankacanokcu2/unleak@v1.5.0
  with:
    path: .
    sarif-out: unleak.sarif
    fail-on-findings: "true"
```

```yaml
repos:
  - repo: https://github.com/Uhudsavasindankacanokcu2/unleak
    rev: v1.5.0
    hooks:
      - id: unleak-scan
```

## Detection coverage & benchmarks

- **`.env` literals** via byte-level Aho-Corasick (`internal/ac`), including base64, base64url, and URL-encoded variants for values >= 12 chars.
- **Provider & infra patterns:** AWS, GCP, GitHub, GitLab, Stripe, OpenAI, Anthropic, HuggingFace, Groq, xAI, Slack, Discord, Twilio, SendGrid, npm, PyPI, Docker Hub, DigitalOcean, Vault, Supabase, Cloudflare, Vercel, Fly.io, PlanetScale, Tailscale, 1Password, Age, Azure SAS, crates.io, kubeconfig `client-key-data:`, `.npmrc` `_authToken=`, and WireGuard `PrivateKey =`.
- **Structured & context-aware:** PEM blocks, header-validated JWTs, DB/broker DSNs (including `@` in passwords), inline `Authorization` headers, high-entropy assignments, and opt-in PII (`--pii`: email, Luhn cards, SSN, private IPv4).

Measured with `make bench` on Apple M2 (`darwin/arm64`, Go 1.27.4): `BenchmarkTokenizeHit` 26.02 ns (0 allocs), `BenchmarkRestoreSSE` 7.12 us, `BenchmarkAC500Patterns` (500 `.env` entries / 5 KB) 44.12 us, `BenchmarkMaskRequest` (~5 KB) 0.98 ms.

## Scope & non-goals

Tools like `gitleaks` and `trufflehog` are built for git-history forensics and remain stronger for full repository history sweeps. `unleak` focuses on the runtime boundary around AI agents and MCP transports. It does not intercept processes launched outside `unleak run`, `unleak mcp`, or installed hooks, and it cannot prevent a model from manually transforming a placeholder (for example reversing it) inside its own text output. Pair it with OS sandboxing when running untrusted repositories.

## License

[MIT](LICENSE) · More zero-dependency CLI tools in [homebrew-tap](https://github.com/Uhudsavasindankacanokcu2/homebrew-tap).
