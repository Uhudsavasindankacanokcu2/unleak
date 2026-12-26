# unleak

Local proxy that keeps `.env` secrets, API keys, private keys, database DSNs, and optional PII off LLM provider servers while your coding agent keeps working normally. Single zero-dependency Go binary.

[![CI](https://github.com/Uhudsavasindankacanokcu2/unleak/actions/workflows/ci.yml/badge.svg)](https://github.com/Uhudsavasindankacanokcu2/unleak/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Uhudsavasindankacanokcu2/unleak)](https://github.com/Uhudsavasindankacanokcu2/unleak/releases)
[![Go](https://img.shields.io/badge/go-1.22%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

<p align="center">
  <img src="assets/demo.svg" alt="unleak masking outbound secrets and restoring streamed SSE responses" width="840">
</p>

## Why

Coding agents read `.env` files, stack traces, `curl` commands, and database configs into every prompt. Redacting them permanently breaks the workflow: the model stops recognizing key formats, emits unusable snippets, and breaks prompt caching if placeholders shift between turns.

`unleak` sits on `127.0.0.1` between your agent and the API upstream:

```
  claude / codex / gemini / opencode
              │
              │  plaintext secrets stay on localhost
              ▼
         ┌─────────┐   format-preserving HMAC tokens    ┌──────────────────┐
         │ unleak  │ ─────────────────────────────────► │ Anthropic/OpenAI │
         │ 127.0.0.1                                    │ Gemini/Router    │
         └─────────┘ ◄───────────────────────────────── └──────────────────┘
              │      SSE chunks + tool call JSON
              │      restored across arbitrary splits
              ▼
  exact original values back in your terminal
```

- **Prompt-cache safe:** identical secrets map to the same placeholder for the entire session via an ephemeral `crypto/rand` HMAC-SHA256 key. Keys are zeroed on exit.
- **Format-preserving tokens:** Stripe keys keep `sk_live_`, AWS keys keep `AKIA`, GitHub tokens keep `ghp_`, JWTs stay valid 3-part base64url strings, PEM blocks keep their `BEGIN`/`END` headers, and DB DSNs keep scheme/host/port/db intact.
- **Chunk-boundary-safe SSE restoration:** handles placeholders split mid-token across Anthropic (`text_delta`, `thinking_delta`, `input_json_delta`), OpenAI Chat Completions (`content`, `reasoning_content`, `tool_calls`), OpenAI Responses API, and Gemini SSE streams. Multiline and quoted secrets (such as PEM keys) are JSON-escaped cleanly when restored into tool arguments.
- **Automatic `.env` + encoded variant capture:** reads `.env*` in the current project directory, skips public/non-secret keys (`NODE_ENV`, `PORT`, `NEXT_PUBLIC_*`, `localhost`), and also catches base64, base64url, and URL-encoded forms of `.env` values (>= 12 chars).
- **Composable with routers:** inherits existing `ANTHROPIC_BASE_URL`, `OPENAI_BASE_URL`, `GOOGLE_GEMINI_BASE_URL`, `OPENROUTER_BASE_URL`, and `DEEPSEEK_BASE_URL` values so it chains cleanly in front of LiteLLM, `caveman`, `magpie`, or a corporate gateway.
- **Zero telemetry, zero external dependencies:** Go standard library only. Audit output (`/_unleak/stats` and `--audit`) stores rule names, categories, placeholders, and latency only, never raw secret values.

## Install

**Install script (macOS / Linux, verifies SHA256SUMS):**

```sh
curl -fsSL https://raw.githubusercontent.com/Uhudsavasindankacanokcu2/unleak/main/scripts/install.sh | sh
```

**Go:**

```sh
go install github.com/Uhudsavasindankacanokcu2/unleak/cmd/unleak@latest
```

**Prebuilt binaries:** download archives and `SHA256SUMS` from [Releases](https://github.com/Uhudsavasindankacanokcu2/unleak/releases) (`darwin`, `linux`, `windows` for `amd64` and `arm64`).

## Quick start

Wrap any agent for a single session (binds an ephemeral loopback port, tears down and zeroes the vault key on exit):

```sh
unleak run -- claude
unleak run -- codex
unleak run -- gemini
unleak run --pii -- opencode
```

Verify locally without hitting any external API:

```sh
unleak test
```

```text
ok  7 secret classes verified across 3-byte SSE splits (2 cache-identical turns)
ok  upstream leaks: 0
ok  client restoration: exact (14 masked, 14 restored)
ok  elapsed: 10.749ms
```

Scan a repo, file, or stdin before pasting context:

```sh
unleak scan .
unleak scan --exit-code --json src/
git diff | unleak scan -
```

Run as a standalone daemon across multiple terminals:

```sh
unleak proxy --listen 127.0.0.1:4949
eval "$(unleak env)"           # sh / bash / zsh
unleak env --shell fish | source
```

## Supported providers and agents

| Agent / SDK | Env var injected by `unleak run` | Route |
| --- | --- | --- |
| Claude Code, Anthropic SDKs | `ANTHROPIC_BASE_URL` | `/anthropic` |
| Codex CLI, OpenAI SDKs, OpenCode | `OPENAI_BASE_URL`, `OPENAI_API_BASE` | `/openai/v1` |
| Gemini CLI, Google GenAI SDKs | `GOOGLE_GEMINI_BASE_URL`, `GEMINI_API_BASE_URL` | `/gemini` |
| OpenRouter clients | `OPENROUTER_BASE_URL` | `/openrouter/v1` |
| DeepSeek clients | `DEEPSEEK_BASE_URL` | `/deepseek/v1` |

Upstream auth headers (`Authorization`, `x-api-key`, `x-goog-api-key`) pass through untouched. `unleak` never logs or stores them.

## What gets detected

- **`.env` literal values:** auto-discovers `.env`, `.env.local`, `.env.development`, `.env.production`, `.env.staging`, `.env.test` (plus `--env-file`), including base64, base64url, and URL-encoded variants for values >= 12 chars.
- **Provider & infra credentials:** AWS access/secret keys, GCP API keys, GitHub PATs (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`, `github_pat_`), GitLab PATs, Stripe keys and webhook secrets, OpenAI, Anthropic, HuggingFace, Groq, xAI, Replicate, Slack tokens and webhooks, Discord webhooks, Twilio, SendGrid, Mailgun, Resend, npm, PyPI, Docker Hub, DigitalOcean, HashiCorp Vault, Linear, Supabase, Telegram bot, Shopify, Square, Grafana, Sentry DSN.
- **Structured secrets:** PEM private key blocks, header-validated JWTs, database/broker DSNs (`postgres://`, `mysql://`, `mongodb+srv://`, `redis://`, `amqps://`, `nats://`, `kafka://`, including passwords containing `@`), inline `Authorization: Bearer/Basic` headers.
- **Context-aware entropy:** catches unlabeled high-entropy values assigned to `password`, `secret`, `api_key`, `access_token`, `client_secret`, `signing_key`, etc., while filtering UUIDs, short git SHAs, SRI hashes, `${VARS}`, and common placeholders.
- **Opt-in PII (`--pii`):** email addresses, Luhn-validated credit cards, context-labeled SSNs, RFC1918 private IPv4 addresses. Add `--mask-hosts` to also mask hostnames inside DSNs.

## Configuration

Optional `.unleak.toml` in the project directory or `~/.config/unleak/config.toml`:

```toml
listen = "127.0.0.1:4949"
auto_dotenv = true
mask_encoded = true
mask_pii = false
mask_hosts = false
mask_entropy = true
entropy_threshold = 3.8
fail_closed = false
env_files = [".env.local", ".env.production"]
allowlist = ['^sk_test_allowed_.*']

[upstreams]
anthropic = "https://api.anthropic.com"
openai = "https://api.openai.com"
# custom = "http://localhost:11434"

[[rules]]
name = "acme_token"
pattern = 'acme_[a-z0-9]{24}'
category = "acme"
placeholder = "acme_unlk"
```

## Benchmarks

Measured with `make bench` on Apple M2 (`darwin/arm64`, Go 1.27.4, static binary `7.1 MB`):

| Benchmark | Time/op | Bytes/op | Allocs/op |
| --- | ---: | ---: | ---: |
| `BenchmarkTokenizeHit` | 27.84 ns | 0 B | 0 |
| `BenchmarkTokenizeMiss` | 24.92 ns | 0 B | 0 |
| `BenchmarkRestoreSSE` | 7.18 us | 37,651 B | 83 |
| `BenchmarkMaskRequest` (~5 KB payload) | 4.01 ms | 23,192 B | 11 |

When no secrets have been seen in a session (`vault.Len() == 0`), SSE responses bypass JSON parsing completely and stream line-by-line with immediate flush.

## Threat model and non-goals

What `unleak` protects against:
- Accidental leakage of `.env` values, credentials, private keys, DSNs, and optional PII in outbound LLM API payloads.
- Breaking prompt caching or agent tool-call syntax when redacting secrets.
- Secret leakage into local proxy logs (`/_unleak/stats` and `--audit` store metadata only).

What `unleak` does **not** protect against:
- An agent executing local shell commands (`curl`, `git push`, `cat ~/.ssh/id_rsa`) that exfiltrate data outside the configured LLM API base URL. Combine `unleak` with OS sandboxing if you run untrusted prompts.
- Arbitrary transformations invented by a model (for example, reversing or base64-encoding a placeholder inside its own reply before outputting it).
- Binary/image uploads (text and JSON payloads are inspected; non-text payloads pass through).

For security issues, see [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
