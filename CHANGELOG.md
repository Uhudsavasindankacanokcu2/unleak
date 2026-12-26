# Changelog

## v0.1.0 - 2026-12-26

Initial public release.

- Zero-dependency Go local proxy (`unleak run`, `unleak proxy`, `unleak scan`, `unleak env`, `unleak test`).
- Session-scoped HMAC-SHA256 format-preserving vault (prompt-cache compatible across turns, key zeroed on exit).
- Automatic `.env` secret harvesting with base64, base64url, and URL-encoded variant detection.
- 35+ secret rules (AWS, GCP, GitHub, GitLab, Stripe, OpenAI, Anthropic, Slack, Discord, npm, PyPI, PEM private keys, JWTs, DB/broker DSNs, inline auth headers) plus context-aware high-entropy detection and opt-in PII rules (`--pii`).
- Chunk-boundary-safe streaming SSE restorer for Anthropic Messages (`text_delta`, `thinking_delta`, `input_json_delta`), OpenAI Chat Completions (`content`, `reasoning_content`, `tool_calls`), OpenAI Responses API, and Gemini SSE.
- Upstream base-URL chaining so `unleak` composes cleanly in front of existing routers and gateways.
- Metadata-only audit ring buffer and optional JSONL log (`--audit`).
