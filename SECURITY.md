# Security Policy

## Reporting a vulnerability

If you find a secret leak bypass, proxy handling flaw, or crash in `unleak`, please report it privately through GitHub Security Advisories for this repository instead of opening a public issue.

Include:
- `unleak version` and OS/architecture
- minimal synthetic reproduction payload (never send real credentials)
- expected vs actual masked or restored output

You can expect an initial response within 72 hours.

## Security guarantees and boundaries

- `unleak` binds only to `127.0.0.1` by default.
- Ephemeral session keys are generated with `crypto/rand` and zeroed on clean shutdown.
- Audit logs (`/_unleak/stats` and `--audit` JSONL) record metadata only: rule names, categories, placeholder tokens, and latency. Raw secret values and prompt bodies are never persisted.
- `unleak` is a local defense-in-depth proxy for outbound API traffic. It does not intercept traffic that bypasses the proxy URL or prevent local shell commands executed by an agent from accessing secrets directly.
