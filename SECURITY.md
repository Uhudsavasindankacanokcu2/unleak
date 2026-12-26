# Security Policy

## Reporting a vulnerability

If you find a secret leak bypass, exfiltration guard bypass, MCP firewall issue, hook bypass, or crash in `unleak`, please report it privately through GitHub Security Advisories for this repository instead of opening a public issue.

Include:
- `unleak version` and OS/architecture
- minimal synthetic reproduction payload (never send real credentials)
- expected vs actual masked, restored, or blocked output

You can expect an initial response within 72 hours.

## Security guarantees and boundaries

- `unleak` binds only to `127.0.0.1` by default (use explicit `--listen 0.0.0.0:4949` only inside isolated containers).
- Ephemeral session keys are generated with `crypto/rand` and zeroed on clean shutdown.
- Audit logs (`/_unleak/stats` and `--audit` JSONL) record metadata only: rule names, categories, placeholder tokens, exfil-block counts, and latency. Raw secret values and prompt bodies are never persisted.
- Exfiltration guard blocks restoring vault placeholders into external markdown image/link URLs, raw external HTTP/HTTPS URLs, and outbound shell egress commands.
- MCP tool schema pinning detects mid-session SHA-256 changes to tool name, description, or `inputSchema` and blocks modified tools.
- `unleak` is a local defense-in-depth layer. Processes bypassing the proxy, MCP wrapper, or installed hooks can still access local files directly.
