# Security Policy

## Reporting a vulnerability

If you find a secret masking miss, exfiltration sink guard bypass, MCP firewall issue, hook bypass, or crash in `unleak`, submit a private report via GitHub Security Advisories:

<https://github.com/Uhudsavasindankacanokcu2/unleak/security/advisories/new>

Include your `unleak version`, OS/architecture, a minimal synthetic reproduction (never real credentials), and expected vs actual output.

## Response & guarantees

I aim to acknowledge private reports within 72 hours. `unleak` binds to `127.0.0.1` by default, zeroes ephemeral session keys on clean shutdown, and logs metadata only in `/_unleak/stats` and `--audit` JSONL files.
