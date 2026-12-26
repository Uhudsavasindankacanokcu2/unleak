# Contributing

`unleak` stays intentionally small and zero-dependency (`go.mod` uses the Go standard library only).

## Layout

- `internal/ac/` — Byte-level Aho-Corasick matcher for `.env` literals and encoded variants
- `internal/detect/` — Provider/infra secret rules, context-aware entropy, optional PII
- `internal/vault/` — Ephemeral HMAC-SHA256 format-preserving placeholder vault
- `internal/stream/` — Chunk-boundary-safe SSE restorer and exfiltration sink guard
- `internal/proxy/` — Reverse proxy, hot reload, metadata audit log, and `/_unleak/ui`
- `internal/mcp/` — Stdio and Streamable HTTP/SSE MCP firewall with schema pinning
- `internal/hook/` — Claude Code, Cursor, and git pre-commit hook installers

## Local checks

```sh
gofmt -w .
go vet ./...
go test -race ./...
go test -fuzz=FuzzCheckExfilSink -fuzztime=5s ./internal/stream
go build -o unleak ./cmd/unleak && ./unleak test
```

When adding a detector rule, include both synthetic positive and false-positive test cases. Check `good first issue` / `help wanted` issues for open work.
