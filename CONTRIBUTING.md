# Contributing

`unleak` stays intentionally small and zero-dependency (Go standard library only).

## Local checks

```sh
gofmt -w .
go vet ./...
go test -race ./...
go build -o unleak ./cmd/unleak && ./unleak test
```

## Adding a detector rule

1. Add the rule in `internal/detect/detector.go` with a tight, bounded regex (avoid catastrophic backtracking).
2. Add a realistic synthetic positive test and at least one false-positive check in `internal/detect/detector_test.go`.
3. Confirm round-trip safety with `unleak test` and `go test -race ./internal/stream`.
4. Do not add third-party dependencies to `go.mod`.
