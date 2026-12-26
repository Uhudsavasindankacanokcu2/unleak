package runner

import (
	"bytes"
	"context"
	"runtime"
	"strings"
	"testing"

	"github.com/Uhudsavasindankacanokcu2/unleak/internal/config"
)

func TestApplyUpstreamEnvChains(t *testing.T) {
	cfg := config.Default()
	ApplyUpstreamEnvChains(&cfg, []string{
		"ANTHROPIC_BASE_URL=http://127.0.0.1:9000/anthropic/",
		"OPENAI_BASE_URL=https://router.example.com/v1/",
		"GEMINI_API_BASE_URL=https://gem.example.com",
	})
	if cfg.Upstreams["anthropic"] != "https://api.anthropic.com" {
		// Note: loopback /anthropic is skipped to prevent accidental self-loops.
		t.Fatalf("expected loopback /anthropic skipped, got %q", cfg.Upstreams["anthropic"])
	}
	if cfg.Upstreams["openai"] != "https://router.example.com" {
		t.Fatalf("expected /v1 stripped, got %q", cfg.Upstreams["openai"])
	}
	if cfg.Upstreams["gemini"] != "https://gem.example.com" {
		t.Fatalf("unexpected gemini upstream: %q", cfg.Upstreams["gemini"])
	}
}

func TestRunInjectsEnvAndPropagatesExitCode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell test uses /bin/sh")
	}

	var stdout, stderr bytes.Buffer
	cfg := config.Default()
	cfg.AutoDotEnv = false

	code, err := Run(context.Background(), Options{
		Config:  cfg,
		BaseDir: t.TempDir(),
		Command: []string{"/bin/sh", "-c", `echo "$ANTHROPIC_BASE_URL|$OPENAI_BASE_URL|$UNLEAK_ACTIVE"; exit 7`},
		Quiet:   true,
		Stdout:  &stdout,
		Stderr:  &stderr,
	})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if code != 7 {
		t.Fatalf("got exit code %d, want 7", code)
	}
	out := strings.TrimSpace(stdout.String())
	if !strings.Contains(out, "http://127.0.0.1:") || !strings.Contains(out, "/anthropic|") || !strings.HasSuffix(out, "|1") {
		t.Fatalf("unexpected injected env output: %q", out)
	}
}
