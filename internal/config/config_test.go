package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefault(t *testing.T) {
	cfg := Default()
	if cfg.ListenAddr != DefaultListenAddr {
		t.Fatalf("got listen %q, want %q", cfg.ListenAddr, DefaultListenAddr)
	}
	if !cfg.AutoDotEnv || !cfg.MaskEncodedVariants || !cfg.MaskEntropy {
		t.Fatalf("expected auto_dotenv, mask_encoded, and mask_entropy enabled by default")
	}
	if !cfg.ExfilGuard || !cfg.WatchEnv || !cfg.PinMCPTools {
		t.Fatalf("expected exfil_guard, watch_env, and pin_mcp_tools enabled by default")
	}
	if cfg.MaskPII || cfg.ProtectFiles {
		t.Fatalf("expected mask_pii and protect_files disabled by default")
	}
	if cfg.Upstreams["anthropic"] != "https://api.anthropic.com" {
		t.Fatalf("unexpected anthropic upstream: %q", cfg.Upstreams["anthropic"])
	}
}

func TestLoadTOML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".unleak.toml")
	content := `
# Local project configuration
listen = "127.0.0.1:5050"
auto_dotenv = false
mask_pii = true # inline comment
mask_hosts = true
fail_closed = true
exfil_guard = false
watch_env = false
pin_mcp_tools = false
protect_files = true
entropy_threshold = 4.2
max_body_bytes = 1048576
audit_max_entries = 250
env_files = [".env.prod", '.env.secret']
allowlist = ["^example_token_.*", 'DUMMY_[0-9]+']

[upstreams]
anthropic = "https://proxy.internal/anthropic/"
custom = "http://localhost:8080"

[[rules]]
name = "acme_key"
pattern = 'acme_[a-z0-9]{24}'
category = "acme_token"
placeholder = "acme_unlk_token"

[[rules]]
name = "internal_pat"
pattern = "ipat_[A-Z0-9]{16}"
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(path, dir)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if cfg.ListenAddr != "127.0.0.1:5050" {
		t.Fatalf("listen mismatch: %q", cfg.ListenAddr)
	}
	if cfg.AutoDotEnv {
		t.Fatalf("expected auto_dotenv=false")
	}
	if !cfg.MaskPII || !cfg.MaskHosts || !cfg.FailClosed || !cfg.ProtectFiles {
		t.Fatalf("expected boolean flags enabled")
	}
	if cfg.ExfilGuard || cfg.WatchEnv || cfg.PinMCPTools {
		t.Fatalf("expected overridden guard flags disabled")
	}
	if cfg.EntropyThreshold != 4.2 {
		t.Fatalf("entropy mismatch: %v", cfg.EntropyThreshold)
	}
	if cfg.MaxBodyBytes != 1048576 || cfg.AuditMaxEntries != 250 {
		t.Fatalf("int fields mismatch: %d %d", cfg.MaxBodyBytes, cfg.AuditMaxEntries)
	}
	if len(cfg.EnvFiles) != 2 || cfg.EnvFiles[0] != ".env.prod" || cfg.EnvFiles[1] != ".env.secret" {
		t.Fatalf("env_files mismatch: %#v", cfg.EnvFiles)
	}
	if len(cfg.Allowlist) != 2 || cfg.Allowlist[1] != `DUMMY_[0-9]+` {
		t.Fatalf("allowlist mismatch: %#v", cfg.Allowlist)
	}
	if cfg.Upstreams["anthropic"] != "https://proxy.internal/anthropic" {
		t.Fatalf("trailing slash not trimmed: %q", cfg.Upstreams["anthropic"])
	}
	if cfg.Upstreams["custom"] != "http://localhost:8080" {
		t.Fatalf("custom upstream mismatch: %q", cfg.Upstreams["custom"])
	}
	if len(cfg.Rules) != 2 {
		t.Fatalf("expected 2 rules, got %d", len(cfg.Rules))
	}
	if cfg.Rules[0].Category != "acme_token" || cfg.Rules[1].Category != "custom" {
		t.Fatalf("rule categories mismatch: %#v", cfg.Rules)
	}
}

func TestLoadAutoDiscoveryMissingOK(t *testing.T) {
	dir := t.TempDir()
	cfg, err := Load("", dir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if cfg.ListenAddr != DefaultListenAddr {
		t.Fatalf("unexpected default listen: %q", cfg.ListenAddr)
	}
}

func TestLoadInvalidTOML(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "bad.toml")
	if err := os.WriteFile(path, []byte("unknown_flag = true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, dir); err == nil {
		t.Fatalf("expected error for unknown key")
	}
}

func TestLoadScopedAllowlistRules(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".unleak.toml")
	content := `
[[allowlist_rules]]
paths = ["*_test.go", "testdata/**"]
rules = ["stripe_secret_key", "aws_access_key_id"]
pattern = "EXAMPLE|SelfTest"

[[allowlist_rules]]
paths = ["docs/*.md"]
rules = ["jwt"]
`
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path, dir)
	if err != nil {
		t.Fatalf("Load failed: %v", err)
	}
	if len(cfg.AllowlistRules) != 2 {
		t.Fatalf("expected 2 allowlist_rules, got %d", len(cfg.AllowlistRules))
	}
	if len(cfg.AllowlistRules[0].Paths) != 2 || cfg.AllowlistRules[0].Paths[1] != "testdata/**" {
		t.Fatalf("paths mismatch: %#v", cfg.AllowlistRules[0].Paths)
	}
	if len(cfg.AllowlistRules[0].Rules) != 2 || cfg.AllowlistRules[0].Pattern != "EXAMPLE|SelfTest" {
		t.Fatalf("rule/pattern mismatch: %#v", cfg.AllowlistRules[0])
	}
}
