package mcp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestWrapAndUnwrapConfigIdempotent(t *testing.T) {
	orig := `{
  "mcpServers": {
    "fs": {
      "command": "npx",
      "args": ["-y", "@modelcontextprotocol/server-filesystem", "."],
      "env": {"NODE_ENV": "production"}
    },
    "remote": {
      "url": "http://127.0.0.1:9000/mcp"
    }
  },
  "customKey": true
}
`
	// First wrap.
	w1, err := WrapConfigJSON([]byte(orig), WrapConfigOptions{Lockfile: ".unleak-mcp.lock"})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(w1.Wrapped, []string{"fs"}) {
		t.Fatalf("expected wrapped=[fs], got %v", w1.Wrapped)
	}
	if !reflect.DeepEqual(w1.Skipped, []string{"remote"}) {
		t.Fatalf("expected skipped=[remote], got %v", w1.Skipped)
	}

	// Second wrap must be idempotent.
	w2, err := WrapConfigJSON(w1.Output, WrapConfigOptions{Lockfile: ".unleak-mcp.lock"})
	if err != nil {
		t.Fatal(err)
	}
	if len(w2.Wrapped) != 0 {
		t.Fatalf("expected second wrap to skip already wrapped server, got %v", w2.Wrapped)
	}

	// Unwrap must restore command, args, env, and unrelated keys.
	u, err := WrapConfigJSON(w1.Output, WrapConfigOptions{Unwrap: true})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(u.Unwrapped, []string{"fs"}) {
		t.Fatalf("expected unwrapped=[fs], got %v", u.Unwrapped)
	}

	var parsed struct {
		CustomKey  bool `json:"customKey"`
		MCPServers map[string]struct {
			Command string            `json:"command"`
			Args    []string          `json:"args"`
			Env     map[string]string `json:"env"`
			URL     string            `json:"url"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal(u.Output, &parsed); err != nil {
		t.Fatal(err)
	}
	if !parsed.CustomKey {
		t.Fatalf("customKey lost during roundtrip")
	}
	fs := parsed.MCPServers["fs"]
	if fs.Command != "npx" || !reflect.DeepEqual(fs.Args, []string{"-y", "@modelcontextprotocol/server-filesystem", "."}) {
		t.Fatalf("fs server not restored cleanly: %+v", fs)
	}
	if fs.Env["NODE_ENV"] != "production" {
		t.Fatalf("env lost: %+v", fs.Env)
	}
	if parsed.MCPServers["remote"].URL != "http://127.0.0.1:9000/mcp" {
		t.Fatalf("remote entry mutated: %+v", parsed.MCPServers["remote"])
	}

	// Verify file write helper respects dry-run and writes atomically otherwise.
	p := filepath.Join(t.TempDir(), ".mcp.json")
	if err := os.WriteFile(p, []byte(orig), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := WrapConfigFile(p, WrapConfigOptions{}, true); err != nil {
		t.Fatal(err)
	}
	afterDry, _ := os.ReadFile(p)
	if string(afterDry) != orig {
		t.Fatalf("dry-run modified file")
	}
	if _, err := WrapConfigFile(p, WrapConfigOptions{}, false); err != nil {
		t.Fatal(err)
	}
	afterWrite, _ := os.ReadFile(p)
	if string(afterWrite) == orig {
		t.Fatalf("expected file to be updated")
	}
}
