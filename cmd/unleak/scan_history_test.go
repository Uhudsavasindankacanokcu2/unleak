package main

import (
	"strings"
	"testing"

	"github.com/Uhudsavasindankacanokcu2/unleak/internal/config"
	"github.com/Uhudsavasindankacanokcu2/unleak/internal/detect"
	"github.com/Uhudsavasindankacanokcu2/unleak/internal/vault"
)

func TestScanGitHistoryDiffAndScopedAllowlist(t *testing.T) {
	v := vault.MustNew()
	defer v.Close()

	cfg := config.Default()
	cfg.AutoDotEnv = false
	cfg.AllowlistRules = []config.ScopedAllowRule{
		{
			Paths: []string{"*_test.go"},
			Rules: []string{"github_token"},
		},
	}
	d, _, err := detect.New(v, cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	tok := "ghp_" + "0123456789abcdefghijklmnopqrstuvwxyz"
	diff := strings.Join([]string{
		"commit 1234567890abcdef1234567890abcdef12345678",
		"Author: dev <dev@example.com>",
		"+++ b/internal/foo_test.go",
		"@@ -0,0 +1,1 @@",
		`+tok := "` + tok + `"`,
		"+++ b/cmd/app/config.go",
		"@@ -10,0 +11,1 @@",
		`+tok := "` + tok + `"`,
	}, "\n")

	var rep scanReport
	scanGitHistoryDiff([]byte(diff), d, &rep)
	if rep.FilesScanned != 2 {
		t.Fatalf("expected 2 files scanned in history diff, got %d", rep.FilesScanned)
	}
	if len(rep.Findings) != 1 {
		t.Fatalf("expected 1 finding (test file allowlisted, prod file flagged), got %d: %#v", len(rep.Findings), rep.Findings)
	}
	if rep.Findings[0].File != "12345678:cmd/app/config.go" || rep.Findings[0].Line != 11 {
		t.Fatalf("unexpected finding location: %#v", rep.Findings[0])
	}
}
