package hook

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const (
	gitBeginMarker = "# BEGIN UNLEAK"
	gitEndMarker   = "# END UNLEAK"
)

// InstallGitPreCommit installs an idempotent managed block into .git/hooks/pre-commit
// running `unleak scan --staged --exit-code`. Existing hooks are preserved.
func InstallGitPreCommit(repoRoot, binaryPath string, dryRun bool) (string, error) {
	if repoRoot == "" {
		repoRoot = "."
	}
	if binaryPath == "" {
		binaryPath = "unleak"
	}
	hookPath := filepath.Join(repoRoot, ".git", "hooks", "pre-commit")
	block := fmt.Sprintf("%s\n\"%s\" scan --staged --exit-code\n%s\n", gitBeginMarker, binaryPath, gitEndMarker)

	existing := ""
	if raw, err := os.ReadFile(hookPath); err == nil {
		existing = string(raw)
	} else if !os.IsNotExist(err) {
		return "", err
	}

	var updated string
	if start := strings.Index(existing, gitBeginMarker); start >= 0 {
		if end := strings.Index(existing[start:], gitEndMarker); end >= 0 {
			after := start + end + len(gitEndMarker)
			if after < len(existing) && existing[after] == '\n' {
				after++
			}
			updated = existing[:start] + block + existing[after:]
		} else {
			updated = existing[:start] + block
		}
	} else if existing == "" {
		updated = "#!/bin/sh\nset -e\n\n" + block
	} else {
		if !strings.HasSuffix(existing, "\n") {
			existing += "\n"
		}
		updated = existing + "\n" + block
	}

	if dryRun {
		return updated, nil
	}
	if err := os.MkdirAll(filepath.Dir(hookPath), 0o755); err != nil {
		return "", err
	}
	if err := os.WriteFile(hookPath, []byte(updated), 0o755); err != nil {
		return "", err
	}
	return updated, nil
}

// InstallCursorHooks merges an unleak hook entry into .cursor/hooks.json (or settingsPath).
func InstallCursorHooks(settingsPath, binaryPath string, protectFiles, dryRun bool) (string, error) {
	if settingsPath == "" {
		settingsPath = filepath.Join(".cursor", "hooks.json")
	}
	if binaryPath == "" {
		binaryPath = "unleak"
	}
	cmdStr := binaryPath + " hook claude-code"
	if protectFiles {
		cmdStr += " --protect-files"
	}

	root := map[string]any{"version": 1}
	if raw, err := os.ReadFile(settingsPath); err == nil && len(bytes.TrimSpace(raw)) > 0 {
		if err := json.Unmarshal(raw, &root); err != nil {
			return "", fmt.Errorf("parse %s: %w", settingsPath, err)
		}
	} else if err != nil && !os.IsNotExist(err) {
		return "", err
	}

	hooksMap, _ := root["hooks"].(map[string]any)
	if hooksMap == nil {
		hooksMap = make(map[string]any)
		root["hooks"] = hooksMap
	}

	addEntry := func(event string) {
		existing, _ := hooksMap[event].([]any)
		for _, item := range existing {
			if m, ok := item.(map[string]any); ok {
				if c, _ := m["command"].(string); strings.Contains(c, "unleak") && strings.Contains(c, "hook ") {
					m["command"] = cmdStr
					hooksMap[event] = existing
					return
				}
			}
		}
		hooksMap[event] = append(existing, map[string]any{"command": cmdStr})
	}
	addEntry("beforeShellExecution")

	formatted, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return "", err
	}
	formatted = append(formatted, '\n')

	if dryRun {
		return string(formatted), nil
	}
	if err := os.MkdirAll(filepath.Dir(settingsPath), 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(settingsPath, formatted, 0o600); err != nil {
		return "", err
	}
	return string(formatted), nil
}
