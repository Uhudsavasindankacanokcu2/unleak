package mcp

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// WrapResult describes the outcome of wrapping or unwrapping an MCP JSON config.
type WrapResult struct {
	Path      string   `json:"path"`
	Wrapped   []string `json:"wrapped,omitempty"`
	Unwrapped []string `json:"unwrapped,omitempty"`
	Skipped   []string `json:"skipped,omitempty"`
	Output    []byte   `json:"-"`
}

// WrapConfigOptions controls idempotent MCP client config wrapping.
type WrapConfigOptions struct {
	Unwrap   bool
	Lockfile string
}

// DefaultMCPConfigPath resolves the target config path for known MCP clients.
func DefaultMCPConfigPath(client string) (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	switch strings.ToLower(strings.TrimSpace(client)) {
	case "", "local":
		return ".mcp.json", nil
	case "cursor":
		return filepath.Join(home, ".cursor", "mcp.json"), nil
	case "claude-desktop", "claude":
		return filepath.Join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json"), nil
	default:
		return "", fmt.Errorf("unknown client %q (expected local, cursor, or claude-desktop)", client)
	}
}

// WrapConfigJSON idempotently wraps (or unwraps) stdio entries inside an
// {"mcpServers": {...}} JSON document so they pass through `unleak mcp --`.
// HTTP/SSE entries (with "url" and no "command") and non-server keys are preserved verbatim.
func WrapConfigJSON(raw []byte, opts WrapConfigOptions) (WrapResult, error) {
	var res WrapResult
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return res, fmt.Errorf("parse mcp config: %w", err)
	}
	serversRaw, ok := doc["mcpServers"]
	if !ok {
		return res, fmt.Errorf("config missing \"mcpServers\" object")
	}
	var servers map[string]json.RawMessage
	if err := json.Unmarshal(serversRaw, &servers); err != nil {
		return res, fmt.Errorf("parse \"mcpServers\": %w", err)
	}

	names := make([]string, 0, len(servers))
	for name := range servers {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		var entry map[string]any
		if err := json.Unmarshal(servers[name], &entry); err != nil {
			res.Skipped = append(res.Skipped, name)
			continue
		}
		cmd, hasCmd := entry["command"].(string)
		if !hasCmd || strings.TrimSpace(cmd) == "" {
			res.Skipped = append(res.Skipped, name)
			continue
		}
		args := anySliceToStrings(entry["args"])

		if opts.Unwrap {
			origCmd, origArgs, wrapped := unwrapArgs(cmd, args)
			if !wrapped {
				res.Skipped = append(res.Skipped, name)
				continue
			}
			entry["command"] = origCmd
			entry["args"] = origArgs
			b, err := json.Marshal(entry)
			if err != nil {
				return res, err
			}
			servers[name] = b
			res.Unwrapped = append(res.Unwrapped, name)
			continue
		}

		if isAlreadyWrapped(cmd, args) {
			res.Skipped = append(res.Skipped, name)
			continue
		}
		newArgs := []string{"mcp"}
		if opts.Lockfile != "" {
			newArgs = append(newArgs, "--lockfile", opts.Lockfile)
		}
		newArgs = append(newArgs, "--", cmd)
		newArgs = append(newArgs, args...)
		entry["command"] = "unleak"
		entry["args"] = newArgs
		b, err := json.Marshal(entry)
		if err != nil {
			return res, err
		}
		servers[name] = b
		res.Wrapped = append(res.Wrapped, name)
	}

	updatedServers, err := json.Marshal(servers)
	if err != nil {
		return res, err
	}
	doc["mcpServers"] = updatedServers
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return res, err
	}
	res.Output = append(out, '\n')
	return res, nil
}

// WrapConfigFile reads path, transforms it, and writes atomically unless dryRun is true.
func WrapConfigFile(path string, opts WrapConfigOptions, dryRun bool) (WrapResult, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return WrapResult{Path: path}, err
	}
	res, err := WrapConfigJSON(raw, opts)
	res.Path = path
	if err != nil || dryRun {
		return res, err
	}
	if len(res.Wrapped) == 0 && len(res.Unwrapped) == 0 {
		return res, nil
	}
	mode := os.FileMode(0o600)
	if fi, serr := os.Stat(path); serr == nil {
		mode = fi.Mode().Perm()
	}
	tmp := path + ".unleak.tmp"
	if err := os.WriteFile(tmp, res.Output, mode); err != nil {
		return res, err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return res, err
	}
	return res, nil
}

func isAlreadyWrapped(cmd string, args []string) bool {
	base := filepath.Base(cmd)
	return base == "unleak" && len(args) > 0 && args[0] == "mcp"
}

func unwrapArgs(cmd string, args []string) (origCmd string, origArgs []string, ok bool) {
	if !isAlreadyWrapped(cmd, args) {
		return "", nil, false
	}
	sep := -1
	for i := 1; i < len(args); i++ {
		if args[i] == "--" {
			sep = i
			break
		}
	}
	if sep < 0 || sep+1 >= len(args) {
		return "", nil, false
	}
	return args[sep+1], append([]string{}, args[sep+2:]...), true
}

func anySliceToStrings(v any) []string {
	arr, ok := v.([]any)
	if !ok {
		return nil
	}
	out := make([]string, 0, len(arr))
	for _, item := range arr {
		if s, ok := item.(string); ok {
			out = append(out, s)
		}
	}
	return out
}
