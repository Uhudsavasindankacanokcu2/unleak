package hook

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Uhudsavasindankacanokcu2/unleak/internal/detect"
	"github.com/Uhudsavasindankacanokcu2/unleak/internal/stream"
)

// Decision is returned by ProcessClaudeCodeHook.
type Decision struct {
	Block    bool   `json:"block,omitempty"`
	ExitCode int    `json:"-"`
	Reason   string `json:"reason,omitempty"`
	Output   []byte `json:"-"`
	Masked   int    `json:"masked,omitempty"`
}

var (
	sensitivePathRe = regexp.MustCompile(`(?i)(?:^|[\s"'/=:@(\[])(?:\.env(?:\.[a-z0-9_-]+)?|\.ssh/id_[a-z0-9_]+|\.aws/credentials|\.kube/config|\.gnupg(?:/|$)|\.netrc|\.npmrc|\.pypirc|/etc/shadow)(?:$|[\s"'/:);|&>])`)
	envDumpRe       = regexp.MustCompile(`(?i)(?:^|[;&|(\s])(?:printenv|env|export\s+-p)(?:\s|$|[|;&])`)
	netToolRe       = regexp.MustCompile(`(?i)\b(?:curl|wget|nc|ncat|netcat|scp|rsync|dig|nslookup|socat)\b|/dev/(?:tcp|udp)/|\bgh\s+gist\s+create\b`)
	encodePipeRe    = regexp.MustCompile(`(?i)\b(?:base64|xxd|od)\b`)
	scriptNetRe     = regexp.MustCompile(`(?i)\b(?:python3?|node|ruby|perl)\b[\s\S]*\b(?:urllib|requests\.(?:get|post|put)|http\.client|https?\.request|fetch\s*\(|socket\.)`)
	protectedReadRe = regexp.MustCompile(`(?i)(?:\.ssh/id_[a-z0-9_]+|\.aws/credentials|\.kube/config|\.gnupg(?:/|$)|\.netrc|/etc/shadow)(?:$|[\s"'/])`)
)

// ProcessClaudeCodeHook evaluates a Claude Code PreToolUse or PostToolUse hook
// JSON payload and returns a deterministic block decision (exit 2) or masked output.
func ProcessClaudeCodeHook(raw []byte, d *detect.Detector, protectFiles bool) (Decision, error) {
	var payload map[string]any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&payload); err != nil {
		return Decision{}, fmt.Errorf("decode hook payload: %w", err)
	}

	event, _ := payload["hook_event_name"].(string)
	toolName, _ := payload["tool_name"].(string)
	toolInput, _ := payload["tool_input"].(map[string]any)

	switch event {
	case "PreToolUse":
		return evalPreToolUse(toolName, toolInput, protectFiles), nil
	case "PostToolUse":
		if d == nil {
			return Decision{ExitCode: 0}, nil
		}
		respNode, ok := payload["tool_response"]
		if !ok {
			return Decision{ExitCode: 0}, nil
		}
		respBytes, err := json.Marshal(respNode)
		if err != nil {
			return Decision{ExitCode: 0}, nil
		}
		masked, findings, err := stream.MaskJSON(respBytes, d)
		if err != nil || len(findings) == 0 {
			return Decision{ExitCode: 0}, nil
		}
		var parsed any
		_ = json.Unmarshal(masked, &parsed)
		out, _ := json.Marshal(map[string]any{
			"hookEventName": "PostToolUse",
			"masked":        len(findings),
			"tool_response": parsed,
		})
		return Decision{ExitCode: 0, Masked: len(findings), Output: out}, nil
	default:
		return Decision{ExitCode: 0}, nil
	}
}

func evalPreToolUse(toolName string, toolInput map[string]any, protectFiles bool) Decision {
	lowerTool := strings.ToLower(toolName)

	if lowerTool == "bash" || lowerTool == "shell" {
		cmd, _ := toolInput["command"].(string)
		if cmd == "" {
			return Decision{ExitCode: 0}
		}
		if reason := checkBashExfil(cmd); reason != "" {
			out, _ := json.Marshal(map[string]any{
				"decision": "block",
				"reason":   "unleak: " + reason,
			})
			return Decision{
				Block:    true,
				ExitCode: 2,
				Reason:   reason,
				Output:   out,
			}
		}
		return Decision{ExitCode: 0}
	}

	if protectFiles && (lowerTool == "read" || lowerTool == "viewfile" || lowerTool == "view_file") {
		p, _ := toolInput["file_path"].(string)
		if p == "" {
			p, _ = toolInput["path"].(string)
		}
		if p != "" && protectedReadRe.MatchString(p) {
			reason := "blocked reading protected credential file " + filepath.Base(p)
			out, _ := json.Marshal(map[string]any{
				"decision": "block",
				"reason":   "unleak: " + reason,
			})
			return Decision{
				Block:    true,
				ExitCode: 2,
				Reason:   reason,
				Output:   out,
			}
		}
	}

	return Decision{ExitCode: 0}
}

func checkBashExfil(cmd string) string {
	// Normalize $IFS / ${IFS} obfuscation into spaces before matching.
	norm := strings.NewReplacer("${IFS}", " ", "$IFS", " ").Replace(cmd)
	hasSensitivePath := sensitivePathRe.MatchString(norm) && !isOnlyEnvExample(norm)
	hasEnvDump := envDumpRe.MatchString(norm)
	hasNet := netToolRe.MatchString(norm) || scriptNetRe.MatchString(norm)
	hasEncodedPipe := encodePipeRe.MatchString(norm) && strings.Contains(norm, "|")

	if hasSensitivePath && hasNet {
		return "blocked command combining sensitive file access with outbound network tool"
	}
	if hasSensitivePath && hasEncodedPipe && strings.Contains(strings.ToLower(norm), "http") {
		return "blocked encoded sensitive file exfiltration"
	}
	if hasEnvDump && hasNet {
		return "blocked command piping environment variables to outbound network tool"
	}
	return ""
}

func isOnlyEnvExample(cmd string) bool {
	if !strings.Contains(strings.ToLower(cmd), ".env.example") {
		return false
	}
	cleaned := strings.ReplaceAll(strings.ToLower(cmd), ".env.example", "")
	return !sensitivePathRe.MatchString(cleaned)
}

// InstallClaudeCodeHooks merges unleak PreToolUse and PostToolUse entries into
// settingsPath without removing existing user hooks. When dryRun is true it
// returns the formatted JSON preview without modifying disk.
func InstallClaudeCodeHooks(settingsPath, binaryPath string, protectFiles, dryRun bool) (string, error) {
	if settingsPath == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		settingsPath = filepath.Join(home, ".claude", "settings.json")
	}
	if binaryPath == "" {
		binaryPath = "unleak"
	}

	cmdStr := binaryPath + " hook claude-code"
	if protectFiles {
		cmdStr += " --protect-files"
	}

	root := make(map[string]any)
	raw, err := os.ReadFile(settingsPath)
	if err == nil && len(bytes.TrimSpace(raw)) > 0 {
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

	addMatcher := func(event, matcher string) {
		existing, _ := hooksMap[event].([]any)
		for _, item := range existing {
			m, ok := item.(map[string]any)
			if !ok {
				continue
			}
			innerHooks, _ := m["hooks"].([]any)
			for _, ih := range innerHooks {
				hm, ok := ih.(map[string]any)
				if ok {
					if c, _ := hm["command"].(string); strings.Contains(c, "hook claude-code") {
						hm["command"] = cmdStr
						hooksMap[event] = existing
						return
					}
				}
			}
		}
		entry := map[string]any{
			"matcher": matcher,
			"hooks": []any{
				map[string]any{
					"type":    "command",
					"command": cmdStr,
				},
			},
		}
		hooksMap[event] = append(existing, entry)
	}

	matcher := "Bash"
	if protectFiles {
		matcher = "Bash|Read"
	}
	addMatcher("PreToolUse", matcher)
	addMatcher("PostToolUse", "*")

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
	if len(raw) > 0 {
		bak := settingsPath + ".bak"
		if err := os.WriteFile(bak, raw, 0o600); err != nil {
			return "", fmt.Errorf("write backup %s: %w", bak, err)
		}
	}
	if err := os.WriteFile(settingsPath, formatted, 0o600); err != nil {
		return "", fmt.Errorf("write %s: %w", settingsPath, err)
	}
	return string(formatted), nil
}
