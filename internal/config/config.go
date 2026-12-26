package config

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	DefaultListenAddr    = "127.0.0.1:4949"
	DefaultMaxBodyBytes  = 64 << 20 // 64 MiB
	DefaultAuditCapacity = 1000
	DefaultEntropyCutoff = 3.8
)

var DefaultUpstreams = map[string]string{
	"anthropic":  "https://api.anthropic.com",
	"openai":     "https://api.openai.com",
	"gemini":     "https://generativelanguage.googleapis.com",
	"openrouter": "https://openrouter.ai/api",
	"deepseek":   "https://api.deepseek.com",
}

// CustomRule defines a user-supplied regex rule loaded from TOML config.
type CustomRule struct {
	Name        string
	Pattern     string
	Category    string
	Placeholder string
}

// ScopedAllowRule suppresses detections only when a scanned file path, rule
// name, and/or matched value satisfy the configured predicates.
type ScopedAllowRule struct {
	Paths   []string
	Rules   []string
	Pattern string
}

// Config controls detection, vault formatting, proxy routing, and audit output.
type Config struct {
	ListenAddr          string
	AutoDotEnv          bool
	EnvFiles            []string
	MaskEncodedVariants bool
	MaskPII             bool
	MaskHosts           bool
	MaskEntropy         bool
	EntropyThreshold    float64
	FailClosed          bool
	ExfilGuard          bool
	WatchEnv            bool
	PinMCPTools         bool
	ProtectFiles        bool
	MaxBodyBytes        int64
	AuditFile           string
	AuditMaxEntries     int
	Allowlist           []string
	AllowlistRules      []ScopedAllowRule
	Upstreams           map[string]string
	DefaultUpstream     string
	Rules               []CustomRule
}

// Default returns a Config with zero-config defaults for local coding agents.
func Default() Config {
	ups := make(map[string]string, len(DefaultUpstreams))
	for k, v := range DefaultUpstreams {
		ups[k] = v
	}
	return Config{
		ListenAddr:          DefaultListenAddr,
		AutoDotEnv:          true,
		MaskEncodedVariants: true,
		MaskPII:             false,
		MaskHosts:           false,
		MaskEntropy:         true,
		EntropyThreshold:    DefaultEntropyCutoff,
		FailClosed:          false,
		ExfilGuard:          true,
		WatchEnv:            true,
		PinMCPTools:         true,
		ProtectFiles:        false,
		MaxBodyBytes:        DefaultMaxBodyBytes,
		AuditMaxEntries:     DefaultAuditCapacity,
		Upstreams:           ups,
	}
}

// Load merges optional global (~/.config/unleak/config.toml) and local
// (.unleak.toml) files into Default. Explicit path overrides auto-discovery.
func Load(explicitPath, baseDir string) (Config, error) {
	cfg := Default()

	if explicitPath != "" {
		if err := cfg.LoadFile(explicitPath); err != nil {
			return cfg, err
		}
		return cfg, nil
	}

	if home, err := os.UserHomeDir(); err == nil {
		globalPath := filepath.Join(home, ".config", "unleak", "config.toml")
		if err := cfg.loadIfExists(globalPath); err != nil {
			return cfg, err
		}
	}

	if baseDir == "" {
		baseDir = "."
	}
	localPath := filepath.Join(baseDir, ".unleak.toml")
	if err := cfg.loadIfExists(localPath); err != nil {
		return cfg, err
	}

	return cfg, nil
}

func (c *Config) loadIfExists(path string) error {
	_, err := os.Stat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return err
	}
	return c.LoadFile(path)
}

// LoadFile parses a minimal TOML subset into c.
// Supported constructs: comments, top-level keys, [upstreams], [[rules]],
// quoted strings, booleans, integers, floats, and string arrays.
func (c *Config) LoadFile(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return fmt.Errorf("open config %s: %w", path, err)
	}
	defer f.Close()

	if c.Upstreams == nil {
		c.Upstreams = make(map[string]string)
	}

	var section string
	var currentRule *CustomRule
	var currentAllow *ScopedAllowRule
	flushRule := func() {
		if currentRule != nil {
			if currentRule.Name != "" || currentRule.Pattern != "" {
				c.Rules = append(c.Rules, *currentRule)
			}
			currentRule = nil
		}
		if currentAllow != nil {
			if len(currentAllow.Paths) > 0 || len(currentAllow.Rules) > 0 || currentAllow.Pattern != "" {
				c.AllowlistRules = append(c.AllowlistRules, *currentAllow)
			}
			currentAllow = nil
		}
	}

	scanner := bufio.NewScanner(f)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := stripTOMLComment(scanner.Text())
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}

		if strings.HasPrefix(line, "[[") && strings.HasSuffix(line, "]]") {
			flushRule()
			name := strings.TrimSpace(line[2 : len(line)-2])
			switch name {
			case "rules":
				section = "rules"
				currentRule = &CustomRule{Category: "custom"}
			case "allowlist_rules":
				section = "allowlist_rules"
				currentAllow = &ScopedAllowRule{}
			default:
				return fmt.Errorf("%s:%d: unsupported array table [[%s]]", path, lineNo, name)
			}
			continue
		}

		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			flushRule()
			name := strings.TrimSpace(line[1 : len(line)-1])
			switch name {
			case "upstreams":
				section = "upstreams"
			default:
				return fmt.Errorf("%s:%d: unsupported table [%s]", path, lineNo, name)
			}
			continue
		}

		eq := strings.IndexByte(line, '=')
		if eq <= 0 {
			return fmt.Errorf("%s:%d: expected key = value", path, lineNo)
		}
		key := strings.TrimSpace(line[:eq])
		rawVal := strings.TrimSpace(line[eq+1:])
		for strings.HasPrefix(rawVal, "[") && !strings.HasSuffix(rawVal, "]") && scanner.Scan() {
			lineNo++
			cont := strings.TrimSpace(stripTOMLComment(scanner.Text()))
			if cont == "" {
				continue
			}
			rawVal += " " + cont
		}

		switch section {
		case "upstreams":
			val, err := parseTOMLString(rawVal)
			if err != nil {
				return fmt.Errorf("%s:%d: upstreams.%s: %w", path, lineNo, key, err)
			}
			c.Upstreams[strings.ToLower(key)] = strings.TrimRight(val, "/")
		case "rules":
			val, err := parseTOMLString(rawVal)
			if err != nil {
				return fmt.Errorf("%s:%d: rules.%s: %w", path, lineNo, key, err)
			}
			switch key {
			case "name":
				currentRule.Name = val
			case "pattern":
				currentRule.Pattern = val
			case "category":
				currentRule.Category = val
			case "placeholder":
				currentRule.Placeholder = val
			default:
				return fmt.Errorf("%s:%d: unknown rule key %q", path, lineNo, key)
			}
		case "allowlist_rules":
			switch key {
			case "paths":
				vals, err := parseTOMLStringArray(rawVal)
				if err != nil {
					return fmt.Errorf("%s:%d: allowlist_rules.paths: %w", path, lineNo, err)
				}
				currentAllow.Paths = vals
			case "rules":
				vals, err := parseTOMLStringArray(rawVal)
				if err != nil {
					return fmt.Errorf("%s:%d: allowlist_rules.rules: %w", path, lineNo, err)
				}
				currentAllow.Rules = vals
			case "pattern":
				val, err := parseTOMLString(rawVal)
				if err != nil {
					return fmt.Errorf("%s:%d: allowlist_rules.pattern: %w", path, lineNo, err)
				}
				currentAllow.Pattern = val
			default:
				return fmt.Errorf("%s:%d: unknown allowlist_rules key %q", path, lineNo, key)
			}
		default:
			if err := c.setTopLevel(key, rawVal); err != nil {
				return fmt.Errorf("%s:%d: %s: %w", path, lineNo, key, err)
			}
		}
	}
	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read config %s: %w", path, err)
	}
	flushRule()
	return nil
}

func (c *Config) setTopLevel(key, rawVal string) error {
	switch key {
	case "listen":
		v, err := parseTOMLString(rawVal)
		if err != nil {
			return err
		}
		c.ListenAddr = v
	case "default_upstream":
		v, err := parseTOMLString(rawVal)
		if err != nil {
			return err
		}
		c.DefaultUpstream = strings.TrimRight(v, "/")
	case "audit_file":
		v, err := parseTOMLString(rawVal)
		if err != nil {
			return err
		}
		c.AuditFile = v
	case "auto_dotenv":
		v, err := parseTOMLBool(rawVal)
		if err != nil {
			return err
		}
		c.AutoDotEnv = v
	case "mask_encoded":
		v, err := parseTOMLBool(rawVal)
		if err != nil {
			return err
		}
		c.MaskEncodedVariants = v
	case "mask_pii":
		v, err := parseTOMLBool(rawVal)
		if err != nil {
			return err
		}
		c.MaskPII = v
	case "mask_hosts":
		v, err := parseTOMLBool(rawVal)
		if err != nil {
			return err
		}
		c.MaskHosts = v
	case "mask_entropy":
		v, err := parseTOMLBool(rawVal)
		if err != nil {
			return err
		}
		c.MaskEntropy = v
	case "fail_closed":
		v, err := parseTOMLBool(rawVal)
		if err != nil {
			return err
		}
		c.FailClosed = v
	case "exfil_guard":
		v, err := parseTOMLBool(rawVal)
		if err != nil {
			return err
		}
		c.ExfilGuard = v
	case "watch_env":
		v, err := parseTOMLBool(rawVal)
		if err != nil {
			return err
		}
		c.WatchEnv = v
	case "pin_mcp_tools":
		v, err := parseTOMLBool(rawVal)
		if err != nil {
			return err
		}
		c.PinMCPTools = v
	case "protect_files":
		v, err := parseTOMLBool(rawVal)
		if err != nil {
			return err
		}
		c.ProtectFiles = v
	case "entropy_threshold":
		v, err := strconv.ParseFloat(rawVal, 64)
		if err != nil {
			return fmt.Errorf("invalid float %q", rawVal)
		}
		c.EntropyThreshold = v
	case "max_body_bytes":
		v, err := strconv.ParseInt(rawVal, 10, 64)
		if err != nil || v <= 0 {
			return fmt.Errorf("invalid positive integer %q", rawVal)
		}
		c.MaxBodyBytes = v
	case "audit_max_entries":
		v, err := strconv.Atoi(rawVal)
		if err != nil || v < 0 {
			return fmt.Errorf("invalid non-negative integer %q", rawVal)
		}
		c.AuditMaxEntries = v
	case "env_files":
		v, err := parseTOMLStringArray(rawVal)
		if err != nil {
			return err
		}
		c.EnvFiles = v
	case "allowlist":
		v, err := parseTOMLStringArray(rawVal)
		if err != nil {
			return err
		}
		c.Allowlist = v
	default:
		return fmt.Errorf("unknown key %q", key)
	}
	return nil
}

func stripTOMLComment(s string) string {
	var inSingle, inDouble, escaped bool
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble && ch == '\\' {
			escaped = true
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			continue
		}
		if ch == '#' && !inSingle && !inDouble {
			return s[:i]
		}
	}
	return s
}

func parseTOMLString(raw string) (string, error) {
	if len(raw) >= 2 && raw[0] == '"' && raw[len(raw)-1] == '"' {
		u, err := strconv.Unquote(raw)
		if err != nil {
			return "", fmt.Errorf("invalid double-quoted string: %w", err)
		}
		return u, nil
	}
	if len(raw) >= 2 && raw[0] == '\'' && raw[len(raw)-1] == '\'' {
		return raw[1 : len(raw)-1], nil
	}
	return "", fmt.Errorf("expected quoted string, got %q", raw)
}

func parseTOMLBool(raw string) (bool, error) {
	switch raw {
	case "true":
		return true, nil
	case "false":
		return false, nil
	default:
		return false, fmt.Errorf("expected true or false, got %q", raw)
	}
}

func parseTOMLStringArray(raw string) ([]string, error) {
	if len(raw) < 2 || raw[0] != '[' || raw[len(raw)-1] != ']' {
		return nil, fmt.Errorf("expected array [...], got %q", raw)
	}
	inner := strings.TrimSpace(raw[1 : len(raw)-1])
	if inner == "" {
		return nil, nil
	}

	var items []string
	var buf strings.Builder
	var inSingle, inDouble, escaped bool
	flush := func() error {
		part := strings.TrimSpace(buf.String())
		buf.Reset()
		if part == "" {
			return nil
		}
		s, err := parseTOMLString(part)
		if err != nil {
			return err
		}
		items = append(items, s)
		return nil
	}

	for i := 0; i < len(inner); i++ {
		ch := inner[i]
		if escaped {
			buf.WriteByte(ch)
			escaped = false
			continue
		}
		if inDouble && ch == '\\' {
			buf.WriteByte(ch)
			escaped = true
			continue
		}
		if ch == '"' && !inSingle {
			inDouble = !inDouble
			buf.WriteByte(ch)
			continue
		}
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
			buf.WriteByte(ch)
			continue
		}
		if ch == ',' && !inSingle && !inDouble {
			if err := flush(); err != nil {
				return nil, err
			}
			continue
		}
		buf.WriteByte(ch)
	}
	if inSingle || inDouble {
		return nil, errors.New("unterminated string in array")
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return items, nil
}
