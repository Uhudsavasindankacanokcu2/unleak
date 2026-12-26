package detect

import (
	"bufio"
	"encoding/base64"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

var defaultDotEnvNames = []string{
	".env",
	".env.local",
	".env.development",
	".env.development.local",
	".env.production",
	".env.production.local",
	".env.staging",
	".env.test",
}

var safeEnvKeys = map[string]bool{
	"NODE_ENV":      true,
	"PORT":          true,
	"HOST":          true,
	"HOSTNAME":      true,
	"ENV":           true,
	"APP_ENV":       true,
	"RAILS_ENV":     true,
	"FLASK_ENV":     true,
	"GO_ENV":        true,
	"TZ":            true,
	"DEBUG":         true,
	"LOG_LEVEL":     true,
	"LOG_FORMAT":    true,
	"PWD":           true,
	"HOME":          true,
	"SHELL":         true,
	"LANG":          true,
	"LC_ALL":        true,
	"TERM":          true,
	"EDITOR":        true,
	"CI":            true,
	"REGION":        true,
	"AWS_REGION":    true,
	"APP_NAME":      true,
	"SERVICE_NAME":  true,
	"CHARSET":       true,
	"TIMEOUT":       true,
	"MAX_RETRIES":   true,
	"WORKERS":       true,
	"CONCURRENCY":   true,
	"LOG_DIR":       true,
	"DATA_DIR":      true,
	"CACHE_TTL":     true,
	"SESSION_TTL":   true,
	"API_VERSION":   true,
	"BUILD_NUMBER":  true,
	"GIT_SHA":       true,
	"COMMIT_SHA":    true,
	"FEATURE_FLAGS": true,
}

var safeEnvKeyPrefixes = []string{
	"PUBLIC_",
	"NEXT_PUBLIC_",
	"VITE_",
	"REACT_APP_",
	"NUXT_PUBLIC_",
}

// DotEnvEntry holds a literal secret extracted from a dotenv file or an
// encoded variant of that secret.
type DotEnvEntry struct {
	Value    string
	Category string
	Rule     string
}

// LoadDotEnvFiles parses dotenv files from baseDir (auto-discovered if
// explicitFiles is empty) and returns deduplicated literal entries sorted
// longest-first.
func LoadDotEnvFiles(baseDir string, explicitFiles []string, includeEncoded bool) ([]DotEnvEntry, int, error) {
	if baseDir == "" {
		baseDir = "."
	}

	var paths []string
	if len(explicitFiles) > 0 {
		for _, p := range explicitFiles {
			if !filepath.IsAbs(p) {
				p = filepath.Join(baseDir, p)
			}
			paths = append(paths, p)
		}
	} else {
		for _, name := range defaultDotEnvNames {
			p := filepath.Join(baseDir, name)
			if info, err := os.Stat(p); err == nil && !info.IsDir() {
				paths = append(paths, p)
			}
		}
	}

	seen := make(map[string]bool)
	var entries []DotEnvEntry
	filesLoaded := 0

	addEntry := func(val, category, rule string) {
		if len(val) < 6 || seen[val] {
			return
		}
		seen[val] = true
		entries = append(entries, DotEnvEntry{
			Value:    val,
			Category: category,
			Rule:     rule,
		})
	}

	for _, path := range paths {
		f, err := os.Open(path)
		if err != nil {
			if os.IsNotExist(err) && len(explicitFiles) == 0 {
				continue
			}
			return nil, filesLoaded, err
		}
		filesLoaded++

		scanner := bufio.NewScanner(f)
		// Allow very long single-line values (e.g., base64 certs or service account JSON).
		scanner.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
		for scanner.Scan() {
			key, val, ok := parseDotEnvLine(scanner.Text())
			if !ok {
				continue
			}
			if isSafeEnvKey(key) || isTrivialEnvValue(val) {
				continue
			}

			addEntry(val, "dotenv", "dotenv:"+key)

			if includeEncoded && len(val) >= 12 {
				b64Std := base64.StdEncoding.EncodeToString([]byte(val))
				addEntry(b64Std, "encoded_variant", "dotenv_b64:"+key)

				b64URL := base64.RawURLEncoding.EncodeToString([]byte(val))
				addEntry(b64URL, "encoded_variant", "dotenv_b64url:"+key)

				urlEnc := url.QueryEscape(val)
				if urlEnc != val {
					addEntry(urlEnc, "encoded_variant", "dotenv_url:"+key)
				}
			}
		}
		scanErr := scanner.Err()
		_ = f.Close()
		if scanErr != nil {
			return nil, filesLoaded, scanErr
		}
	}

	sort.Slice(entries, func(i, j int) bool {
		if len(entries[i].Value) != len(entries[j].Value) {
			return len(entries[i].Value) > len(entries[j].Value)
		}
		return entries[i].Value < entries[j].Value
	})

	return entries, filesLoaded, nil
}

func parseDotEnvLine(line string) (string, string, bool) {
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return "", "", false
	}
	if strings.HasPrefix(line, "export ") || strings.HasPrefix(line, "export\t") {
		line = strings.TrimSpace(line[len("export"):])
	}

	eq := strings.IndexByte(line, '=')
	if eq <= 0 {
		return "", "", false
	}
	key := strings.TrimSpace(line[:eq])
	if key == "" {
		return "", "", false
	}
	raw := strings.TrimSpace(line[eq+1:])
	if raw == "" {
		return "", "", false
	}

	var val string
	switch raw[0] {
	case '"':
		val = parseDoubleQuotedEnv(raw[1:])
	case '\'':
		if end := strings.IndexByte(raw[1:], '\''); end >= 0 {
			val = raw[1 : 1+end]
		} else {
			val = raw[1:]
		}
	default:
		if hash := strings.Index(raw, " #"); hash >= 0 {
			raw = raw[:hash]
		} else if hash := strings.Index(raw, "\t#"); hash >= 0 {
			raw = raw[:hash]
		}
		val = strings.TrimSpace(raw)
	}
	return key, val, val != ""
}

func parseDoubleQuotedEnv(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\\' && i+1 < len(s) {
			i++
			switch s[i] {
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case '"', '\\', '$':
				b.WriteByte(s[i])
			default:
				b.WriteByte('\\')
				b.WriteByte(s[i])
			}
			continue
		}
		if ch == '"' {
			break
		}
		b.WriteByte(ch)
	}
	return b.String()
}

func isSafeEnvKey(key string) bool {
	upper := strings.ToUpper(key)
	if safeEnvKeys[upper] {
		return true
	}
	for _, p := range safeEnvKeyPrefixes {
		if strings.HasPrefix(upper, p) {
			return true
		}
	}
	return false
}

func isTrivialEnvValue(val string) bool {
	trimmed := strings.TrimSpace(val)
	if len(trimmed) < 6 {
		return true
	}
	lower := strings.ToLower(trimmed)
	switch lower {
	case "true", "false", "null", "none", "nil", "undefined",
		"localhost", "127.0.0.1", "0.0.0.0", "development", "production",
		"staging", "testing", "debug", "info", "warn", "error", "trace",
		"changeme", "change_me", "replace_me", "your_key_here", "example",
		"placeholder", "todo", "secret", "password":
		return true
	}
	if strings.HasPrefix(lower, "http://localhost") ||
		strings.HasPrefix(lower, "http://127.0.0.1") ||
		strings.HasPrefix(lower, "https://localhost") {
		return true
	}
	if strings.HasPrefix(lower, "${") && strings.HasSuffix(lower, "}") {
		return true
	}
	if strings.HasPrefix(lower, "<") && strings.HasSuffix(lower, ">") {
		return true
	}
	allDigits := true
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < '0' || trimmed[i] > '9' {
			allDigits = false
			break
		}
	}
	return allDigits
}
