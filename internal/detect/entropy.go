package detect

import (
	"math"
	"regexp"
	"strings"
)

var (
	uuidRe     = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	hexOnlyRe  = regexp.MustCompile(`(?i)^[0-9a-f]{16,128}$`)
	sriHashRe  = regexp.MustCompile(`^(?:sha256|sha384|sha512)-[A-Za-z0-9+/=]{32,}$`)
	templateRe = regexp.MustCompile(`^(?:\$\{.+\}|<.+>|\{\{.+\}\}|%[A-Z_]+%)$`)
	fillOnlyRe = regexp.MustCompile(`^[xX*.-]{6,}$`)
)

func isRepeatedOrFill(s string) bool {
	if fillOnlyRe.MatchString(s) {
		return true
	}
	if len(s) >= 6 {
		first := s[0]
		allSame := true
		for i := 1; i < len(s); i++ {
			if s[i] != first {
				allSame = false
				break
			}
		}
		if allSame {
			return true
		}
	}
	return false
}

// ShannonEntropy returns the Shannon entropy in bits per byte for s.
func ShannonEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}
	var counts [256]int
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
	}
	total := float64(len(s))
	var ent float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / total
		ent -= p * math.Log2(p)
	}
	return ent
}

// isLikelyPlaceholder returns true for documentation placeholders, hashes,
// UUIDs, paths, and other common false positives in source code.
func isLikelyPlaceholder(val string) bool {
	if len(val) < 12 {
		return true
	}
	if uuidRe.MatchString(val) || sriHashRe.MatchString(val) || templateRe.MatchString(val) || isRepeatedOrFill(val) {
		return true
	}
	lower := strings.ToLower(val)
	for _, marker := range []string{
		"changeme",
		"change_me",
		"replace_me",
		"replace-me",
		"your_api_key",
		"your-api-key",
		"your_secret",
		"your-secret",
		"your_token",
		"your-token",
		"your_password",
		"example_key",
		"example_secret",
		"example_token",
		"dummy_secret",
		"fake_secret",
		"test_secret",
		"placeholder",
		"insert_key",
		"xxxxxxxx",
		"0123456789abcdef",
		"abcdefghijklmnop",
		"process.env.",
		"os.getenv",
		"os.environ",
	} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	// File paths or module import specifiers are rarely secrets.
	if strings.HasPrefix(val, "./") || strings.HasPrefix(val, "../") || strings.HasPrefix(val, "/") {
		return true
	}
	// Pure lowercase words or snake_case identifiers with no digits look like config names.
	hasDigit := false
	hasUpper := false
	for i := 0; i < len(val); i++ {
		ch := val[i]
		if ch >= '0' && ch <= '9' {
			hasDigit = true
		} else if ch >= 'A' && ch <= 'Z' {
			hasUpper = true
		}
	}
	if !hasDigit && !hasUpper {
		return true
	}
	// Pure short hex without context is often a git commit SHA; keep only long hex (>= 32).
	if hexOnlyRe.MatchString(val) && len(val) < 32 {
		return true
	}
	return false
}
