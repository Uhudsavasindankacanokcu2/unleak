package baseline

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Entry stores a non-reversible SHA-256 fingerprint of a reviewed finding so
// raw secrets are never persisted to disk.
type Entry struct {
	File        string `json:"file"`
	Rule        string `json:"rule"`
	Fingerprint string `json:"fingerprint"`
}

// File is the JSON structure written by `unleak scan --write-baseline`.
type File struct {
	Version   int       `json:"version"`
	Generated time.Time `json:"generated_at"`
	Entries   []Entry   `json:"entries"`
}

var (
	unlkTokenRe = regexp.MustCompile(`(?:[a-z0-9_]+_)?unlk(?:_[a-z0-9]+)+`)
	pemTokenRe  = regexp.MustCompile(`UNLK_PEM_[0-9A-F]+`)
	jwtTokenRe  = regexp.MustCompile(`eyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+`)
)

// NormalizeMaskedLine strips ephemeral per-session HMAC placeholder suffixes so
// the SHA-256 baseline fingerprint is deterministic across separate scan runs
// without ever hashing or storing the raw secret value.
func NormalizeMaskedLine(maskedLine string) string {
	s := strings.TrimSpace(maskedLine)
	s = pemTokenRe.ReplaceAllString(s, "<UNLEAK_PEM>")
	s = jwtTokenRe.ReplaceAllString(s, "<UNLEAK_JWT>")
	s = unlkTokenRe.ReplaceAllString(s, "<UNLEAK_TOK>")
	return s
}

// Fingerprint returns a deterministic non-reversible SHA-256 digest identifying
// a finding by normalized file path, rule name, and redacted line shape.
func Fingerprint(file, rule, maskedLine string) string {
	normFile := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(file)), "./")
	shape := NormalizeMaskedLine(maskedLine)
	sum := sha256.Sum256([]byte("unleak-baseline-v1\x00" + normFile + "\x00" + strings.ToLower(rule) + "\x00" + shape))
	return hex.EncodeToString(sum[:])
}

// Save writes a deduplicated, sorted baseline JSON file to path.
func Save(path string, entries []Entry) error {
	seen := make(map[string]bool, len(entries))
	clean := make([]Entry, 0, len(entries))
	for _, e := range entries {
		if e.Fingerprint == "" || seen[e.Fingerprint] {
			continue
		}
		seen[e.Fingerprint] = true
		clean = append(clean, e)
	}
	sort.Slice(clean, func(i, j int) bool {
		if clean[i].File != clean[j].File {
			return clean[i].File < clean[j].File
		}
		if clean[i].Rule != clean[j].Rule {
			return clean[i].Rule < clean[j].Rule
		}
		return clean[i].Fingerprint < clean[j].Fingerprint
	})
	doc := File{
		Version:   1,
		Generated: time.Now().UTC(),
		Entries:   clean,
	}
	buf, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(buf, '\n'), 0o600)
}

// LoadSet reads path and returns a fast fingerprint lookup set.
func LoadSet(path string) (map[string]bool, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var doc File
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, err
	}
	set := make(map[string]bool, len(doc.Entries))
	for _, e := range doc.Entries {
		if e.Fingerprint != "" {
			set[e.Fingerprint] = true
		}
	}
	return set, nil
}
