package vault

import (
	"crypto/rand"
	"fmt"
	"sort"
	"strings"
	"sync"
)

// Pair maps a synthetic placeholder token back to its original secret value.
type Pair struct {
	Token    string
	Original string
}

// Vault is a session-scoped bidirectional store mapping secrets to
// deterministic, format-preserving placeholders using an ephemeral HMAC key.
type Vault struct {
	mu          sync.RWMutex
	key         []byte
	origToToken map[string]string
	tokenToOrig map[string]string
	closed      bool
}

// New creates a Vault backed by a freshly generated 256-bit random key.
func New() (*Vault, error) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return nil, fmt.Errorf("generate vault key: %w", err)
	}
	return &Vault{
		key:         key,
		origToToken: make(map[string]string),
		tokenToOrig: make(map[string]string),
	}, nil
}

// MustNew returns a new Vault or panics if crypto/rand fails.
func MustNew() *Vault {
	v, err := New()
	if err != nil {
		panic(err)
	}
	return v
}

// Tokenize returns a deterministic placeholder for original within this session.
// If original was already tokenized, the same placeholder is returned so LLM
// prompt caches remain valid across turns.
func (v *Vault) Tokenize(category, original string) string {
	return v.TokenizeWithPrefix(category, original, "")
}

// TokenizeWithPrefix works like Tokenize but allows custom rules to specify a
// readable placeholder prefix.
func (v *Vault) TokenizeWithPrefix(category, original, customPrefix string) string {
	if original == "" {
		return ""
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	if v.closed {
		return "[unlk_redacted]"
	}
	if tok, ok := v.origToToken[original]; ok {
		return tok
	}

	for counter := uint32(0); ; counter++ {
		digest := deriveDigest(v.key, category, original, counter)
		var tok string
		if customPrefix != "" {
			tok = fmt.Sprintf("%s_%x", strings.TrimRight(customPrefix, "_"), digest[:6])
		} else {
			tok = formatToken(category, original, digest)
		}
		if existing, taken := v.tokenToOrig[tok]; !taken || existing == original {
			v.origToToken[original] = tok
			v.tokenToOrig[tok] = original
			return tok
		}
	}
}

// Lookup returns the original value for token if present.
func (v *Vault) Lookup(token string) (string, bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	orig, ok := v.tokenToOrig[token]
	return orig, ok
}

// Len returns the number of distinct secrets stored in the vault.
func (v *Vault) Len() int {
	v.mu.RLock()
	defer v.mu.RUnlock()
	return len(v.tokenToOrig)
}

// TokenPairs returns a snapshot of all token-to-original pairs sorted by
// descending token length to avoid prefix collisions during replacement.
func (v *Vault) TokenPairs() []Pair {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if len(v.tokenToOrig) == 0 {
		return nil
	}
	pairs := make([]Pair, 0, len(v.tokenToOrig))
	for tok, orig := range v.tokenToOrig {
		pairs = append(pairs, Pair{Token: tok, Original: orig})
	}
	sort.Slice(pairs, func(i, j int) bool {
		if len(pairs[i].Token) != len(pairs[j].Token) {
			return len(pairs[i].Token) > len(pairs[j].Token)
		}
		return pairs[i].Token < pairs[j].Token
	})
	return pairs
}

// Close zeros the session key in memory and drops all mappings.
func (v *Vault) Close() {
	v.mu.Lock()
	defer v.mu.Unlock()
	for i := range v.key {
		v.key[i] = 0
	}
	v.key = nil
	v.origToToken = nil
	v.tokenToOrig = nil
	v.closed = true
}
