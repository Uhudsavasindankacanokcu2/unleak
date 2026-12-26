package vault

import (
	"fmt"
	"strings"
	"sync"
	"testing"
)

func TestDeterministicWithinSessionDistinctAcrossSessions(t *testing.T) {
	v1 := MustNew()
	v2 := MustNew()
	defer v1.Close()
	defer v2.Close()

	secret := "sk_" + "live_51ExampleSecretValue123456"
	t1a := v1.Tokenize("stripe_key", secret)
	t1b := v1.Tokenize("stripe_key", secret)
	t2 := v2.Tokenize("stripe_key", secret)

	if t1a != t1b {
		t.Fatalf("expected deterministic token within session: %q != %q", t1a, t1b)
	}
	if t1a == t2 {
		t.Fatalf("expected distinct tokens across sessions: both %q", t1a)
	}
	if !strings.HasPrefix(t1a, "sk_live_unlk_") {
		t.Fatalf("expected stripe prefix preserved, got %q", t1a)
	}
	if orig, ok := v1.Lookup(t1a); !ok || orig != secret {
		t.Fatalf("lookup failed: %q %v", orig, ok)
	}
}

func TestFormatPreservation(t *testing.T) {
	v := MustNew()
	defer v.Close()

	cases := []struct {
		category string
		original string
		check    func(string) bool
	}{
		{"aws_access_key", "AKIA" + "IOSFODNN7EXAMPLE", func(tok string) bool {
			return strings.HasPrefix(tok, "AKIAUNLK") && len(tok) == 20
		}},
		{"stripe_key", "rk_" + "live_abcdefghij1234567890", func(tok string) bool {
			return strings.HasPrefix(tok, "rk_live_unlk_")
		}},
		{"github_token", "ghp_" + "0123456789abcdefghijklmnopqrstuvwxyz", func(tok string) bool {
			return strings.HasPrefix(tok, "ghp_unlk")
		}},
		{"anthropic_key", "sk-ant-" + "api03-abcdef1234567890", func(tok string) bool {
			return strings.HasPrefix(tok, "sk-ant-unlk-")
		}},
		{"openai_key", "sk-proj-" + "abcdef1234567890", func(tok string) bool {
			return strings.HasPrefix(tok, "sk-proj-unlk-")
		}},
		{"gcp_key", "AIza" + "SyD-fake-key-value-12345678901234", func(tok string) bool {
			return strings.HasPrefix(tok, "AIzaUnlk")
		}},
		{"jwt", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.sig123", func(tok string) bool {
			return len(strings.Split(tok, ".")) == 3 && strings.HasPrefix(tok, "eyJ")
		}},
		{"pem_private_key", "-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----", func(tok string) bool {
			return strings.HasPrefix(tok, "-----BEGIN RSA PRIVATE KEY-----\nUNLK_PEM_") &&
				strings.HasSuffix(tok, "\n-----END RSA PRIVATE KEY-----")
		}},
		{"dsn_userinfo", "admin:supersecret", func(tok string) bool {
			return strings.HasPrefix(tok, "unlk_u_") && strings.Contains(tok, ":unlk_p_")
		}},
		{"email", "alice@company.com", func(tok string) bool {
			return strings.HasPrefix(tok, "unlk-") && strings.HasSuffix(tok, "@example.invalid")
		}},
		{"private_ip", "192.168.10.42", func(tok string) bool {
			return strings.HasPrefix(tok, "10.255.")
		}},
		{"credit_card", "4532-0151-1283-0366", func(tok string) bool {
			return strings.HasPrefix(tok, "4000-") && len(tok) == 19
		}},
	}

	for _, tc := range cases {
		tok := v.Tokenize(tc.category, tc.original)
		if !tc.check(tok) {
			t.Errorf("%s: unexpected token format %q for %q", tc.category, tok, tc.original)
		}
		if tok == tc.original {
			t.Errorf("%s: token matched original", tc.category)
		}
		if !LooksLikePlaceholder(tok) {
			t.Errorf("%s: LooksLikePlaceholder returned false for %q", tc.category, tok)
		}
	}
}

func TestTokenPairsSortedLongestFirst(t *testing.T) {
	v := MustNew()
	defer v.Close()

	v.Tokenize("email", "a@b.com")
	v.Tokenize("pem_private_key", "-----BEGIN OPENSSH PRIVATE KEY-----\nxyz\n-----END OPENSSH PRIVATE KEY-----")
	v.Tokenize("dotenv", "super_secret_env_value")

	pairs := v.TokenPairs()
	if len(pairs) != 3 {
		t.Fatalf("expected 3 pairs, got %d", len(pairs))
	}
	for i := 1; i < len(pairs); i++ {
		if len(pairs[i].Token) > len(pairs[i-1].Token) {
			t.Fatalf("pairs not sorted longest first: %d > %d", len(pairs[i].Token), len(pairs[i-1].Token))
		}
	}
}

func TestConcurrentAccessAndClose(t *testing.T) {
	v := MustNew()
	var wg sync.WaitGroup
	for g := 0; g < 8; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			for i := 0; i < 100; i++ {
				sec := fmt.Sprintf("secret_%d_%d", id, i%10)
				tok := v.Tokenize("dotenv", sec)
				if orig, ok := v.Lookup(tok); !ok || orig != sec {
					t.Errorf("concurrent lookup failed: got %q %v want %q", orig, ok, sec)
				}
			}
		}(g)
	}
	wg.Wait()

	if v.Len() != 80 {
		t.Fatalf("expected 80 entries, got %d", v.Len())
	}

	v.Close()
	if v.Len() != 0 {
		t.Fatalf("expected 0 entries after Close")
	}
	if v.TokenPairs() != nil {
		t.Fatalf("expected nil pairs after Close")
	}
}

func BenchmarkTokenizeHit(b *testing.B) {
	v := MustNew()
	defer v.Close()
	secret := "sk_" + "live_51ExampleSecretValue123456"
	_ = v.Tokenize("stripe_key", secret)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = v.Tokenize("stripe_key", secret)
	}
}

func BenchmarkTokenizeMiss(b *testing.B) {
	v := MustNew()
	defer v.Close()
	secrets := make([]string, 256)
	for i := range secrets {
		secrets[i] = fmt.Sprintf("sk_"+"live_bench_%08d_abcdef", i)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = v.Tokenize("stripe_key", secrets[i%len(secrets)])
	}
}
