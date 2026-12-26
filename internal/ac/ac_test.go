package ac

import (
	"fmt"
	"strings"
	"testing"
)

func TestBuildAndReplaceLongestFirst(t *testing.T) {
	m := Build([]Pattern{
		{Value: "secret", Category: "dotenv", Rule: "short"},
		{Value: "secret_token_prod", Category: "dotenv", Rule: "long"},
		{Value: "token_prod", Category: "dotenv", Rule: "mid"},
		{Value: "üñîçødé-key", Category: "dotenv", Rule: "utf8"},
		{Value: "", Category: "dotenv", Rule: "empty"},
	})

	if m.Len() != 4 {
		t.Fatalf("expected 4 unique non-empty patterns, got %d", m.Len())
	}

	in := "a=secret_token_prod b=secret c=üñîçødé-key d=clean"
	out, matches := m.ReplaceAll(in, func(p Pattern) string {
		return "<" + p.Rule + ">"
	})
	want := "a=<long> b=<short> c=<utf8> d=clean"
	if out != want {
		t.Fatalf("got %q, want %q", out, want)
	}
	if len(matches) != 3 {
		t.Fatalf("expected 3 matches, got %d", len(matches))
	}
}

func TestNoMatchZeroAllocPath(t *testing.T) {
	m := Build([]Pattern{
		{Value: "alpha_secret_123", Rule: "r1"},
		{Value: "beta_secret_456", Rule: "r2"},
	})
	in := "nothing sensitive in this line at all"
	out, matches := m.ReplaceAll(in, func(p Pattern) string {
		t.Fatalf("resolver should not be called on no match")
		return "X"
	})
	if out != in || matches != nil {
		t.Fatalf("unexpected change: %q %#v", out, matches)
	}
}

func TestResolveSkip(t *testing.T) {
	m := Build([]Pattern{
		{Value: "allowed_secret", Rule: "allow"},
		{Value: "blocked_secret", Rule: "block"},
	})
	out, matches := m.ReplaceAll("allowed_secret and blocked_secret", func(p Pattern) string {
		if p.Rule == "allow" {
			return ""
		}
		return "[MASKED]"
	})
	if out != "allowed_secret and [MASKED]" || len(matches) != 1 {
		t.Fatalf("unexpected skip output: %q %#v", out, matches)
	}
}

func TestEmptyMatcher(t *testing.T) {
	m := Build(nil)
	if m != nil || m.Len() != 0 {
		t.Fatalf("expected nil matcher")
	}
	out, matches := m.ReplaceAll("hello", func(p Pattern) string { return "X" })
	if out != "hello" || matches != nil {
		t.Fatalf("unexpected output: %q %#v", out, matches)
	}
}

func TestPrefixOverlapAndAdjacent(t *testing.T) {
	m := Build([]Pattern{
		{Value: "abc", Rule: "p1"},
		{Value: "abcdef", Rule: "p2"},
		{Value: "def", Rule: "p3"},
	})
	out, _ := m.ReplaceAll("abcdefabcdefabc", func(p Pattern) string {
		return "[" + p.Rule + "]"
	})
	if out != "[p2][p2][p1]" {
		t.Fatalf("got %q, want [p2][p2][p1]", out)
	}
}

func BenchmarkAC500Patterns(b *testing.B) {
	pats := make([]Pattern, 500)
	for i := range pats {
		pats[i] = Pattern{
			Value: fmt.Sprintf("env_secret_value_%04d_xyz987", i),
			Rule:  fmt.Sprintf("dotenv:KEY_%d", i),
		}
	}
	m := Build(pats)
	payload := strings.Repeat("func handle(ctx context.Context) error { return nil }\n", 80) +
		"\nA=env_secret_value_0242_xyz987\nB=env_secret_value_0499_xyz987\n"

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = m.ReplaceAll(payload, func(p Pattern) string {
			return "unlk_sec_0123456789abcdef"
		})
	}
}
