package baseline

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestBaselineDeterministicAcrossSessions(t *testing.T) {
	// Simulate two separate runs with different ephemeral HMAC vault placeholders.
	fp1 := Fingerprint("./pkg/cfg.go", "stripe_secret_key", `key := "sk_live_unlk_1111222233334444"`)
	fp2 := Fingerprint("pkg/cfg.go", "stripe_secret_key", `key := "sk_live_unlk_9999aaaabbbbcccc"`)
	if fp1 != fp2 {
		t.Fatalf("expected deterministic fingerprint across ephemeral tokens: %s != %s", fp1, fp2)
	}

	// A different line or rule produces a distinct fingerprint.
	fp3 := Fingerprint("pkg/cfg.go", "stripe_secret_key", `other := "sk_live_unlk_9999aaaabbbbcccc"`)
	if fp3 == fp1 {
		t.Fatalf("expected distinct fingerprint for different line context")
	}

	dir := t.TempDir()
	p := filepath.Join(dir, "baseline.json")
	if err := Save(p, []Entry{{File: "pkg/cfg.go", Rule: "stripe_secret_key", Fingerprint: fp1}}); err != nil {
		t.Fatal(err)
	}
	set, err := LoadSet(p)
	if err != nil {
		t.Fatal(err)
	}
	if !set[fp2] || set[fp3] {
		t.Fatalf("baseline lookup mismatch: fp2=%v fp3=%v", set[fp2], set[fp3])
	}
	if strings.Contains(fp1, "sk_live") {
		t.Fatalf("fingerprint must never contain raw secret text")
	}
}
