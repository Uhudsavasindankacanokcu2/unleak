package detect

import (
	"encoding/base64"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Uhudsavasindankacanokcu2/unleak/internal/config"
	"github.com/Uhudsavasindankacanokcu2/unleak/internal/vault"
)

func TestDetectorRulesAndRoundTrip(t *testing.T) {
	v := vault.MustNew()
	defer v.Close()

	cfg := config.Default()
	cfg.AutoDotEnv = false
	cfg.MaskPII = true
	cfg.MaskHosts = true

	d, _, err := New(v, cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	secrets := []string{
		"AKIA" + "IOSFODNN7EXAMPLE",
		"sk_" + "live_51RealLikeStripeKeyValue987654",
		"whsec_" + "1234567890abcdefghijklmnop",
		"ghp_" + "abcdefghijklmnopqrstuvwxyz0123456789",
		"github_pat_" + "11ABCDEFG0123456789_abcdefghijklmnop",
		"sk-ant-" + "api03-abcdefghijklmnopqrstuvwxyz123456",
		"sk-proj-" + "abcdefghijklmnopqrstuvwxyz123456",
		"AIza" + "SyD-ExampleKeyValue1234567890123456",
		"xoxb-" + "123456789012-1234567890123-abcdefghijkl",
		"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U",
		"-----BEGIN RSA PRIVATE " + "KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWe\n-----END RSA PRIVATE KEY-----",
		"appuser:s3cr3tP@ssword!",
		"alice.smith@acme-corp.io",
		"192.168.42.17",
		"4532-0151-1283-0366",
		"123-45-6789",
	}

	sample := strings.Join([]string{
		"aws=" + secrets[0],
		"stripe=" + secrets[1],
		"wh=" + secrets[2],
		"gh=" + secrets[3],
		"ghpat=" + secrets[4],
		"ant=" + secrets[5],
		"oai=" + secrets[6],
		"gcp=" + secrets[7],
		"slack=" + secrets[8],
		"jwt=" + secrets[9],
		secrets[10],
		"DATABASE_URL=postgres://" + secrets[11] + "@db.prod.acme.internal:5432/app",
		"email=" + secrets[12],
		"ip=" + secrets[13],
		"card=" + secrets[14],
		"ssn=" + secrets[15],
	}, "\n")

	masked, findings := d.MaskString(sample)
	if len(findings) < len(secrets) {
		t.Fatalf("expected at least %d findings, got %d", len(secrets), len(findings))
	}

	for _, s := range secrets {
		if strings.Contains(masked, s) {
			t.Errorf("secret leaked in masked output: %q", s)
		}
	}
	if strings.Contains(masked, "db.prod.acme.internal") {
		t.Errorf("expected DSN host masked when MaskHosts=true")
	}

	// Idempotency: masking already-masked output must produce zero new findings.
	maskedTwice, findings2 := d.MaskString(masked)
	if maskedTwice != masked || len(findings2) != 0 {
		t.Fatalf("expected idempotent masking, got %d new findings", len(findings2))
	}

	// Verify full restoration via vault pairs.
	restored := masked
	for _, p := range v.TokenPairs() {
		restored = strings.ReplaceAll(restored, p.Token, p.Original)
	}
	if restored != sample {
		t.Fatalf("round-trip mismatch:\ngot:\n%s\nwant:\n%s", restored, sample)
	}
}

func TestDotEnvAndEncodedVariants(t *testing.T) {
	dir := t.TempDir()
	rawSecret := "my-custom-opaque-vendor-secret+2026=="
	envContent := `
# Comment line
NODE_ENV=production
PORT=8080
NEXT_PUBLIC_SITE=https://example.com
export VENDOR_SECRET="` + rawSecret + `" # trailing comment
SHORT_KEY=abc
DUMMY=changeme
LOCAL=http://localhost:3000
`
	if err := os.WriteFile(filepath.Join(dir, ".env"), []byte(envContent), 0o600); err != nil {
		t.Fatal(err)
	}

	v := vault.MustNew()
	defer v.Close()
	cfg := config.Default()
	cfg.MaskEntropy = false

	d, n, err := New(v, cfg, dir)
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("expected 1 dotenv file loaded, got %d", n)
	}

	b64 := base64.StdEncoding.EncodeToString([]byte(rawSecret))
	urlEnc := url.QueryEscape(rawSecret)
	input := "NODE_ENV=production raw=" + rawSecret + " b64=" + b64 + " url=" + urlEnc

	masked, findings := d.MaskString(input)
	if len(findings) != 3 {
		t.Fatalf("expected 3 findings (raw, b64, url), got %d: %#v", len(findings), findings)
	}
	for _, leak := range []string{rawSecret, b64, urlEnc} {
		if strings.Contains(masked, leak) {
			t.Errorf("leaked %q in %q", leak, masked)
		}
	}
	if !strings.Contains(masked, "NODE_ENV=production") {
		t.Errorf("safe env key should remain untouched: %q", masked)
	}
}

func TestFalsePositiveSuppression(t *testing.T) {
	v := vault.MustNew()
	defer v.Close()
	cfg := config.Default()
	cfg.AutoDotEnv = false

	d, _, err := New(v, cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	benign := strings.Join([]string{
		`id = "550e8400-e29b-41d4-a716-446655440000"`,
		`commit = "a1b2c3d4e5f6a7b8c9d0"`,
		`password = "changeme_placeholder"`,
		`api_key = "your_api_key_here"`,
		`token = "${API_TOKEN}"`,
		`integrity = "sha256-47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU="`,
		`secret = process.env.MY_SECRET`,
		`const x = 42; return fmt.Sprintf("hello %s", name)`,
		`not_a_card = "1234-5678-9012-3456"`,
	}, "\n")

	masked, findings := d.MaskString(benign)
	if len(findings) != 0 || masked != benign {
		t.Fatalf("unexpected false positives: %#v\nmasked:\n%s", findings, masked)
	}
}

func TestAllowlistAndCustomRule(t *testing.T) {
	v := vault.MustNew()
	defer v.Close()
	cfg := config.Default()
	cfg.AutoDotEnv = false
	cfg.Allowlist = []string{`^sk_test_allowed`}
	cfg.Rules = []config.CustomRule{
		{
			Name:        "internal_key",
			Pattern:     `acmek_[a-z0-9]{16}`,
			Category:    "acme",
			Placeholder: "acmek_unlk",
		},
	}

	d, _, err := New(v, cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	input := "allow=sk_test_allowed123456789012345 custom=acmek_0123456789abcdef"
	masked, findings := d.MaskString(input)
	if !strings.Contains(masked, "sk_test_allowed123456789012345") {
		t.Fatalf("allowlisted key should stay unmasked: %q", masked)
	}
	if strings.Contains(masked, "acmek_0123456789abcdef") {
		t.Fatalf("custom key should be masked: %q", masked)
	}
	if len(findings) != 1 || findings[0].Rule != "internal_key" {
		t.Fatalf("unexpected findings: %#v", findings)
	}
}

func TestV11ProviderTokens(t *testing.T) {
	v := vault.MustNew()
	defer v.Close()
	cfg := config.Default()
	cfg.AutoDotEnv = false
	cfg.MaskEntropy = false

	d, _, err := New(v, cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	secrets := []string{
		"cfat" + "_0123456789abcdefghijklmnopqrstuvwxyz",
		"vercel" + "_0123456789abcdefghijklmnop",
		"fm2" + "_lJABCdef01234567890123456789012",
		"pscale_" + "tkn_0123456789abcdefghijklmnopqrstuvwxyz",
		"tskey-" + "auth-k0123456789abcdef-ABCDEF",
		"ops_" + "eyJ0eXAiOiJKV1QiLCJhbGciOiJSUzI1NiJ9abcdef0123456789",
		"AGE-SECRET-" + "KEY-1QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L0123456789ABCDEFGHJKLMNP",
		"cio" + "0123456789abcdef0123456789abcdef",
	}

	input := strings.Join(secrets, "\n") + "\nhttps://acct.blob.core.windows.net/c?sig=AbCdEfGhIjKlMnOpQrStUvWxYz0123456789%3D&sv=2022-11-02"
	masked, findings := d.MaskString(input)
	if len(findings) < len(secrets)+1 {
		t.Fatalf("expected >= %d findings, got %d: %#v", len(secrets)+1, len(findings), findings)
	}
	for _, s := range secrets {
		if strings.Contains(masked, s) {
			t.Errorf("v1.1 token leaked: %q", s)
		}
	}
	if strings.Contains(masked, "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789%3D") {
		t.Errorf("azure SAS sig leaked: %s", masked)
	}
}

func TestV13InfraConfigRules(t *testing.T) {
	v := vault.MustNew()
	defer v.Close()
	cfg := config.Default()
	cfg.AutoDotEnv = false
	cfg.MaskEntropy = false

	d, _, err := New(v, cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	kubeVal := strings.Repeat("A", 44) + "=="
	npmVal := "npm_" + strings.Repeat("b", 28)
	wgVal := strings.Repeat("C", 43) + "="

	input := strings.Join([]string{
		"client-key-data: " + kubeVal,
		"//registry.npmjs.org/:_auth" + "Token=" + npmVal,
		"PrivateKey = " + wgVal,
		"client-key-data: short",
		"PrivateKey = not-a-wg-key",
	}, "\n")

	masked, findings := d.MaskString(input)
	if len(findings) != 3 {
		t.Fatalf("expected 3 v1.3 findings, got %d: %#v", len(findings), findings)
	}
	for _, leak := range []string{kubeVal, npmVal, wgVal} {
		if strings.Contains(masked, leak) {
			t.Errorf("v1.3 config secret leaked: %q", leak)
		}
	}
	if !strings.Contains(masked, "client-key-data: short") {
		t.Errorf("short non-secret should remain untouched")
	}
}

func TestScopedAllowlistRules(t *testing.T) {
	v := vault.MustNew()
	defer v.Close()

	cfg := config.Default()
	cfg.AutoDotEnv = false
	cfg.AllowlistRules = []config.ScopedAllowRule{
		{
			Paths: []string{"*_test.go", "testdata/**"},
			Rules: []string{"stripe_secret_key"},
		},
		{
			Paths:   []string{"docs/*.md"},
			Pattern: "EXAMPLE",
		},
	}

	d, _, err := New(v, cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	stripe := "sk_" + "live_51ScopedAllowTestKey999999"
	aws := "AKIA" + "IOSFODNN7EXAMPLE"

	// Test file allows stripe_secret_key, still blocks aws_access_key_id.
	_, f1 := d.MaskStringForPath("internal/pay/pay_test.go", "s="+stripe+" a="+aws)
	if len(f1) != 1 || f1[0].Rule != "aws_access_key_id" {
		t.Fatalf("expected only aws_access_key_id in pay_test.go, got %#v", f1)
	}

	// Non-test file flags stripe_secret_key.
	_, f2 := d.MaskStringForPath("internal/pay/pay.go", "s="+stripe)
	if len(f2) != 1 || f2[0].Rule != "stripe_secret_key" {
		t.Fatalf("expected stripe_secret_key in pay.go, got %#v", f2)
	}

	// Nested testdata/** path matches.
	_, f3 := d.MaskStringForPath("testdata/fixtures/sample.txt", "s="+stripe)
	if len(f3) != 0 {
		t.Fatalf("expected testdata fixture allowed, got %#v", f3)
	}

	// docs/*.md allows EXAMPLE pattern.
	_, f4 := d.MaskStringForPath("docs/guide.md", "a="+aws)
	if len(f4) != 0 {
		t.Fatalf("expected EXAMPLE aws key allowed in docs/guide.md, got %#v", f4)
	}
}

func TestSingleLineJSONEscapedGCPServiceAccountPEM(t *testing.T) {
	v := vault.MustNew()
	defer v.Close()
	cfg := config.Default()
	cfg.AutoDotEnv = false

	d, _, err := New(v, cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	begin := "-----BEGIN " + "PRIVATE KEY-----"
	end := "-----END " + "PRIVATE KEY-----"
	// Synthetic key body (not a real key) with JSON-escaped newlines.
	body := "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDX"
	pem := begin + `\n` + body + `\n` + end + `\n`
	sample := `{"type":"service_account","project_id":"demo","private_key_id":"abc123","private_key":"` + pem + `","client_email":"svc@example.iam.gserviceaccount.com"}`

	masked, findings := d.MaskString(sample)

	var pemFindings []Finding
	for _, f := range findings {
		if f.Rule == "pem_private_key" {
			pemFindings = append(pemFindings, f)
		}
	}
	if len(pemFindings) != 1 {
		t.Fatalf("expected 1 pem_private_key finding, got %d: %#v", len(pemFindings), findings)
	}
	if strings.Contains(masked, body) || strings.Contains(masked, pem) {
		t.Fatalf("PEM block leaked in masked output: %s", masked)
	}
	if !strings.Contains(masked, "UNLK_PEM_") {
		t.Fatalf("expected PEM placeholder in masked output: %s", masked)
	}
	// Single-line JSON log must remain single-line (no real newlines injected).
	if strings.Contains(masked, "\n") {
		t.Fatalf("masked single-line JSON should not contain real newlines: %q", masked)
	}

	// Round trip must restore the original JSON-escaped PEM exactly.
	restored := masked
	for _, p := range v.TokenPairs() {
		restored = strings.ReplaceAll(restored, p.Token, p.Original)
	}
	if restored != sample {
		t.Fatalf("round-trip mismatch:\n got: %s\nwant: %s", restored, sample)
	}

	// Idempotency.
	masked2, findings2 := d.MaskString(masked)
	if masked2 != masked || len(findings2) != 0 {
		t.Fatalf("expected idempotent masking, got %d new findings: %#v", len(findings2), findings2)
	}
}

func BenchmarkMaskRequest(b *testing.B) {
	v := vault.MustNew()
	defer v.Close()
	cfg := config.Default()
	cfg.AutoDotEnv = false
	d, _, err := New(v, cfg, b.TempDir())
	if err != nil {
		b.Fatal(err)
	}

	payload := strings.Repeat("func handleRequest(ctx context.Context) error { return nil }\n", 80) +
		"\nSTRIPE_KEY=sk_" + "live_51RealLikeStripeKeyValue987654\n" +
		"DATABASE_URL=postgres://admin:supersecretpw@db.internal:5432/prod\n"

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_, _ = d.MaskString(payload)
	}
}
