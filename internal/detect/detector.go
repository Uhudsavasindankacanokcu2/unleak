package detect

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/Uhudsavasindankacanokcu2/unleak/internal/ac"
	"github.com/Uhudsavasindankacanokcu2/unleak/internal/config"
	"github.com/Uhudsavasindankacanokcu2/unleak/internal/vault"
)

// Finding describes a masked item without ever retaining the raw secret value.
type Finding struct {
	Rule        string `json:"rule"`
	Category    string `json:"category"`
	Placeholder string `json:"placeholder"`
	Line        int    `json:"line,omitempty"`
}

type regexRule struct {
	name        string
	category    string
	re          *regexp.Regexp
	group       int
	placeholder string
	hints       []string
	lowerHints  []string
	validate    func(string) bool
}

func hasAnyHint(s string, hints []string) bool {
	if len(hints) == 0 {
		return true
	}
	for _, h := range hints {
		if strings.Contains(s, h) {
			return true
		}
	}
	return false
}

type scopedAllowRule struct {
	paths   []string
	rules   map[string]bool
	pattern *regexp.Regexp
}

// Detector applies literal dotenv rules, regex rules, entropy-checked secret
// assignments, and optional PII rules, storing masked values inside Vault.
type Detector struct {
	vault            *vault.Vault
	dotenv           []DotEnvEntry
	acMatcher        *ac.Matcher
	rules            []regexRule
	piiRules         []regexRule
	entropyRule      *regexp.Regexp
	allowlist        []*regexp.Regexp
	scopedAllow      []scopedAllowRule
	maskPII          bool
	maskHosts        bool
	maskEntropy      bool
	entropyThreshold float64
}

// New builds a Detector configured from cfg and baseDir.
// Returns the detector plus the number of dotenv files loaded.
func New(v *vault.Vault, cfg config.Config, baseDir string) (*Detector, int, error) {
	threshold := cfg.EntropyThreshold
	if threshold <= 0 {
		threshold = config.DefaultEntropyCutoff
	}

	d := &Detector{
		vault:            v,
		rules:            compileDefaultRules(),
		piiRules:         compilePIIRules(),
		entropyRule:      regexp.MustCompile(`(?i)\b(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|refresh[_-]?token|client[_-]?secret|private[_-]?key|signing[_-]?key|encryption[_-]?key|webhook[_-]?secret|master[_-]?key|db[_-]?pass(?:word)?)\s*[:=]\s*["']?([^\s"'` + "`" + `,;)}\]]{12,256})["']?`),
		maskPII:          cfg.MaskPII,
		maskHosts:        cfg.MaskHosts,
		maskEntropy:      cfg.MaskEntropy,
		entropyThreshold: threshold,
	}

	for _, pat := range cfg.Allowlist {
		re, err := regexp.Compile(pat)
		if err != nil {
			return nil, 0, fmt.Errorf("invalid allowlist pattern %q: %w", pat, err)
		}
		d.allowlist = append(d.allowlist, re)
	}

	for i, sr := range cfg.AllowlistRules {
		compiled := scopedAllowRule{
			paths: sr.Paths,
		}
		if len(sr.Rules) > 0 {
			compiled.rules = make(map[string]bool, len(sr.Rules))
			for _, rn := range sr.Rules {
				compiled.rules[strings.ToLower(strings.TrimSpace(rn))] = true
			}
		}
		if sr.Pattern != "" {
			re, err := regexp.Compile(sr.Pattern)
			if err != nil {
				return nil, 0, fmt.Errorf("invalid allowlist_rules[%d] pattern %q: %w", i, sr.Pattern, err)
			}
			compiled.pattern = re
		}
		if len(compiled.paths) > 0 || len(compiled.rules) > 0 || compiled.pattern != nil {
			d.scopedAllow = append(d.scopedAllow, compiled)
		}
	}

	for _, cr := range cfg.Rules {
		if cr.Pattern == "" {
			continue
		}
		re, err := regexp.Compile(cr.Pattern)
		if err != nil {
			return nil, 0, fmt.Errorf("invalid custom rule %q pattern: %w", cr.Name, err)
		}
		cat := cr.Category
		if cat == "" {
			cat = "custom"
		}
		name := cr.Name
		if name == "" {
			name = "custom"
		}
		d.rules = append(d.rules, regexRule{
			name:        name,
			category:    cat,
			re:          re,
			placeholder: cr.Placeholder,
		})
	}

	filesLoaded := 0
	if cfg.AutoDotEnv || len(cfg.EnvFiles) > 0 {
		entries, n, err := LoadDotEnvFiles(baseDir, cfg.EnvFiles, cfg.MaskEncodedVariants)
		if err != nil {
			return nil, 0, err
		}
		d.dotenv = entries
		if len(entries) > 0 {
			pats := make([]ac.Pattern, len(entries))
			for i, e := range entries {
				pats[i] = ac.Pattern{
					Value:    e.Value,
					Category: e.Category,
					Rule:     e.Rule,
				}
			}
			d.acMatcher = ac.Build(pats)
		}
		filesLoaded = n
	}

	return d, filesLoaded, nil
}

// DotEnvCount returns the number of registered literal dotenv values
// (including generated encoded variants).
func (d *Detector) DotEnvCount() int {
	return len(d.dotenv)
}

func (d *Detector) isAllowed(s string) bool {
	if _, exists := d.vault.Lookup(s); exists {
		return true
	}
	if vault.LooksLikePlaceholder(s) {
		return true
	}
	for _, re := range d.allowlist {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

func (d *Detector) isAllowedFor(filePath, ruleName, val string) bool {
	if d.isAllowed(val) {
		return true
	}
	if len(d.scopedAllow) == 0 {
		return false
	}
	normPath := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(filePath)), "./")
	ruleKey := strings.ToLower(ruleName)
	for _, sr := range d.scopedAllow {
		if len(sr.paths) > 0 {
			if normPath == "" || !matchAnyPathGlob(sr.paths, normPath) {
				continue
			}
		}
		if len(sr.rules) > 0 && !sr.rules[ruleKey] {
			continue
		}
		if sr.pattern != nil && !sr.pattern.MatchString(val) {
			continue
		}
		return true
	}
	return false
}

func matchAnyPathGlob(patterns []string, normPath string) bool {
	base := path.Base(normPath)
	for _, raw := range patterns {
		p := strings.TrimPrefix(filepath.ToSlash(strings.TrimSpace(raw)), "./")
		if p == "" {
			continue
		}
		if strings.Contains(p, "**") {
			if matchDoublestar(p, normPath) {
				return true
			}
			continue
		}
		if ok, _ := path.Match(p, normPath); ok {
			return true
		}
		if !strings.Contains(p, "/") {
			if ok, _ := path.Match(p, base); ok {
				return true
			}
		}
	}
	return false
}

func matchDoublestar(pattern, target string) bool {
	parts := strings.Split(pattern, "**")
	if len(parts) == 2 {
		prefix := strings.TrimSuffix(parts[0], "/")
		suffix := strings.TrimPrefix(parts[1], "/")
		if prefix != "" && normPathHasPrefix(target, prefix) == false {
			return false
		}
		if suffix == "" {
			return true
		}
		if ok, _ := path.Match(suffix, path.Base(target)); ok && !strings.Contains(suffix, "/") {
			return true
		}
		if strings.HasSuffix(target, "/"+suffix) || target == suffix {
			return true
		}
		// Try suffix match against every trailing path slice.
		segs := strings.Split(target, "/")
		for i := range segs {
			tail := strings.Join(segs[i:], "/")
			if ok, _ := path.Match(suffix, tail); ok {
				return true
			}
		}
		return false
	}
	ok, _ := path.Match(strings.ReplaceAll(pattern, "**", "*"), target)
	return ok
}

func normPathHasPrefix(target, prefix string) bool {
	return target == prefix || strings.HasPrefix(target, prefix+"/")
}

// MaskString replaces detected secrets (and optional PII) in s with
// deterministic session placeholders from the vault.
func (d *Detector) MaskString(s string) (string, []Finding) {
	return d.MaskStringForPath("", s)
}

// MaskStringForPath behaves like MaskString while applying any path-scoped
// [[allowlist_rules]] entries against filePath.
func (d *Detector) MaskStringForPath(filePath, s string) (string, []Finding) {
	if len(s) < 6 {
		return s, nil
	}

	var findings []Finding
	out := s

	// 1. Exact literal values loaded from .env files via single-pass Aho-Corasick.
	if d.acMatcher != nil {
		var matches []ac.Match
		out, matches = d.acMatcher.ReplaceAll(out, func(p ac.Pattern) string {
			if d.isAllowedFor(filePath, p.Rule, p.Value) {
				return ""
			}
			return d.vault.Tokenize(p.Category, p.Value)
		})
		for _, m := range matches {
			findings = append(findings, Finding{
				Rule:        m.Pattern.Rule,
				Category:    m.Pattern.Category,
				Placeholder: m.Replacement,
			})
		}
	}

	// 2. High-signal secret regexes (PEM blocks, DSNs, provider keys, JWTs, auth headers).
	var lowerOut string
	ensureLower := func() string {
		if lowerOut == "" {
			lowerOut = strings.ToLower(out)
		}
		return lowerOut
	}
	hasAssign := strings.ContainsRune(out, '=') || strings.ContainsRune(out, ':')

	for _, r := range d.rules {
		if len(r.hints) > 0 && !hasAnyHint(out, r.hints) {
			continue
		}
		if len(r.lowerHints) > 0 && !hasAnyHint(ensureLower(), r.lowerHints) {
			continue
		}
		if r.category == "dsn_full" {
			out = d.maskDSN(filePath, out, r.name, r.re, &findings)
			continue
		}
		out = r.re.ReplaceAllStringFunc(out, func(match string) string {
			target := match
			if r.group > 0 {
				sub := r.re.FindStringSubmatchIndex(match)
				if len(sub) <= r.group*2+1 || sub[r.group*2] < 0 {
					return match
				}
				start, end := sub[r.group*2], sub[r.group*2+1]
				target = match[start:end]
				if d.isAllowedFor(filePath, r.name, target) || (r.validate != nil && !r.validate(target)) {
					return match
				}
				tok := d.vault.TokenizeWithPrefix(r.category, target, r.placeholder)
				findings = append(findings, Finding{
					Rule:        r.name,
					Category:    r.category,
					Placeholder: tok,
				})
				return match[:start] + tok + match[end:]
			}

			if d.isAllowedFor(filePath, r.name, target) || (r.validate != nil && !r.validate(target)) {
				return match
			}
			tok := d.vault.TokenizeWithPrefix(r.category, target, r.placeholder)
			findings = append(findings, Finding{
				Rule:        r.name,
				Category:    r.category,
				Placeholder: tok,
			})
			return tok
		})
	}

	// 3. Context-aware high-entropy secret assignments.
	if d.maskEntropy && hasAssign && hasAnyHint(ensureLower(), entropyHints) {
		out = d.entropyRule.ReplaceAllStringFunc(out, func(match string) string {
			sub := d.entropyRule.FindStringSubmatchIndex(match)
			if len(sub) < 4 || sub[2] < 0 {
				return match
			}
			start, end := sub[2], sub[3]
			val := match[start:end]
			if d.isAllowedFor(filePath, "high_entropy_assignment", val) || isLikelyPlaceholder(val) {
				return match
			}
			if ShannonEntropy(val) < d.entropyThreshold {
				return match
			}
			tok := d.vault.Tokenize("high_entropy", val)
			findings = append(findings, Finding{
				Rule:        "high_entropy_assignment",
				Category:    "high_entropy",
				Placeholder: tok,
			})
			return match[:start] + tok + match[end:]
		})
	}

	// 4. Optional PII rules (email, Luhn credit card, context-aware SSN, private IP).
	if d.maskPII {
		for _, r := range d.piiRules {
			if len(r.hints) > 0 && !hasAnyHint(out, r.hints) {
				continue
			}
			if len(r.lowerHints) > 0 && !hasAnyHint(ensureLower(), r.lowerHints) {
				continue
			}
			out = r.re.ReplaceAllStringFunc(out, func(match string) string {
				if r.group > 0 {
					sub := r.re.FindStringSubmatchIndex(match)
					if len(sub) <= r.group*2+1 || sub[r.group*2] < 0 {
						return match
					}
					start, end := sub[r.group*2], sub[r.group*2+1]
					target := match[start:end]
					if d.isAllowedFor(filePath, r.name, target) || (r.validate != nil && !r.validate(target)) {
						return match
					}
					tok := d.vault.Tokenize(r.category, target)
					findings = append(findings, Finding{
						Rule:        r.name,
						Category:    r.category,
						Placeholder: tok,
					})
					return match[:start] + tok + match[end:]
				}
				if d.isAllowedFor(filePath, r.name, match) || (r.validate != nil && !r.validate(match)) {
					return match
				}
				tok := d.vault.Tokenize(r.category, match)
				findings = append(findings, Finding{
					Rule:        r.name,
					Category:    r.category,
					Placeholder: tok,
				})
				return tok
			})
		}
	}

	return out, findings
}

func (d *Detector) maskDSN(filePath, s, ruleName string, re *regexp.Regexp, findings *[]Finding) string {
	return re.ReplaceAllStringFunc(s, func(match string) string {
		// Group 1 is scheme://, Group 2 is userinfo (without @), Group 3 is host.
		sub := re.FindStringSubmatchIndex(match)
		if len(sub) < 8 || sub[4] < 0 {
			return match
		}
		userStart, userEnd := sub[4], sub[5]
		userInfo := match[userStart:userEnd]
		if d.isAllowedFor(filePath, ruleName, userInfo) {
			return match
		}

		userTok := d.vault.Tokenize("dsn_userinfo", userInfo)
		*findings = append(*findings, Finding{
			Rule:        ruleName,
			Category:    "dsn_userinfo",
			Placeholder: userTok,
		})

		replaced := match[:userStart] + userTok + match[userEnd:]

		if d.maskHosts {
			hostStart, hostEnd := sub[6], sub[7]
			delta := len(userTok) - (userEnd - userStart)
			adjStart := hostStart + delta
			adjEnd := hostEnd + delta
			if adjStart >= 0 && adjEnd <= len(replaced) {
				host := replaced[adjStart:adjEnd]
				if host != "localhost" && host != "127.0.0.1" && !d.isAllowedFor(filePath, ruleName+"_host", host) {
					hostTok := d.vault.Tokenize("dsn_host", host)
					*findings = append(*findings, Finding{
						Rule:        ruleName + "_host",
						Category:    "dsn_host",
						Placeholder: hostTok,
					})
					replaced = replaced[:adjStart] + hostTok + replaced[adjEnd:]
				}
			}
		}

		return replaced
	})
}

var entropyHints = []string{
	"pass", "pwd", "secret", "key", "token",
}

func compileDefaultRules() []regexRule {
	return []regexRule{
		// Private key blocks first so inner base64 lines are never split.
		{
			name:     "pem_private_key",
			category: "pem_private_key",
			hints:    []string{"PRIVATE KEY-----"},
			re:       regexp.MustCompile(`-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----[\s\S]+?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----`),
		},
		// Database and broker DSNs with embedded credentials (supports '@' in passwords).
		{
			name:     "connection_dsn",
			category: "dsn_full",
			hints:    []string{"://"},
			re:       regexp.MustCompile(`((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql|sqlserver|cockroachdb|clickhouse|nats|kafka)://)([^\s/"'` + "`" + `<>]+)@([A-Za-z0-9._-]+)`),
		},
		// Cloud provider keys.
		{
			name:     "aws_access_key_id",
			category: "aws_access_key",
			hints:    []string{"AKIA", "ASIA", "ABIA", "ACCA"},
			re:       regexp.MustCompile(`\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b`),
		},
		{
			name:       "aws_secret_access_key",
			category:   "aws_secret_key",
			lowerHints: []string{"aws"},
			re:         regexp.MustCompile(`(?i)\baws[_-]?secret[_-]?(?:access[_-]?)?key\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})["']?`),
			group:      1,
		},
		{
			name:     "gcp_api_key",
			category: "gcp_key",
			hints:    []string{"AIza"},
			re:       regexp.MustCompile(`\bAIza[0-9A-Za-z\-_]{35}\b`),
		},
		// Payment providers.
		{
			name:     "stripe_secret_key",
			category: "stripe_key",
			hints:    []string{"sk_live_", "rk_live_", "sk_test_", "rk_test_"},
			re:       regexp.MustCompile(`\b(?:sk|rk)_(?:live|test)_[0-9A-Za-z]{20,}\b`),
		},
		{
			name:     "stripe_webhook_secret",
			category: "stripe_key",
			hints:    []string{"whsec_"},
			re:       regexp.MustCompile(`\bwhsec_[0-9A-Za-z]{24,}\b`),
		},
		{
			name:     "square_access_token",
			category: "generic",
			hints:    []string{"sq0atp-"},
			re:       regexp.MustCompile(`\bsq0atp-[0-9A-Za-z\-_]{22,}\b`),
		},
		{
			name:     "shopify_token",
			category: "generic",
			hints:    []string{"shpat_", "shpca_", "shppa_", "shpss_"},
			re:       regexp.MustCompile(`\bshp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}\b`),
		},
		// Source hosting & package registries.
		{
			name:     "github_token",
			category: "github_token",
			hints:    []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"},
			re:       regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b`),
		},
		{
			name:     "github_fine_grained_pat",
			category: "github_token",
			hints:    []string{"github_pat_"},
			re:       regexp.MustCompile(`\bgithub_pat_[A-Za-z0-9_]{30,}\b`),
		},
		{
			name:     "gitlab_pat",
			category: "gitlab_token",
			hints:    []string{"glpat-"},
			re:       regexp.MustCompile(`\bglpat-[A-Za-z0-9\-_]{20,}\b`),
		},
		{
			name:     "npm_token",
			category: "generic",
			hints:    []string{"npm_"},
			re:       regexp.MustCompile(`\bnpm_[A-Za-z0-9]{36}\b`),
		},
		{
			name:     "pypi_token",
			category: "generic",
			hints:    []string{"pypi-"},
			re:       regexp.MustCompile(`\bpypi-AgEIcHlwaS5vcmc[A-Za-z0-9\-_]{50,}\b`),
		},
		{
			name:     "dockerhub_pat",
			category: "generic",
			hints:    []string{"dckr_pat_"},
			re:       regexp.MustCompile(`\bdckr_pat_[A-Za-z0-9\-_]{24,}\b`),
		},
		{
			name:     "digitalocean_token",
			category: "generic",
			hints:    []string{"dop_v1_", "doo_v1_", "dor_v1_"},
			re:       regexp.MustCompile(`\bdo[por]_v1_[0-9a-fA-F]{64}\b`),
		},
		{
			name:     "hashicorp_vault_token",
			category: "generic",
			hints:    []string{"hvs.", "hvb."},
			re:       regexp.MustCompile(`\bhv[sb]\.[A-Za-z0-9\-_]{20,}\b`),
		},
		// LLM provider keys.
		{
			name:     "anthropic_api_key",
			category: "anthropic_key",
			hints:    []string{"sk-ant-"},
			re:       regexp.MustCompile(`\bsk-ant-(?:api\d{2}-|admin\d{2}-)?[A-Za-z0-9\-_]{20,}\b`),
		},
		{
			name:     "openai_api_key",
			category: "openai_key",
			hints:    []string{"sk-"},
			re:       regexp.MustCompile(`\bsk-(?:proj-|svcacct-)?[A-Za-z0-9\-_]{20,}\b`),
		},
		{
			name:     "huggingface_token",
			category: "generic",
			hints:    []string{"hf_"},
			re:       regexp.MustCompile(`\bhf_[A-Za-z0-9]{30,}\b`),
		},
		{
			name:     "groq_api_key",
			category: "generic",
			hints:    []string{"gsk_"},
			re:       regexp.MustCompile(`\bgsk_[A-Za-z0-9]{24,}\b`),
		},
		{
			name:     "xai_api_key",
			category: "generic",
			hints:    []string{"xai-"},
			re:       regexp.MustCompile(`\bxai-[A-Za-z0-9]{32,}\b`),
		},
		{
			name:     "replicate_api_token",
			category: "generic",
			hints:    []string{"r8_"},
			re:       regexp.MustCompile(`\br8_[A-Za-z0-9]{32,}\b`),
		},
		// Chat, messaging, email & SaaS tokens.
		{
			name:     "slack_token",
			category: "slack_token",
			hints:    []string{"xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-"},
			re:       regexp.MustCompile(`\bxox(?:b|p|a|r|s)-[0-9A-Za-z\-]{20,}\b`),
		},
		{
			name:     "slack_app_token",
			category: "slack_token",
			hints:    []string{"xapp-"},
			re:       regexp.MustCompile(`\bxapp-\d-[A-Z0-9]+-\d+-[a-zA-Z0-9]{24,}\b`),
		},
		{
			name:     "slack_webhook",
			category: "generic",
			hints:    []string{"hooks.slack.com/services/"},
			re:       regexp.MustCompile(`https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}`),
		},
		{
			name:     "discord_webhook",
			category: "generic",
			hints:    []string{"/api/webhooks/"},
			re:       regexp.MustCompile(`https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d{17,20}/[A-Za-z0-9\-_]{60,}`),
		},
		{
			name:     "twilio_api_key",
			category: "generic",
			hints:    []string{"SK"},
			re:       regexp.MustCompile(`\bSK[0-9a-fA-F]{32}\b`),
		},
		{
			name:     "sendgrid_api_key",
			category: "generic",
			hints:    []string{"SG."},
			re:       regexp.MustCompile(`\bSG\.[A-Za-z0-9\-_]{20,}\.[A-Za-z0-9\-_]{20,}\b`),
		},
		{
			name:     "mailgun_api_key",
			category: "generic",
			hints:    []string{"key-"},
			re:       regexp.MustCompile(`\bkey-[0-9a-fA-F]{32}\b`),
		},
		{
			name:     "resend_api_key",
			category: "generic",
			hints:    []string{"re_"},
			re:       regexp.MustCompile(`\bre_[A-Za-z0-9_]{24,}\b`),
		},
		{
			name:     "linear_api_key",
			category: "generic",
			hints:    []string{"lin_api_"},
			re:       regexp.MustCompile(`\blin_api_[A-Za-z0-9]{32,}\b`),
		},
		{
			name:     "supabase_secret_key",
			category: "generic",
			hints:    []string{"sbp_"},
			re:       regexp.MustCompile(`\bsbp_[0-9a-fA-F]{40}\b`),
		},
		{
			name:     "telegram_bot_token",
			category: "generic",
			hints:    []string{":AA"},
			re:       regexp.MustCompile(`\b\d{8,11}:AA[A-Za-z0-9\-_]{32,}\b`),
		},
		{
			name:     "sentry_dsn",
			category: "generic",
			hints:    []string{"https://"},
			re:       regexp.MustCompile(`https://[0-9a-f]{32}@[A-Za-z0-9.-]+/\d+`),
		},
		{
			name:     "grafana_service_token",
			category: "generic",
			hints:    []string{"glsa_"},
			re:       regexp.MustCompile(`\bglsa_[A-Za-z0-9]{32}_[0-9a-f]{8}\b`),
		},
		// Additional cloud, CI/CD, mesh & key-management tokens (v1.1.0).
		{
			name:     "cloudflare_api_token",
			category: "cloudflare_key",
			hints:    []string{"cfat_"},
			re:       regexp.MustCompile(`\bcfat_[A-Za-z0-9_\-]{30,}\b`),
		},
		{
			name:     "vercel_token",
			category: "vercel_token",
			hints:    []string{"vercel_"},
			re:       regexp.MustCompile(`\bvercel_[A-Za-z0-9_\-]{20,}\b`),
		},
		{
			name:     "flyio_token",
			category: "flyio_token",
			hints:    []string{"fm2_", "fo1_"},
			re:       regexp.MustCompile(`\bf(?:m2|o1)_[A-Za-z0-9+/=_\-]{24,}\b`),
		},
		{
			name:     "planetscale_token",
			category: "planetscale_token",
			hints:    []string{"pscale_tkn_", "pscale_pw_"},
			re:       regexp.MustCompile(`\bpscale_(?:tkn|pw)_[A-Za-z0-9_\-.]{24,}\b`),
		},
		{
			name:     "tailscale_key",
			category: "tailscale_key",
			hints:    []string{"tskey-auth-", "tskey-api-"},
			re:       regexp.MustCompile(`\btskey-(?:auth|api)-[A-Za-z0-9_\-]{20,}\b`),
		},
		{
			name:     "onepassword_token",
			category: "onepassword_token",
			hints:    []string{"ops_eyJ"},
			re:       regexp.MustCompile(`\bops_eyJ[A-Za-z0-9+/=_\-]{40,}\b`),
		},
		{
			name:     "age_secret_key",
			category: "age_secret_key",
			hints:    []string{"AGE-SECRET-KEY-1"},
			re:       regexp.MustCompile(`\bAGE-SECRET-KEY-1[0-9A-Z]{50,}\b`),
		},
		{
			name:     "azure_sas_signature",
			category: "azure_sas",
			hints:    []string{"sig=", "sv=20"},
			re:       regexp.MustCompile(`sig=([A-Za-z0-9%/+=_-]{24,})&[^\s"'<>]*sv=20\d{2}`),
			group:    1,
		},
		{
			name:     "cratesio_token",
			category: "cratesio_token",
			hints:    []string{"cio"},
			re:       regexp.MustCompile(`\bcio[A-Za-z0-9]{32}\b`),
		},
		// Config & infrastructure keys (v1.3.0).
		{
			name:     "kube_client_key_data",
			category: "kube_key",
			hints:    []string{"client-key-data:"},
			re:       regexp.MustCompile(`client-key-data:\s*([A-Za-z0-9+/]{40,}={0,2})`),
			group:    1,
		},
		{
			name:     "npmrc_auth_token",
			category: "npm_token",
			hints:    []string{"_authToken="},
			re:       regexp.MustCompile(`_authToken=([A-Za-z0-9._\-]{20,})`),
			group:    1,
		},
		{
			name:     "wireguard_private_key",
			category: "wireguard_key",
			hints:    []string{"PrivateKey"},
			re:       regexp.MustCompile(`PrivateKey\s*=\s*([A-Za-z0-9+/]{42,43}=)`),
			group:    1,
		},
		// JWTs with validated base64url JSON header containing "alg".
		{
			name:     "jwt",
			category: "jwt",
			hints:    []string{"eyJ"},
			re:       regexp.MustCompile(`\beyJ[A-Za-z0-9\-_]{10,}\.eyJ[A-Za-z0-9\-_]{10,}\.[A-Za-z0-9\-_]{10,}\b`),
			validate: isValidJWT,
		},
		// Inline Authorization headers in logs, curl commands, or code snippets.
		{
			name:       "auth_bearer_header",
			category:   "generic",
			lowerHints: []string{"bearer"},
			re:         regexp.MustCompile(`(?i)\bAuthorization\s*:\s*Bearer\s+([A-Za-z0-9\-._~+/=]{20,})`),
			group:      1,
		},
		{
			name:       "auth_basic_header",
			category:   "generic",
			lowerHints: []string{"basic"},
			re:         regexp.MustCompile(`(?i)\bAuthorization\s*:\s*Basic\s+([A-Za-z0-9+/=]{12,})`),
			group:      1,
		},
	}
}

func compilePIIRules() []regexRule {
	return []regexRule{
		{
			name:     "email_address",
			category: "email",
			hints:    []string{"@"},
			re:       regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`),
			validate: func(s string) bool {
				lower := strings.ToLower(s)
				return !strings.HasSuffix(lower, ".invalid") &&
					!strings.HasSuffix(lower, "@example.com") &&
					!strings.HasSuffix(lower, "@example.org") &&
					!strings.HasSuffix(lower, "@example.net")
			},
		},
		{
			name:     "credit_card",
			category: "credit_card",
			re:       regexp.MustCompile(`\b(?:\d[ -]?){13,16}\b`),
			validate: luhnValid,
		},
		{
			name:       "us_ssn",
			category:   "ssn",
			lowerHints: []string{"ssn", "social"},
			re:         regexp.MustCompile(`(?i)\b(?:ssn|social[_\s-]?security(?:\s*number)?)\s*[:=]\s*["']?(\d{3}-\d{2}-\d{4})["']?`),
			group:      1,
		},
		{
			name:     "private_ipv4",
			category: "private_ip",
			hints:    []string{"10.", "192.168.", "172."},
			re:       regexp.MustCompile(`\b(?:10\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|192\.168\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d)|172\.(?:1[6-9]|2\d|3[01])\.(?:25[0-5]|2[0-4]\d|1?\d?\d)\.(?:25[0-5]|2[0-4]\d|1?\d?\d))\b`),
			validate: func(ip string) bool {
				// Avoid masking already-generated 10.255.x.y placeholders.
				return !strings.HasPrefix(ip, "10.255.")
			},
		},
	}
}

func isValidJWT(s string) bool {
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return false
	}
	var hdr map[string]any
	if err := json.Unmarshal(raw, &hdr); err != nil {
		return false
	}
	_, hasAlg := hdr["alg"]
	return hasAlg
}

func luhnValid(s string) bool {
	digits := make([]int, 0, 16)
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == ' ' || ch == '-' {
			continue
		}
		if ch < '0' || ch > '9' {
			return false
		}
		digits = append(digits, int(ch-'0'))
	}
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		n := digits[i]
		if alt {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		alt = !alt
	}
	return sum%10 == 0
}

// EncodeURIVariant is exported for tests and scan diagnostics.
func EncodeURIVariant(s string) string {
	return url.QueryEscape(s)
}
