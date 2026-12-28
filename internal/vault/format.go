package vault

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	upperAlnum = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	mixedAlnum = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
)

func deriveDigest(key []byte, category, secret string, counter uint32) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(category))
	mac.Write([]byte{0})
	mac.Write([]byte(secret))
	if counter > 0 {
		var buf [4]byte
		binary.BigEndian.PutUint32(buf[:], counter)
		mac.Write([]byte{0})
		mac.Write(buf[:])
	}
	return mac.Sum(nil)
}

func encodeAlphabet(digest []byte, alphabet string, length int) string {
	out := make([]byte, length)
	n := len(alphabet)
	for i := 0; i < length; i++ {
		out[i] = alphabet[int(digest[i%len(digest)])%n]
	}
	return string(out)
}

func formatToken(category, original string, digest []byte) string {
	hexStr := hex.EncodeToString(digest)

	switch category {
	case "aws_access_key":
		prefix := "AKIA"
		if strings.HasPrefix(original, "ASIA") {
			prefix = "ASIA"
		}
		return prefix + "UNLK" + encodeAlphabet(digest, upperAlnum, 12)

	case "aws_secret_key":
		return "UNLK" + encodeAlphabet(digest, mixedAlnum, 36)

	case "stripe_key":
		prefix := "sk_live_"
		for _, p := range []string{"sk_live_", "rk_live_", "sk_test_", "rk_test_", "whsec_"} {
			if strings.HasPrefix(original, p) {
				prefix = p
				break
			}
		}
		return prefix + "unlk_" + hexStr[:16]

	case "github_token":
		prefix := "ghp_"
		for _, p := range []string{"github_pat_", "ghp_", "gho_", "ghu_", "ghs_", "ghr_"} {
			if strings.HasPrefix(original, p) {
				prefix = p
				break
			}
		}
		return prefix + "unlk" + encodeAlphabet(digest, mixedAlnum, 24)

	case "gitlab_token":
		return "glpat-unlk" + encodeAlphabet(digest, mixedAlnum, 16)

	case "anthropic_key":
		return "sk-ant-unlk-" + hexStr[:20]

	case "openai_key":
		prefix := "sk-unlk-"
		if strings.HasPrefix(original, "sk-proj-") {
			prefix = "sk-proj-unlk-"
		} else if strings.HasPrefix(original, "sk-svcacct-") {
			prefix = "sk-svcacct-unlk-"
		}
		return prefix + hexStr[:20]

	case "gcp_key":
		return "AIzaUnlk" + encodeAlphabet(digest, mixedAlnum, 31)

	case "slack_token":
		prefix := "xoxb-"
		for _, p := range []string{"xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-", "xapp-"} {
			if strings.HasPrefix(original, p) {
				prefix = p
				break
			}
		}
		return prefix + "unlk-" + hexStr[:20]

	case "jwt":
		const header = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
		payload := fmt.Sprintf(`{"unlk":"%s"}`, hexStr[:12])
		encPayload := base64.RawURLEncoding.EncodeToString([]byte(payload))
		return header + "." + encPayload + "." + hexStr[12:28]

	case "pem_private_key":
		label := "PRIVATE KEY"
		if idx := strings.Index(original, "-----BEGIN "); idx >= 0 {
			rest := original[idx+len("-----BEGIN "):]
			if end := strings.Index(rest, "-----"); end > 0 {
				label = strings.TrimSpace(rest[:end])
			}
		}
		nl := "\n"
		// Preserve single-line JSON-escaped PEM shape (literal \n sequences).
		if !strings.Contains(original, "\n") {
			switch {
			case strings.Contains(original, `\r\n`):
				nl = `\r\n`
			case strings.Contains(original, `\n`):
				nl = `\n`
			}
		}
		return fmt.Sprintf("-----BEGIN %s-----%sUNLK_PEM_%s%s-----END %s-----", label, nl, strings.ToUpper(hexStr[:16]), nl, label)

	case "dsn_userinfo":
		if strings.Contains(original, ":") {
			return fmt.Sprintf("unlk_u_%s:unlk_p_%s", hexStr[:6], hexStr[6:18])
		}
		return "unlk_u_" + hexStr[:12]

	case "dsn_host":
		return "unlk-" + hexStr[:8] + ".internal"

	case "email":
		return "unlk-" + hexStr[:8] + "@example.invalid"

	case "private_ip":
		b1 := int(digest[0])%254 + 1
		b2 := int(digest[1])%254 + 1
		return fmt.Sprintf("10.255.%d.%d", b1, b2)

	case "credit_card":
		raw := fmt.Sprintf("4000%012d", binary.BigEndian.Uint64(digest[:8])%1000000000000)
		// Force non-Luhn last digit so synthetic cards are never flagged as real PANs.
		if luhnCheck(raw) {
			last := (raw[15]-'0'+1)%10 + '0'
			raw = raw[:15] + string(last)
		}
		if strings.Contains(original, "-") {
			return raw[0:4] + "-" + raw[4:8] + "-" + raw[8:12] + "-" + raw[12:16]
		}
		if strings.Contains(original, " ") {
			return raw[0:4] + " " + raw[4:8] + " " + raw[8:12] + " " + raw[12:16]
		}
		return raw

	case "ssn":
		return "000-00-" + hexStr[:4]

	case "encoded_variant":
		return "unlk_enc_" + hexStr[:16]

	case "dotenv", "generic", "high_entropy":
		return "unlk_sec_" + hexStr[:16]

	default:
		return "unlk_sec_" + hexStr[:16]
	}
}

func luhnCheck(digits string) bool {
	sum := 0
	alt := false
	for i := len(digits) - 1; i >= 0; i-- {
		n := int(digits[i] - '0')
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

// LooksLikePlaceholder returns true if s already contains a synthetic unleak
// marker that must not be masked a second time.
func LooksLikePlaceholder(s string) bool {
	if s == "" {
		return false
	}
	for _, marker := range []string{
		"unlk_",
		"UNLK_PEM_",
		"AKIAUNLK",
		"ASIAUNLK",
		"AIzaUnlk",
		"sk-ant-unlk-",
		"sk-unlk-",
		"sk-proj-unlk-",
		"sk-svcacct-unlk-",
		"unlk-",
		"glpat-unlk",
		"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1bmxrIjoi",
		"10.255.",
		"000-00-",
	} {
		if strings.Contains(s, marker) {
			return true
		}
	}
	if strings.HasPrefix(s, "4000") && (len(s) == 16 || len(s) == 19) {
		return true
	}
	if strings.Contains(s, "unlk") && (strings.HasPrefix(s, "ghp_") ||
		strings.HasPrefix(s, "gho_") ||
		strings.HasPrefix(s, "ghu_") ||
		strings.HasPrefix(s, "ghs_") ||
		strings.HasPrefix(s, "ghr_") ||
		strings.HasPrefix(s, "github_pat_") ||
		strings.HasPrefix(s, "xox") ||
		strings.HasPrefix(s, "xapp-") ||
		strings.HasPrefix(s, "UNLK")) {
		return true
	}
	return false
}
