package stream

import (
	"bytes"
	"encoding/json"
	"strings"

	"github.com/Uhudsavasindankacanokcu2/unleak/internal/detect"
	"github.com/Uhudsavasindankacanokcu2/unleak/internal/vault"
)

// MaskJSON recursively masks string values inside a JSON payload while
// preserving numbers, booleans, nulls, and object structure. If body is not
// valid JSON, it falls back to plain-text masking.
func MaskJSON(body []byte, d *detect.Detector) ([]byte, []detect.Finding, error) {
	if len(bytes.TrimSpace(body)) == 0 {
		return body, nil, nil
	}

	var root any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		masked, findings := d.MaskString(string(body))
		return []byte(masked), findings, nil
	}

	var findings []detect.Finding
	maskedRoot := walkMask(root, d, &findings)
	if len(findings) == 0 {
		return body, nil, nil
	}

	out, err := marshalNoEscape(maskedRoot)
	if err != nil {
		return nil, findings, err
	}
	return out, findings, nil
}

func walkMask(node any, d *detect.Detector, findings *[]detect.Finding) any {
	switch val := node.(type) {
	case string:
		masked, f := d.MaskString(val)
		if len(f) > 0 {
			*findings = append(*findings, f...)
		}
		return masked
	case []any:
		for i := range val {
			val[i] = walkMask(val[i], d, findings)
		}
		return val
	case map[string]any:
		for k, v := range val {
			val[k] = walkMask(v, d, findings)
		}
		return val
	default:
		return node
	}
}

// RestoreJSON recursively restores vault placeholders inside JSON string values.
// Returns the original body untouched when the vault is empty or no tokens match.
func RestoreJSON(body []byte, v *vault.Vault) ([]byte, int, error) {
	if v == nil || v.Len() == 0 || len(bytes.TrimSpace(body)) == 0 {
		return body, 0, nil
	}

	pairs := v.TokenPairs()
	var root any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&root); err != nil {
		restored, n := replaceAllPairs(string(body), pairs)
		if n == 0 {
			return body, 0, nil
		}
		return []byte(restored), n, nil
	}

	total := 0
	restoredRoot := walkRestore(root, pairs, &total)
	if total == 0 {
		return body, 0, nil
	}

	out, err := marshalNoEscape(restoredRoot)
	if err != nil {
		return nil, total, err
	}
	return out, total, nil
}

func walkRestore(node any, pairs []vault.Pair, total *int) any {
	switch val := node.(type) {
	case string:
		if !containsAnyHint(val) {
			return val
		}
		out, n := replaceAllPairs(val, pairs)
		*total += n
		return out
	case []any:
		for i := range val {
			val[i] = walkRestore(val[i], pairs, total)
		}
		return val
	case map[string]any:
		for k, v := range val {
			val[k] = walkRestore(v, pairs, total)
		}
		return val
	default:
		return node
	}
}

func replaceAllPairs(s string, pairs []vault.Pair) (string, int) {
	count := 0
	out := s
	for _, p := range pairs {
		if n := strings.Count(out, p.Token); n > 0 {
			out = strings.ReplaceAll(out, p.Token, p.Original)
			count += n
		}
	}
	return out, count
}

func containsAnyHint(s string) bool {
	return strings.Contains(s, "unlk") ||
		strings.Contains(s, "UNLK") ||
		strings.Contains(s, "Unlk") ||
		strings.Contains(s, "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.") ||
		strings.Contains(s, "4000") ||
		strings.Contains(s, "10.255.") ||
		strings.Contains(s, "000-00-")
}

// marshalNoEscape encodes v as compact JSON without escaping <, >, or &.
func marshalNoEscape(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	out := buf.Bytes()
	if len(out) > 0 && out[len(out)-1] == '\n' {
		out = out[:len(out)-1]
	}
	return out, nil
}

// jsonEscapeInner returns s encoded as the interior characters of a JSON string
// (without surrounding quotes) so raw secrets can be substituted safely inside
// streamed JSON fragments such as Anthropic partial_json or OpenAI arguments.
func jsonEscapeInner(s string) string {
	b, err := marshalNoEscape(s)
	if err != nil || len(b) < 2 {
		return s
	}
	return string(b[1 : len(b)-1])
}
