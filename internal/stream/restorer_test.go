package stream

import (
	"bufio"
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/Uhudsavasindankacanokcu2/unleak/internal/config"
	"github.com/Uhudsavasindankacanokcu2/unleak/internal/detect"
	"github.com/Uhudsavasindankacanokcu2/unleak/internal/vault"
)

func TestStreamReplacerAllSplitOffsets(t *testing.T) {
	v := vault.MustNew()
	defer v.Close()

	secrets := []struct {
		cat  string
		orig string
	}{
		{"stripe_key", "sk_" + "live_51RealSecretValue987654321"},
		{"aws_access_key", "AKIA" + "IOSFODNN7EXAMPLE"},
		{"pem_private_key", "-----BEGIN RSA PRIVATE " + "KEY-----\nline1\nline2\"quoted\"\n-----END RSA PRIVATE KEY-----"},
		{"dotenv", "custom-opaque-secret-value-123"},
	}

	for _, sc := range secrets {
		tok := v.Tokenize(sc.cat, sc.orig)
		for _, jsonEsc := range []bool{false, true} {
			var input, want string
			if jsonEsc {
				input = `{"k":"` + jsonEscapeInner(tok) + `"}`
				want = `{"k":"` + jsonEscapeInner(sc.orig) + `"}`
			} else {
				input = "prefix " + tok + " suffix"
				want = "prefix " + sc.orig + " suffix"
			}

			for split := 1; split < len(input); split++ {
				r := NewStreamReplacer(v.TokenPairs(), jsonEsc)
				var b strings.Builder
				o1, n1 := r.Write(input[:split])
				o2, n2 := r.Write(input[split:])
				o3, n3 := r.Flush()
				b.WriteString(o1)
				b.WriteString(o2)
				b.WriteString(o3)
				if b.String() != want {
					t.Fatalf("cat=%s jsonEsc=%v split=%d:\ngot:  %q\nwant: %q", sc.cat, jsonEsc, split, b.String(), want)
				}
				if n1+n2+n3 != 1 {
					t.Fatalf("cat=%s jsonEsc=%v split=%d: restored=%d, want 1", sc.cat, jsonEsc, split, n1+n2+n3)
				}
			}
		}
	}
}

func TestMaskAndRestoreJSONRoundTrip(t *testing.T) {
	v := vault.MustNew()
	defer v.Close()
	cfg := config.Default()
	cfg.AutoDotEnv = false
	d, _, err := detect.New(v, cfg, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	pem := "-----BEGIN EC PRIVATE " + "KEY-----\nMHcCAQEEIPfakeLine12345\n-----END EC PRIVATE KEY-----"
	stripeKey := "sk_" + "live_51TestSecretValue123456"
	raw, err := json.Marshal(map[string]any{
		"model":       "claude-sonnet-4",
		"temperature": 0.2,
		"messages": []any{
			map[string]any{"role": "user", "content": "key=" + pem + " stripe=" + stripeKey},
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	masked, findings, err := MaskJSON(raw, d)
	if err != nil {
		t.Fatal(err)
	}
	if len(findings) != 2 {
		t.Fatalf("expected 2 findings, got %d: %#v", len(findings), findings)
	}
	if bytes.Contains(masked, []byte("MHcCAQEEIPfakeLine12345")) || bytes.Contains(masked, []byte(stripeKey)) {
		t.Fatalf("secret leaked in masked JSON: %s", masked)
	}

	restored, n, err := RestoreJSON(masked, v)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("expected 2 restored, got %d", n)
	}

	var got, want map[string]any
	if err := json.Unmarshal(restored, &got); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &want); err != nil {
		t.Fatal(err)
	}
	gotMsg := got["messages"].([]any)[0].(map[string]any)["content"].(string)
	wantMsg := want["messages"].([]any)[0].(map[string]any)["content"].(string)
	if gotMsg != wantMsg {
		t.Fatalf("round-trip content mismatch:\ngot:  %q\nwant: %q", gotMsg, wantMsg)
	}
}

func TestSSERestorerAnthropicTextAndToolJSON(t *testing.T) {
	v := vault.MustNew()
	defer v.Close()

	pem := "-----BEGIN RSA PRIVATE " + "KEY-----\nabc123\nxyz456\n-----END RSA PRIVATE KEY-----"
	pemTok := v.Tokenize("pem_private_key", pem)
	stripe := "sk_" + "live_51StreamSecretValue987654"
	stripeTok := v.Tokenize("stripe_key", stripe)

	// Split both tokens right down the middle across SSE deltas.
	textHalf1 := "Use " + stripeTok[:12]
	textHalf2 := stripeTok[12:] + " now."
	jsonEscTok := jsonEscapeInner(pemTok)
	jsonFull := `{"key":"` + jsonEscTok + `"}`
	jsonHalf1 := jsonFull[:25]
	jsonHalf2 := jsonFull[25:]

	var sse bytes.Buffer
	write := func(ev string, payload any) {
		b, _ := marshalNoEscape(payload)
		sse.WriteString("event: " + ev + "\n")
		sse.WriteString("data: " + string(b) + "\n\n")
	}
	write("content_block_delta", map[string]any{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "text_delta", "text": textHalf1}})
	write("content_block_delta", map[string]any{"type": "content_block_delta", "index": 0, "delta": map[string]any{"type": "text_delta", "text": textHalf2}})
	write("content_block_stop", map[string]any{"type": "content_block_stop", "index": 0})
	write("content_block_delta", map[string]any{"type": "content_block_delta", "index": 1, "delta": map[string]any{"type": "input_json_delta", "partial_json": jsonHalf1}})
	write("content_block_delta", map[string]any{"type": "content_block_delta", "index": 1, "delta": map[string]any{"type": "input_json_delta", "partial_json": jsonHalf2}})
	write("content_block_stop", map[string]any{"type": "content_block_stop", "index": 1})
	write("message_stop", map[string]any{"type": "message_stop"})

	var out bytes.Buffer
	n, err := NewSSERestorer(v).Stream(&sse, &out, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("expected 2 restored, got %d", n)
	}

	var gotText, gotJSON strings.Builder
	sc := bufio.NewScanner(&out)
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal([]byte(line[6:]), &obj); err != nil {
			t.Fatalf("invalid JSON in output SSE: %v (%s)", err, line)
		}
		if obj["type"] == "content_block_delta" {
			d := obj["delta"].(map[string]any)
			switch d["type"] {
			case "text_delta":
				gotText.WriteString(d["text"].(string))
			case "input_json_delta":
				gotJSON.WriteString(d["partial_json"].(string))
			}
		}
	}

	if gotText.String() != "Use "+stripe+" now." {
		t.Fatalf("text mismatch: %q", gotText.String())
	}
	var parsedTool map[string]string
	if err := json.Unmarshal([]byte(gotJSON.String()), &parsedTool); err != nil {
		t.Fatalf("restored tool JSON invalid: %v (%q)", err, gotJSON.String())
	}
	if parsedTool["key"] != pem {
		t.Fatalf("restored PEM mismatch:\ngot:  %q\nwant: %q", parsedTool["key"], pem)
	}
}

func TestSSERestorerOpenAIChatAndToolCalls(t *testing.T) {
	v := vault.MustNew()
	defer v.Close()

	secret := "ghp_" + "0123456789abcdefghijklmnopqrstuvwxyz"
	tok := v.Tokenize("github_token", secret)

	var sse strings.Builder
	chunk1, _ := marshalNoEscape(map[string]any{
		"object":  "chat.completion.chunk",
		"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"content": "tok=" + tok[:10]}}},
	})
	chunk2, _ := marshalNoEscape(map[string]any{
		"object":  "chat.completion.chunk",
		"choices": []any{map[string]any{"index": 0, "delta": map[string]any{"content": tok[10:] + "!"}}},
	})
	chunk3, _ := marshalNoEscape(map[string]any{
		"object": "chat.completion.chunk",
		"choices": []any{map[string]any{"index": 0, "delta": map[string]any{
			"tool_calls": []any{map[string]any{"index": 0, "function": map[string]any{"arguments": `{"t":"` + tok[:15]}}},
		}}},
	})
	chunk4, _ := marshalNoEscape(map[string]any{
		"object": "chat.completion.chunk",
		"choices": []any{map[string]any{"index": 0, "delta": map[string]any{
			"tool_calls": []any{map[string]any{"index": 0, "function": map[string]any{"arguments": tok[15:] + `"}`}}},
		}, "finish_reason": "tool_calls"}},
	})
	sse.WriteString("data: " + string(chunk1) + "\n\n")
	sse.WriteString("data: " + string(chunk2) + "\n\n")
	sse.WriteString("data: " + string(chunk3) + "\n\n")
	sse.WriteString("data: " + string(chunk4) + "\n\n")
	sse.WriteString("data: [DONE]\n\n")

	var out bytes.Buffer
	n, err := NewSSERestorer(v).Stream(strings.NewReader(sse.String()), &out, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n != 2 {
		t.Fatalf("expected 2 restored, got %d", n)
	}
	if !strings.Contains(out.String(), secret) {
		t.Fatalf("expected restored secret in output: %s", out.String())
	}
	if strings.Contains(out.String(), tok) {
		t.Fatalf("placeholder leaked in output: %s", out.String())
	}
}

func TestSSERestorerOpenAIResponsesAndGemini(t *testing.T) {
	v := vault.MustNew()
	defer v.Close()

	secret := "AKIA" + "IOSFODNN7EXAMPLE"
	tok := v.Tokenize("aws_access_key", secret)

	// OpenAI Responses API.
	respSSE := "event: response.output_text.delta\n" +
		`data: {"type":"response.output_text.delta","output_index":0,"delta":"id=` + tok[:8] + `"}` + "\n\n" +
		"event: response.output_text.delta\n" +
		`data: {"type":"response.output_text.delta","output_index":0,"delta":"` + tok[8:] + `"}` + "\n\n" +
		"event: response.completed\n" +
		`data: {"type":"response.completed"}` + "\n\n"

	var out1 bytes.Buffer
	n1, err := NewSSERestorer(v).Stream(strings.NewReader(respSSE), &out1, nil)
	if err != nil || n1 != 1 {
		t.Fatalf("responses API failed: n=%d err=%v out=%s", n1, err, out1.String())
	}
	var rebuilt1 strings.Builder
	for _, line := range strings.Split(out1.String(), "\n") {
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		var ev map[string]any
		if json.Unmarshal([]byte(line[6:]), &ev) == nil && ev["type"] == "response.output_text.delta" {
			rebuilt1.WriteString(ev["delta"].(string))
		}
	}
	if rebuilt1.String() != "id="+secret {
		t.Fatalf("responses API rebuilt mismatch: got %q, want %q", rebuilt1.String(), "id="+secret)
	}

	// Gemini SSE.
	gemSSE := `data: {"candidates":[{"content":{"parts":[{"text":"aws=` + tok[:9] + `"}]}}]}` + "\n\n" +
		`data: {"candidates":[{"content":{"parts":[{"text":"` + tok[9:] + `"}]}}]}` + "\n\n"

	var out2 bytes.Buffer
	n2, err := NewSSERestorer(v).Stream(strings.NewReader(gemSSE), &out2, nil)
	if err != nil || n2 != 1 {
		t.Fatalf("gemini SSE failed: n=%d err=%v out=%s", n2, err, out2.String())
	}
	var rebuilt2 strings.Builder
	for _, line := range strings.Split(out2.String(), "\n") {
		if !strings.HasPrefix(line, "data: ") {
			continue
		}
		var ev map[string]any
		if json.Unmarshal([]byte(line[6:]), &ev) == nil {
			if cands, ok := ev["candidates"].([]any); ok {
				for _, c := range cands {
					parts := c.(map[string]any)["content"].(map[string]any)["parts"].([]any)
					rebuilt2.WriteString(parts[0].(map[string]any)["text"].(string))
				}
			}
		}
	}
	if rebuilt2.String() != "aws="+secret {
		t.Fatalf("gemini SSE rebuilt mismatch: got %q, want %q", rebuilt2.String(), "aws="+secret)
	}
}

func BenchmarkRestoreSSE(b *testing.B) {
	v := vault.MustNew()
	defer v.Close()
	tok := v.Tokenize("stripe_key", "sk_"+"live_51BenchSecretValue1234567890")
	sse := "event: content_block_delta\n" +
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"key=` + tok + ` done"}}` + "\n\n" +
		"event: message_stop\n" +
		`data: {"type":"message_stop"}` + "\n\n"

	raw := []byte(sse)
	var out bytes.Buffer
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		out.Reset()
		_, _ = NewSSERestorer(v).Stream(bytes.NewReader(raw), &out, nil)
	}
}
