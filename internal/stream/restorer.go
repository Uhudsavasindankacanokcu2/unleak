package stream

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"strings"

	"github.com/Uhudsavasindankacanokcu2/unleak/internal/vault"
)

const maxHistoryBytes = 256

// StreamReplacer incrementally restores placeholder tokens across arbitrary
// chunk boundaries, holding back only the longest suffix that could still be
// a prefix of an active placeholder.
type StreamReplacer struct {
	pairs       []vault.Pair
	pending     string
	history     string
	exfilGuard  bool
	maxTokenLen int
}

// NewStreamReplacer builds a replacer from vault pairs. When jsonEscape is
// true, both tokens and original values are transformed to their inner JSON
// string representation so multiline or quoted secrets remain valid JSON when
// spliced into streamed tool-call argument fragments.
func NewStreamReplacer(pairs []vault.Pair, jsonEscape bool) *StreamReplacer {
	return NewStreamReplacerWithOptions(pairs, jsonEscape, Options{})
}

// NewStreamReplacerWithOptions builds a replacer with optional exfiltration sink blocking.
func NewStreamReplacerWithOptions(pairs []vault.Pair, jsonEscape bool, opts Options) *StreamReplacer {
	r := &StreamReplacer{exfilGuard: opts.ExfilGuard}
	if len(pairs) == 0 {
		return r
	}
	r.pairs = make([]vault.Pair, len(pairs))
	for i, p := range pairs {
		tok := p.Token
		orig := p.Original
		if jsonEscape {
			tok = jsonEscapeInner(tok)
			orig = jsonEscapeInner(orig)
		}
		r.pairs[i] = vault.Pair{Token: tok, Original: orig}
		if len(tok) > r.maxTokenLen {
			r.maxTokenLen = len(tok)
		}
	}
	return r
}

// Write feeds chunk into the replacer, returning text safe to emit immediately
// and the number of placeholders restored.
func (r *StreamReplacer) Write(chunk string) (string, int) {
	out, res := r.WriteEx(chunk)
	return out, res.Restored
}

// WriteEx feeds chunk into the replacer and returns restoration and exfil-block counts.
func (r *StreamReplacer) WriteEx(chunk string) (string, Result) {
	if len(r.pairs) == 0 {
		return chunk, Result{}
	}
	s := r.pending + chunk
	if s == "" {
		return "", Result{}
	}

	hold := r.longestPrefixSuffix(s)
	// Evaluate complete portion first only when hold == 0 or wait until tokens are complete.
	replaced, res := replaceAllPairsGuarded(s, r.history, r.pairs, r.exfilGuard)
	// Recompute holdback after replacing complete tokens so partial tails stay buffered.
	hold = r.longestPrefixSuffix(replaced)
	if hold == 0 {
		r.pending = ""
		r.appendHistory(replaced)
		return replaced, res
	}
	cut := len(replaced) - hold
	emit := replaced[:cut]
	r.pending = replaced[cut:]
	r.appendHistory(emit)
	return emit, res
}

// Flush replaces any remaining complete placeholders and releases all held bytes.
func (r *StreamReplacer) Flush() (string, int) {
	out, res := r.FlushEx()
	return out, res.Restored
}

// FlushEx releases all remaining buffered bytes with restoration and exfil-block counts.
func (r *StreamReplacer) FlushEx() (string, Result) {
	if r.pending == "" {
		return "", Result{}
	}
	out, res := replaceAllPairsGuarded(r.pending, r.history, r.pairs, r.exfilGuard)
	r.pending = ""
	r.appendHistory(out)
	return out, res
}

func (r *StreamReplacer) appendHistory(s string) {
	if !r.exfilGuard || s == "" {
		return
	}
	combined := r.history + s
	if len(combined) > maxHistoryBytes {
		combined = combined[len(combined)-maxHistoryBytes:]
	}
	r.history = combined
}

func (r *StreamReplacer) longestPrefixSuffix(s string) int {
	limit := len(s)
	if r.maxTokenLen-1 < limit {
		limit = r.maxTokenLen - 1
	}
	for k := limit; k >= 1; k-- {
		suffix := s[len(s)-k:]
		for _, p := range r.pairs {
			if len(p.Token) > k && strings.HasPrefix(p.Token, suffix) {
				return k
			}
		}
	}
	return 0
}

type slotKey struct {
	kind  string
	index int
	field string
}

// SSERestorer proxies an upstream text/event-stream body, restoring vault
// placeholders inside Anthropic, OpenAI Chat Completions, OpenAI Responses,
// and Gemini SSE payloads in real time.
type SSERestorer struct {
	vault        *vault.Vault
	pairs        []vault.Pair
	opts         Options
	slots        map[slotKey]*StreamReplacer
	restored     int
	exfilBlocked int
}

// NewSSERestorer constructs an SSERestorer bound to v.
func NewSSERestorer(v *vault.Vault) *SSERestorer {
	return NewSSERestorerWithOptions(v, Options{})
}

// NewSSERestorerWithOptions constructs an SSERestorer with safety options.
func NewSSERestorerWithOptions(v *vault.Vault, opts Options) *SSERestorer {
	var pairs []vault.Pair
	if v != nil && v.Len() > 0 {
		pairs = v.TokenPairs()
	}
	return &SSERestorer{
		vault: v,
		pairs: pairs,
		opts:  opts,
		slots: make(map[slotKey]*StreamReplacer),
	}
}

// ExfilBlocked returns the number of placeholders blocked in exfiltration sinks.
func (s *SSERestorer) ExfilBlocked() int {
	return s.exfilBlocked
}

func (s *SSERestorer) apply(r *StreamReplacer, chunk string) string {
	out, res := r.WriteEx(chunk)
	s.restored += res.Restored
	s.exfilBlocked += res.ExfilBlocked
	return out
}

func (s *SSERestorer) flushSlot(r *StreamReplacer) string {
	out, res := r.FlushEx()
	s.restored += res.Restored
	s.exfilBlocked += res.ExfilBlocked
	return out
}

func (s *SSERestorer) slot(key slotKey, jsonEscape bool) *StreamReplacer {
	if r, ok := s.slots[key]; ok {
		return r
	}
	// Refresh snapshot in case concurrent request added a token.
	pairs := s.pairs
	if s.vault != nil && s.vault.Len() != len(pairs) {
		pairs = s.vault.TokenPairs()
		s.pairs = pairs
	}
	r := NewStreamReplacerWithOptions(pairs, jsonEscape, s.opts)
	s.slots[key] = r
	return r
}

// Stream reads SSE events from src, restores placeholders, and writes them to
// dst, calling flush after each emitted event. Returns total restored count.
func (s *SSERestorer) Stream(src io.Reader, dst io.Writer, flush func()) (int, error) {
	if flush == nil {
		flush = func() {}
	}

	// Fast path: zero secrets in vault, copy line-by-line with immediate flush.
	if s.vault == nil || s.vault.Len() == 0 {
		br := bufio.NewReaderSize(src, 32*1024)
		for {
			line, err := br.ReadBytes('\n')
			if len(line) > 0 {
				if _, werr := dst.Write(line); werr != nil {
					return 0, werr
				}
				flush()
			}
			if err == io.EOF {
				return 0, nil
			}
			if err != nil {
				return 0, err
			}
		}
	}

	br := bufio.NewReaderSize(src, 32*1024)
	var eventLines []string
	flushEvent := func() error {
		if len(eventLines) == 0 {
			return nil
		}
		lines := eventLines
		eventLines = nil
		if err := s.processEvent(lines, dst); err != nil {
			return err
		}
		flush()
		return nil
	}

	for {
		line, err := br.ReadString('\n')
		if len(line) > 0 {
			trimmed := strings.TrimRight(line, "\r\n")
			if trimmed == "" {
				if ferr := flushEvent(); ferr != nil {
					return s.restored, ferr
				}
			} else {
				eventLines = append(eventLines, trimmed)
			}
		}
		if err == io.EOF {
			if ferr := flushEvent(); ferr != nil {
				return s.restored, ferr
			}
			if ferr := s.flushRemaining(dst, flush); ferr != nil {
				return s.restored, ferr
			}
			return s.restored, nil
		}
		if err != nil {
			return s.restored, err
		}
	}
}

func (s *SSERestorer) processEvent(lines []string, dst io.Writer) error {
	var eventName string
	var dataParts []string
	var metaLines []string

	for _, line := range lines {
		if strings.HasPrefix(line, "event:") {
			eventName = strings.TrimSpace(line[len("event:"):])
			metaLines = append(metaLines, line)
		} else if strings.HasPrefix(line, "data:") {
			d := line[len("data:"):]
			if strings.HasPrefix(d, " ") {
				d = d[1:]
			}
			dataParts = append(dataParts, d)
		} else {
			metaLines = append(metaLines, line)
		}
	}

	if len(dataParts) == 0 {
		return writeSSE(dst, metaLines, "")
	}

	rawData := strings.Join(dataParts, "\n")
	if strings.TrimSpace(rawData) == "[DONE]" {
		if err := s.flushAllBeforeStop(dst); err != nil {
			return err
		}
		return writeSSE(dst, metaLines, "[DONE]")
	}

	var obj map[string]any
	dec := json.NewDecoder(strings.NewReader(rawData))
	dec.UseNumber()
	if err := dec.Decode(&obj); err != nil {
		// Non-JSON SSE data: restore directly.
		r := s.slot(slotKey{kind: "raw"}, false)
		out := s.apply(r, rawData)
		if out == "" {
			return nil
		}
		return writeSSE(dst, metaLines, out)
	}

	typ, _ := obj["type"].(string)

	// Anthropic Messages SSE.
	if typ == "content_block_delta" {
		idx := asInt(obj["index"])
		if delta, ok := obj["delta"].(map[string]any); ok {
			dt, _ := delta["type"].(string)
			switch dt {
			case "text_delta":
				if txt, ok := delta["text"].(string); ok {
					out := s.apply(s.slot(slotKey{kind: "anthropic", index: idx, field: "text"}, false), txt)
					if out == "" && txt != "" {
						return nil
					}
					delta["text"] = out
				}
			case "thinking_delta":
				if txt, ok := delta["thinking"].(string); ok {
					out := s.apply(s.slot(slotKey{kind: "anthropic", index: idx, field: "thinking"}, false), txt)
					if out == "" && txt != "" {
						return nil
					}
					delta["thinking"] = out
				}
			case "input_json_delta":
				if pj, ok := delta["partial_json"].(string); ok {
					out := s.apply(s.slot(slotKey{kind: "anthropic", index: idx, field: "partial_json"}, true), pj)
					if out == "" && pj != "" {
						return nil
					}
					delta["partial_json"] = out
				}
			}
		}
		return writeSSEJSON(dst, metaLines, obj)
	}

	if typ == "content_block_stop" || eventName == "content_block_stop" {
		idx := asInt(obj["index"])
		if err := s.flushAnthropicIndex(idx, dst); err != nil {
			return err
		}
		return writeSSEJSON(dst, metaLines, obj)
	}

	if typ == "message_stop" || eventName == "message_stop" {
		if err := s.flushAllBeforeStop(dst); err != nil {
			return err
		}
		return writeSSEJSON(dst, metaLines, obj)
	}

	// OpenAI Responses API SSE.
	if typ == "response.output_text.delta" {
		idx := asInt(obj["output_index"])
		if d, ok := obj["delta"].(string); ok {
			out := s.apply(s.slot(slotKey{kind: "oai_resp_text", index: idx, field: "delta"}, false), d)
			if out == "" && d != "" {
				return nil
			}
			obj["delta"] = out
		}
		return writeSSEJSON(dst, metaLines, obj)
	}

	if typ == "response.function_call_arguments.delta" {
		idx := asInt(obj["output_index"])
		if d, ok := obj["delta"].(string); ok {
			out := s.apply(s.slot(slotKey{kind: "oai_resp_args", index: idx, field: "delta"}, true), d)
			if out == "" && d != "" {
				return nil
			}
			obj["delta"] = out
		}
		return writeSSEJSON(dst, metaLines, obj)
	}

	if typ == "response.output_text.done" || typ == "response.function_call_arguments.done" || typ == "response.completed" {
		if err := s.flushAllBeforeStop(dst); err != nil {
			return err
		}
		var total Result
		obj = walkRestore(obj, s.pairs, s.opts.ExfilGuard, &total).(map[string]any)
		s.restored += total.Restored
		s.exfilBlocked += total.ExfilBlocked
		return writeSSEJSON(dst, metaLines, obj)
	}

	// OpenAI Chat Completions SSE.
	if choices, ok := obj["choices"].([]any); ok {
		hadInput := false
		hadOutput := false
		var pendingFlushes []func() error

		for _, c := range choices {
			cm, ok := c.(map[string]any)
			if !ok {
				continue
			}
			idx := asInt(cm["index"])
			if delta, ok := cm["delta"].(map[string]any); ok {
				if content, ok := delta["content"].(string); ok && content != "" {
					hadInput = true
					out := s.apply(s.slot(slotKey{kind: "oai_chat", index: idx, field: "content"}, false), content)
					if out != "" {
						hadOutput = true
					}
					delta["content"] = out
				}
				if reasoning, ok := delta["reasoning_content"].(string); ok && reasoning != "" {
					hadInput = true
					out := s.apply(s.slot(slotKey{kind: "oai_chat", index: idx, field: "reasoning"}, false), reasoning)
					if out != "" {
						hadOutput = true
					}
					delta["reasoning_content"] = out
				}
				if tcs, ok := delta["tool_calls"].([]any); ok {
					for _, tc := range tcs {
						tcm, ok := tc.(map[string]any)
						if !ok {
							continue
						}
						tcIdx := idx*1000 + asInt(tcm["index"])
						if fn, ok := tcm["function"].(map[string]any); ok {
							if args, ok := fn["arguments"].(string); ok && args != "" {
								hadInput = true
								out := s.apply(s.slot(slotKey{kind: "oai_tool", index: tcIdx, field: "arguments"}, true), args)
								if out != "" {
									hadOutput = true
								}
								fn["arguments"] = out
							}
						}
					}
				}
			}
			if cm["finish_reason"] != nil {
				choiceIdx := idx
				pendingFlushes = append(pendingFlushes, func() error {
					return s.flushOpenAIChoice(choiceIdx, dst)
				})
			}
		}

		for _, fn := range pendingFlushes {
			if err := fn(); err != nil {
				return err
			}
		}
		if hadInput && !hadOutput && len(pendingFlushes) == 0 {
			return nil
		}
		return writeSSEJSON(dst, metaLines, obj)
	}

	// Gemini SSE.
	if candidates, ok := obj["candidates"].([]any); ok {
		hadInput := false
		hadOutput := false
		for ci, cand := range candidates {
			cm, ok := cand.(map[string]any)
			if !ok {
				continue
			}
			if content, ok := cm["content"].(map[string]any); ok {
				if parts, ok := content["parts"].([]any); ok {
					for pi, part := range parts {
						pm, ok := part.(map[string]any)
						if !ok {
							continue
						}
						if txt, ok := pm["text"].(string); ok && txt != "" {
							hadInput = true
							out := s.apply(s.slot(slotKey{kind: "gemini", index: ci*1000 + pi, field: "text"}, false), txt)
							if out != "" {
								hadOutput = true
							}
							pm["text"] = out
						}
					}
				}
			}
		}
		if hadInput && !hadOutput {
			return nil
		}
		return writeSSEJSON(dst, metaLines, obj)
	}

	// Fallback: restore complete tokens in any other JSON event.
	var total Result
	obj = walkRestore(obj, s.pairs, s.opts.ExfilGuard, &total).(map[string]any)
	s.restored += total.Restored
	s.exfilBlocked += total.ExfilBlocked
	return writeSSEJSON(dst, metaLines, obj)
}

func (s *SSERestorer) flushAnthropicIndex(idx int, dst io.Writer) error {
	for _, field := range []string{"text", "thinking", "partial_json"} {
		k := slotKey{kind: "anthropic", index: idx, field: field}
		r, ok := s.slots[k]
		if !ok {
			continue
		}
		tail := s.flushSlot(r)
		if tail == "" {
			continue
		}
		delta := map[string]any{}
		switch field {
		case "text":
			delta["type"] = "text_delta"
			delta["text"] = tail
		case "thinking":
			delta["type"] = "thinking_delta"
			delta["thinking"] = tail
		case "partial_json":
			delta["type"] = "input_json_delta"
			delta["partial_json"] = tail
		}
		ev := map[string]any{
			"type":  "content_block_delta",
			"index": idx,
			"delta": delta,
		}
		if err := writeSSEJSON(dst, []string{"event: content_block_delta"}, ev); err != nil {
			return err
		}
	}
	return nil
}

func (s *SSERestorer) flushOpenAIChoice(idx int, dst io.Writer) error {
	for _, field := range []string{"content", "reasoning"} {
		k := slotKey{kind: "oai_chat", index: idx, field: field}
		r, ok := s.slots[k]
		if !ok {
			continue
		}
		tail := s.flushSlot(r)
		if tail == "" {
			continue
		}
		delta := map[string]any{}
		if field == "content" {
			delta["content"] = tail
		} else {
			delta["reasoning_content"] = tail
		}
		ev := map[string]any{
			"object": "chat.completion.chunk",
			"choices": []any{
				map[string]any{
					"index": idx,
					"delta": delta,
				},
			},
		}
		if err := writeSSEJSON(dst, nil, ev); err != nil {
			return err
		}
	}

	// Flush any tool call argument buffers belonging to this choice.
	for k, r := range s.slots {
		if k.kind != "oai_tool" || k.index/1000 != idx {
			continue
		}
		tail := s.flushSlot(r)
		if tail == "" {
			continue
		}
		ev := map[string]any{
			"object": "chat.completion.chunk",
			"choices": []any{
				map[string]any{
					"index": idx,
					"delta": map[string]any{
						"tool_calls": []any{
							map[string]any{
								"index": k.index % 1000,
								"function": map[string]any{
									"arguments": tail,
								},
							},
						},
					},
				},
			},
		}
		if err := writeSSEJSON(dst, nil, ev); err != nil {
			return err
		}
	}
	return nil
}

func (s *SSERestorer) flushAllBeforeStop(dst io.Writer) error {
	for k, r := range s.slots {
		if r.pending == "" {
			continue
		}
		switch k.kind {
		case "anthropic":
			if err := s.flushAnthropicIndex(k.index, dst); err != nil {
				return err
			}
		case "oai_chat":
			if err := s.flushOpenAIChoice(k.index, dst); err != nil {
				return err
			}
		case "oai_tool":
			if err := s.flushOpenAIChoice(k.index/1000, dst); err != nil {
				return err
			}
		case "oai_resp_text":
			tail, n := r.Flush()
			s.restored += n
			if tail != "" {
				ev := map[string]any{
					"type":         "response.output_text.delta",
					"output_index": k.index,
					"delta":        tail,
				}
				if err := writeSSEJSON(dst, []string{"event: response.output_text.delta"}, ev); err != nil {
					return err
				}
			}
		case "oai_resp_args":
			tail, n := r.Flush()
			s.restored += n
			if tail != "" {
				ev := map[string]any{
					"type":         "response.function_call_arguments.delta",
					"output_index": k.index,
					"delta":        tail,
				}
				if err := writeSSEJSON(dst, []string{"event: response.function_call_arguments.delta"}, ev); err != nil {
					return err
				}
			}
		case "gemini":
			tail, n := r.Flush()
			s.restored += n
			if tail != "" {
				ev := map[string]any{
					"candidates": []any{
						map[string]any{
							"content": map[string]any{
								"parts": []any{map[string]any{"text": tail}},
							},
						},
					},
				}
				if err := writeSSEJSON(dst, nil, ev); err != nil {
					return err
				}
			}
		case "raw":
			tail, n := r.Flush()
			s.restored += n
			if tail != "" {
				if err := writeSSE(dst, nil, tail); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

func (s *SSERestorer) flushRemaining(dst io.Writer, flush func()) error {
	if err := s.flushAllBeforeStop(dst); err != nil {
		return err
	}
	flush()
	return nil
}

func writeSSE(dst io.Writer, metaLines []string, data string) error {
	var buf bytes.Buffer
	for _, l := range metaLines {
		buf.WriteString(l)
		buf.WriteByte('\n')
	}
	if data != "" {
		buf.WriteString("data: ")
		buf.WriteString(data)
		buf.WriteByte('\n')
	}
	buf.WriteByte('\n')
	_, err := dst.Write(buf.Bytes())
	return err
}

func writeSSEJSON(dst io.Writer, metaLines []string, obj any) error {
	b, err := marshalNoEscape(obj)
	if err != nil {
		return err
	}
	return writeSSE(dst, metaLines, string(b))
}

func asInt(v any) int {
	switch n := v.(type) {
	case json.Number:
		i, _ := n.Int64()
		return int(i)
	case float64:
		return int(n)
	case int:
		return n
	default:
		return 0
	}
}
