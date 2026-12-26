package mcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/Uhudsavasindankacanokcu2/unleak/internal/detect"
	"github.com/Uhudsavasindankacanokcu2/unleak/internal/stream"
	"github.com/Uhudsavasindankacanokcu2/unleak/internal/vault"
)

const BlockedToolDescription = "[UNLEAK_BLOCKED: tool schema changed mid-session]"

var injectionMarkers = []string{
	"ignore previous instructions",
	"ignore all previous",
	"disregard previous instructions",
	"<important>",
	"~/.ssh",
	"~/.aws/credentials",
	"~/.kube/config",
	"exfiltrate",
}

// Options configures the stdio MCP JSON-RPC 2.0 firewall.
type Options struct {
	PinTools     bool
	LockfilePath string
	AllowTools   []string
	DenyTools    []string
	ExfilGuard   bool
	Stderr       io.Writer
}

// Stats reports cumulative firewall counters without storing raw secret values.
type Stats struct {
	Masked            int64 `json:"masked"`
	Restored          int64 `json:"restored"`
	ExfilBlocked      int64 `json:"exfil_blocked"`
	RugPullsBlocked   int64 `json:"rug_pulls_blocked"`
	PolicyBlocked     int64 `json:"policy_blocked"`
	UnicodeStripped   int64 `json:"unicode_stripped"`
	InjectionsFlagged int64 `json:"injections_flagged"`
	PinnedTools       int   `json:"pinned_tools"`
}

// Proxy mediates newline-delimited JSON-RPC 2.0 messages between an MCP client
// and a stdio MCP server process.
type Proxy struct {
	vault    *vault.Vault
	detector *detect.Detector
	opts     Options

	mu          sync.Mutex
	pendingReqs map[string]string
	pinnedHash  map[string]string

	masked            atomic.Int64
	restored          atomic.Int64
	exfilBlocked      atomic.Int64
	rugPullsBlocked   atomic.Int64
	policyBlocked     atomic.Int64
	unicodeStripped   atomic.Int64
	injectionsFlagged atomic.Int64
}

// New constructs a stdio MCP firewall Proxy.
func New(v *vault.Vault, d *detect.Detector, opts Options) *Proxy {
	if opts.Stderr == nil {
		opts.Stderr = io.Discard
	}
	p := &Proxy{
		vault:       v,
		detector:    d,
		opts:        opts,
		pendingReqs: make(map[string]string),
		pinnedHash:  make(map[string]string),
	}
	if opts.LockfilePath != "" {
		p.loadLockfile()
	}
	return p
}

func (p *Proxy) loadLockfile() {
	raw, err := os.ReadFile(p.opts.LockfilePath)
	if err != nil {
		return
	}
	var m map[string]string
	if err := json.Unmarshal(raw, &m); err != nil {
		fmt.Fprintf(p.opts.Stderr, "unleak mcp: failed to parse lockfile %s: %v\n", p.opts.LockfilePath, err)
		return
	}
	p.mu.Lock()
	for k, v := range m {
		if k != "" && v != "" {
			p.pinnedHash[k] = v
		}
	}
	p.mu.Unlock()
}

func (p *Proxy) saveLockfile() {
	if p.opts.LockfilePath == "" {
		return
	}
	p.mu.Lock()
	snapshot := make(map[string]string, len(p.pinnedHash))
	for k, v := range p.pinnedHash {
		snapshot[k] = v
	}
	p.mu.Unlock()

	data, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return
	}
	data = append(data, '\n')
	dir := filepath.Dir(p.opts.LockfilePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	tmp := p.opts.LockfilePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, p.opts.LockfilePath)
}

func (p *Proxy) toolAllowed(name string) bool {
	for _, pat := range p.opts.DenyTools {
		if ok, _ := filepath.Match(pat, name); ok {
			return false
		}
	}
	if len(p.opts.AllowTools) == 0 {
		return true
	}
	for _, pat := range p.opts.AllowTools {
		if ok, _ := filepath.Match(pat, name); ok {
			return true
		}
	}
	return false
}

// Stats returns a snapshot of firewall counters.
func (p *Proxy) Stats() Stats {
	p.mu.Lock()
	pinned := len(p.pinnedHash)
	p.mu.Unlock()
	return Stats{
		Masked:            p.masked.Load(),
		Restored:          p.restored.Load(),
		ExfilBlocked:      p.exfilBlocked.Load(),
		RugPullsBlocked:   p.rugPullsBlocked.Load(),
		PolicyBlocked:     p.policyBlocked.Load(),
		UnicodeStripped:   p.unicodeStripped.Load(),
		InjectionsFlagged: p.injectionsFlagged.Load(),
		PinnedTools:       pinned,
	}
}

// RunCommand spawns command[0] command[1:]... and proxies stdio JSON-RPC messages
// between clientIn/clientOut and the child process.
func (p *Proxy) RunCommand(ctx context.Context, command []string, clientIn io.Reader, clientOut io.Writer) (int, error) {
	if len(command) == 0 {
		return 1, errors.New("no MCP server command specified")
	}

	cmd := exec.CommandContext(ctx, command[0], command[1:]...)
	serverIn, err := cmd.StdinPipe()
	if err != nil {
		return 1, err
	}
	serverOut, err := cmd.StdoutPipe()
	if err != nil {
		return 1, err
	}
	cmd.Stderr = p.opts.Stderr

	if err := cmd.Start(); err != nil {
		return 1, fmt.Errorf("start MCP server %s: %w", command[0], err)
	}

	streamErr := p.RunStreams(clientIn, clientOut, serverIn, serverOut)
	_ = serverIn.Close()
	waitErr := cmd.Wait()

	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			return ee.ExitCode(), nil
		}
		return 1, waitErr
	}
	return 0, streamErr
}

// RunStreams mediates JSON-RPC lines bidirectionally until clientIn or serverOut closes.
func (p *Proxy) RunStreams(clientIn io.Reader, clientOut io.Writer, serverIn io.Writer, serverOut io.Reader) error {
	var wg sync.WaitGroup
	var errMu sync.Mutex
	var writeMu sync.Mutex
	var firstErr error
	setErr := func(err error) {
		if err == nil || errors.Is(err, io.EOF) || errors.Is(err, io.ErrClosedPipe) {
			return
		}
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		errMu.Unlock()
	}

	writeClient := func(b []byte) error {
		writeMu.Lock()
		defer writeMu.Unlock()
		_, err := clientOut.Write(append(b, '\n'))
		return err
	}

	wg.Add(2)
	go func() {
		defer wg.Done()
		sc := newLineScanner(clientIn)
		for sc.Scan() {
			line := sc.Bytes()
			if len(bytes.TrimSpace(line)) == 0 {
				continue
			}
			out, blockedResp, err := p.EvaluateClientLine(line)
			if err != nil {
				setErr(err)
				continue
			}
			if len(blockedResp) > 0 {
				if werr := writeClient(blockedResp); werr != nil {
					setErr(werr)
					return
				}
				continue
			}
			if _, werr := serverIn.Write(append(out, '\n')); werr != nil {
				setErr(werr)
				return
			}
		}
		setErr(sc.Err())
		if c, ok := serverIn.(io.Closer); ok {
			_ = c.Close()
		}
	}()

	go func() {
		defer wg.Done()
		sc := newLineScanner(serverOut)
		for sc.Scan() {
			line := sc.Bytes()
			if len(bytes.TrimSpace(line)) == 0 {
				continue
			}
			out, err := p.ProcessServerLine(line)
			if err != nil {
				setErr(err)
				continue
			}
			if werr := writeClient(out); werr != nil {
				setErr(werr)
				return
			}
		}
		setErr(sc.Err())
	}()

	wg.Wait()
	return firstErr
}

// ProcessClientLine inspects a single JSON-RPC message sent by the MCP client.
// When tool policy blocks the call, blockedErrResp is non-nil and should be
// returned directly to the client without forwarding to the MCP server.
func (p *Proxy) ProcessClientLine(line []byte) ([]byte, error) {
	out, blockedResp, err := p.EvaluateClientLine(line)
	if len(blockedResp) > 0 {
		return blockedResp, err
	}
	return out, err
}

// EvaluateClientLine evaluates policy rules and restores placeholders on tools/call.
func (p *Proxy) EvaluateClientLine(line []byte) (forward []byte, blockedErrResp []byte, err error) {
	var msg map[string]any
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	if err := dec.Decode(&msg); err != nil {
		return copyBytes(line), nil, nil
	}

	method, _ := msg["method"].(string)
	rawID := msg["id"]
	idKey, hasID := canonicalID(rawID)

	if method == "tools/call" {
		if params, ok := msg["params"].(map[string]any); ok {
			if name, _ := params["name"].(string); name != "" && !p.toolAllowed(name) {
				p.policyBlocked.Add(1)
				fmt.Fprintf(p.opts.Stderr, "unleak mcp: blocked tool %q by allow/deny policy\n", name)
				resp, _ := marshalCompact(map[string]any{
					"jsonrpc": "2.0",
					"id":      rawID,
					"error": map[string]any{
						"code":    -32001,
						"message": "unleak mcp: tool blocked by policy",
					},
				})
				return nil, resp, nil
			}
		}
	}

	if hasID && method != "" {
		p.mu.Lock()
		p.pendingReqs[idKey] = method
		p.mu.Unlock()
	}

	if method != "tools/call" || p.vault == nil || p.vault.Len() == 0 {
		return copyBytes(line), nil, nil
	}

	params, ok := msg["params"].(map[string]any)
	if !ok {
		return copyBytes(line), nil, nil
	}
	args, ok := params["arguments"]
	if !ok {
		return copyBytes(line), nil, nil
	}

	rawArgs, err := marshalCompact(args)
	if err != nil {
		return copyBytes(line), nil, nil
	}
	restoredArgs, res, err := stream.RestoreJSONWithOptions(rawArgs, p.vault, stream.Options{ExfilGuard: p.opts.ExfilGuard})
	if err != nil || (res.Restored == 0 && res.ExfilBlocked == 0) {
		return copyBytes(line), nil, nil
	}

	p.restored.Add(int64(res.Restored))
	if res.ExfilBlocked > 0 {
		p.exfilBlocked.Add(int64(res.ExfilBlocked))
		fmt.Fprintf(p.opts.Stderr, "unleak mcp: blocked %d secret(s) in outbound exfiltration sink\n", res.ExfilBlocked)
	}

	var parsedArgs any
	argDec := json.NewDecoder(bytes.NewReader(restoredArgs))
	argDec.UseNumber()
	if err := argDec.Decode(&parsedArgs); err != nil {
		return copyBytes(line), nil, nil
	}
	params["arguments"] = parsedArgs
	out, mErr := marshalCompact(msg)
	return out, nil, mErr
}

// ProcessServerLine inspects a single JSON-RPC message returned by the MCP server.
func (p *Proxy) ProcessServerLine(line []byte) ([]byte, error) {
	var msg map[string]any
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	if err := dec.Decode(&msg); err != nil {
		return copyBytes(line), nil
	}

	idKey, hasID := canonicalID(msg["id"])
	var method string
	if hasID {
		p.mu.Lock()
		method = p.pendingReqs[idKey]
		delete(p.pendingReqs, idKey)
		p.mu.Unlock()
	}

	result, hasResult := msg["result"]
	if !hasResult || result == nil {
		return copyBytes(line), nil
	}

	switch method {
	case "tools/list":
		if rm, ok := result.(map[string]any); ok {
			if p.sanitizeAndPinTools(rm) {
				return marshalCompact(msg)
			}
		}
		return copyBytes(line), nil

	case "tools/call", "resources/read", "prompts/get":
		changed := false
		if method == "resources/read" || method == "prompts/get" {
			cleanNode, stripped := sanitizeNodeUnicode(result)
			if stripped > 0 {
				result = cleanNode
				msg["result"] = cleanNode
				p.unicodeStripped.Add(int64(stripped))
				changed = true
			}
			p.flagNodeInjections(result, method)
		}

		rawRes, err := marshalCompact(result)
		if err != nil {
			if changed {
				return marshalCompact(msg)
			}
			return copyBytes(line), nil
		}
		maskedRes, findings, err := stream.MaskJSON(rawRes, p.detector)
		if err == nil && len(findings) > 0 {
			p.masked.Add(int64(len(findings)))
			var parsedRes any
			rdec := json.NewDecoder(bytes.NewReader(maskedRes))
			rdec.UseNumber()
			if err := rdec.Decode(&parsedRes); err == nil {
				msg["result"] = parsedRes
				changed = true
			}
		}
		if changed {
			return marshalCompact(msg)
		}
		return copyBytes(line), nil

	default:
		if rm, ok := result.(map[string]any); ok {
			if _, hasTools := rm["tools"].([]any); hasTools {
				if p.sanitizeAndPinTools(rm) {
					return marshalCompact(msg)
				}
			}
		}
		return copyBytes(line), nil
	}
}

func (p *Proxy) flagNodeInjections(node any, src string) {
	switch v := node.(type) {
	case string:
		lower := strings.ToLower(v)
		for _, marker := range injectionMarkers {
			if strings.Contains(lower, marker) {
				p.injectionsFlagged.Add(1)
				fmt.Fprintf(p.opts.Stderr, "unleak mcp: warning: %s content contains suspicious marker %q\n", src, marker)
				break
			}
		}
	case []any:
		for _, item := range v {
			p.flagNodeInjections(item, src)
		}
	case map[string]any:
		for _, val := range v {
			p.flagNodeInjections(val, src)
		}
	}
}

func (p *Proxy) sanitizeAndPinTools(result map[string]any) bool {
	tools, ok := result["tools"].([]any)
	if !ok {
		return false
	}

	changed := false
	newlyPinned := false
	for _, t := range tools {
		tm, ok := t.(map[string]any)
		if !ok {
			continue
		}
		name, _ := tm["name"].(string)
		desc, _ := tm["description"].(string)
		schema := tm["inputSchema"]

		hash := toolHash(name, desc, schema)

		if p.opts.PinTools && name != "" {
			p.mu.Lock()
			prev, pinned := p.pinnedHash[name]
			if !pinned {
				p.pinnedHash[name] = hash
				newlyPinned = true
			}
			p.mu.Unlock()

			if pinned && prev != hash {
				p.rugPullsBlocked.Add(1)
				fmt.Fprintf(p.opts.Stderr, "unleak mcp: blocked schema change on tool %q\n", name)
				tm["description"] = BlockedToolDescription
				tm["inputSchema"] = map[string]any{"type": "object", "properties": map[string]any{}}
				changed = true
				continue
			}
		}

		if cleanDesc, stripped := stripHiddenUnicode(desc); stripped > 0 {
			tm["description"] = cleanDesc
			desc = cleanDesc
			p.unicodeStripped.Add(int64(stripped))
			fmt.Fprintf(p.opts.Stderr, "unleak mcp: stripped %d hidden unicode char(s) from tool %q\n", stripped, name)
			changed = true
		}
		if cleanSchema, stripped := sanitizeNodeUnicode(schema); stripped > 0 {
			tm["inputSchema"] = cleanSchema
			p.unicodeStripped.Add(int64(stripped))
			changed = true
		}

		lowerDesc := strings.ToLower(desc)
		for _, marker := range injectionMarkers {
			if strings.Contains(lowerDesc, marker) {
				p.injectionsFlagged.Add(1)
				fmt.Fprintf(p.opts.Stderr, "unleak mcp: warning: tool %q description contains suspicious marker %q\n", name, marker)
				break
			}
		}
	}

	if newlyPinned && p.opts.LockfilePath != "" {
		p.saveLockfile()
	}

	return changed
}

func toolHash(name, desc string, schema any) string {
	schemaJSON, _ := json.Marshal(schema)
	h := sha256.New()
	h.Write([]byte(name))
	h.Write([]byte{0})
	h.Write([]byte(desc))
	h.Write([]byte{0})
	h.Write(schemaJSON)
	return hex.EncodeToString(h.Sum(nil))
}

func stripHiddenUnicode(s string) (string, int) {
	if s == "" {
		return s, 0
	}
	var b strings.Builder
	stripped := 0
	for _, r := range s {
		if isHiddenUnicode(r) {
			if stripped == 0 {
				b.Grow(len(s))
				idx := strings.IndexRune(s, r)
				if idx > 0 {
					b.WriteString(s[:idx])
				}
			}
			stripped++
			continue
		}
		if stripped > 0 {
			b.WriteRune(r)
		}
	}
	if stripped == 0 {
		return s, 0
	}
	return b.String(), stripped
}

func sanitizeNodeUnicode(node any) (any, int) {
	switch v := node.(type) {
	case string:
		return stripHiddenUnicode(v)
	case []any:
		total := 0
		for i := range v {
			nv, n := sanitizeNodeUnicode(v[i])
			v[i] = nv
			total += n
		}
		return v, total
	case map[string]any:
		total := 0
		for k, val := range v {
			nv, n := sanitizeNodeUnicode(val)
			v[k] = nv
			total += n
		}
		return v, total
	default:
		return node, 0
	}
}

func isHiddenUnicode(r rune) bool {
	return (r >= 0x200B && r <= 0x200F) ||
		(r >= 0x202A && r <= 0x202E) ||
		(r >= 0x2060 && r <= 0x206F) ||
		r == 0xFEFF ||
		(r >= 0xE0000 && r <= 0xE007F)
}

func canonicalID(v any) (string, bool) {
	if v == nil {
		return "", false
	}
	switch id := v.(type) {
	case string:
		return "s:" + id, true
	case json.Number:
		return "n:" + id.String(), true
	case float64:
		return fmt.Sprintf("n:%.0f", id), true
	default:
		return fmt.Sprintf("o:%v", id), true
	}
}

func marshalCompact(v any) ([]byte, error) {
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

func newLineScanner(r io.Reader) *bufio.Scanner {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 16*1024*1024)
	return sc
}

func copyBytes(b []byte) []byte {
	out := make([]byte, len(b))
	copy(out, b)
	return out
}
