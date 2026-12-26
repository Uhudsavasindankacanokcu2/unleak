package proxy

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Uhudsavasindankacanokcu2/unleak/internal/config"
	"github.com/Uhudsavasindankacanokcu2/unleak/internal/detect"
	"github.com/Uhudsavasindankacanokcu2/unleak/internal/stream"
	"github.com/Uhudsavasindankacanokcu2/unleak/internal/vault"
)

// Stats snapshots live proxy counters without exposing secret values.
type Stats struct {
	Requests       int64            `json:"requests"`
	MaskedTotal    int64            `json:"masked_total"`
	RestoredTotal  int64            `json:"restored_total"`
	ExfilBlocked   int64            `json:"exfil_blocked"`
	ReloadCount    int64            `json:"reload_count"`
	VaultEntries   int              `json:"vault_entries"`
	DotEnvFiles    int              `json:"dotenv_files"`
	DotEnvSecrets  int              `json:"dotenv_secrets"`
	ByCategory     map[string]int64 `json:"by_category,omitempty"`
	RecentRequests []AuditEntry     `json:"recent_requests,omitempty"`
}

// Server is the local HTTP reverse proxy that masks outbound LLM payloads and
// restores placeholders in buffered and streaming responses.
type Server struct {
	cfg           config.Config
	vault         *vault.Vault
	detector      atomic.Pointer[detect.Detector]
	audit         *AuditLog
	client        *http.Client
	dotEnvFiles   atomic.Int64
	requests      atomic.Int64
	maskedTotal   atomic.Int64
	restoredTotal atomic.Int64
	exfilBlocked  atomic.Int64
	reloadCount   atomic.Int64

	catMu      sync.Mutex
	byCategory map[string]int64
}

// New constructs a proxy Server using cfg, v, and d.
func New(cfg config.Config, v *vault.Vault, d *detect.Detector, dotEnvFiles int) (*Server, error) {
	audit, err := NewAuditLog(cfg.AuditMaxEntries, cfg.AuditFile)
	if err != nil {
		return nil, fmt.Errorf("init audit log: %w", err)
	}
	if cfg.MaxBodyBytes <= 0 {
		cfg.MaxBodyBytes = config.DefaultMaxBodyBytes
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		MaxIdleConns:          100,
		MaxIdleConnsPerHost:   20,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
		// Disable transparent decompression only if we want raw bytes;
		// we also set Accept-Encoding: identity on upstream requests.
		DisableCompression: false,
	}
	s := &Server{
		cfg:        cfg,
		vault:      v,
		audit:      audit,
		client:     &http.Client{Transport: tr},
		byCategory: make(map[string]int64),
	}
	s.detector.Store(d)
	s.dotEnvFiles.Store(int64(dotEnvFiles))
	return s, nil
}

// SwapDetector atomically installs a newly built Detector without dropping
// active connections or clearing the session Vault.
func (s *Server) SwapDetector(d *detect.Detector, dotEnvFiles int) {
	s.detector.Store(d)
	s.dotEnvFiles.Store(int64(dotEnvFiles))
	s.reloadCount.Add(1)
}

// Close releases audit log resources. Caller owns vault lifecycle.
func (s *Server) Close() error {
	return s.audit.Close()
}

// Stats returns a snapshot of proxy counters and recent audit entries.
func (s *Server) Stats(recentLimit int) Stats {
	s.catMu.Lock()
	cats := make(map[string]int64, len(s.byCategory))
	for k, v := range s.byCategory {
		cats[k] = v
	}
	s.catMu.Unlock()

	dotEnvSecrets := 0
	if d := s.detector.Load(); d != nil {
		dotEnvSecrets = d.DotEnvCount()
	}

	return Stats{
		Requests:       s.requests.Load(),
		MaskedTotal:    s.maskedTotal.Load(),
		RestoredTotal:  s.restoredTotal.Load(),
		ExfilBlocked:   s.exfilBlocked.Load(),
		ReloadCount:    s.reloadCount.Load(),
		VaultEntries:   s.vault.Len(),
		DotEnvFiles:    int(s.dotEnvFiles.Load()),
		DotEnvSecrets:  dotEnvSecrets,
		ByCategory:     cats,
		RecentRequests: s.audit.Recent(recentLimit),
	}
}

// ServeHTTP handles internal health/stats routes and proxies LLM API requests.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/_unleak/health":
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "vault_entries": s.vault.Len()})
		return
	case "/_unleak/stats":
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(s.Stats(25))
		return
	case "/_unleak/ui", "/_unleak/ui/":
		serveUI(w, r)
		return
	}

	start := time.Now()
	provider, upstreamBase, fwdPath, ok := s.resolveRoute(r.URL.Path)
	if !ok {
		http.Error(w, "unleak: unknown provider route", http.StatusBadGateway)
		return
	}

	targetURL, err := buildTargetURL(upstreamBase, fwdPath, r.URL.RawQuery)
	if err != nil {
		http.Error(w, "unleak: invalid upstream URL", http.StatusBadGateway)
		return
	}

	s.requests.Add(1)
	entry := AuditEntry{
		Timestamp: start.UTC(),
		Provider:  provider,
		Method:    r.Method,
		Path:      fwdPath,
	}

	var outBody []byte
	if r.Body != nil {
		limited := http.MaxBytesReader(w, r.Body, s.cfg.MaxBodyBytes)
		rawBody, err := io.ReadAll(limited)
		_ = r.Body.Close()
		if err != nil {
			entry.Status = http.StatusRequestEntityTooLarge
			entry.Error = "request body exceeded limit"
			entry.LatencyUS = time.Since(start).Microseconds()
			s.audit.Record(entry)
			http.Error(w, "unleak: request body too large", http.StatusRequestEntityTooLarge)
			return
		}
		if len(rawBody) > 0 {
			masked, findings, merr := s.maskRequestBody(r.Header.Get("Content-Type"), rawBody)
			if merr != nil {
				if s.cfg.FailClosed {
					entry.Status = http.StatusBadGateway
					entry.Error = "masking error (fail-closed)"
					entry.LatencyUS = time.Since(start).Microseconds()
					s.audit.Record(entry)
					http.Error(w, "unleak: masking failed (fail-closed)", http.StatusBadGateway)
					return
				}
				outBody = rawBody
			} else {
				outBody = masked
				if len(findings) > 0 {
					s.recordFindings(findings, &entry)
				}
			}
		}
	}

	var bodyReader io.Reader
	if len(outBody) > 0 {
		bodyReader = bytes.NewReader(outBody)
	}
	upReq, err := http.NewRequestWithContext(r.Context(), r.Method, targetURL, bodyReader)
	if err != nil {
		entry.Status = http.StatusBadGateway
		entry.Error = err.Error()
		entry.LatencyUS = time.Since(start).Microseconds()
		s.audit.Record(entry)
		http.Error(w, "unleak: failed to build upstream request", http.StatusBadGateway)
		return
	}
	copyRequestHeaders(upReq.Header, r.Header)
	if len(outBody) > 0 {
		upReq.ContentLength = int64(len(outBody))
	}

	resp, err := s.client.Do(upReq)
	if err != nil {
		entry.Status = http.StatusBadGateway
		entry.Error = err.Error()
		entry.LatencyUS = time.Since(start).Microseconds()
		s.audit.Record(entry)
		http.Error(w, "unleak: upstream error: "+err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()

	entry.Status = resp.StatusCode
	copyResponseHeaders(w.Header(), resp.Header)

	var respReader io.Reader = resp.Body
	if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
		gr, gerr := gzip.NewReader(resp.Body)
		if gerr == nil {
			defer gr.Close()
			respReader = gr
		}
	}

	ct := strings.ToLower(resp.Header.Get("Content-Type"))
	if strings.Contains(ct, "text/event-stream") {
		w.WriteHeader(resp.StatusCode)
		flusher, _ := w.(http.Flusher)
		flushFn := func() {}
		if flusher != nil {
			flushFn = flusher.Flush
		}
		sr := stream.NewSSERestorerWithOptions(s.vault, stream.Options{ExfilGuard: s.cfg.ExfilGuard})
		restored, serr := sr.Stream(respReader, w, flushFn)
		if serr != nil {
			entry.Error = serr.Error()
		}
		blocked := sr.ExfilBlocked()
		entry.Restored = restored
		entry.ExfilBlocked = blocked
		s.restoredTotal.Add(int64(restored))
		s.exfilBlocked.Add(int64(blocked))
		entry.LatencyUS = time.Since(start).Microseconds()
		s.audit.Record(entry)
		return
	}

	respBody, err := io.ReadAll(io.LimitReader(respReader, s.cfg.MaxBodyBytes))
	if err != nil {
		entry.Error = err.Error()
		entry.LatencyUS = time.Since(start).Microseconds()
		s.audit.Record(entry)
		w.WriteHeader(resp.StatusCode)
		return
	}

	var restoredCount, blockedCount int
	if s.vault.Len() > 0 && len(respBody) > 0 && isTextLike(ct) {
		restoredBody, res, rerr := stream.RestoreJSONWithOptions(respBody, s.vault, stream.Options{ExfilGuard: s.cfg.ExfilGuard})
		if rerr == nil {
			respBody = restoredBody
			restoredCount = res.Restored
			blockedCount = res.ExfilBlocked
		}
	}

	entry.Restored = restoredCount
	entry.ExfilBlocked = blockedCount
	s.restoredTotal.Add(int64(restoredCount))
	s.exfilBlocked.Add(int64(blockedCount))
	entry.LatencyUS = time.Since(start).Microseconds()
	s.audit.Record(entry)

	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
}

func (s *Server) maskRequestBody(contentType string, raw []byte) ([]byte, []detect.Finding, error) {
	d := s.detector.Load()
	if d == nil {
		return raw, nil, nil
	}
	ct := strings.ToLower(contentType)
	if ct == "" || strings.Contains(ct, "json") || looksLikeJSON(raw) {
		return stream.MaskJSON(raw, d)
	}
	if isTextLike(ct) {
		masked, findings := d.MaskString(string(raw))
		return []byte(masked), findings, nil
	}
	return raw, nil, nil
}

func (s *Server) recordFindings(findings []detect.Finding, entry *AuditEntry) {
	entry.Masked = len(findings)
	s.maskedTotal.Add(int64(len(findings)))

	ruleSeen := make(map[string]bool)
	tokSeen := make(map[string]bool)
	s.catMu.Lock()
	for _, f := range findings {
		s.byCategory[f.Category]++
		if !ruleSeen[f.Rule] {
			ruleSeen[f.Rule] = true
			entry.Rules = append(entry.Rules, f.Rule)
		}
		if !tokSeen[f.Placeholder] && len(entry.Placeholders) < 12 {
			tokSeen[f.Placeholder] = true
			entry.Placeholders = append(entry.Placeholders, f.Placeholder)
		}
	}
	s.catMu.Unlock()
}

func (s *Server) resolveRoute(reqPath string) (provider, upstream, fwdPath string, ok bool) {
	trimmed := strings.TrimPrefix(reqPath, "/")
	if trimmed != "" {
		first := trimmed
		rest := "/"
		if idx := strings.IndexByte(trimmed, '/'); idx >= 0 {
			first = trimmed[:idx]
			rest = "/" + trimmed[idx+1:]
		}
		if up, exists := s.cfg.Upstreams[strings.ToLower(first)]; exists && up != "" {
			return strings.ToLower(first), up, rest, true
		}
	}

	if s.cfg.DefaultUpstream != "" {
		return "default", s.cfg.DefaultUpstream, reqPath, true
	}

	// Convenience fallback when a client points directly at http://127.0.0.1:4949.
	if strings.HasPrefix(reqPath, "/v1/messages") {
		if up := s.cfg.Upstreams["anthropic"]; up != "" {
			return "anthropic", up, reqPath, true
		}
	}
	if strings.HasPrefix(reqPath, "/v1/chat/completions") ||
		strings.HasPrefix(reqPath, "/v1/responses") ||
		strings.HasPrefix(reqPath, "/v1/embeddings") ||
		strings.HasPrefix(reqPath, "/v1/models") {
		if up := s.cfg.Upstreams["openai"]; up != "" {
			return "openai", up, reqPath, true
		}
	}
	if strings.HasPrefix(reqPath, "/v1beta/") {
		if up := s.cfg.Upstreams["gemini"]; up != "" {
			return "gemini", up, reqPath, true
		}
	}
	return "", "", "", false
}

func buildTargetURL(base, path, rawQuery string) (string, error) {
	u, err := url.Parse(strings.TrimRight(base, "/"))
	if err != nil {
		return "", err
	}
	basePath := strings.TrimRight(u.Path, "/")
	cleanPath := path
	if !strings.HasPrefix(cleanPath, "/") {
		cleanPath = "/" + cleanPath
	}
	// Avoid duplicating /api or /v1 when upstream base URL already ends with it.
	if basePath != "" && (strings.HasPrefix(cleanPath, basePath+"/") || cleanPath == basePath) {
		u.Path = cleanPath
	} else {
		u.Path = basePath + cleanPath
	}
	u.RawQuery = rawQuery
	return u.String(), nil
}

func looksLikeJSON(b []byte) bool {
	trimmed := bytes.TrimSpace(b)
	return len(trimmed) > 0 && (trimmed[0] == '{' || trimmed[0] == '[')
}

func isTextLike(ct string) bool {
	return ct == "" ||
		strings.Contains(ct, "json") ||
		strings.Contains(ct, "text/") ||
		strings.Contains(ct, "xml") ||
		strings.Contains(ct, "javascript") ||
		strings.Contains(ct, "x-www-form-urlencoded")
}
