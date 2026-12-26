package mcp

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// NewHTTPHandler creates an HTTP reverse proxy handler implementing MCP Streamable
// HTTP (JSON-RPC POST returning application/json or text/event-stream SSE).
// It enforces the exact same tool schema pinning, allow/deny policy, Unicode
// sanitization, secret masking, and exfil-guard restoration as stdio mode.
func (p *Proxy) NewHTTPHandler(upstreamURL string) (http.Handler, error) {
	u, err := url.Parse(strings.TrimSpace(upstreamURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("invalid MCP upstream URL %q", upstreamURL)
	}
	client := &http.Client{
		Timeout: 120 * time.Second,
		Transport: &http.Transport{
			Proxy:               http.ProxyFromEnvironment,
			MaxIdleConns:        64,
			MaxIdleConnsPerHost: 16,
			IdleConnTimeout:     90 * time.Second,
		},
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/_unleak/health" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true, "stats": p.Stats()})
			return
		}
		if r.URL.Path == "/_unleak/stats" {
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(p.Stats())
			return
		}

		target := u.ResolveReference(&url.URL{
			Path:     joinMCPPath(u.Path, r.URL.Path),
			RawQuery: r.URL.RawQuery,
		})

		var bodyBytes []byte
		if r.Body != nil {
			limited := http.MaxBytesReader(w, r.Body, 16<<20)
			raw, rerr := io.ReadAll(limited)
			_ = r.Body.Close()
			if rerr != nil {
				http.Error(w, "unleak mcp: request body too large", http.StatusRequestEntityTooLarge)
				return
			}
			bodyBytes = raw
		}

		if r.Method == http.MethodPost && len(bytes.TrimSpace(bodyBytes)) > 0 {
			fwd, blockedResp, _ := p.EvaluateClientLine(bodyBytes)
			if len(blockedResp) > 0 {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(blockedResp)
				return
			}
			bodyBytes = fwd
		}

		var bodyReader io.Reader
		if len(bodyBytes) > 0 {
			bodyReader = bytes.NewReader(bodyBytes)
		}
		upReq, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), bodyReader)
		if err != nil {
			http.Error(w, "unleak mcp: invalid upstream request", http.StatusBadGateway)
			return
		}
		copyMCPHeaders(upReq.Header, r.Header)
		upReq.Header.Set("Accept-Encoding", "identity")
		if len(bodyBytes) > 0 {
			upReq.ContentLength = int64(len(bodyBytes))
		}

		resp, err := client.Do(upReq)
		if err != nil {
			http.Error(w, "unleak mcp: upstream error: "+err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()

		copyMCPResponseHeaders(w.Header(), resp.Header)
		var respReader io.Reader = resp.Body
		if strings.EqualFold(resp.Header.Get("Content-Encoding"), "gzip") {
			if gr, gerr := gzip.NewReader(resp.Body); gerr == nil {
				defer gr.Close()
				respReader = gr
			}
		}

		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		if strings.Contains(ct, "text/event-stream") {
			w.WriteHeader(resp.StatusCode)
			flusher, _ := w.(http.Flusher)
			br := bufio.NewReaderSize(respReader, 64*1024)
			for {
				line, rerr := br.ReadString('\n')
				if len(line) > 0 {
					trimmed := strings.TrimRight(line, "\r\n")
					if strings.HasPrefix(trimmed, "data:") {
						payload := strings.TrimSpace(strings.TrimPrefix(trimmed, "data:"))
						if strings.HasPrefix(payload, "{") {
							if out, perr := p.ProcessServerLine([]byte(payload)); perr == nil {
								_, _ = io.WriteString(w, "data: "+string(out)+"\n")
							} else {
								_, _ = io.WriteString(w, line)
							}
						} else {
							_, _ = io.WriteString(w, line)
						}
					} else {
						_, _ = io.WriteString(w, line)
					}
					if flusher != nil && trimmed == "" {
						flusher.Flush()
					}
				}
				if rerr != nil {
					if flusher != nil {
						flusher.Flush()
					}
					break
				}
			}
			return
		}

		rawResp, err := io.ReadAll(io.LimitReader(respReader, 16<<20))
		if err != nil {
			http.Error(w, "unleak mcp: read upstream response failed", http.StatusBadGateway)
			return
		}
		if strings.Contains(ct, "json") && len(bytes.TrimSpace(rawResp)) > 0 {
			if out, perr := p.ProcessServerLine(rawResp); perr == nil {
				rawResp = out
			}
		}
		w.WriteHeader(resp.StatusCode)
		_, _ = w.Write(rawResp)
	}), nil
}

func joinMCPPath(basePath, reqPath string) string {
	b := strings.TrimRight(basePath, "/")
	if reqPath == "" || reqPath == "/" {
		if b == "" {
			return "/"
		}
		return b
	}
	if b != "" && (reqPath == b || strings.HasPrefix(reqPath, b+"/")) {
		return reqPath
	}
	return b + reqPath
}

func copyMCPHeaders(dst, src http.Header) {
	for k, vals := range src {
		switch strings.ToLower(k) {
		case "host", "content-length", "accept-encoding", "connection", "transfer-encoding":
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func copyMCPResponseHeaders(dst, src http.Header) {
	for k, vals := range src {
		switch strings.ToLower(k) {
		case "content-length", "content-encoding", "connection", "transfer-encoding":
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}
