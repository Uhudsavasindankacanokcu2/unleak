package proxy

import (
	"net/http"
	"strings"
)

var hopByHopHeaders = map[string]bool{
	"Connection":          true,
	"Keep-Alive":          true,
	"Proxy-Authenticate":  true,
	"Proxy-Authorization": true,
	"Te":                  true,
	"Trailer":             true,
	"Transfer-Encoding":   true,
	"Upgrade":             true,
}

// copyRequestHeaders copies client headers to the upstream request while
// stripping RFC hop-by-hop headers and forcing uncompressed upstream bodies
// so SSE and JSON can be inspected without breaking framing.
func copyRequestHeaders(dst, src http.Header) {
	connTokens := connectionTokens(src)
	for k, vals := range src {
		if hopByHopHeaders[http.CanonicalHeaderKey(k)] || connTokens[strings.ToLower(k)] {
			continue
		}
		switch strings.ToLower(k) {
		case "host", "content-length", "accept-encoding":
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
	dst.Set("Accept-Encoding", "identity")
}

// copyResponseHeaders copies upstream response headers to the client while
// removing hop-by-hop headers and length/encoding headers invalidated by
// body restoration.
func copyResponseHeaders(dst, src http.Header) {
	connTokens := connectionTokens(src)
	for k, vals := range src {
		if hopByHopHeaders[http.CanonicalHeaderKey(k)] || connTokens[strings.ToLower(k)] {
			continue
		}
		switch strings.ToLower(k) {
		case "content-length", "content-encoding":
			continue
		}
		for _, v := range vals {
			dst.Add(k, v)
		}
	}
}

func connectionTokens(h http.Header) map[string]bool {
	tokens := make(map[string]bool)
	for _, v := range h.Values("Connection") {
		for _, part := range strings.Split(v, ",") {
			t := strings.ToLower(strings.TrimSpace(part))
			if t != "" {
				tokens[t] = true
			}
		}
	}
	return tokens
}
