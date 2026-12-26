package proxy

import (
	"encoding/json"
	"os"
	"sync"
	"time"
)

// AuditEntry records metadata for one proxied request without ever storing
// raw secret values or prompt bodies.
type AuditEntry struct {
	Timestamp    time.Time `json:"ts"`
	Provider     string    `json:"provider"`
	Method       string    `json:"method"`
	Path         string    `json:"path"`
	Status       int       `json:"status"`
	Masked       int       `json:"masked"`
	Restored     int       `json:"restored"`
	ExfilBlocked int       `json:"exfil_blocked,omitempty"`
	Rules        []string  `json:"rules,omitempty"`
	Placeholders []string  `json:"placeholders,omitempty"`
	LatencyUS    int64     `json:"latency_us"`
	Error        string    `json:"error,omitempty"`
}

// AuditLog maintains an in-memory ring buffer and optional JSONL sink.
type AuditLog struct {
	mu      sync.Mutex
	entries []AuditEntry
	cap     int
	next    int
	full    bool
	file    *os.File
}

// NewAuditLog creates a ring buffer of maxEntries and optionally opens path
// for append-only JSONL logging.
func NewAuditLog(maxEntries int, path string) (*AuditLog, error) {
	a := &AuditLog{
		cap: maxEntries,
	}
	if maxEntries > 0 {
		a.entries = make([]AuditEntry, maxEntries)
	}
	if path != "" {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, err
		}
		a.file = f
	}
	return a, nil
}

// Record stores an audit entry in the ring buffer and optional JSONL file.
func (a *AuditLog) Record(e AuditEntry) {
	if a == nil {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.cap > 0 {
		a.entries[a.next] = e
		a.next++
		if a.next >= a.cap {
			a.next = 0
			a.full = true
		}
	}
	if a.file != nil {
		if b, err := json.Marshal(e); err == nil {
			_, _ = a.file.Write(append(b, '\n'))
		}
	}
}

// Recent returns up to the last n entries in chronological order.
func (a *AuditLog) Recent(n int) []AuditEntry {
	if a == nil || a.cap <= 0 {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()

	count := a.next
	if a.full {
		count = a.cap
	}
	if count == 0 {
		return nil
	}
	if n > 0 && n < count {
		count = n
	}

	out := make([]AuditEntry, count)
	start := (a.next - count + a.cap) % a.cap
	for i := 0; i < count; i++ {
		out[i] = a.entries[(start+i)%a.cap]
	}
	return out
}

// Close closes the optional JSONL file.
func (a *AuditLog) Close() error {
	if a == nil {
		return nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.file != nil {
		err := a.file.Close()
		a.file = nil
		return err
	}
	return nil
}
