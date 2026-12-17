// Package audit appends one JSON object per line for harness decisions.
package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Event is one recorded tool decision or tool result.
// It must not contain an API token or an authorization header.
type Event struct {
	Time       time.Time `json:"time"`
	Tool       string    `json:"tool,omitempty"`
	Path       string    `json:"path,omitempty"`
	URL        string    `json:"url,omitempty"`
	TaskID     int       `json:"task_id,omitempty"`
	Decision   string    `json:"decision"`
	Status     string    `json:"status,omitempty"`
	Score      *float64  `json:"score,omitempty"`
	Families   []string  `json:"families,omitempty"`
	Signatures []string  `json:"signatures,omitempty"`
	Error      string    `json:"error,omitempty"`
}

// Log is an append-only audit file. One writer owns it.
type Log struct {
	mu sync.Mutex
	f  *os.File
}

// Open creates or appends to the audit file at path.
// The directory is created with mode 0700 and the file with mode 0600.
func Open(path string) (*Log, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create audit directory: %w", err)
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	return &Log{f: f}, nil
}

// Write appends event as one JSON line and syncs the file.
func (l *Log) Write(event Event) error {
	if l == nil || l.f == nil {
		return fmt.Errorf("write audit log: log is closed")
	}
	if event.Time.IsZero() {
		event.Time = time.Now().UTC()
	}
	raw, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("encode audit event: %w", err)
	}
	raw = append(raw, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, err := l.f.Write(raw); err != nil {
		return fmt.Errorf("write audit log: %w", err)
	}
	if err := l.f.Sync(); err != nil {
		return fmt.Errorf("sync audit log: %w", err)
	}
	return nil
}

// Close closes the audit file.
func (l *Log) Close() error {
	if l == nil || l.f == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	err := l.f.Close()
	l.f = nil
	if err != nil {
		return fmt.Errorf("close audit log: %w", err)
	}
	return nil
}
