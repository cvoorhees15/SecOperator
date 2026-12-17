package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestOpenAppendsOneObjectPerLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "secoperator", "audit.jsonl")
	log, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	score := 6.5
	events := []Event{
		{Tool: "cuckoo_submit_file", Path: "a.txt", Decision: "allow"},
		{Tool: "cuckoo_report", TaskID: 4, Decision: "allow", Status: "reported", Score: &score, Families: []string{"banker"}, Signatures: []string{"creates_exe"}},
	}
	for _, event := range events {
		if err := log.Write(event); err != nil {
			t.Fatal(err)
		}
	}
	if err := log.Close(); err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %o", info.Mode().Perm())
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	lines := splitLines(raw)
	if len(lines) != 2 {
		t.Fatalf("lines = %d, body = %s", len(lines), raw)
	}
	var got Event
	if err := json.Unmarshal(lines[1], &got); err != nil {
		t.Fatal(err)
	}
	if got.TaskID != 4 || got.Status != "reported" || got.Score == nil || *got.Score != 6.5 {
		t.Fatalf("event = %+v", got)
	}
	if got.Time.IsZero() {
		t.Fatal("event time was not set")
	}
	if string(raw) == "" || json.Valid(raw) {
		t.Fatal("audit log must be JSON lines, not one JSON document")
	}
}

func splitLines(raw []byte) [][]byte {
	var lines [][]byte
	start := 0
	for i, b := range raw {
		if b != '\n' {
			continue
		}
		if i > start {
			lines = append(lines, raw[start:i])
		}
		start = i + 1
	}
	return lines
}
