package harness

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"
)

func TestPromptCoversMonitoringAndCuckoo(t *testing.T) {
	text := Prompt()
	for _, phrase := range []string{
		"filesystem",
		"URL",
		"Cuckoo",
		"/tasks/create/file",
		"/tasks/create/url",
		"/tasks/report/",
	} {
		if !strings.Contains(text, phrase) {
			t.Errorf("prompt missing %q", phrase)
		}
	}
}

func TestRunStopsWhenCancelled(t *testing.T) {
	ctx, stop := context.WithCancel(context.Background())
	stop()

	var buf bytes.Buffer
	errc := make(chan error, 1)
	go func() {
		errc <- Run(ctx, &buf)
	}()

	select {
	case err := <-errc:
		if err != nil {
			t.Fatalf("Run() error = %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after cancel")
	}

	const want = "secoperator: monitoring started\nsecoperator: monitoring stopped\n"
	if buf.String() != want {
		t.Fatalf("Run() output = %q, want %q", buf.String(), want)
	}
}
