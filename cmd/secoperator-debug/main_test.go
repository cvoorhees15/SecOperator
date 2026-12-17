package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cvoorhees/secoperator/internal/audit"
	"github.com/cvoorhees/secoperator/internal/cli"
	"github.com/cvoorhees/secoperator/internal/cuckoo"
	"github.com/cvoorhees/secoperator/internal/harness"
	"github.com/cvoorhees/secoperator/internal/model"
	"github.com/cvoorhees/secoperator/internal/provider"
)

func TestCommandsFollowSharedVerbs(t *testing.T) {
	if err := cli.EqualVerbs(commands); err != nil {
		t.Fatal(err)
	}
}

func TestMonitorPromptsAndStoresKey(t *testing.T) {
	origMonitor := startMonitor
	origComplete := complete
	t.Cleanup(func() {
		startMonitor = origMonitor
		complete = origComplete
	})
	startMonitor = func(context.Context, io.Writer, harness.Session) error { return nil }
	const apiKey = "sk-test-secret"
	const cuckooToken = "cuckoo-token"
	store := &provider.Memory{}
	sandbox := &cuckoo.Memory{}
	var buf bytes.Buffer
	input := "3\n" + apiKey + "\nhttp://127.0.0.1:8090\n" + cuckooToken + "\n"
	err := run(context.Background(), strings.NewReader(input), &buf, []string{"monitor"}, store, sandbox)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), apiKey) || strings.Contains(buf.String(), cuckooToken) {
		t.Fatal("output contains a secret")
	}
	if !strings.Contains(buf.String(), "API key for SpaceXAI:") {
		t.Fatalf("output = %q", buf.String())
	}
	if !strings.Contains(buf.String(), "secoperator-debug: developer session") {
		t.Fatalf("output = %q", buf.String())
	}
	got, ok, err := store.Load()
	if err != nil || !ok {
		t.Fatalf("load ok=%v err=%v", ok, err)
	}
	if got.Provider != provider.SpaceXAI || got.APIKey != apiKey {
		t.Fatalf("stored provider %s", got.Provider)
	}
	saved, ok, err := sandbox.Load()
	if err != nil || !ok || saved.Token != cuckooToken {
		t.Fatalf("stored cuckoo %+v ok=%v err=%v", saved, ok, err)
	}
}

func TestUpdateOverwritesRecordsWithoutMonitoring(t *testing.T) {
	origMonitor := startMonitor
	origComplete := complete
	t.Cleanup(func() {
		startMonitor = origMonitor
		complete = origComplete
	})
	startMonitor = func(context.Context, io.Writer, harness.Session) error {
		t.Error("monitoring started")
		return nil
	}
	complete = func(context.Context, provider.Info, []model.Message, []model.Tool) (model.Reply, error) {
		t.Error("model was called")
		return model.Reply{}, nil
	}
	const oldKey = "old-model-key"
	const oldToken = "old-cuckoo-token"
	const newKey = "new-model-key"
	const newToken = "new-cuckoo-token"
	store := &provider.Memory{}
	if err := store.Save(provider.Info{Provider: provider.OpenAI, APIKey: oldKey}); err != nil {
		t.Fatal(err)
	}
	sandbox := &cuckoo.Memory{}
	if err := sandbox.Save(cuckoo.Info{BaseURL: "http://127.0.0.1:8090", Token: oldToken}); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer
	err := run(context.Background(), strings.NewReader("2\n"+newKey+"\n"), &buf, []string{"update"}, store, sandbox)
	if err == nil {
		t.Fatal("update succeeded with an incomplete prompt")
	}
	got, ok, loadErr := store.Load()
	if loadErr != nil || !ok || got.Provider != provider.OpenAI || got.APIKey != oldKey {
		t.Fatalf("model record changed: %+v ok=%v err=%v", got, ok, loadErr)
	}
	saved, ok, loadErr := sandbox.Load()
	if loadErr != nil || !ok || saved.Token != oldToken {
		t.Fatalf("cuckoo record changed: %+v ok=%v err=%v", saved, ok, loadErr)
	}

	buf.Reset()
	input := "2\n" + newKey + "\nhttps://cuckoo.example/api/\n" + newToken + "\n"
	err = run(context.Background(), strings.NewReader(input), &buf, []string{"update"}, store, sandbox)
	if err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if strings.Contains(out, "monitoring started") || strings.Contains(out, "developer session") || strings.Contains(out, oldKey) || strings.Contains(out, newKey) || strings.Contains(out, oldToken) || strings.Contains(out, newToken) {
		t.Fatalf("output = %q", out)
	}
	if !strings.Contains(out, "Choose a provider:") || !strings.Contains(out, "Base URL:") || !strings.Contains(out, "secoperator-debug: credentials updated") {
		t.Fatalf("output = %q", out)
	}
	got, ok, loadErr = store.Load()
	if loadErr != nil || !ok || got.Provider != provider.Anthropic || got.APIKey != newKey {
		t.Fatalf("stored model %+v ok=%v err=%v", got, ok, loadErr)
	}
	saved, ok, loadErr = sandbox.Load()
	if loadErr != nil || !ok || saved.BaseURL != "https://cuckoo.example/api" || saved.Token != newToken {
		t.Fatalf("stored cuckoo %+v ok=%v err=%v", saved, ok, loadErr)
	}
}

func TestMonitorDoesNotStartWhenModelCallFails(t *testing.T) {
	origComplete := complete
	origAudit := openAudit
	t.Cleanup(func() {
		complete = origComplete
		openAudit = origAudit
	})
	openAudit = func() (*audit.Log, error) {
		return audit.Open(filepath.Join(t.TempDir(), "audit.jsonl"))
	}
	complete = func(context.Context, provider.Info, []model.Message, []model.Tool) (model.Reply, error) {
		return model.Reply{}, errors.New("model unavailable")
	}
	store := &provider.Memory{}
	if err := store.Save(provider.Info{Provider: provider.SpaceXAI, APIKey: "stored-key"}); err != nil {
		t.Fatal(err)
	}
	sandbox := &cuckoo.Memory{}
	if err := sandbox.Save(cuckoo.Info{BaseURL: "http://127.0.0.1:8090", Token: "cuckoo-token"}); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	err := run(context.Background(), strings.NewReader(""), &buf, []string{"monitor"}, store, sandbox)
	if err == nil || err.Error() != "send system prompt: model unavailable" {
		t.Fatalf("run() error = %v", err)
	}
	if strings.Contains(buf.String(), "monitoring started") {
		t.Fatal("monitoring loop started after the model call failed")
	}
	if strings.Contains(buf.String(), "stored-key") || strings.Contains(err.Error(), "stored-key") || strings.Contains(err.Error(), "cuckoo-token") {
		t.Fatal("failure exposed a secret")
	}
}

func TestRun(t *testing.T) {
	const usage = `secoperator-debug is the developer entry for the monitoring harness.

Usage:
  secoperator-debug help [command]
  secoperator-debug monitor
  secoperator-debug update

Commands:
  help      Show command help
  monitor   Run the monitoring loop until interrupted
  update    Replace the saved credentials
`
	const helpHelp = `Usage:
  secoperator-debug help [command]

Show help for secoperator-debug or for one command.
`
	const helpMonitor = `Usage:
  secoperator-debug monitor

Run the monitoring loop in a developer session. The first run asks for a model provider and API key, then for the Cuckoo Sandbox base URL and API token, and stores both in the OS keychain. The saved model receives the harness system prompt and can submit session files and URLs to Cuckoo through harness tools. The loop runs until the process receives an interrupt or termination signal.
`
	const helpUpdate = `Usage:
  secoperator-debug update

Ask again for the model provider, API key, Cuckoo Sandbox base URL, and API token, and store those answers in the OS keychain in place of the saved records. This command does not send the harness prompt or start monitoring.
`
	const monitorOut = "secoperator-debug: developer session\nagent ready\nsecoperator: monitoring started\nsecoperator: monitoring stopped\n"

	tests := []struct {
		name    string
		args    []string
		cancel  bool
		want    string
		wantErr string
	}{
		{name: "no args", want: "secoperator-debug: developer mode\n"},
		{name: "help", args: []string{"help"}, want: usage},
		{name: "short help", args: []string{"-h"}, want: usage},
		{name: "long help", args: []string{"--help"}, want: usage},
		{name: "help help", args: []string{"help", "help"}, want: helpHelp},
		{name: "help monitor", args: []string{"help", "monitor"}, want: helpMonitor},
		{name: "help update", args: []string{"help", "update"}, want: helpUpdate},
		{
			name:    "unknown",
			args:    []string{"secoperator-debug"},
			wantErr: `unknown command "secoperator-debug"`,
		},
		{
			name:    "help unknown",
			args:    []string{"help", "no-such"},
			wantErr: `unknown command "no-such"`,
		},
		{
			name:    "help extra",
			args:    []string{"help", "monitor", "extra"},
			wantErr: `unexpected argument "extra"`,
		},
		{
			name:    "monitor extra",
			args:    []string{"monitor", "now"},
			wantErr: `unexpected argument "now"`,
		},
		{
			name:    "update extra",
			args:    []string{"update", "now"},
			wantErr: `unexpected argument "now"`,
		},
		{name: "monitor", args: []string{"monitor"}, cancel: true, want: monitorOut},
	}

	orig := complete
	origAudit := openAudit
	t.Cleanup(func() {
		complete = orig
		openAudit = origAudit
	})
	dir := t.TempDir()
	openAudit = func() (*audit.Log, error) {
		return audit.Open(filepath.Join(dir, "audit.jsonl"))
	}
	var gotSystem string
	// The session root is scanned before the model is called. Cancel after that
	// reply so the scan sees a live context and the idle wait shuts down.
	var stop context.CancelFunc
	complete = func(_ context.Context, info provider.Info, messages []model.Message, _ []model.Tool) (model.Reply, error) {
		if len(messages) > 0 {
			gotSystem = messages[0].Text
		}
		if strings.Contains(gotSystem, info.APIKey) {
			t.Errorf("system prompt contains the API key")
		}
		if stop != nil {
			stop()
		}
		return model.Reply{Text: "agent ready"}, nil
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			stop = nil
			if tt.cancel {
				var cancel context.CancelFunc
				ctx, cancel = context.WithCancel(ctx)
				stop = cancel
				t.Cleanup(cancel)
			}
			store := &provider.Memory{}
			sandbox := &cuckoo.Memory{}
			if tt.name == "monitor" {
				if err := store.Save(provider.Info{Provider: provider.OpenAI, APIKey: "stored-key"}); err != nil {
					t.Fatal(err)
				}
				if err := sandbox.Save(cuckoo.Info{BaseURL: "http://127.0.0.1:8090", Token: "cuckoo-token"}); err != nil {
					t.Fatal(err)
				}
			}
			var buf bytes.Buffer
			errc := make(chan error, 1)
			go func() {
				errc <- run(ctx, strings.NewReader(""), &buf, tt.args, store, sandbox)
			}()
			var err error
			select {
			case err = <-errc:
			case <-time.After(2 * time.Second):
				t.Fatal("run did not return")
			}
			if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("run() error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("run() unexpected error: %v", err)
			}
			if buf.String() != tt.want {
				t.Fatalf("run() output = %q, want %q", buf.String(), tt.want)
			}
			if tt.name == "monitor" && !strings.Contains(gotSystem, harness.Prompt()) {
				t.Fatal("monitor did not send the harness system prompt")
			}
		})
	}
}
