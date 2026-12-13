package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/cvoorhees/secoperator/internal/cli"
	"github.com/cvoorhees/secoperator/internal/harness"
	"github.com/cvoorhees/secoperator/internal/provider"
)

func TestCommandsFollowSharedVerbs(t *testing.T) {
	if err := cli.EqualVerbs(commands); err != nil {
		t.Fatal(err)
	}
}

func TestRun(t *testing.T) {
	const usage = `secoperator monitors AI agent activity for cybersecurity policy violations.

Usage:
  secoperator help [command]
  secoperator monitor

Commands:
  help      Show command help
  monitor   Run the monitoring loop until interrupted
`
	const helpHelp = `Usage:
  secoperator help [command]

Show help for secoperator or for one command.
`
	const helpMonitor = `Usage:
  secoperator monitor

Run the primary monitoring loop. The first run asks for a model provider and API key and stores the key in the OS keychain. The saved provider receives the harness system prompt, then the loop supervises one agent session until the process receives an interrupt or termination signal.
`
	const monitorOut = "agent ready\nsecoperator: monitoring started\nsecoperator: monitoring stopped\n"

	tests := []struct {
		name    string
		args    []string
		cancel  bool
		want    string
		wantErr string
	}{
		{
			name: "no args",
			want: "secoperator: cybersecurity monitoring harness for AI agents\n",
		},
		{name: "help", args: []string{"help"}, want: usage},
		{name: "short help", args: []string{"-h"}, want: usage},
		{name: "long help", args: []string{"--help"}, want: usage},
		{name: "help help", args: []string{"help", "help"}, want: helpHelp},
		{name: "help monitor", args: []string{"help", "monitor"}, want: helpMonitor},
		{name: "help flag monitor", args: []string{"--help", "monitor"}, want: helpMonitor},
		{
			name:    "unknown",
			args:    []string{"no-such"},
			wantErr: `unknown command "no-such"`,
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
		{name: "monitor", args: []string{"monitor"}, cancel: true, want: monitorOut},
	}

	orig := complete
	t.Cleanup(func() { complete = orig })
	var gotSystem string
	var gotInfo provider.Info
	complete = func(_ context.Context, info provider.Info, system string) (string, error) {
		gotInfo = info
		gotSystem = system
		return "agent ready", nil
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			if tt.cancel {
				var stop context.CancelFunc
				ctx, stop = context.WithCancel(ctx)
				stop()
			}
			store := &provider.Memory{}
			if tt.name == "monitor" {
				if err := store.Save(provider.Info{Provider: provider.OpenAI, APIKey: "stored-key"}); err != nil {
					t.Fatal(err)
				}
			}
			got, err := runForTest(t, ctx, tt.args, store)
			if tt.wantErr != "" {
				if err == nil || err.Error() != tt.wantErr {
					t.Fatalf("run() error = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("run() unexpected error: %v", err)
			}
			if got != tt.want {
				t.Fatalf("run() output = %q, want %q", got, tt.want)
			}
			if tt.name == "monitor" {
				if gotSystem != harness.Prompt() {
					t.Fatal("monitor did not send the harness system prompt")
				}
				if gotInfo.Provider != provider.OpenAI || gotInfo.APIKey != "stored-key" {
					t.Fatalf("sent provider %s", gotInfo.Provider)
				}
				if strings.Contains(got, "stored-key") {
					t.Fatal("output contains the API key")
				}
			}
		})
	}
}

func TestMonitorPromptsAndStoresKey(t *testing.T) {
	origMonitor := startMonitor
	origComplete := complete
	t.Cleanup(func() {
		startMonitor = origMonitor
		complete = origComplete
	})
	startMonitor = func(context.Context, io.Writer) error { return nil }
	const apiKey = "sk-test-secret"
	complete = func(_ context.Context, info provider.Info, system string) (string, error) {
		if system != harness.Prompt() {
			t.Errorf("system prompt was not sent")
		}
		if info.APIKey != apiKey {
			t.Errorf("model call did not receive the stored API key")
		}
		return "agent ready", nil
	}
	store := &provider.Memory{}
	var buf bytes.Buffer
	err := run(context.Background(), strings.NewReader("1\n"+apiKey+"\n"), &buf, []string{"monitor"}, store)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), apiKey) {
		t.Fatal("output contains the API key")
	}
	if !strings.Contains(buf.String(), "API key for OpenAI:") {
		t.Fatalf("output = %q", buf.String())
	}
	got, ok, err := store.Load()
	if err != nil || !ok {
		t.Fatalf("load ok=%v err=%v", ok, err)
	}
	if got.Provider != provider.OpenAI || got.APIKey != apiKey {
		t.Fatalf("stored provider %s", got.Provider)
	}

	buf.Reset()
	if err := run(context.Background(), strings.NewReader(""), &buf, []string{"monitor"}, store); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "Choose a provider") {
		t.Fatalf("prompted again: %q", buf.String())
	}
}

func TestMonitorDoesNotStartWhenModelCallFails(t *testing.T) {
	origMonitor := startMonitor
	origComplete := complete
	t.Cleanup(func() {
		startMonitor = origMonitor
		complete = origComplete
	})
	started := false
	startMonitor = func(context.Context, io.Writer) error {
		started = true
		return nil
	}
	complete = func(context.Context, provider.Info, string) (string, error) {
		return "", errors.New("model unavailable")
	}
	store := &provider.Memory{}
	if err := store.Save(provider.Info{Provider: provider.OpenAI, APIKey: "stored-key"}); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	err := run(context.Background(), strings.NewReader(""), &buf, []string{"monitor"}, store)
	if err == nil || err.Error() != "send system prompt: model unavailable" {
		t.Fatalf("run() error = %v", err)
	}
	if started {
		t.Fatal("monitoring loop started after the model call failed")
	}
	if strings.Contains(buf.String(), "stored-key") || strings.Contains(err.Error(), "stored-key") {
		t.Fatal("failure exposed the API key")
	}
}

func runForTest(t *testing.T, ctx context.Context, args []string, store provider.Store) (string, error) {
	t.Helper()
	var buf bytes.Buffer
	errc := make(chan error, 1)
	go func() {
		errc <- run(ctx, strings.NewReader(""), &buf, args, store)
	}()
	select {
	case err := <-errc:
		return buf.String(), err
	case <-time.After(2 * time.Second):
		t.Fatal("run did not return")
	}
	return "", nil
}
