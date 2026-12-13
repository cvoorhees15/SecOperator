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
		if info.Provider != provider.SpaceXAI || info.APIKey != apiKey {
			t.Errorf("model call provider = %s", info.Provider)
		}
		return "agent ready", nil
	}
	store := &provider.Memory{}
	var buf bytes.Buffer
	err := run(context.Background(), strings.NewReader("3\n"+apiKey+"\n"), &buf, []string{"monitor"}, store)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), apiKey) {
		t.Fatal("output contains the API key")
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
	if err := store.Save(provider.Info{Provider: provider.SpaceXAI, APIKey: "stored-key"}); err != nil {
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

func TestRun(t *testing.T) {
	const usage = `secoperator-debug is the developer entry for the monitoring harness.

Usage:
  secoperator-debug help [command]
  secoperator-debug monitor

Commands:
  help      Show command help
  monitor   Run the monitoring loop until interrupted
`
	const helpHelp = `Usage:
  secoperator-debug help [command]

Show help for secoperator-debug or for one command.
`
	const helpMonitor = `Usage:
  secoperator-debug monitor

Run the monitoring loop in a developer session. The first run asks for a model provider and API key and stores the key in the OS keychain. The saved provider receives the harness system prompt, then the loop runs until the process receives an interrupt or termination signal.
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
		{name: "monitor", args: []string{"monitor"}, cancel: true, want: monitorOut},
	}

	orig := complete
	t.Cleanup(func() { complete = orig })
	var gotSystem string
	complete = func(_ context.Context, info provider.Info, system string) (string, error) {
		gotSystem = system
		if strings.Contains(system, info.APIKey) {
			t.Errorf("system prompt contains the API key")
		}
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
			var buf bytes.Buffer
			errc := make(chan error, 1)
			go func() {
				errc <- run(ctx, strings.NewReader(""), &buf, tt.args, store)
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
			if tt.name == "monitor" && gotSystem != harness.Prompt() {
				t.Fatal("monitor did not send the harness system prompt")
			}
		})
	}
}
