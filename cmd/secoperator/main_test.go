package main

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/cvoorhees/secoperator/internal/cli"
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

Run the primary monitoring loop. The loop supervises one agent session until the process receives an interrupt or termination signal.
`
	const monitorOut = "secoperator: monitoring started\nsecoperator: monitoring stopped\n"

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

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			if tt.cancel {
				var stop context.CancelFunc
				ctx, stop = context.WithCancel(ctx)
				stop()
			}
			got, err := runForTest(t, ctx, tt.args)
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
		})
	}
}

func runForTest(t *testing.T, ctx context.Context, args []string) (string, error) {
	t.Helper()
	var buf bytes.Buffer
	errc := make(chan error, 1)
	go func() {
		errc <- run(ctx, &buf, args)
	}()
	select {
	case err := <-errc:
		return buf.String(), err
	case <-time.After(2 * time.Second):
		t.Fatal("run did not return")
	}
	return "", nil
}
