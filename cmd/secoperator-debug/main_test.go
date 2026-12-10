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

Run the monitoring loop in a developer session until the process receives an interrupt or termination signal.
`
	const monitorOut = "secoperator-debug: developer session\nsecoperator: monitoring started\nsecoperator: monitoring stopped\n"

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

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			if tt.cancel {
				var stop context.CancelFunc
				ctx, stop = context.WithCancel(ctx)
				stop()
			}
			var buf bytes.Buffer
			errc := make(chan error, 1)
			go func() {
				errc <- run(ctx, &buf, tt.args)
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
		})
	}
}
