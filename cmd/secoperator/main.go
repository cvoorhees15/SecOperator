// Command secoperator is a cybersecurity monitoring harness for AI agents.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/cvoorhees/secoperator/internal/harness"
)

// command is one CLI verb. help is first and monitor is second so usage
// lists them in that order.
type command struct {
	name        string
	usage       string
	summary     string
	description string
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Stdout, os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "secoperator: %v\n", err)
		os.Exit(1)
	}
}

// run executes the harness CLI. It is split from main so behavior can be tested
// without exiting the process.
func run(ctx context.Context, w io.Writer, args []string) error {
	if len(args) == 0 {
		fmt.Fprintln(w, "secoperator: cybersecurity monitoring harness for AI agents")
		return nil
	}
	name := args[0]
	rest := args[1:]
	if name == "-h" || name == "--help" {
		name = "help"
	}
	switch name {
	case "help":
		return runHelp(w, rest)
	case "monitor":
		return runMonitor(ctx, w, rest)
	default:
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func lookup(name string) (command, bool) {
	for _, cmd := range commands {
		if cmd.name == name {
			return cmd, true
		}
	}
	return command{}, false
}

func runHelp(w io.Writer, args []string) error {
	if len(args) > 1 {
		return fmt.Errorf("unexpected argument %q", args[1])
	}
	if len(args) == 0 {
		writeUsage(w)
		return nil
	}
	cmd, ok := lookup(args[0])
	if !ok {
		return fmt.Errorf("unknown command %q", args[0])
	}
	fmt.Fprintf(w, "Usage:\n  secoperator %s\n\n%s\n", cmd.usage, cmd.description)
	return nil
}

func runMonitor(ctx context.Context, w io.Writer, args []string) error {
	if len(args) > 0 {
		return fmt.Errorf("unexpected argument %q", args[0])
	}
	return harness.Run(ctx, w)
}

func writeUsage(w io.Writer) {
	fmt.Fprintln(w, "secoperator monitors AI agent activity for cybersecurity policy violations.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	for _, cmd := range commands {
		fmt.Fprintf(w, "  secoperator %s\n", cmd.usage)
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Commands:")
	for _, cmd := range commands {
		fmt.Fprintf(w, "  %-8s  %s\n", cmd.name, cmd.summary)
	}
}

var commands = []command{
	{
		name:        "help",
		usage:       "help [command]",
		summary:     "Show command help",
		description: "Show help for secoperator or for one command.",
	},
	{
		name:        "monitor",
		usage:       "monitor",
		summary:     "Run the monitoring loop until interrupted",
		description: "Run the primary monitoring loop. The loop supervises one agent session until the process receives an interrupt or termination signal.",
	},
}
