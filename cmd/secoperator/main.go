// Command secoperator is a cybersecurity monitoring harness for AI agents.
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"

	"github.com/cvoorhees/secoperator/internal/cli"
	"github.com/cvoorhees/secoperator/internal/harness"
)

const (
	binary = "secoperator"
	intro  = "secoperator monitors AI agent activity for cybersecurity policy violations."
)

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

func runHelp(w io.Writer, args []string) error {
	if len(args) > 1 {
		return fmt.Errorf("unexpected argument %q", args[1])
	}
	if len(args) == 0 {
		cli.WriteUsage(w, binary, intro, commands)
		return nil
	}
	cmd, ok := cli.Lookup(commands, args[0])
	if !ok {
		return fmt.Errorf("unknown command %q", args[0])
	}
	cli.WriteCommandHelp(w, binary, cmd)
	return nil
}

func runMonitor(ctx context.Context, w io.Writer, args []string) error {
	if len(args) > 0 {
		return fmt.Errorf("unexpected argument %q", args[0])
	}
	return harness.Run(ctx, w)
}

// commands follows cli.Verbs. cmd/secoperator-debug keeps the same names, in
// this order, and supplies the developer behavior for each one.
var commands = []cli.Command{
	{
		Name:        "help",
		Usage:       "help [command]",
		Summary:     "Show command help",
		Description: "Show help for secoperator or for one command.",
	},
	{
		Name:        "monitor",
		Usage:       "monitor",
		Summary:     "Run the monitoring loop until interrupted",
		Description: "Run the primary monitoring loop. The loop supervises one agent session until the process receives an interrupt or termination signal.",
	},
}
