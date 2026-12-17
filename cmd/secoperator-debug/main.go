// Command secoperator-debug is the developer entry for the monitoring harness.
// Its command catalog matches cmd/secoperator. Each verb is handled here.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"github.com/cvoorhees/secoperator/internal/audit"
	"github.com/cvoorhees/secoperator/internal/cli"
	"github.com/cvoorhees/secoperator/internal/cuckoo"
	"github.com/cvoorhees/secoperator/internal/harness"
	"github.com/cvoorhees/secoperator/internal/model"
	"github.com/cvoorhees/secoperator/internal/provider"
)

const (
	binary = "secoperator-debug"
	intro  = "secoperator-debug is the developer entry for the monitoring harness."
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, os.Stdin, os.Stdout, os.Args[1:], provider.Keyring{}, cuckoo.Keyring{}); err != nil {
		fmt.Fprintf(os.Stderr, "secoperator-debug: %v\n", err)
		os.Exit(1)
	}
}

// startMonitor runs the supervision loop. Tests replace it.
var startMonitor = func(ctx context.Context, w io.Writer, sess harness.Session) error {
	if sess.Record == nil {
		rec, err := openAudit()
		if err != nil {
			return err
		}
		defer rec.Close()
		sess.Record = rec
	}
	return harness.RunSession(ctx, w, sess)
}

// openAudit opens the append-only decision log. Tests replace it.
var openAudit = func() (*audit.Log, error) {
	dir, err := os.UserConfigDir()
	if err != nil {
		return nil, fmt.Errorf("locate audit log: %w", err)
	}
	return audit.Open(filepath.Join(dir, "secoperator", "audit.jsonl"))
}

// complete sends the transcript to the saved model provider.
// Tests replace it so a run does not call the network.
var complete = model.Client{}.Complete

// run executes the developer CLI. It is split from main so behavior can be tested
// without exiting the process.
func run(ctx context.Context, in io.Reader, w io.Writer, args []string, models provider.Store, sandbox cuckoo.Store) error {
	if len(args) == 0 {
		fmt.Fprintln(w, "secoperator-debug: developer mode")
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
		return runMonitor(ctx, in, w, rest, models, sandbox)
	case "update":
		return runUpdate(ctx, in, w, rest, models, sandbox)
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

func runMonitor(ctx context.Context, in io.Reader, w io.Writer, args []string, models provider.Store, sandbox cuckoo.Store) error {
	if len(args) > 0 {
		return fmt.Errorf("unexpected argument %q", args[0])
	}
	info, err := provider.Ensure(ctx, in, w, models)
	if err != nil {
		return err
	}
	cuckooInfo, err := cuckoo.Ensure(ctx, in, w, sandbox)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintln(w, "secoperator-debug: developer session"); err != nil {
		return fmt.Errorf("write developer session: %w", err)
	}
	root, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("session root: %w", err)
	}
	return startMonitor(ctx, w, harness.Session{
		Root:     root,
		Model:    info,
		Cuckoo:   cuckooInfo,
		Complete: complete,
		Sandbox:  cuckoo.Client{},
	})
}

func runUpdate(ctx context.Context, in io.Reader, w io.Writer, args []string, models provider.Store, sandbox cuckoo.Store) error {
	if len(args) > 0 {
		return fmt.Errorf("unexpected argument %q", args[0])
	}
	if models == nil {
		return errors.New("model provider store is missing")
	}
	if sandbox == nil {
		return errors.New("cuckoo store is missing")
	}
	info, err := provider.Prompt(ctx, in, w)
	if err != nil {
		return err
	}
	cuckooInfo, err := cuckoo.Prompt(ctx, in, w)
	if err != nil {
		return err
	}
	if err := models.Save(info); err != nil {
		return fmt.Errorf("save model provider: %w", err)
	}
	if err := sandbox.Save(cuckooInfo); err != nil {
		return fmt.Errorf("save cuckoo record: %w", err)
	}
	if _, err := fmt.Fprintln(w, binary+": credentials updated"); err != nil {
		return fmt.Errorf("write update status: %w", err)
	}
	return nil
}

// commands follows cli.Verbs, in the same order as cmd/secoperator.
// Descriptions and handlers are the developer versions of those verbs.
var commands = []cli.Command{
	{
		Name:        "help",
		Usage:       "help [command]",
		Summary:     "Show command help",
		Description: "Show help for secoperator-debug or for one command.",
	},
	{
		Name:        "monitor",
		Usage:       "monitor",
		Summary:     "Run the monitoring loop until interrupted",
		Description: "Run the monitoring loop in a developer session. The first run asks for a model provider and API key, then for the Cuckoo Sandbox base URL and API token, and stores both in the OS keychain. The saved model receives the harness system prompt and can submit session files and URLs to Cuckoo through harness tools. The loop runs until the process receives an interrupt or termination signal.",
	},
	{
		Name:        "update",
		Usage:       "update",
		Summary:     "Replace the saved credentials",
		Description: "Ask again for the model provider, API key, Cuckoo Sandbox base URL, and API token, and store those answers in the OS keychain in place of the saved records. This command does not send the harness prompt or start monitoring.",
	},
}
