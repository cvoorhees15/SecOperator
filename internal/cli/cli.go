// Package cli is the command catalog shared by secoperator and secoperator-debug.
package cli

import (
	"fmt"
	"io"
)

// Command is one CLI verb. Both commands keep a slice of these in the same
// order as Verbs.
type Command struct {
	Name        string
	Usage       string
	Summary     string
	Description string
}

// Verbs is the command order for secoperator and secoperator-debug.
// Add a verb here when the regular command grows, then handle it in both
// cmd/secoperator and cmd/secoperator-debug.
func Verbs() []string {
	return []string{"help", "monitor", "update"}
}

// EqualVerbs reports whether commands carries Verbs in order.
func EqualVerbs(commands []Command) error {
	want := Verbs()
	if len(commands) != len(want) {
		return fmt.Errorf("got %d commands, shared list has %d", len(commands), len(want))
	}
	for i, name := range want {
		if commands[i].Name != name {
			return fmt.Errorf("command %d is %q, shared list has %q", i, commands[i].Name, name)
		}
	}
	return nil
}

// Lookup returns the command with the given name.
func Lookup(commands []Command, name string) (Command, bool) {
	for _, cmd := range commands {
		if cmd.Name == name {
			return cmd, true
		}
	}
	return Command{}, false
}

// WriteUsage writes the overview for binary from commands.
func WriteUsage(w io.Writer, binary, intro string, commands []Command) {
	fmt.Fprintln(w, intro)
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Usage:")
	for _, cmd := range commands {
		fmt.Fprintf(w, "  %s %s\n", binary, cmd.Usage)
	}
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Commands:")
	for _, cmd := range commands {
		fmt.Fprintf(w, "  %-8s  %s\n", cmd.Name, cmd.Summary)
	}
}

// WriteCommandHelp writes help for one command.
func WriteCommandHelp(w io.Writer, binary string, cmd Command) {
	fmt.Fprintf(w, "Usage:\n  %s %s\n\n%s\n", binary, cmd.Usage, cmd.Description)
}
