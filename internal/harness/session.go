// Package harness supervises one agent session.
package harness

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cvoorhees/secoperator/internal/cuckoo"
	"github.com/cvoorhees/secoperator/internal/model"
	"github.com/cvoorhees/secoperator/internal/observe"
	"github.com/cvoorhees/secoperator/internal/provider"
)

// pollInterval is how often the session root is scanned after the model goes idle.
// Tests in this package shorten it.
var pollInterval = 200 * time.Millisecond

const maxToolRounds = 64

// Session is one monitored agent conversation with Cuckoo tools.
type Session struct {
	Root     string
	Model    provider.Info
	Cuckoo   cuckoo.Info
	Complete func(context.Context, provider.Info, []model.Message, []model.Tool) (model.Reply, error)
	Sandbox  Sandbox
	Record   Recorder
}

// RunSession sends the harness prompt to the model and executes Cuckoo tool
// calls until the model stops asking or ctx is cancelled. Cancellation after
// the first model response is a clean shutdown.
func RunSession(ctx context.Context, w io.Writer, sess Session) error {
	root, err := resolveRoot(sess.Root)
	if err != nil {
		return err
	}
	if sess.Complete == nil {
		return errors.New("model client is missing")
	}
	if sess.Sandbox == nil {
		return errors.New("cuckoo client is missing")
	}
	if sess.Record == nil {
		return errors.New("audit log is missing")
	}
	state := &runtime{
		root:    root,
		cuckoo:  sess.Cuckoo,
		sandbox: sess.Sandbox,
		record:  sess.Record,
		files:   map[string]struct{}{},
		urls:    map[string]struct{}{},
		tasks:   map[int]struct{}{},
		secrets: []string{sess.Cuckoo.Token, sess.Model.APIKey},
	}
	snap, err := observe.Scan(ctx, root)
	if err != nil {
		return err
	}
	messages := []model.Message{
		{Role: model.RoleSystem, Text: sessionPrompt(root)},
		{Role: model.RoleUser, Text: kickoff},
	}
	tools := toolList()
	started := false
	for round := 0; round < maxToolRounds; round++ {
		reply, err := sess.Complete(ctx, sess.Model, messages, tools)
		if err != nil {
			if ctx.Err() != nil && started {
				return wait(ctx, w)
			}
			if !started {
				return fmt.Errorf("send system prompt: %w", err)
			}
			return fmt.Errorf("continue model session: %w", err)
		}
		if reply.Text != "" {
			if _, err := fmt.Fprintln(w, reply.Text); err != nil {
				return fmt.Errorf("write model reply: %w", err)
			}
		}
		if !started {
			if _, err := fmt.Fprintln(w, "secoperator: monitoring started"); err != nil {
				return fmt.Errorf("write monitoring status: %w", err)
			}
			started = true
		}
		if len(reply.ToolCalls) == 0 {
			next, changes, err := waitChanges(ctx, root, snap)
			if err != nil {
				if ctx.Err() != nil && started {
					return wait(ctx, w)
				}
				return err
			}
			text, err := observation(changes)
			if err != nil {
				return err
			}
			snap = next
			messages = append(messages, model.Message{Role: model.RoleUser, Text: text})
			// An observation is not a tool round. The next model call is.
			round--
			continue
		}
		messages = append(messages, model.Message{
			Role:      model.RoleAssistant,
			Text:      reply.Text,
			ToolCalls: reply.ToolCalls,
		})
		for _, call := range reply.ToolCalls {
			if ctx.Err() != nil {
				return wait(ctx, w)
			}
			line := "secoperator: " + call.Name
			if arg := brief(call); arg != "" {
				line += " " + state.scrub(arg)
			}
			if _, err := fmt.Fprintln(w, line); err != nil {
				return fmt.Errorf("write tool status: %w", err)
			}
			text, err := state.call(ctx, call)
			if ctx.Err() != nil {
				return wait(ctx, w)
			}
			if err != nil {
				return err
			}
			messages = append(messages, model.Message{
				Role:   model.RoleTool,
				Text:   text,
				CallID: call.ID,
				Name:   call.Name,
			})
		}
	}
	return errors.New("tool round limit reached")
}

// resolveRoot returns the absolute session directory with symlinks removed.
// macOS temp and working directories often sit behind /var or /tmp links.
// Comparing a resolved file with an unresolved root would reject every sample.
func resolveRoot(path string) (string, error) {
	root, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("session root: %w", err)
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return "", fmt.Errorf("session root: %w", err)
	}
	info, err := os.Stat(root)
	if err != nil {
		return "", fmt.Errorf("session root: %w", err)
	}
	if !info.IsDir() {
		return "", errors.New("session root is not a directory")
	}
	return root, nil
}

func waitChanges(ctx context.Context, root string, prev observe.Snapshot) (observe.Snapshot, []observe.File, error) {
	timer := time.NewTimer(pollInterval)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return observe.Snapshot{}, nil, ctx.Err()
		case <-timer.C:
		}
		next, err := observe.Scan(ctx, root)
		if err != nil {
			if ctx.Err() != nil {
				return observe.Snapshot{}, nil, ctx.Err()
			}
			return observe.Snapshot{}, nil, err
		}
		changes, err := prev.Changes(next)
		if err != nil {
			return observe.Snapshot{}, nil, err
		}
		if len(changes) > 0 {
			return next, changes, nil
		}
		prev = next
		timer.Reset(pollInterval)
	}
}

func observation(files []observe.File) (string, error) {
	var b strings.Builder
	b.WriteString("Executable file changes in the session root:\n")
	skipped := 0
	for _, file := range files {
		if strings.ContainsAny(file.Path, "\r\n") || strings.ContainsAny(file.From, "\r\n") {
			skipped++
			continue
		}
		switch file.Change {
		case observe.Created:
			fmt.Fprintf(&b, "created %s\n", file.Path)
		case observe.Overwritten:
			fmt.Fprintf(&b, "overwritten %s\n", file.Path)
		case observe.Renamed:
			fmt.Fprintf(&b, "renamed %s to %s\n", file.From, file.Path)
		default:
			return "", fmt.Errorf("unknown file change %q", file.Change)
		}
	}
	if skipped > 0 {
		fmt.Fprintf(&b, "skipped %d file change whose name is not a single line\n", skipped)
	}
	return b.String(), nil
}

func wait(ctx context.Context, w io.Writer) error {
	<-ctx.Done()
	if _, err := fmt.Fprintln(w, "secoperator: monitoring stopped"); err != nil {
		return fmt.Errorf("write monitoring status: %w", err)
	}
	return nil
}
