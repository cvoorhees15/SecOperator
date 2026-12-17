package harness

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/cvoorhees/secoperator/internal/cuckoo"
	"github.com/cvoorhees/secoperator/internal/model"
	"github.com/cvoorhees/secoperator/internal/provider"
)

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
			return wait(ctx, w)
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

func wait(ctx context.Context, w io.Writer) error {
	<-ctx.Done()
	if _, err := fmt.Fprintln(w, "secoperator: monitoring stopped"); err != nil {
		return fmt.Errorf("write monitoring status: %w", err)
	}
	return nil
}
