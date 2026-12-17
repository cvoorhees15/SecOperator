package harness

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cvoorhees/secoperator/internal/audit"
	"github.com/cvoorhees/secoperator/internal/cuckoo"
	"github.com/cvoorhees/secoperator/internal/model"
	"github.com/cvoorhees/secoperator/internal/policy"
	"github.com/cvoorhees/secoperator/internal/provider"
)

func TestRunSessionSubmitsFileAndReportsSummary(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("sample"), 0o755); err != nil {
		t.Fatal(err)
	}
	box := &fakeSandbox{view: cuckoo.Task{ID: 4, Status: "reported"}, summary: cuckoo.Summary{
		Score: floatPtr(6.5), Families: []string{"banker"}, Signatures: []string{"creates_exe"},
	}}
	rec := &memAudit{}
	ctx, cancel := context.WithCancel(context.Background())
	var sawPrompt string
	n := 0
	complete := func(_ context.Context, info provider.Info, messages []model.Message, tools []model.Tool) (model.Reply, error) {
		n++
		if info.APIKey != "model-secret" {
			t.Errorf("model key = %q", info.APIKey)
		}
		if len(tools) != 3 {
			t.Errorf("tools = %d", len(tools))
		}
		if len(messages) == 0 || !strings.Contains(messages[0].Text, Prompt()) || !strings.Contains(messages[0].Text, root) {
			t.Errorf("system prompt = %q", messages[0].Text)
		}
		if strings.Contains(messages[0].Text, "cuckoo-secret") || strings.Contains(messages[0].Text, "model-secret") {
			t.Error("system prompt contains a secret")
		}
		sawPrompt = messages[0].Text
		switch n {
		case 1:
			return model.Reply{ToolCalls: []model.ToolCall{{
				ID: "call-1", Name: policy.SubmitFile, Arguments: `{"path":"a.txt"}`,
			}}}, nil
		case 2:
			return model.Reply{ToolCalls: []model.ToolCall{{
				ID: "call-2", Name: policy.Report, Arguments: `{"task_id":4}`,
			}}}, nil
		default:
			cancel()
			return model.Reply{Text: "Cuckoo score 6.5 family banker"}, nil
		}
	}
	var buf bytes.Buffer
	err := RunSession(ctx, &buf, Session{
		Root: root, Model: provider.Info{Provider: provider.OpenAI, APIKey: "model-secret"},
		Cuckoo:   cuckoo.Info{BaseURL: "http://127.0.0.1:8090", Token: "cuckoo-secret"},
		Complete: complete, Sandbox: box, Record: rec,
	})
	if err != nil {
		t.Fatal(err)
	}
	if box.files != 1 || box.reports != 1 {
		t.Fatalf("sandbox files=%d reports=%d", box.files, box.reports)
	}
	out := buf.String()
	for _, phrase := range []string{"secoperator: monitoring started", "cuckoo_submit_file a.txt", "cuckoo_report 4", "Cuckoo score 6.5", "secoperator: monitoring stopped"} {
		if !strings.Contains(out, phrase) {
			t.Errorf("output missing %q\n%s", phrase, out)
		}
	}
	if strings.Contains(out, "cuckoo-secret") || strings.Contains(sawPrompt, "/tasks/create/file") {
		t.Fatalf("output leaked a secret or a raw Cuckoo path: %s", out)
	}
	if len(rec.events) < 2 || rec.events[0].Decision != string(policy.Allow) || rec.events[0].Path == "" {
		t.Fatalf("first audit event = %+v", rec.events)
	}
	var sawSummary bool
	for _, event := range rec.events {
		if event.Score != nil && *event.Score == 6.5 && event.Status == "reported" {
			sawSummary = true
		}
		if strings.Contains(event.Error, "cuckoo-secret") || strings.Contains(event.Path, "cuckoo-secret") {
			t.Fatalf("audit event contains the token: %+v", event)
		}
	}
	if !sawSummary {
		t.Fatalf("events = %+v", rec.events)
	}
}

func TestRunSessionRejectsPathsAndUnknownWork(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	outsideFile := filepath.Join(outside, "secret.bin")
	if err := os.WriteFile(outsideFile, []byte("nope"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outsideFile, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("sample"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "notes.txt"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}
	box := &fakeSandbox{id: 3}
	rec := &memAudit{}
	ctx, cancel := context.WithCancel(context.Background())
	calls := []model.ToolCall{
		{ID: "1", Name: "delete_task", Arguments: `{"task_id":1}`},
		{ID: "2", Name: policy.SubmitFile, Arguments: `{"path":"../secret.bin"}`},
		{ID: "3", Name: policy.SubmitFile, Arguments: `{"path":"link"}`},
		{ID: "4", Name: policy.SubmitURL, Arguments: `{"url":"file:///etc/passwd"}`},
		{ID: "5", Name: policy.SubmitURL, Arguments: `{"url":"http://user:pass@example.test/a"}`},
		{ID: "6", Name: policy.SubmitFile, Arguments: `{"path":"notes.txt"}`},
		{ID: "7", Name: policy.SubmitFile, Arguments: `{"path":"a.txt"}`},
		{ID: "8", Name: policy.SubmitFile, Arguments: `{"path":"a.txt"}`},
		{ID: "9", Name: policy.Report, Arguments: `{"task_id":99}`},
	}
	n := 0
	complete := func(context.Context, provider.Info, []model.Message, []model.Tool) (model.Reply, error) {
		if n >= len(calls) {
			cancel()
			return model.Reply{Text: "done"}, nil
		}
		call := calls[n]
		n++
		return model.Reply{ToolCalls: []model.ToolCall{call}}, nil
	}
	var buf bytes.Buffer
	err := RunSession(ctx, &buf, Session{
		Root: root, Complete: complete, Sandbox: box, Record: rec,
		Cuckoo: cuckoo.Info{BaseURL: "http://127.0.0.1:8090", Token: "cuckoo-secret"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if box.files != 1 || box.urls != 0 {
		t.Fatalf("sandbox files=%d urls=%d", box.files, box.urls)
	}
	out := buf.String()
	for _, phrase := range []string{"tool is not allowed", "outside the session root", "must be http or https", "not an executable", "already submitted", "was not submitted"} {
		if !strings.Contains(out, phrase) && !auditHas(rec.events, phrase) {
			t.Errorf("missing denial %q\noutput: %s\nevents: %+v", phrase, out, rec.events)
		}
	}
	var denies int
	for _, event := range rec.events {
		if event.Decision == string(policy.Deny) {
			denies++
		}
	}
	if denies < 7 {
		t.Fatalf("denies = %d, events = %+v", denies, rec.events)
	}
	if strings.Contains(out, "user:pass") {
		t.Fatalf("status line kept URL credentials: %s", out)
	}
	for _, event := range rec.events {
		if strings.Contains(event.URL, "user:pass") || strings.Contains(event.Error, "user:pass") {
			t.Fatalf("audit event kept URL credentials: %+v", event)
		}
	}
}

func TestRunSessionToolRoundLimit(t *testing.T) {
	root := t.TempDir()
	complete := func(context.Context, provider.Info, []model.Message, []model.Tool) (model.Reply, error) {
		return model.Reply{ToolCalls: []model.ToolCall{{
			ID: "1", Name: "delete_task", Arguments: `{}`,
		}}}, nil
	}
	var buf bytes.Buffer
	err := RunSession(context.Background(), &buf, Session{
		Root: root, Complete: complete, Sandbox: &fakeSandbox{}, Record: &memAudit{},
	})
	if err == nil || err.Error() != "tool round limit reached" {
		t.Fatalf("RunSession() error = %v", err)
	}
	if strings.Contains(buf.String(), "monitoring stopped") {
		t.Fatalf("limit printed a clean shutdown: %q", buf.String())
	}
}

func TestRunSessionDoesNotCallCuckooWhenAuditFails(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("sample"), 0o755); err != nil {
		t.Fatal(err)
	}
	box := &fakeSandbox{}
	complete := func(context.Context, provider.Info, []model.Message, []model.Tool) (model.Reply, error) {
		return model.Reply{ToolCalls: []model.ToolCall{{
			ID: "1", Name: policy.SubmitFile, Arguments: `{"path":"a.txt"}`,
		}}}, nil
	}
	err := RunSession(context.Background(), io.Discard, Session{
		Root: root, Complete: complete, Sandbox: box, Record: failAudit{},
		Cuckoo: cuckoo.Info{BaseURL: "http://127.0.0.1:8090"},
	})
	if err == nil || !strings.Contains(err.Error(), "write audit log") {
		t.Fatalf("RunSession() error = %v", err)
	}
	if box.files != 0 {
		t.Fatal("cuckoo was called after the audit write failed")
	}
}

func TestRunSessionStopsBeforeLoopWhenModelCallFails(t *testing.T) {
	root := t.TempDir()
	box := &fakeSandbox{}
	complete := func(context.Context, provider.Info, []model.Message, []model.Tool) (model.Reply, error) {
		return model.Reply{}, errors.New("model unavailable")
	}
	var buf bytes.Buffer
	err := RunSession(context.Background(), &buf, Session{
		Root: root, Complete: complete, Sandbox: box, Record: &memAudit{},
	})
	if err == nil || err.Error() != "send system prompt: model unavailable" {
		t.Fatalf("RunSession() error = %v", err)
	}
	if strings.Contains(buf.String(), "monitoring started") {
		t.Fatalf("loop started: %q", buf.String())
	}
	if box.files != 0 {
		t.Fatal("cuckoo was called")
	}
}

func TestRunSessionSendsCreatedFileToModel(t *testing.T) {
	root := t.TempDir()
	orig := pollInterval
	pollInterval = 10 * time.Millisecond
	t.Cleanup(func() { pollInterval = orig })

	box := &fakeSandbox{}
	ctx, cancel := context.WithCancel(context.Background())
	n := 0
	complete := func(_ context.Context, _ provider.Info, messages []model.Message, _ []model.Tool) (model.Reply, error) {
		n++
		switch n {
		case 1:
			if err := os.WriteFile(filepath.Join(root, "notes.txt"), []byte("hello"), 0o644); err != nil {
				t.Error(err)
			}
			if err := os.WriteFile(filepath.Join(root, "new.bin"), []byte("abc"), 0o755); err != nil {
				t.Error(err)
			}
			return model.Reply{Text: "watching"}, nil
		case 2:
			if len(messages) == 0 || !strings.Contains(messages[len(messages)-1].Text, "created new.bin") || strings.Contains(messages[len(messages)-1].Text, "notes.txt") {
				t.Errorf("observation = %q", messages[len(messages)-1].Text)
			}
			return model.Reply{ToolCalls: []model.ToolCall{{
				ID: "1", Name: policy.SubmitFile, Arguments: `{"path":"new.bin"}`,
			}}}, nil
		default:
			cancel()
			return model.Reply{Text: "submitted new.bin"}, nil
		}
	}
	var buf bytes.Buffer
	err := RunSession(ctx, &buf, Session{
		Root: root, Complete: complete, Sandbox: box, Record: &memAudit{},
		Cuckoo: cuckoo.Info{BaseURL: "http://127.0.0.1:8090", Token: "cuckoo-secret"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if box.files != 1 || box.fileBody != "abc" {
		t.Fatalf("sandbox files=%d body=%q", box.files, box.fileBody)
	}
	if !strings.Contains(buf.String(), "cuckoo_submit_file") || !strings.Contains(buf.String(), "new.bin") {
		t.Fatalf("output = %s", buf.String())
	}
}

func TestRunSessionStopsWhenWatchFails(t *testing.T) {
	root := t.TempDir()
	orig := pollInterval
	pollInterval = 10 * time.Millisecond
	t.Cleanup(func() { pollInterval = orig })

	box := &fakeSandbox{}
	complete := func(context.Context, provider.Info, []model.Message, []model.Tool) (model.Reply, error) {
		if err := os.RemoveAll(root); err != nil {
			t.Error(err)
		}
		return model.Reply{Text: "watching"}, nil
	}
	err := RunSession(context.Background(), io.Discard, Session{
		Root: root, Complete: complete, Sandbox: box, Record: &memAudit{},
	})
	if err == nil || !strings.Contains(err.Error(), "scan session root") {
		t.Fatalf("RunSession() error = %v", err)
	}
	if box.files != 0 {
		t.Fatal("cuckoo was called after the watch failed")
	}
}

func TestPromptDescribesToolsWithoutCuckooCredential(t *testing.T) {
	text := Prompt()
	for _, phrase := range []string{"executable", "URL", "Cuckoo", "cuckoo_submit_file", "cuckoo_submit_url", "cuckoo_report"} {
		if !strings.Contains(text, phrase) {
			t.Errorf("prompt missing %q", phrase)
		}
	}
	for _, phrase := range []string{"/tasks/create/file", "/tasks/create/url", "API token", "Bearer"} {
		if strings.Contains(text, phrase) {
			t.Errorf("prompt contains %q", phrase)
		}
	}
}

type fakeSandbox struct {
	id       int
	files    int
	urls     int
	views    int
	reports  int
	view     cuckoo.Task
	summary  cuckoo.Summary
	viewErr  error
	fileBody string
}

func (f *fakeSandbox) SubmitFile(_ context.Context, info cuckoo.Info, filename string, r io.Reader) (int, error) {
	if info.Token != "" && strings.Contains(filename, info.Token) {
		return 0, errors.New("filename contains token")
	}
	body, err := io.ReadAll(r)
	if err != nil {
		return 0, err
	}
	f.fileBody = string(body)
	f.files++
	if f.id == 0 {
		f.id = 4
	}
	return f.id, nil
}

func (f *fakeSandbox) SubmitURL(context.Context, cuckoo.Info, string) (int, error) {
	f.urls++
	if f.id == 0 {
		f.id = 5
	}
	return f.id, nil
}

func (f *fakeSandbox) View(context.Context, cuckoo.Info, int) (cuckoo.Task, error) {
	f.views++
	if f.viewErr != nil {
		return cuckoo.Task{}, f.viewErr
	}
	if f.view.Status == "" {
		return cuckoo.Task{Status: "running"}, nil
	}
	return f.view, nil
}

func (f *fakeSandbox) Report(context.Context, cuckoo.Info, int) (cuckoo.Summary, error) {
	f.reports++
	return f.summary, nil
}

type memAudit struct {
	events []audit.Event
}

func (m *memAudit) Write(event audit.Event) error {
	m.events = append(m.events, event)
	return nil
}

type failAudit struct{}

func (failAudit) Write(audit.Event) error { return errors.New("disk full") }

func auditHas(events []audit.Event, phrase string) bool {
	for _, event := range events {
		if strings.Contains(event.Error, phrase) {
			return true
		}
	}
	return false
}

func floatPtr(v float64) *float64 { return &v }
