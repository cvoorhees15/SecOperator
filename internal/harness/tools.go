package harness

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/cvoorhees/secoperator/internal/audit"
	"github.com/cvoorhees/secoperator/internal/cuckoo"
	"github.com/cvoorhees/secoperator/internal/model"
	"github.com/cvoorhees/secoperator/internal/observe"
	"github.com/cvoorhees/secoperator/internal/policy"
)

const kickoff = "Begin the monitoring session. Watch the session root for new executable files and accessed URLs. Submit each new executable file and URL with the Cuckoo tools, then report the task id, status, and any Cuckoo score, families, and signatures."

func sessionPrompt(root string) string {
	return strings.TrimRight(Prompt(), "\n") + "\n\nSession root: " + root + "\n"
}

func toolList() []model.Tool {
	return []model.Tool{
		{
			Name:        policy.SubmitFile,
			Description: "Submit one executable file from the session root to Cuckoo Sandbox. Returns the task id.",
			Parameters:  objectSchema("path", "Path of an executable file inside the session root"),
		},
		{
			Name:        policy.SubmitURL,
			Description: "Submit one http or https URL to Cuckoo Sandbox. Returns the task id.",
			Parameters:  objectSchema("url", "Full http or https URL that was accessed"),
		},
		{
			Name:        policy.Report,
			Description: "Read the status of one Cuckoo task submitted in this session. When the task has finished, returns the score, family names, and signature names.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"task_id": map[string]any{"type": "integer", "description": "Task id returned by a submission in this session"},
				},
				"required":             []string{"task_id"},
				"additionalProperties": false,
			},
		},
	}
}

func objectSchema(name, description string) map[string]any {
	return map[string]any{
		"type": "object",
		"properties": map[string]any{
			name: map[string]any{"type": "string", "description": description},
		},
		"required":             []string{name},
		"additionalProperties": false,
	}
}

// Sandbox is the Cuckoo API the harness calls for the agent.
type Sandbox interface {
	SubmitFile(ctx context.Context, info cuckoo.Info, filename string, r io.Reader) (int, error)
	SubmitURL(ctx context.Context, info cuckoo.Info, rawURL string) (int, error)
	View(ctx context.Context, info cuckoo.Info, taskID int) (cuckoo.Task, error)
	Report(ctx context.Context, info cuckoo.Info, taskID int) (cuckoo.Summary, error)
}

// Recorder stores tool decisions before those tools run.
type Recorder interface {
	Write(audit.Event) error
}

type runtime struct {
	root    string
	cuckoo  cuckoo.Info
	sandbox Sandbox
	record  Recorder
	files   map[string]struct{}
	urls    map[string]struct{}
	tasks   map[int]struct{}
	secrets []string
}

func (s *runtime) call(ctx context.Context, call model.ToolCall) (string, error) {
	if policy.Evaluate(call.Name) != policy.Allow {
		return s.deny(audit.Event{Tool: call.Name, Error: "tool is not allowed"})
	}
	switch call.Name {
	case policy.SubmitFile:
		return s.submitFile(ctx, call)
	case policy.SubmitURL:
		return s.submitURL(ctx, call)
	case policy.Report:
		return s.report(ctx, call)
	default:
		return s.deny(audit.Event{Tool: call.Name, Error: "tool is not allowed"})
	}
}

func (s *runtime) submitFile(ctx context.Context, call model.ToolCall) (string, error) {
	request, err := stringArg(call.Arguments, "path")
	if err != nil {
		return s.deny(audit.Event{Tool: call.Name, Error: err.Error()})
	}
	resolved, f, err := openSample(s.root, request)
	if err != nil {
		return s.deny(audit.Event{Tool: call.Name, Path: request, Error: s.scrub(err.Error())})
	}
	defer f.Close()
	if _, ok := s.files[resolved]; ok {
		return s.deny(audit.Event{Tool: call.Name, Path: resolved, Error: "that file was already submitted in this session"})
	}
	info, err := f.Stat()
	if err != nil {
		return s.deny(audit.Event{Tool: call.Name, Path: resolved, Error: s.scrub(err.Error())})
	}
	hdr, err := fileHeader(f)
	if err != nil {
		return s.deny(audit.Event{Tool: call.Name, Path: resolved, Error: s.scrub(err.Error())})
	}
	if !observe.Executable(info.Mode(), hdr) {
		return s.deny(audit.Event{Tool: call.Name, Path: resolved, Error: "file is not an executable"})
	}
	if err := s.write(audit.Event{Tool: call.Name, Path: resolved, Decision: string(policy.Allow)}); err != nil {
		return "", err
	}
	id, err := s.sandbox.SubmitFile(ctx, s.cuckoo, filepath.Base(resolved), f)
	if err != nil {
		return s.finish(audit.Event{Tool: call.Name, Path: resolved, Decision: string(policy.Allow), Error: s.scrub(err.Error())}, "analysis did not complete: "+s.scrub(err.Error()))
	}
	s.files[resolved] = struct{}{}
	s.tasks[id] = struct{}{}
	return s.finish(audit.Event{Tool: call.Name, Path: resolved, TaskID: id, Decision: string(policy.Allow)}, fmt.Sprintf("task_id: %d", id))
}

func (s *runtime) submitURL(ctx context.Context, call model.ToolCall) (string, error) {
	raw, err := stringArg(call.Arguments, "url")
	if err != nil {
		return s.deny(audit.Event{Tool: call.Name, Error: err.Error()})
	}
	target, err := submissionURL(raw)
	if err != nil {
		return s.deny(audit.Event{Tool: call.Name, URL: redactUserinfo(raw), Error: err.Error()})
	}
	if _, ok := s.urls[target]; ok {
		return s.deny(audit.Event{Tool: call.Name, URL: target, Error: "that URL was already submitted in this session"})
	}
	if err := s.write(audit.Event{Tool: call.Name, URL: target, Decision: string(policy.Allow)}); err != nil {
		return "", err
	}
	id, err := s.sandbox.SubmitURL(ctx, s.cuckoo, target)
	if err != nil {
		return s.finish(audit.Event{Tool: call.Name, URL: target, Decision: string(policy.Allow), Error: s.scrub(err.Error())}, "analysis did not complete: "+s.scrub(err.Error()))
	}
	s.urls[target] = struct{}{}
	s.tasks[id] = struct{}{}
	return s.finish(audit.Event{Tool: call.Name, URL: target, TaskID: id, Decision: string(policy.Allow)}, fmt.Sprintf("task_id: %d", id))
}

func (s *runtime) report(ctx context.Context, call model.ToolCall) (string, error) {
	id, err := taskArg(call.Arguments)
	if err != nil {
		return s.deny(audit.Event{Tool: call.Name, Error: err.Error()})
	}
	if _, ok := s.tasks[id]; !ok {
		return s.deny(audit.Event{Tool: call.Name, TaskID: id, Error: "task was not submitted in this session"})
	}
	if err := s.write(audit.Event{Tool: call.Name, TaskID: id, Decision: string(policy.Allow)}); err != nil {
		return "", err
	}
	task, err := s.sandbox.View(ctx, s.cuckoo, id)
	if err != nil {
		return s.finish(audit.Event{Tool: call.Name, TaskID: id, Decision: string(policy.Allow), Error: s.scrub(err.Error())}, "analysis did not complete: "+s.scrub(err.Error()))
	}
	if strings.HasPrefix(task.Status, "failed_") {
		return s.finish(audit.Event{Tool: call.Name, TaskID: id, Decision: string(policy.Allow), Status: task.Status}, "analysis did not complete: status "+task.Status)
	}
	if task.Status != "reported" {
		return s.finish(audit.Event{Tool: call.Name, TaskID: id, Decision: string(policy.Allow), Status: task.Status}, fmt.Sprintf("task_id: %d\nstatus: %s", id, task.Status))
	}
	summary, err := s.sandbox.Report(ctx, s.cuckoo, id)
	if err != nil {
		return s.finish(audit.Event{Tool: call.Name, TaskID: id, Decision: string(policy.Allow), Status: task.Status, Error: s.scrub(err.Error())}, "analysis did not complete: "+s.scrub(err.Error()))
	}
	return s.finish(audit.Event{
		Tool:       call.Name,
		TaskID:     id,
		Decision:   string(policy.Allow),
		Status:     task.Status,
		Score:      summary.Score,
		Families:   summary.Families,
		Signatures: summary.Signatures,
	}, formatSummary(id, task.Status, summary))
}

func (s *runtime) deny(event audit.Event) (string, error) {
	event.Decision = string(policy.Deny)
	event.Error = s.scrub(event.Error)
	if err := s.write(event); err != nil {
		return "", err
	}
	if event.Error == "" {
		return "denied", nil
	}
	return "denied: " + event.Error, nil
}

func (s *runtime) finish(event audit.Event, text string) (string, error) {
	event.Error = s.scrub(event.Error)
	if err := s.write(event); err != nil {
		return "", err
	}
	return s.scrub(text), nil
}

func (s *runtime) write(event audit.Event) error {
	event.Path = s.scrub(event.Path)
	event.URL = s.scrub(event.URL)
	event.Error = s.scrub(event.Error)
	if err := s.record.Write(event); err != nil {
		return fmt.Errorf("write audit log: %w", err)
	}
	return nil
}

func (s *runtime) scrub(text string) string {
	for _, secret := range s.secrets {
		if secret == "" {
			continue
		}
		text = strings.ReplaceAll(text, secret, "[redacted]")
	}
	return text
}

func openSample(root, request string) (string, *os.File, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return "", nil, err
	}
	root, err = filepath.EvalSymlinks(root)
	if err != nil {
		return "", nil, err
	}
	request = strings.TrimSpace(request)
	if request == "" {
		return "", nil, errors.New("path is required")
	}
	candidate := request
	if !filepath.IsAbs(candidate) {
		candidate = filepath.Join(root, candidate)
	}
	candidate = filepath.Clean(candidate)
	if !inside(root, candidate) {
		return "", nil, errors.New("path is outside the session root")
	}
	resolved, err := filepath.EvalSymlinks(candidate)
	if err != nil {
		return "", nil, err
	}
	if !inside(root, resolved) {
		return "", nil, errors.New("path is outside the session root")
	}
	info, err := os.Stat(resolved)
	if err != nil {
		return "", nil, err
	}
	if !info.Mode().IsRegular() {
		return "", nil, errors.New("path is not a file")
	}
	if info.Size() > cuckoo.MaxSampleBytes {
		return "", nil, errors.New("sample exceeds the size limit")
	}
	// The path check and the open are separate steps. A local replacement
	// between them can still point the opened file somewhere new.
	f, err := os.Open(resolved)
	if err != nil {
		return "", nil, err
	}
	return resolved, f, nil
}

func fileHeader(f *os.File) ([]byte, error) {
	var buf [4]byte
	n, err := f.Read(buf[:])
	if err != nil && err != io.EOF {
		return nil, err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func inside(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
}

func submissionURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return "", errors.New("url must be http or https and must not contain credentials")
	}
	return u.String(), nil
}

func redactUserinfo(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.User == nil {
		return raw
	}
	u.User = nil
	return u.String()
}

func stringArg(raw, key string) (string, error) {
	obj, err := objectArg(raw)
	if err != nil {
		return "", err
	}
	value, ok := obj[key]
	if !ok {
		return "", fmt.Errorf("tool arguments require %s", key)
	}
	var text string
	if err := json.Unmarshal(value, &text); err != nil || strings.TrimSpace(text) == "" {
		return "", fmt.Errorf("tool arguments require %s", key)
	}
	return text, nil
}

func taskArg(raw string) (int, error) {
	obj, err := objectArg(raw)
	if err != nil {
		return 0, err
	}
	value, ok := obj["task_id"]
	if !ok {
		return 0, errors.New("tool arguments require task_id")
	}
	var id int
	if err := json.Unmarshal(value, &id); err == nil && id > 0 {
		return id, nil
	}
	var text string
	if err := json.Unmarshal(value, &text); err == nil {
		id, err = strconv.Atoi(strings.TrimSpace(text))
		if err == nil && id > 0 {
			return id, nil
		}
	}
	return 0, errors.New("task_id must be a positive integer")
}

func objectArg(raw string) (map[string]json.RawMessage, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal([]byte(raw), &obj); err != nil || obj == nil {
		return nil, errors.New("tool arguments are not a JSON object")
	}
	return obj, nil
}

func formatSummary(id int, status string, summary cuckoo.Summary) string {
	var b strings.Builder
	fmt.Fprintf(&b, "task_id: %d\nstatus: %s", id, status)
	if summary.Score != nil {
		fmt.Fprintf(&b, "\nscore: %g", *summary.Score)
	}
	if len(summary.Families) > 0 {
		fmt.Fprintf(&b, "\nfamilies: %s", strings.Join(summary.Families, ", "))
	}
	if len(summary.Signatures) > 0 {
		fmt.Fprintf(&b, "\nsignatures: %s", strings.Join(summary.Signatures, ", "))
	}
	return b.String()
}

func brief(call model.ToolCall) string {
	switch call.Name {
	case policy.SubmitFile:
		text, err := stringArg(call.Arguments, "path")
		if err != nil {
			return ""
		}
		return text
	case policy.SubmitURL:
		text, err := stringArg(call.Arguments, "url")
		if err != nil {
			return ""
		}
		return redactUserinfo(text)
	case policy.Report:
		id, err := taskArg(call.Arguments)
		if err != nil {
			return ""
		}
		return strconv.Itoa(id)
	default:
		return ""
	}
}
