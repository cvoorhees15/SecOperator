// Package cuckoo calls a Cuckoo Sandbox 2.0.7 REST API.
package cuckoo

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	// MaxSampleBytes is the largest file submitted in one request.
	MaxSampleBytes = 64 << 20

	callTimeout = 2 * time.Minute
	maxBody     = 8 << 20
	maxErrBody  = 512
)

// Info is the operator's Cuckoo API endpoint. Token is a secret.
type Info struct {
	BaseURL string
	Token   string
}

// Task is the status Cuckoo reports for one analysis.
type Task struct {
	ID     int
	Status string
}

// Summary is the portion of a finished report shown to the agent.
type Summary struct {
	Score      *float64
	Families   []string
	Signatures []string
}

// Client calls the Cuckoo REST API.
//
// The zero value refuses redirects so the API token is not forwarded.
type Client struct {
	HTTP *http.Client
}

// SubmitFile posts sample bytes to /tasks/create/file and returns the task id.
func (c Client) SubmitFile(ctx context.Context, info Info, filename string, r io.Reader) (int, error) {
	body, contentType, err := fileBody(filename, r)
	if err != nil {
		return 0, err
	}
	raw, err := c.do(ctx, http.MethodPost, info, "/tasks/create/file", contentType, body)
	if err != nil {
		return 0, err
	}
	return taskID(raw)
}

// SubmitURL posts rawURL to /tasks/create/url and returns the task id.
func (c Client) SubmitURL(ctx context.Context, info Info, rawURL string) (int, error) {
	form := url.Values{"url": {rawURL}}
	raw, err := c.do(ctx, http.MethodPost, info, "/tasks/create/url", "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
	if err != nil {
		return 0, err
	}
	return taskID(raw)
}

// View reads /tasks/view/<taskID>.
func (c Client) View(ctx context.Context, info Info, taskID int) (Task, error) {
	if taskID <= 0 {
		return Task{}, errors.New("cuckoo task id is invalid")
	}
	raw, err := c.do(ctx, http.MethodGet, info, "/tasks/view/"+strconv.Itoa(taskID), "", nil)
	if err != nil {
		return Task{}, err
	}
	var resp struct {
		Status string `json:"status"`
		Task   struct {
			ID     int    `json:"id"`
			Status string `json:"status"`
		} `json:"task"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return Task{}, errors.New("cuckoo response is not valid JSON")
	}
	task := Task{ID: resp.Task.ID, Status: resp.Task.Status}
	if task.Status == "" {
		task.Status = resp.Status
	}
	if task.ID == 0 {
		task.ID = taskID
	}
	if task.Status == "" {
		return Task{}, errors.New("cuckoo response has no task status")
	}
	return task, nil
}

// Report reads /tasks/report/<taskID> and keeps the score, families, and signature names.
func (c Client) Report(ctx context.Context, info Info, taskID int) (Summary, error) {
	if taskID <= 0 {
		return Summary{}, errors.New("cuckoo task id is invalid")
	}
	raw, err := c.do(ctx, http.MethodGet, info, "/tasks/report/"+strconv.Itoa(taskID), "", nil)
	if err != nil {
		return Summary{}, err
	}
	var resp struct {
		Info struct {
			Score *float64 `json:"score"`
		} `json:"info"`
		Signatures []struct {
			Name     string   `json:"name"`
			Families []string `json:"families"`
		} `json:"signatures"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return Summary{}, errors.New("cuckoo response is not valid JSON")
	}
	summary := Summary{Score: resp.Info.Score}
	seenFamily := map[string]struct{}{}
	seenSig := map[string]struct{}{}
	for _, sig := range resp.Signatures {
		if sig.Name != "" {
			if _, ok := seenSig[sig.Name]; !ok {
				seenSig[sig.Name] = struct{}{}
				summary.Signatures = append(summary.Signatures, sig.Name)
			}
		}
		for _, family := range sig.Families {
			if family == "" {
				continue
			}
			if _, ok := seenFamily[family]; ok {
				continue
			}
			seenFamily[family] = struct{}{}
			summary.Families = append(summary.Families, family)
		}
	}
	return summary, nil
}

func fileBody(filename string, r io.Reader) (*bytes.Reader, string, error) {
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	part, err := mw.CreateFormFile("file", sampleName(filename))
	if err != nil {
		return nil, "", fmt.Errorf("encode cuckoo file: %w", err)
	}
	n, err := io.Copy(part, io.LimitReader(r, MaxSampleBytes+1))
	if err != nil {
		return nil, "", fmt.Errorf("read sample: %w", err)
	}
	if n > MaxSampleBytes {
		return nil, "", errors.New("sample exceeds the size limit")
	}
	if err := mw.Close(); err != nil {
		return nil, "", fmt.Errorf("encode cuckoo file: %w", err)
	}
	return bytes.NewReader(buf.Bytes()), mw.FormDataContentType(), nil
}

func sampleName(name string) string {
	name = filepath.Base(name)
	if name == "" || name == "." || name == string(filepath.Separator) || strings.ContainsAny(name, "\"\r\n") {
		return "sample"
	}
	return name
}

func (c Client) do(ctx context.Context, method string, info Info, path, contentType string, body io.Reader) ([]byte, error) {
	endpoint, err := endpoint(info.BaseURL, path)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return nil, fmt.Errorf("create cuckoo request: %w", err)
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	req.Header.Set("Accept", "application/json")
	if info.Token != "" {
		req.Header.Set("Authorization", "Bearer "+info.Token)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		return nil, fmt.Errorf("call cuckoo: %w", redactErr(err, info.Token))
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, fmt.Errorf("read cuckoo response: %w", redactErr(err, info.Token))
	}
	if len(raw) > maxBody {
		return nil, errors.New("cuckoo response is too large")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("cuckoo returned %s: %s", resp.Status, snippet(raw, info.Token))
	}
	return raw, nil
}

func (c Client) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{CheckRedirect: refuseRedirect}
}

func refuseRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func endpoint(base, path string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(base))
	if err != nil || !allowedBase(u) {
		return "", errors.New("cuckoo base URL is invalid")
	}
	u.Path = strings.TrimRight(u.Path, "/") + path
	return u.String(), nil
}

func allowedBase(u *url.URL) bool {
	if u == nil {
		return false
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}
	if u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	return true
}

func taskID(raw []byte) (int, error) {
	var resp struct {
		TaskID int `json:"task_id"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return 0, errors.New("cuckoo response is not valid JSON")
	}
	if resp.TaskID <= 0 {
		return 0, errors.New("cuckoo response has no task id")
	}
	return resp.TaskID, nil
}

func snippet(body []byte, secret string) string {
	s := strings.TrimSpace(redact(string(body), secret))
	if s == "" {
		return "empty error body"
	}
	if len(s) > maxErrBody {
		return s[:maxErrBody] + "..."
	}
	return s
}

func redact(s, secret string) string {
	if secret == "" {
		return s
	}
	return strings.ReplaceAll(s, secret, "[redacted]")
}

func redactErr(err error, secret string) error {
	if err == nil || secret == "" || !strings.Contains(err.Error(), secret) {
		return err
	}
	return errors.New(redact(err.Error(), secret))
}
