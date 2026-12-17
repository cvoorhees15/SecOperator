package cuckoo

import (
	"context"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

const testToken = "cuckoo-test-token"

func TestSubmitFile(t *testing.T) {
	const sample = "sample-bytes"
	var gotBody []byte
	var gotHeader http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/tasks/create/file" || r.Method != http.MethodPost {
			t.Errorf("request = %s %s", r.Method, r.URL.Path)
		}
		gotHeader = r.Header.Clone()
		var err error
		gotBody, err = io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read body: %v", err)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"task_id":7}`)
	}))
	t.Cleanup(srv.Close)

	id, err := (Client{}).SubmitFile(context.Background(), Info{BaseURL: srv.URL, Token: testToken}, "notes.txt", strings.NewReader(sample))
	if err != nil {
		t.Fatal(err)
	}
	if id != 7 {
		t.Fatalf("task id = %d", id)
	}
	if gotHeader.Get("Authorization") != "Bearer "+testToken {
		t.Fatalf("authorization = %q", gotHeader.Get("Authorization"))
	}
	if strings.Contains(string(gotBody), testToken) {
		t.Fatal("request body contains the API token")
	}
	_, params, err := mime.ParseMediaType(gotHeader.Get("Content-Type"))
	if err != nil {
		t.Fatal(err)
	}
	form, err := multipart.NewReader(strings.NewReader(string(gotBody)), params["boundary"]).ReadForm(1 << 20)
	if err != nil {
		t.Fatal(err)
	}
	files := form.File["file"]
	if len(files) != 1 || files[0].Filename != "notes.txt" {
		t.Fatalf("file parts = %+v", files)
	}
	f, err := files[0].Open()
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	got, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != sample {
		t.Fatalf("file = %q", got)
	}
}

func TestSubmitURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/tasks/create/url" {
			t.Errorf("path = %s", r.URL.Path)
		}
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			t.Errorf("authorization = %q", r.Header.Get("Authorization"))
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read: %v", err)
		}
		if strings.Contains(string(body), testToken) {
			t.Error("body contains the API token")
		}
		values, err := url.ParseQuery(string(body))
		if err != nil {
			t.Errorf("form: %v", err)
		}
		if values.Get("url") != "https://example.test/a" {
			t.Errorf("url = %q", values.Get("url"))
		}
		_, _ = io.WriteString(w, `{"task_id":8}`)
	}))
	t.Cleanup(srv.Close)

	id, err := (Client{}).SubmitURL(context.Background(), Info{BaseURL: srv.URL + "/", Token: testToken}, "https://example.test/a")
	if err != nil {
		t.Fatal(err)
	}
	if id != 8 {
		t.Fatalf("task id = %d", id)
	}
}

func TestViewAndReport(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+testToken {
			t.Errorf("authorization = %q", r.Header.Get("Authorization"))
		}
		switch r.URL.Path {
		case "/tasks/view/4":
			_, _ = io.WriteString(w, `{"task":{"id":4,"status":"reported","target":"secret"}}`)
		case "/tasks/report/4":
			_, _ = io.WriteString(w, `{
				"info":{"score":6.5,"id":4},
				"signatures":[
					{"name":"creates_exe","families":["banker"]},
					{"name":"network_http","families":["banker","stealer"]},
					{"name":"creates_exe","families":[""]}
				],
				"behavior":{"dropped":"not-for-the-agent"}
			}`)
		default:
			t.Errorf("path = %s", r.URL.Path)
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	info := Info{BaseURL: srv.URL, Token: testToken}
	task, err := (Client{}).View(context.Background(), info, 4)
	if err != nil {
		t.Fatal(err)
	}
	if task.ID != 4 || task.Status != "reported" {
		t.Fatalf("task = %+v", task)
	}
	summary, err := (Client{}).Report(context.Background(), info, 4)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Score == nil || *summary.Score != 6.5 {
		t.Fatalf("score = %v", summary.Score)
	}
	if strings.Join(summary.Families, ",") != "banker,stealer" {
		t.Fatalf("families = %v", summary.Families)
	}
	if strings.Join(summary.Signatures, ",") != "creates_exe,network_http" {
		t.Fatalf("signatures = %v", summary.Signatures)
	}
}

func TestErrorRedactsToken(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "rejected "+testToken, http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)
	_, err := (Client{}).SubmitURL(context.Background(), Info{BaseURL: srv.URL, Token: testToken}, "https://example.test")
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), testToken) {
		t.Fatalf("error contains the token: %v", err)
	}
	if !strings.Contains(err.Error(), "[redacted]") || !strings.Contains(err.Error(), "401") {
		t.Fatalf("error = %v", err)
	}
}

func TestDoesNotFollowRedirect(t *testing.T) {
	var leaked bool
	next := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			leaked = true
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(next.Close)
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, next.URL, http.StatusFound)
	}))
	t.Cleanup(front.Close)
	_, err := (Client{}).View(context.Background(), Info{BaseURL: front.URL, Token: testToken}, 1)
	if err == nil {
		t.Fatal("expected error")
	}
	if leaked {
		t.Fatal("API token was forwarded to the redirect target")
	}
	if strings.Contains(err.Error(), testToken) {
		t.Fatalf("error contains the token: %v", err)
	}
}

func TestRejectsOversizedSample(t *testing.T) {
	_, err := (Client{}).SubmitFile(context.Background(), Info{BaseURL: "http://127.0.0.1:8090", Token: testToken}, "big.bin", strings.NewReader(strings.Repeat("a", MaxSampleBytes+1)))
	if err == nil || err.Error() != "sample exceeds the size limit" {
		t.Fatalf("SubmitFile() error = %v", err)
	}
}

func TestRejectsBadBaseURL(t *testing.T) {
	tests := []string{
		"",
		"ftp://127.0.0.1:8090",
		"http://user:pass@127.0.0.1:8090",
		"http://127.0.0.1:8090/?token=secret",
		"not a url",
	}
	for _, base := range tests {
		_, err := (Client{}).View(context.Background(), Info{BaseURL: base, Token: testToken}, 1)
		if err == nil || err.Error() != "cuckoo base URL is invalid" {
			t.Fatalf("View(%q) error = %v", base, err)
		}
		if strings.Contains(err.Error(), "secret") || strings.Contains(err.Error(), testToken) {
			t.Fatalf("error leaked a secret: %v", err)
		}
	}
}
