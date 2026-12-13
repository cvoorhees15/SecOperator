package model

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cvoorhees/secoperator/internal/provider"
)

const testSecret = "sk-test-secret"
const testSystem = "SYSTEM-PROMPT-MARKER watch the filesystem and URLs"

func TestSendPostsSystemPrompt(t *testing.T) {
	tests := []struct {
		name     string
		provider provider.Name
		status   int
		response string
		want     string
		assign   func(c *Client, url string)
		check    func(t *testing.T, r *http.Request, body []byte)
	}{
		{
			name:     "openai",
			provider: provider.OpenAI,
			status:   http.StatusOK,
			response: `{"choices":[{"message":{"role":"assistant","content":"watching files and URLs"}}]}`,
			want:     "watching files and URLs",
			assign:   func(c *Client, url string) { c.openAIURL = url },
			check: func(t *testing.T, r *http.Request, body []byte) {
				if r.URL.Path != "/v1/chat/completions" {
					t.Fatalf("path = %s", r.URL.Path)
				}
				if got := r.Header.Get("Authorization"); got != "Bearer "+testSecret {
					t.Fatalf("authorization header = %q", got)
				}
				if r.Header.Get("x-api-key") != "" {
					t.Fatal("openai request used x-api-key")
				}
				var payload struct {
					Model    string `json:"model"`
					Messages []turn `json:"messages"`
				}
				if err := json.Unmarshal(body, &payload); err != nil {
					t.Fatal(err)
				}
				if payload.Model != openAIModel {
					t.Fatalf("model = %s", payload.Model)
				}
				if len(payload.Messages) != 2 || payload.Messages[0].Role != "system" || payload.Messages[0].Content != testSystem {
					t.Fatalf("messages = %+v", payload.Messages)
				}
				if payload.Messages[1].Content != sessionKickoff {
					t.Fatalf("user message = %q", payload.Messages[1].Content)
				}
			},
		},
		{
			name:     "anthropic",
			provider: provider.Anthropic,
			status:   http.StatusOK,
			response: `{"content":[{"type":"text","text":"I will submit files "},{"type":"text","text":"and URLs to Cuckoo"}]}`,
			want:     "I will submit files and URLs to Cuckoo",
			assign:   func(c *Client, url string) { c.anthropicURL = url },
			check: func(t *testing.T, r *http.Request, body []byte) {
				if r.URL.Path != "/v1/messages" {
					t.Fatalf("path = %s", r.URL.Path)
				}
				if got := r.Header.Get("x-api-key"); got != testSecret {
					t.Fatalf("x-api-key = %q", got)
				}
				if r.Header.Get("anthropic-version") != anthropicVersion {
					t.Fatalf("anthropic-version = %s", r.Header.Get("anthropic-version"))
				}
				if r.Header.Get("Authorization") != "" {
					t.Fatal("anthropic request used Authorization")
				}
				var payload struct {
					Model    string `json:"model"`
					System   string `json:"system"`
					Messages []turn `json:"messages"`
				}
				if err := json.Unmarshal(body, &payload); err != nil {
					t.Fatal(err)
				}
				if payload.Model != anthropicModel {
					t.Fatalf("model = %s", payload.Model)
				}
				if payload.System != testSystem {
					t.Fatalf("system = %q", payload.System)
				}
				if len(payload.Messages) != 1 || payload.Messages[0].Role != "user" || payload.Messages[0].Content != sessionKickoff {
					t.Fatalf("messages = %+v", payload.Messages)
				}
			},
		},
		{
			name:     "spacexai output_text",
			provider: provider.SpaceXAI,
			status:   http.StatusOK,
			response: `{"output_text":"Cuckoo receives each new file and URL"}`,
			want:     "Cuckoo receives each new file and URL",
			assign:   func(c *Client, url string) { c.spaceXAIURL = url },
			check:    checkSpaceXAI,
		},
		{
			name:     "spacexai nested output",
			provider: provider.SpaceXAI,
			status:   http.StatusOK,
			response: `{"output":[{"type":"message","content":[{"type":"output_text","text":"nested reply"}]}]}`,
			want:     "nested reply",
			assign:   func(c *Client, url string) { c.spaceXAIURL = url },
			check:    checkSpaceXAI,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotReq *http.Request
			var gotBody []byte
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var err error
				gotBody, err = io.ReadAll(r.Body)
				if err != nil {
					http.Error(w, "read body", http.StatusInternalServerError)
					return
				}
				gotReq = r.Clone(r.Context())
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(tt.status)
				_, _ = io.WriteString(w, tt.response)
			}))
			t.Cleanup(srv.Close)

			c := Client{}
			tt.assign(&c, srv.URL+requestPath(tt.provider))
			got, err := c.Send(context.Background(), provider.Info{Provider: tt.provider, APIKey: testSecret}, testSystem)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Fatalf("Send() = %q, want %q", got, tt.want)
			}
			if gotReq == nil {
				t.Fatal("provider was not called")
			}
			if gotReq.Method != http.MethodPost {
				t.Fatalf("method = %s", gotReq.Method)
			}
			tt.check(t, gotReq, gotBody)
			if bytesContainsSecret(gotBody) {
				t.Fatal("request body contains the API key")
			}
		})
	}
}

func TestSendHidesAPIKeyOnProviderError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "rejected key "+testSecret, http.StatusUnauthorized)
	}))
	t.Cleanup(srv.Close)

	c := Client{openAIURL: srv.URL + "/v1/chat/completions"}
	_, err := c.Send(context.Background(), provider.Info{Provider: provider.OpenAI, APIKey: testSecret}, testSystem)
	if err == nil {
		t.Fatal("expected error")
	}
	if strings.Contains(err.Error(), testSecret) {
		t.Fatalf("error contains the API key: %v", err)
	}
	if !strings.Contains(err.Error(), "401") {
		t.Fatalf("error = %v", err)
	}
	if !strings.Contains(err.Error(), "[redacted]") {
		t.Fatalf("error = %v", err)
	}
}

func TestSendRejectsBadInput(t *testing.T) {
	c := Client{}
	tests := []struct {
		name   string
		info   provider.Info
		system string
		want   string
	}{
		{name: "empty prompt", info: provider.Info{Provider: provider.OpenAI, APIKey: testSecret}, want: "system prompt is empty"},
		{name: "empty key", info: provider.Info{Provider: provider.OpenAI}, system: testSystem, want: "model provider API key is missing"},
		{name: "unknown provider", info: provider.Info{Provider: "other", APIKey: testSecret}, system: testSystem, want: `unknown model provider "other"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := c.Send(context.Background(), tt.info, tt.system)
			if err == nil || err.Error() != tt.want {
				t.Fatalf("Send() error = %v, want %q", err, tt.want)
			}
			if strings.Contains(err.Error(), testSecret) {
				t.Fatal("error contains the API key")
			}
		})
	}
}

func TestSendCanceledContextDoesNotDial(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Error("request was sent")
	}))
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	c := Client{openAIURL: srv.URL}
	_, err := c.Send(ctx, provider.Info{Provider: provider.OpenAI, APIKey: testSecret}, testSystem)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Send() error = %v", err)
	}
}

func TestSendDoesNotFollowRedirect(t *testing.T) {
	var leaked bool
	next := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" || r.Header.Get("x-api-key") != "" {
			leaked = true
		}
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(next.Close)
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, next.URL, http.StatusFound)
	}))
	t.Cleanup(front.Close)

	c := Client{spaceXAIURL: front.URL}
	_, err := c.Send(context.Background(), provider.Info{Provider: provider.SpaceXAI, APIKey: testSecret}, testSystem)
	if err == nil {
		t.Fatal("expected error")
	}
	if leaked {
		t.Fatal("API key was forwarded to the redirect target")
	}
	if strings.Contains(err.Error(), testSecret) {
		t.Fatalf("error contains the API key: %v", err)
	}
}

func TestSendEmptyModelText(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"  "}}]}`)
	}))
	t.Cleanup(srv.Close)
	c := Client{openAIURL: srv.URL}
	_, err := c.Send(context.Background(), provider.Info{Provider: provider.OpenAI, APIKey: testSecret}, testSystem)
	if err == nil || err.Error() != "openai response has no text" {
		t.Fatalf("Send() error = %v", err)
	}
}

func checkSpaceXAI(t *testing.T, r *http.Request, body []byte) {
	t.Helper()
	if r.URL.Path != "/v1/responses" {
		t.Fatalf("path = %s", r.URL.Path)
	}
	if got := r.Header.Get("Authorization"); got != "Bearer "+testSecret {
		t.Fatalf("authorization header = %q", got)
	}
	var payload struct {
		Model string `json:"model"`
		Input []turn `json:"input"`
		Store *bool  `json:"store"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatal(err)
	}
	if payload.Model != spaceXAIModel {
		t.Fatalf("model = %s", payload.Model)
	}
	if payload.Store == nil || *payload.Store {
		t.Fatalf("store = %v", payload.Store)
	}
	if len(payload.Input) != 2 || payload.Input[0].Role != "system" || payload.Input[0].Content != testSystem {
		t.Fatalf("input = %+v", payload.Input)
	}
	if payload.Input[1].Content != sessionKickoff {
		t.Fatalf("user message = %q", payload.Input[1].Content)
	}
}

func requestPath(name provider.Name) string {
	switch name {
	case provider.OpenAI:
		return "/v1/chat/completions"
	case provider.Anthropic:
		return "/v1/messages"
	case provider.SpaceXAI:
		return "/v1/responses"
	default:
		return "/"
	}
}

func bytesContainsSecret(b []byte) bool {
	return strings.Contains(string(b), testSecret)
}
