package model

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cvoorhees/secoperator/internal/provider"
)

func TestCompleteToolRoundTrip(t *testing.T) {
	const secret = "sk-test-secret"
	tool := Tool{
		Name:        "cuckoo_submit_file",
		Description: "Submit a file",
		Parameters: map[string]any{
			"type":       "object",
			"properties": map[string]any{"path": map[string]any{"type": "string"}},
			"required":   []string{"path"},
		},
	}
	messages := []Message{
		{Role: RoleSystem, Text: "SYSTEM-PROMPT-MARKER"},
		{Role: RoleUser, Text: "begin"},
		{Role: RoleAssistant, ToolCalls: []ToolCall{{ID: "call-1", Name: "cuckoo_submit_file", Arguments: `{"path":"a.txt"}`}}},
		{Role: RoleTool, CallID: "call-1", Name: "cuckoo_submit_file", Text: "task_id: 4"},
	}
	tests := []struct {
		name     string
		provider provider.Name
		response string
		assign   func(*Client, string)
		check    func(*testing.T, []byte)
	}{
		{
			name:     "openai",
			provider: provider.OpenAI,
			response: `{"choices":[{"message":{"content":null,"tool_calls":[{"id":"call-2","type":"function","function":{"name":"cuckoo_report","arguments":"{\"task_id\":4}"}}]}}]}`,
			assign:   func(c *Client, url string) { c.openAIURL = url },
			check: func(t *testing.T, body []byte) {
				var payload struct {
					Messages []oaMsg  `json:"messages"`
					Tools    []oaTool `json:"tools"`
				}
				if err := json.Unmarshal(body, &payload); err != nil {
					t.Fatal(err)
				}
				if len(payload.Tools) != 1 || payload.Tools[0].Function.Name != "cuckoo_submit_file" {
					t.Fatalf("tools = %+v", payload.Tools)
				}
				if payload.Messages[0].Role != "system" || payload.Messages[0].Content != "SYSTEM-PROMPT-MARKER" {
					t.Fatalf("system = %+v", payload.Messages[0])
				}
				var found bool
				for _, msg := range payload.Messages {
					if msg.Role == "tool" && msg.ToolCallID == "call-1" && msg.Content == "task_id: 4" {
						found = true
					}
				}
				if !found {
					t.Fatalf("messages = %+v", payload.Messages)
				}
			},
		},
		{
			name:     "anthropic",
			provider: provider.Anthropic,
			response: `{"content":[{"type":"tool_use","id":"toolu_1","name":"cuckoo_report","input":{"task_id":4}}]}`,
			assign:   func(c *Client, url string) { c.anthropicURL = url },
			check: func(t *testing.T, body []byte) {
				var payload struct {
					System   string    `json:"system"`
					Messages []anthMsg `json:"messages"`
					Tools    []anTool  `json:"tools"`
				}
				if err := json.Unmarshal(body, &payload); err != nil {
					t.Fatal(err)
				}
				if payload.System != "SYSTEM-PROMPT-MARKER" {
					t.Fatalf("system = %q", payload.System)
				}
				if len(payload.Tools) != 1 || payload.Tools[0].Name != "cuckoo_submit_file" || payload.Tools[0].InputSchema == nil {
					t.Fatalf("tools = %+v", payload.Tools)
				}
				raw, err := json.Marshal(payload.Messages)
				if err != nil {
					t.Fatal(err)
				}
				if !strings.Contains(string(raw), `"tool_use_id":"call-1"`) || !strings.Contains(string(raw), "task_id: 4") {
					t.Fatalf("messages = %s", raw)
				}
			},
		},
		{
			name:     "spacexai",
			provider: provider.SpaceXAI,
			response: `{"output":[{"type":"function_call","call_id":"call-9","name":"cuckoo_report","arguments":"{\"task_id\":4}"}]}`,
			assign:   func(c *Client, url string) { c.spaceXAIURL = url },
			check: func(t *testing.T, body []byte) {
				var payload struct {
					Input []xItem `json:"input"`
					Tools []xTool `json:"tools"`
					Store *bool   `json:"store"`
				}
				if err := json.Unmarshal(body, &payload); err != nil {
					t.Fatal(err)
				}
				if payload.Store == nil || *payload.Store {
					t.Fatal("store must be false")
				}
				if len(payload.Tools) != 1 || payload.Tools[0].Type != "function" || payload.Tools[0].Name != "cuckoo_submit_file" {
					t.Fatalf("tools = %+v", payload.Tools)
				}
				var sawCall, sawResult bool
				for _, item := range payload.Input {
					if item.Type == "function_call" && item.CallID == "call-1" && item.Name == "cuckoo_submit_file" {
						sawCall = true
					}
					if item.Type == "function_call_output" && item.CallID == "call-1" && item.Output == "task_id: 4" {
						sawResult = true
					}
				}
				if !sawCall || !sawResult {
					t.Fatalf("input = %+v", payload.Input)
				}
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotBody []byte
			var gotAuth, gotKey string
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var err error
				gotBody, err = io.ReadAll(r.Body)
				if err != nil {
					http.Error(w, "read", http.StatusInternalServerError)
					return
				}
				gotAuth = r.Header.Get("Authorization")
				gotKey = r.Header.Get("x-api-key")
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, tt.response)
			}))
			t.Cleanup(srv.Close)
			c := Client{}
			tt.assign(&c, srv.URL)
			reply, err := c.Complete(context.Background(), provider.Info{Provider: tt.provider, APIKey: secret}, messages, []Tool{tool})
			if err != nil {
				t.Fatal(err)
			}
			if len(reply.ToolCalls) != 1 || reply.ToolCalls[0].Name != "cuckoo_report" {
				t.Fatalf("reply = %+v", reply)
			}
			if !strings.Contains(reply.ToolCalls[0].Arguments, "4") {
				t.Fatalf("arguments = %s", reply.ToolCalls[0].Arguments)
			}
			tt.check(t, gotBody)
			if strings.Contains(string(gotBody), secret) {
				t.Fatal("request body contains the API key")
			}
			switch tt.provider {
			case provider.Anthropic:
				if gotKey != secret || gotAuth != "" {
					t.Fatalf("auth = %q key = %q", gotAuth, gotKey)
				}
			default:
				if gotAuth != "Bearer "+secret {
					t.Fatalf("authorization = %q", gotAuth)
				}
			}
		})
	}
}
