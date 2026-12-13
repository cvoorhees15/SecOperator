// Package model sends the harness system prompt to the saved model provider.
package model

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/cvoorhees/secoperator/internal/provider"
)

const (
	requestTimeout = 5 * time.Minute
	maxBody        = 1 << 20
	maxErrBody     = 512
	replyTokens    = 2048

	openAIEndpoint    = "https://api.openai.com/v1/chat/completions"
	anthropicEndpoint = "https://api.anthropic.com/v1/messages"
	spaceXAIEndpoint  = "https://api.x.ai/v1/responses"

	openAIModel      = "gpt-5.2"
	anthropicModel   = "claude-sonnet-5-5"
	spaceXAIModel    = "grok-4.7"
	anthropicVersion = "2026-10-21"

	// sessionKickoff is the user turn. Each provider requires one alongside
	// the system prompt; a system message alone is not a request.
	sessionKickoff = "Begin the monitoring session. Confirm what you will watch and how you will submit new files and URLs to Cuckoo Sandbox."
)

// Client calls a model provider HTTP API.
//
// The zero value uses the public OpenAI, Anthropic, and SpaceXAI endpoints
// and refuses redirects so an API key is not forwarded to another host.
type Client struct {
	// HTTP overrides the client used for a call. A nil HTTP uses a client
	// that does not follow redirects.
	HTTP *http.Client

	openAIURL    string
	anthropicURL string
	spaceXAIURL  string
}

// Send posts system as the provider system prompt and returns the model text.
// The API key is placed only in a request header.
func (c Client) Send(ctx context.Context, info provider.Info, system string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if strings.TrimSpace(system) == "" {
		return "", errors.New("system prompt is empty")
	}
	if strings.TrimSpace(info.APIKey) == "" {
		return "", errors.New("model provider API key is missing")
	}
	switch info.Provider {
	case provider.OpenAI:
		return c.sendOpenAI(ctx, info.APIKey, system)
	case provider.Anthropic:
		return c.sendAnthropic(ctx, info.APIKey, system)
	case provider.SpaceXAI:
		return c.sendSpaceXAI(ctx, info.APIKey, system)
	default:
		return "", fmt.Errorf("unknown model provider %q", info.Provider)
	}
}

func (c Client) sendOpenAI(ctx context.Context, key, system string) (string, error) {
	payload := struct {
		Model               string `json:"model"`
		Messages            []turn `json:"messages"`
		MaxCompletionTokens int    `json:"max_completion_tokens"`
	}{
		Model: openAIModel,
		Messages: []turn{
			{Role: "system", Content: system},
			{Role: "user", Content: sessionKickoff},
		},
		MaxCompletionTokens: replyTokens,
	}
	body, err := c.post(ctx, c.endpoint(openAIEndpoint, c.openAIURL), key, map[string]string{
		"Authorization": "Bearer " + key,
	}, payload)
	if err != nil {
		return "", err
	}
	return openAIText(body)
}

func (c Client) sendAnthropic(ctx context.Context, key, system string) (string, error) {
	payload := struct {
		Model     string `json:"model"`
		MaxTokens int    `json:"max_tokens"`
		System    string `json:"system"`
		Messages  []turn `json:"messages"`
	}{
		Model:     anthropicModel,
		MaxTokens: replyTokens,
		System:    system,
		Messages: []turn{
			{Role: "user", Content: sessionKickoff},
		},
	}
	body, err := c.post(ctx, c.endpoint(anthropicEndpoint, c.anthropicURL), key, map[string]string{
		"x-api-key":         key,
		"anthropic-version": anthropicVersion,
	}, payload)
	if err != nil {
		return "", err
	}
	return anthropicText(body)
}

func (c Client) sendSpaceXAI(ctx context.Context, key, system string) (string, error) {
	// store is false so the harness prompt is not retained by the provider.
	payload := struct {
		Model string `json:"model"`
		Input []turn `json:"input"`
		Store bool   `json:"store"`
	}{
		Model: spaceXAIModel,
		Input: []turn{
			{Role: "system", Content: system},
			{Role: "user", Content: sessionKickoff},
		},
		Store: false,
	}
	body, err := c.post(ctx, c.endpoint(spaceXAIEndpoint, c.spaceXAIURL), key, map[string]string{
		"Authorization": "Bearer " + key,
	}, payload)
	if err != nil {
		return "", err
	}
	return spaceXAIText(body)
}

type turn struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

func (c Client) endpoint(fallback, override string) string {
	if override != "" {
		return override
	}
	return fallback
}

func (c Client) post(ctx context.Context, endpoint, key string, headers map[string]string, payload any) ([]byte, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, errors.New("encode model request")
	}
	ctx, cancel := context.WithTimeout(ctx, requestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("create model request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	for name, value := range headers {
		req.Header.Set(name, value)
	}
	resp, err := c.httpClient().Do(req)
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
		return nil, fmt.Errorf("call model provider: %w", redactErr(err, key))
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBody+1))
	if err != nil {
		return nil, fmt.Errorf("read model response: %w", redactErr(err, key))
	}
	if len(body) > maxBody {
		return nil, errors.New("model response is too large")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("model provider returned %s: %s", resp.Status, snippet(body, key))
	}
	return body, nil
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

func openAIText(body []byte) (string, error) {
	var resp struct {
		Choices []struct {
			Message struct {
				Content json.RawMessage `json:"content"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", errors.New("openai response is not valid JSON")
	}
	if len(resp.Choices) == 0 {
		return "", errors.New("openai response has no text")
	}
	text, err := messageText(resp.Choices[0].Message.Content)
	if err != nil || strings.TrimSpace(text) == "" {
		return "", errors.New("openai response has no text")
	}
	return strings.TrimSpace(text), nil
}

func anthropicText(body []byte) (string, error) {
	var resp struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", errors.New("anthropic response is not valid JSON")
	}
	var b strings.Builder
	for _, block := range resp.Content {
		if block.Type == "text" {
			b.WriteString(block.Text)
		}
	}
	text := strings.TrimSpace(b.String())
	if text == "" {
		return "", errors.New("anthropic response has no text")
	}
	return text, nil
}

func spaceXAIText(body []byte) (string, error) {
	var resp struct {
		OutputText string `json:"output_text"`
		Output     []struct {
			Type    string `json:"type"`
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"output"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return "", errors.New("spacexai response is not valid JSON")
	}
	if text := strings.TrimSpace(resp.OutputText); text != "" {
		return text, nil
	}
	var b strings.Builder
	for _, item := range resp.Output {
		if item.Type != "" && item.Type != "message" {
			continue
		}
		for _, block := range item.Content {
			if block.Type == "output_text" || block.Type == "text" {
				b.WriteString(block.Text)
			}
		}
	}
	text := strings.TrimSpace(b.String())
	if text == "" {
		return "", errors.New("spacexai response has no text")
	}
	return text, nil
}

func messageText(raw json.RawMessage) (string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return "", nil
	}
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		return text, nil
	}
	var parts []struct {
		Type string `json:"type"`
		Text string `json:"text"`
	}
	if err := json.Unmarshal(raw, &parts); err != nil {
		return "", err
	}
	var b strings.Builder
	for _, part := range parts {
		if part.Type == "" || part.Type == "text" || part.Type == "output_text" {
			b.WriteString(part.Text)
		}
	}
	return b.String(), nil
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
