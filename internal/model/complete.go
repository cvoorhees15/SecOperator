package model

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/cvoorhees/secoperator/internal/provider"
)

// Role is the speaker of one transcript message.
type Role string

const (
	// RoleSystem is the harness instruction.
	RoleSystem Role = "system"
	// RoleUser is the operator or a tool-result turn that a provider sends as a user.
	RoleUser Role = "user"
	// RoleAssistant is the model.
	RoleAssistant Role = "assistant"
	// RoleTool is the result of one tool call.
	RoleTool Role = "tool"
)

// Tool is one function the model may ask the harness to run.
type Tool struct {
	Name        string
	Description string
	Parameters  any
}

// ToolCall is one function call requested by the model.
type ToolCall struct {
	ID        string
	Name      string
	Arguments string
}

// Message is one item in the provider-neutral transcript.
type Message struct {
	Role      Role
	Text      string
	ToolCalls []ToolCall
	// CallID and Name identify a RoleTool result.
	CallID string
	Name   string
}

// Reply is the model's text and any tool calls from one request.
type Reply struct {
	Text      string
	ToolCalls []ToolCall
}

// Complete sends the transcript and tools to the saved provider.
// The API key is placed only in a request header.
func (c Client) Complete(ctx context.Context, info provider.Info, messages []Message, tools []Tool) (Reply, error) {
	if err := ctx.Err(); err != nil {
		return Reply{}, err
	}
	if len(messages) == 0 {
		return Reply{}, errors.New("model messages are missing")
	}
	if strings.TrimSpace(info.APIKey) == "" {
		return Reply{}, errors.New("model provider API key is missing")
	}
	switch info.Provider {
	case provider.OpenAI:
		return c.completeOpenAI(ctx, info.APIKey, messages, tools)
	case provider.Anthropic:
		return c.completeAnthropic(ctx, info.APIKey, messages, tools)
	case provider.SpaceXAI:
		return c.completeSpaceXAI(ctx, info.APIKey, messages, tools)
	default:
		return Reply{}, fmt.Errorf("unknown model provider %q", info.Provider)
	}
}

func (c Client) completeOpenAI(ctx context.Context, key string, messages []Message, tools []Tool) (Reply, error) {
	payload := struct {
		Model               string   `json:"model"`
		Messages            []oaMsg  `json:"messages"`
		Tools               []oaTool `json:"tools,omitempty"`
		MaxCompletionTokens int      `json:"max_completion_tokens"`
	}{
		Model:               openAIModel,
		Messages:            openAIMessages(messages),
		Tools:               openAITools(tools),
		MaxCompletionTokens: replyTokens,
	}
	body, err := c.post(ctx, c.endpoint(openAIEndpoint, c.openAIURL), key, map[string]string{
		"Authorization": "Bearer " + key,
	}, payload)
	if err != nil {
		return Reply{}, err
	}
	return openAIReply(body)
}

func (c Client) completeAnthropic(ctx context.Context, key string, messages []Message, tools []Tool) (Reply, error) {
	system, msgs := anthropicMessages(messages)
	payload := struct {
		Model     string    `json:"model"`
		MaxTokens int       `json:"max_tokens"`
		System    string    `json:"system,omitempty"`
		Messages  []anthMsg `json:"messages"`
		Tools     []anTool  `json:"tools,omitempty"`
	}{
		Model:     anthropicModel,
		MaxTokens: replyTokens,
		System:    system,
		Messages:  msgs,
		Tools:     anthropicTools(tools),
	}
	body, err := c.post(ctx, c.endpoint(anthropicEndpoint, c.anthropicURL), key, map[string]string{
		"x-api-key":         key,
		"anthropic-version": anthropicVersion,
	}, payload)
	if err != nil {
		return Reply{}, err
	}
	return anthropicReply(body)
}

func (c Client) completeSpaceXAI(ctx context.Context, key string, messages []Message, tools []Tool) (Reply, error) {
	// store is false so the harness prompt and tool results are not retained.
	payload := struct {
		Model string  `json:"model"`
		Input []xItem `json:"input"`
		Tools []xTool `json:"tools,omitempty"`
		Store bool    `json:"store"`
	}{
		Model: spaceXAIModel,
		Input: spaceXAIItems(messages),
		Tools: spaceXAITools(tools),
		Store: false,
	}
	body, err := c.post(ctx, c.endpoint(spaceXAIEndpoint, c.spaceXAIURL), key, map[string]string{
		"Authorization": "Bearer " + key,
	}, payload)
	if err != nil {
		return Reply{}, err
	}
	return spaceXAIReply(body)
}

type oaMsg struct {
	Role       string   `json:"role"`
	Content    string   `json:"content,omitempty"`
	ToolCalls  []oaCall `json:"tool_calls,omitempty"`
	ToolCallID string   `json:"tool_call_id,omitempty"`
}

type oaCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

type oaTool struct {
	Type     string `json:"type"`
	Function struct {
		Name        string `json:"name"`
		Description string `json:"description"`
		Parameters  any    `json:"parameters"`
	} `json:"function"`
}

func openAIMessages(messages []Message) []oaMsg {
	out := make([]oaMsg, 0, len(messages))
	for _, msg := range messages {
		switch msg.Role {
		case RoleSystem, RoleUser:
			out = append(out, oaMsg{Role: string(msg.Role), Content: msg.Text})
		case RoleAssistant:
			item := oaMsg{Role: "assistant", Content: msg.Text}
			for _, call := range msg.ToolCalls {
				item.ToolCalls = append(item.ToolCalls, oaFunction(call))
			}
			out = append(out, item)
		case RoleTool:
			out = append(out, oaMsg{Role: "tool", Content: msg.Text, ToolCallID: msg.CallID})
		}
	}
	return out
}

func oaFunction(call ToolCall) oaCall {
	item := oaCall{ID: call.ID, Type: "function"}
	item.Function.Name = call.Name
	item.Function.Arguments = call.Arguments
	return item
}

func openAITools(tools []Tool) []oaTool {
	if len(tools) == 0 {
		return nil
	}
	out := make([]oaTool, len(tools))
	for i, tool := range tools {
		out[i].Type = "function"
		out[i].Function.Name = tool.Name
		out[i].Function.Description = tool.Description
		out[i].Function.Parameters = schema(tool.Parameters)
	}
	return out
}

func openAIReply(body []byte) (Reply, error) {
	var resp struct {
		Choices []struct {
			Message struct {
				Content   json.RawMessage `json:"content"`
				ToolCalls []struct {
					ID       string `json:"id"`
					Function struct {
						Name      string          `json:"name"`
						Arguments json.RawMessage `json:"arguments"`
					} `json:"function"`
				} `json:"tool_calls"`
			} `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return Reply{}, errors.New("openai response is not valid JSON")
	}
	if len(resp.Choices) == 0 {
		return Reply{}, errors.New("openai response has no text")
	}
	msg := resp.Choices[0].Message
	text, err := messageText(msg.Content)
	if err != nil {
		return Reply{}, errors.New("openai response has no text")
	}
	reply := Reply{Text: strings.TrimSpace(text)}
	for _, call := range msg.ToolCalls {
		if call.ID == "" || call.Function.Name == "" {
			return Reply{}, errors.New("openai tool call is missing an id")
		}
		reply.ToolCalls = append(reply.ToolCalls, ToolCall{
			ID:        call.ID,
			Name:      call.Function.Name,
			Arguments: argsString(call.Function.Arguments),
		})
	}
	if reply.Text == "" && len(reply.ToolCalls) == 0 {
		return Reply{}, errors.New("openai response has no text")
	}
	return reply, nil
}

type anthMsg struct {
	Role    string `json:"role"`
	Content any    `json:"content"`
}

type anTool struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	InputSchema any    `json:"input_schema"`
}

func anthropicMessages(messages []Message) (string, []anthMsg) {
	var system []string
	var out []anthMsg
	for i := 0; i < len(messages); i++ {
		msg := messages[i]
		switch msg.Role {
		case RoleSystem:
			if msg.Text != "" {
				system = append(system, msg.Text)
			}
		case RoleUser:
			out = append(out, anthMsg{Role: "user", Content: msg.Text})
		case RoleAssistant:
			out = append(out, anthMsg{Role: "assistant", Content: anthropicAssistant(msg)})
		case RoleTool:
			var blocks []anthResult
			for i < len(messages) && messages[i].Role == RoleTool {
				blocks = append(blocks, anthResult{
					Type:      "tool_result",
					ToolUseID: messages[i].CallID,
					Content:   messages[i].Text,
				})
				i++
			}
			i--
			out = append(out, anthMsg{Role: "user", Content: blocks})
		}
	}
	return strings.Join(system, "\n\n"), out
}

type anthResult struct {
	Type      string `json:"type"`
	ToolUseID string `json:"tool_use_id"`
	Content   string `json:"content"`
}

func anthropicAssistant(msg Message) any {
	if len(msg.ToolCalls) == 0 {
		return msg.Text
	}
	var blocks []any
	if msg.Text != "" {
		blocks = append(blocks, map[string]string{"type": "text", "text": msg.Text})
	}
	for _, call := range msg.ToolCalls {
		blocks = append(blocks, map[string]any{
			"type":  "tool_use",
			"id":    call.ID,
			"name":  call.Name,
			"input": objectJSON(call.Arguments),
		})
	}
	return blocks
}

func anthropicTools(tools []Tool) []anTool {
	if len(tools) == 0 {
		return nil
	}
	out := make([]anTool, len(tools))
	for i, tool := range tools {
		out[i] = anTool{Name: tool.Name, Description: tool.Description, InputSchema: schema(tool.Parameters)}
	}
	return out
}

func anthropicReply(body []byte) (Reply, error) {
	var resp struct {
		Content []struct {
			Type  string          `json:"type"`
			Text  string          `json:"text"`
			ID    string          `json:"id"`
			Name  string          `json:"name"`
			Input json.RawMessage `json:"input"`
		} `json:"content"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return Reply{}, errors.New("anthropic response is not valid JSON")
	}
	var text strings.Builder
	var reply Reply
	for _, block := range resp.Content {
		switch block.Type {
		case "text":
			text.WriteString(block.Text)
		case "tool_use":
			if block.ID == "" || block.Name == "" {
				return Reply{}, errors.New("anthropic tool call is missing an id")
			}
			reply.ToolCalls = append(reply.ToolCalls, ToolCall{
				ID:        block.ID,
				Name:      block.Name,
				Arguments: string(block.Input),
			})
		}
	}
	reply.Text = strings.TrimSpace(text.String())
	if reply.Text == "" && len(reply.ToolCalls) == 0 {
		return Reply{}, errors.New("anthropic response has no text")
	}
	return reply, nil
}

type xItem struct {
	Type      string `json:"type,omitempty"`
	Role      string `json:"role,omitempty"`
	Content   string `json:"content,omitempty"`
	CallID    string `json:"call_id,omitempty"`
	Name      string `json:"name,omitempty"`
	Arguments string `json:"arguments,omitempty"`
	Output    string `json:"output,omitempty"`
}

type xTool struct {
	Type        string `json:"type"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Parameters  any    `json:"parameters"`
}

func spaceXAIItems(messages []Message) []xItem {
	var out []xItem
	for _, msg := range messages {
		switch msg.Role {
		case RoleSystem, RoleUser, RoleAssistant:
			if msg.Text != "" || msg.Role != RoleAssistant {
				out = append(out, xItem{Role: string(msg.Role), Content: msg.Text})
			}
			for _, call := range msg.ToolCalls {
				out = append(out, xItem{
					Type:      "function_call",
					CallID:    call.ID,
					Name:      call.Name,
					Arguments: call.Arguments,
				})
			}
		case RoleTool:
			out = append(out, xItem{Type: "function_call_output", CallID: msg.CallID, Output: msg.Text})
		}
	}
	return out
}

func spaceXAITools(tools []Tool) []xTool {
	if len(tools) == 0 {
		return nil
	}
	out := make([]xTool, len(tools))
	for i, tool := range tools {
		out[i] = xTool{Type: "function", Name: tool.Name, Description: tool.Description, Parameters: schema(tool.Parameters)}
	}
	return out
}

func spaceXAIReply(body []byte) (Reply, error) {
	var resp struct {
		OutputText string `json:"output_text"`
		Output     []struct {
			Type      string          `json:"type"`
			CallID    string          `json:"call_id"`
			ID        string          `json:"id"`
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
			Content   []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
		} `json:"output"`
	}
	if err := json.Unmarshal(body, &resp); err != nil {
		return Reply{}, errors.New("spacexai response is not valid JSON")
	}
	reply := Reply{Text: strings.TrimSpace(resp.OutputText)}
	if reply.Text == "" {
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
		reply.Text = strings.TrimSpace(b.String())
	}
	for _, item := range resp.Output {
		if item.Type != "function_call" {
			continue
		}
		id := item.CallID
		if id == "" {
			id = item.ID
		}
		if id == "" || item.Name == "" {
			return Reply{}, errors.New("spacexai tool call is missing an id")
		}
		reply.ToolCalls = append(reply.ToolCalls, ToolCall{
			ID:        id,
			Name:      item.Name,
			Arguments: argsString(item.Arguments),
		})
	}
	if reply.Text == "" && len(reply.ToolCalls) == 0 {
		return Reply{}, errors.New("spacexai response has no text")
	}
	return reply, nil
}

func schema(v any) any {
	if v == nil {
		return map[string]any{"type": "object", "properties": map[string]any{}}
	}
	return v
}

func objectJSON(raw string) json.RawMessage {
	trimmed := strings.TrimSpace(raw)
	if json.Valid([]byte(trimmed)) && strings.HasPrefix(trimmed, "{") {
		return json.RawMessage(trimmed)
	}
	return json.RawMessage("{}")
}

func argsString(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		return text
	}
	return string(raw)
}
