package provider

import (
	"context"
	"strings"
	"testing"
)

func TestEnsureSkipsPromptWhenRecordExists(t *testing.T) {
	store := &Memory{}
	want := Info{Provider: Anthropic, APIKey: "sk-ant-stored"}
	if err := store.Save(want); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	got, err := Ensure(context.Background(), strings.NewReader(""), &out, store)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("Ensure() = %+v, want %+v", got, want)
	}
	if out.Len() != 0 {
		t.Fatalf("prompted despite a saved record: %q", out.String())
	}
}

func TestEnsurePromptsAndStores(t *testing.T) {
	const apiKey = "sk-live-secret"
	tests := []struct {
		name  string
		input string
		want  Name
	}{
		{name: "number", input: "1\n" + apiKey + "\n", want: OpenAI},
		{name: "name", input: "Anthropic\n" + apiKey + "\n", want: Anthropic},
		{name: "spacexai alias", input: "spacexsi\n" + apiKey + "\n", want: SpaceXAI},
		{name: "retry choice", input: "nope\n3\n" + apiKey + "\n", want: SpaceXAI},
		{name: "retry key", input: "1\n\n" + apiKey + "\n", want: OpenAI},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := &Memory{}
			var out strings.Builder
			got, err := Ensure(context.Background(), strings.NewReader(tt.input), &out, store)
			if err != nil {
				t.Fatal(err)
			}
			if got.Provider != tt.want || got.APIKey != apiKey {
				t.Fatalf("Ensure() provider=%s", got.Provider)
			}
			if strings.Contains(out.String(), apiKey) {
				t.Fatal("prompt output contains the API key")
			}
			saved, ok, err := store.Load()
			if err != nil || !ok {
				t.Fatalf("load ok=%v err=%v", ok, err)
			}
			if saved != got {
				t.Fatalf("stored %+v, prompted %+v", saved, got)
			}
		})
	}
}

func TestDecodeHidesInvalidRecords(t *testing.T) {
	tests := []string{
		`{"provider":"openai","api_key":""}`,
		`{"provider":"other","api_key":"secret-value"}`,
		`not-json`,
	}
	for _, raw := range tests {
		_, err := decode([]byte(raw))
		if err == nil {
			t.Fatalf("decode(%q) succeeded", raw)
		}
		if strings.Contains(err.Error(), "secret-value") {
			t.Fatalf("error contains API key: %v", err)
		}
	}
}
