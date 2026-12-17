package cuckoo

import (
	"context"
	"strings"
	"testing"
)

func TestEnsureSkipsPromptWhenRecordExists(t *testing.T) {
	store := &Memory{}
	want := Info{BaseURL: "http://127.0.0.1:8090", Token: "stored-token"}
	if err := store.Save(want); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	got, err := Ensure(context.Background(), strings.NewReader(""), &out, store)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("Ensure() = %+v", got)
	}
	if out.Len() != 0 {
		t.Fatalf("prompted despite a saved record: %q", out.String())
	}
}

func TestEnsurePromptsAndStores(t *testing.T) {
	const token = "cuckoo-secret"
	tests := []struct {
		name  string
		input string
		want  Info
	}{
		{
			name:  "url and token",
			input: "http://127.0.0.1:8090/\n" + token + "\n",
			want:  Info{BaseURL: "http://127.0.0.1:8090", Token: token},
		},
		{
			name:  "retry url and empty token",
			input: "ftp://nope\nhttps://cuckoo.internal/api/\n\n",
			want:  Info{BaseURL: "https://cuckoo.internal/api", Token: ""},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store := &Memory{}
			var out strings.Builder
			got, err := Ensure(context.Background(), strings.NewReader(tt.input), &out, store)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Fatalf("Ensure() = %+v, want %+v", got, tt.want)
			}
			if token != "" && strings.Contains(out.String(), token) {
				t.Fatal("prompt output contains the API token")
			}
			saved, ok, err := store.Load()
			if err != nil || !ok || saved != got {
				t.Fatalf("stored %+v ok=%v err=%v", saved, ok, err)
			}
		})
	}
}

func TestDecodeHidesInvalidRecords(t *testing.T) {
	tests := []string{
		`{"base_url":"","token":"secret-value"}`,
		`{"base_url":"http://user:pass@127.0.0.1","token":"secret-value"}`,
		`not-json`,
	}
	for _, raw := range tests {
		_, err := decode([]byte(raw))
		if err == nil {
			t.Fatalf("decode(%q) succeeded", raw)
		}
		if strings.Contains(err.Error(), "secret-value") {
			t.Fatalf("error contains the token: %v", err)
		}
	}
}
