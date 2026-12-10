package cli

import "testing"

func TestVerbsUnique(t *testing.T) {
	seen := make(map[string]struct{})
	for _, name := range Verbs() {
		if name == "" {
			t.Fatal("empty verb")
		}
		if _, ok := seen[name]; ok {
			t.Fatalf("duplicate verb %q", name)
		}
		seen[name] = struct{}{}
	}
}
