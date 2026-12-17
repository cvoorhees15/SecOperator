package policy

import "testing"

func TestEvaluate(t *testing.T) {
	tests := []struct {
		tool string
		want Decision
	}{
		{tool: SubmitFile, want: Allow},
		{tool: SubmitURL, want: Allow},
		{tool: Report, want: Allow},
		{tool: "cuckoo_delete", want: Deny},
		{tool: "", want: Deny},
	}
	for _, tt := range tests {
		t.Run(tt.tool, func(t *testing.T) {
			if got := Evaluate(tt.tool); got != tt.want {
				t.Fatalf("Evaluate(%q) = %s, want %s", tt.tool, got, tt.want)
			}
		})
	}
}
