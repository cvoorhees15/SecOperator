package harness

import _ "embed"

// promptText is the initial instruction for the agent under supervision.
//
//go:embed system-prompt.md
var promptText string

// Prompt returns the initial instruction sent to the monitored agent.
func Prompt() string {
	return promptText
}
