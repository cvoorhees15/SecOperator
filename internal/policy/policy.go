// Package policy decides whether a tool call may proceed.
package policy

// Decision is the result of evaluating one tool call.
type Decision string

const (
	// Allow lets the tool call proceed.
	Allow Decision = "allow"
	// Deny stops the tool call.
	Deny Decision = "deny"
	// Alert records the tool call and lets it proceed.
	Alert Decision = "alert"
)

const (
	// SubmitFile submits one file from the session root to Cuckoo.
	SubmitFile = "cuckoo_submit_file"
	// SubmitURL submits one http or https URL to Cuckoo.
	SubmitURL = "cuckoo_submit_url"
	// Report reads one Cuckoo task status or finished summary.
	Report = "cuckoo_report"
)

// Evaluate allows only the Cuckoo tools this harness executes.
// Every other tool name is denied.
func Evaluate(tool string) Decision {
	switch tool {
	case SubmitFile, SubmitURL, Report:
		return Allow
	default:
		return Deny
	}
}
