// Package harness supervises one agent session.
package harness

import (
	"context"
	"fmt"
	"io"
)

// Run is the primary monitoring loop. It supervises one agent session until
// ctx is cancelled. Cancellation is a clean shutdown, so Run returns nil
// rather than ctx.Err().
func Run(ctx context.Context, w io.Writer) error {
	if _, err := fmt.Fprintln(w, "secoperator: monitoring started"); err != nil {
		return fmt.Errorf("write monitoring status: %w", err)
	}
	for {
		select {
		case <-ctx.Done():
			if _, err := fmt.Fprintln(w, "secoperator: monitoring stopped"); err != nil {
				return fmt.Errorf("write monitoring status: %w", err)
			}
			return nil
		}
	}
}
