package audit

import (
	"errors"
	"strings"
	"testing"
)

// The audit error types name their cause in the message and unwrap to it,
// so callers can match the cause with errors.Is.
func TestAuditErrorTypes_MessageAndUnwrap(t *testing.T) {
	cause := errors.New("disk full")

	tests := []struct {
		name string
		err  error
		want []string
	}{
		{"dao creation", ErrDAOCreation{Cause: cause}, []string{"failed to create DAO", "disk full"}},
		{"wrapped", &WrappedError{Msg: "audit: open", Err: cause}, []string{"audit: open: disk full"}},
		{"write failed", &ErrAuditWriteFailed{Operation: OperationType("key.delete"), Cause: cause}, []string{`"key.delete"`, "failed to persist", "disk full"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			msg := tc.err.Error()
			for _, w := range tc.want {
				if !strings.Contains(msg, w) {
					t.Errorf("Error() = %q, want it to contain %q", msg, w)
				}
			}
			if !errors.Is(tc.err, cause) {
				t.Errorf("errors.Is(%v, cause) = false, want true", tc.err)
			}
		})
	}
}

// A broken chain names the record and the reason it failed verification.
func TestChainBrokenError_Message(t *testing.T) {
	err := &ChainBrokenError{Key: "rec-0007", Reason: "prev hash mismatch"}
	msg := err.Error()
	for _, w := range []string{"hash chain broken", "rec-0007", "prev hash mismatch"} {
		if !strings.Contains(msg, w) {
			t.Errorf("Error() = %q, want it to contain %q", msg, w)
		}
	}
}
