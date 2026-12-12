package services

import (
	"os"
	"path/filepath"
	"testing"
)

// useLocalAttestationStatusList points the unified config's
// phone.attestation_status_file at an empty Android attestation status list
// written to a temp directory, through XKEY_PHONE_ATTESTATION_STATUS_FILE so
// it holds whatever config file the test writes. Without it a pairing reads
// the live list at android.googleapis.com, which a test must never reach.
func useLocalAttestationStatusList(t *testing.T) {
	t.Helper()

	path := filepath.Join(t.TempDir(), "attestation-status.json")
	if err := os.WriteFile(path, []byte(`{"entries":{}}`), 0o600); err != nil {
		t.Fatalf("useLocalAttestationStatusList: %v", err)
	}
	t.Setenv("XKEY_PHONE_ATTESTATION_STATUS_FILE", path)
}
