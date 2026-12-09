package services

import (
	"encoding/pem"
	"os"
	"testing"

	sdkacme "github.com/jeremyhahn/go-xkms/sdk/go/acme"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The GUI's timeout bounds how long an operation holds the TPM and the
// network; a value above ACMEMaxTimeoutSeconds is refused before any client
// is built or the TPM taken.
func TestACMEService_EnrollDevice_RefusesTimeoutAboveCap(t *testing.T) {
	for _, op := range []string{"enroll", "endorse"} {
		t.Run(op, func(t *testing.T) {
			fx := newACMEFixture(t)
			released := fx.withTPMSource()
			req := ACMEEnrollRequest{
				Challenge:      sdkacme.ACMEChallengeTypeEnroll01,
				IPAddress:      "192.0.2.10",
				TimeoutSeconds: ACMEMaxTimeoutSeconds + 1,
			}
			var err error
			if op == "enroll" {
				_, err = fx.svc.EnrollDevice(fx.conn, req)
			} else {
				req.Challenge = sdkacme.ACMEChallengeTypeEndorse01
				_, err = fx.svc.EndorseDevice(fx.conn, req)
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), "timeout")
			assert.Equal(t, 0, *released)
			assert.Equal(t, 0, fx.builds)
		})
	}
}

func TestACMEService_RenewCertificate_RefusesTimeoutOutOfRange(t *testing.T) {
	for name, secs := range map[string]int{"above cap": ACMEMaxTimeoutSeconds + 1, "negative": -1} {
		t.Run(name, func(t *testing.T) {
			fx := newACMEFixture(t)
			csrPath := t.TempDir() + "/req.csr"
			der := newTestCSRDER(t, "device.test")
			require.NoError(t, os.WriteFile(csrPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), 0o600))
			_, err := fx.svc.RenewCertificate(fx.conn, ACMERenewRequest{
				CertPath: fx.certPath, Domain: "example.test", Challenge: "http-01",
				CSRPath: csrPath, TimeoutSeconds: secs,
			})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "timeout")
			assert.Zero(t, fx.builds)
		})
	}
}

// The cap itself still lets an operation use the whole allowed time.
func TestACMEService_TimeoutAtCapIsAccepted(t *testing.T) {
	fx := newACMEFixture(t)
	csrPath := t.TempDir() + "/req.csr"
	der := newTestCSRDER(t, "device.test")
	require.NoError(t, os.WriteFile(csrPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), 0o600))
	_, err := fx.svc.RenewCertificate(fx.conn, ACMERenewRequest{
		CertPath: fx.certPath, Domain: "example.test", Challenge: "http-01",
		CSRPath: csrPath, TimeoutSeconds: ACMEMaxTimeoutSeconds,
	})
	require.NoError(t, err)
}
