//go:build tpm_simulator

package gui

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"testing"
	"time"

	sdkacme "github.com/jeremyhahn/go-xkms/sdk/go/acme"
	"github.com/stretchr/testify/require"
)

// certForPublicKey issues a certificate for pub from a throwaway issuer key.
func certForPublicKey(t *testing.T, pub crypto.PublicKey) *x509.Certificate {
	t.Helper()
	issuer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "iak"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, issuer)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

func TestApp_GetTPM_EnrollmentAdapterInstallsTheIAKCertificate(t *testing.T) {
	app := &App{log: lifecycleTestLogger(), config: DefaultGUIConfig(), dataDir: t.TempDir()}
	app.newTPM = provisionedSimulatorTPM
	presentTPMDevice(t, app)
	tpm := app.getTPM()
	require.NotNil(t, tpm)
	t.Cleanup(func() {
		_ = tpm.Close()
		if app.tpmStorageFactory != nil {
			_ = app.tpmStorageFactory.Close()
		}
	})

	iak, err := tpm.IAK()
	require.NoError(t, err)
	cert := certForPublicKey(t, iak)
	adapter := sdkacme.NewACMEXKMSTPMAdapter(tpm, nil)
	require.NoError(t, adapter.ProvisionIAKCert(cert))
	got, err := tpm.IAKCertificate()
	require.NoError(t, err)
	require.Equal(t, cert.Raw, got.Raw)
}
