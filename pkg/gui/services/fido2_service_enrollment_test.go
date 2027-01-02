// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package services

import (
	"crypto/x509"
	"encoding/json"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/pairing"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// These tests cover the phone bridge's TCG device enrollment wiring. The
// defect they guard is a bridge started without a TPM, which leaves the
// enrollment handlers permanently reporting the feature as unconfigured no
// matter what the host has.

// TestFIDO2Service_EnrollmentIsOffUntilConfigured pins the default. Enrollment
// lets the phone read this host's EK certificate and drive
// TPM2_ActivateCredential, so owning a TPM must not be enough to enable it.
func TestFIDO2Service_EnrollmentIsOffUntilConfigured(t *testing.T) {
	svc := NewFIDO2Service(nil)
	svc.SetClientFunc(func() xkms.Client { return &mockCAClient{} })

	require.NoError(t, svc.StartPhoneBridge())
	t.Cleanup(func() { _ = svc.StopPhoneBridge() })

	assert.False(t, svc.tpmEnrollment, "enrollment must be opt-in")
	assert.Nil(t, svc.tpmEnroller, "no TPM may be opened before enrollment is configured")
	assert.True(t, svc.GetBridgeStatus().Running, "the bridge still serves everything else")

	resp := attestViaPhoneBridge(t, svc)
	require.NotNil(t, resp.Error)
	assert.Equal(t, pairingproto.ErrorCodeAttestUnsupported, resp.Error.Code,
		"without a TPM handle the bridge has no device attestation")
}

// attestViaPhoneBridge sends remote.attestDevice to the running bridge and
// returns the answer as the phone receives it, after a JSON round trip.
func attestViaPhoneBridge(t *testing.T, svc *FIDO2Service) *pairingproto.Response {
	t.Helper()
	require.NotNil(t, svc.bridge)
	resp := svc.bridge.HandleRequest(t.Context(), &pairingproto.Request{
		JSONRPC: pairingproto.JSONRPCVersion,
		ID:      1,
		Method:  pairingproto.MethodRemoteAttestDevice,
		Params:  pairingproto.RemoteAttestDeviceParams{Nonce: make([]byte, 32)},
	})
	raw, err := json.Marshal(resp)
	require.NoError(t, err)
	if resp.Error != nil {
		assert.NotContains(t, string(raw), `"result"`, "an error answer has no result")
	} else {
		assert.NotContains(t, string(raw), "bootStateVerified", "xkey cannot verify a boot state")
	}
	decoded, err := pairingproto.DecodeResponse(raw)
	require.NoError(t, err)
	return decoded
}

// quoteOnlyEnroller is a TPM that answers the attestation calls; any other
// call panics on the nil embedded interface.
type quoteOnlyEnroller struct {
	pairing.TPMEnroller
}

func (quoteOnlyEnroller) Quote(_ []uint, nonce []byte) (xkms.Quote, error) {
	return xkms.Quote{Quoted: []byte("quoted"), Signature: []byte("signature"), Nonce: nonce}, nil
}
func (quoteOnlyEnroller) EKCertificate() (*x509.Certificate, error)       { return nil, nil }
func (quoteOnlyEnroller) IAKCertificate() (*x509.Certificate, error)      { return nil, nil }
func (quoteOnlyEnroller) FixedProperties() (*xkms.PropertiesFixed, error) { return nil, nil }
func (quoteOnlyEnroller) Close() error                                    { return nil }

func TestFIDO2Service_PhoneBridgeAttestsWithItsTPM(t *testing.T) {
	orig := openPhoneBridgeTPM
	openPhoneBridgeTPM = func(*pairing.TPMEnrollerConfig) (pairing.TPMEnrollerCloser, error) {
		return quoteOnlyEnroller{}, nil
	}
	t.Cleanup(func() { openPhoneBridgeTPM = orig })

	svc := NewFIDO2Service(nil)
	svc.SetClientFunc(func() xkms.Client { return &mockCAClient{} })
	svc.SetTPMEnrollment(true, "")
	require.NoError(t, svc.StartPhoneBridge())
	t.Cleanup(func() { _ = svc.StopPhoneBridge() })

	resp := attestViaPhoneBridge(t, svc)
	require.Nil(t, resp.Error)
	result, err := pairingproto.DecodeResult[pairingproto.RemoteAttestDeviceResult](resp)
	require.NoError(t, err)
	assert.Equal(t, "tpm2", result.Format)
	assert.Equal(t, make([]byte, 32), result.Nonce)
	assert.Equal(t, []byte("quoted"), result.QuoteData)
	assert.Equal(t, []byte("signature"), result.QuoteSignature)
}

// TestFIDO2Service_BridgeStartsWhenTheTPMIsUnreachable is the requirement that
// keeps a laptop usable: enrollment is optional, so a configured TPM that
// cannot be opened must not stop the bridge from starting.
func TestFIDO2Service_BridgeStartsWhenTheTPMIsUnreachable(t *testing.T) {
	tests := []struct {
		name     string
		device   func(t *testing.T) string
		wantCode int
	}{
		{
			name: "host has no TPM",
			device: func(t *testing.T) string {
				return filepath.Join(t.TempDir(), "no-such-tpm")
			},
			wantCode: pairingproto.ErrorCodeAttestUnsupported,
		},
		{
			name: "host has a TPM that will not open",
			device: func(t *testing.T) string {
				return t.TempDir()
			},
			wantCode: pairingproto.ErrorCodeAttestFailed,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := NewFIDO2Service(nil)
			svc.SetClientFunc(func() xkms.Client { return &mockCAClient{} })
			svc.SetTPMEnrollment(true, tt.device(t))

			require.NoError(t, svc.StartPhoneBridge(), "an unusable TPM must not stop the bridge")
			t.Cleanup(func() { _ = svc.StopPhoneBridge() })

			assert.Nil(t, svc.tpmEnroller, "an unusable TPM must leave the enroller nil")
			assert.True(t, svc.GetBridgeStatus().Running)

			resp := attestViaPhoneBridge(t, svc)
			require.NotNil(t, resp.Error)
			assert.Equal(t, tt.wantCode, resp.Error.Code)
		})
	}
}

// TestFIDO2Service_SetTPMEnrollmentTakesEffectOnNextStart documents when the
// setting is read: at bridge construction, which is where the TPM is opened.
func TestFIDO2Service_SetTPMEnrollmentTakesEffectOnNextStart(t *testing.T) {
	svc := NewFIDO2Service(nil)
	svc.SetClientFunc(func() xkms.Client { return &mockCAClient{} })

	svc.SetTPMEnrollment(true, filepath.Join(t.TempDir(), "absent"))
	assert.True(t, svc.tpmEnrollment)
	assert.NotEmpty(t, svc.tpmDevice)

	svc.SetTPMEnrollment(false, "")
	assert.False(t, svc.tpmEnrollment)
	assert.Empty(t, svc.tpmDevice)
}

// TestFIDO2Service_StopReleasesTheEnrollmentTPM proves the device handle is
// not held while the bridge is idle. With no TPM to release the call must
// still be a no-op rather than a nil dereference.
func TestFIDO2Service_StopReleasesTheEnrollmentTPM(t *testing.T) {
	svc := NewFIDO2Service(nil)
	svc.SetClientFunc(func() xkms.Client { return &mockCAClient{} })
	svc.SetTPMEnrollment(true, filepath.Join(t.TempDir(), "absent"))

	require.NoError(t, svc.StartPhoneBridge())
	require.NoError(t, svc.StopPhoneBridge())

	assert.Nil(t, svc.tpmEnroller)
	assert.False(t, svc.GetBridgeStatus().Running)
}

// closeCountingEnroller counts how often it is closed.
type closeCountingEnroller struct {
	quoteOnlyEnroller
	closed *atomic.Int32
}

func (e closeCountingEnroller) Close() error {
	e.closed.Add(1)
	return nil
}

// TestStartPhoneBridge_Concurrent starts the bridge twice while the first
// start is still opening its TPM: only one of them may create a bridge.
func TestStartPhoneBridge_Concurrent(t *testing.T) {
	var opened, closed atomic.Int32
	opening := make(chan struct{}, 2)
	release := make(chan struct{})
	orig := openPhoneBridgeTPM
	openPhoneBridgeTPM = func(*pairing.TPMEnrollerConfig) (pairing.TPMEnrollerCloser, error) {
		opened.Add(1)
		opening <- struct{}{}
		<-release
		return closeCountingEnroller{closed: &closed}, nil
	}
	t.Cleanup(func() { openPhoneBridgeTPM = orig })

	svc := NewFIDO2Service(nil)
	svc.SetClientFunc(func() xkms.Client { return &mockCAClient{} })
	svc.SetTPMEnrollment(true, "")

	errs := make(chan error, 2)
	go func() { errs <- svc.StartPhoneBridge() }()
	<-opening
	go func() { errs <- svc.StartPhoneBridge() }()
	// The second start has to reach the lock before the first one ends.
	time.Sleep(50 * time.Millisecond)
	close(release)

	assert.ElementsMatch(t, []error{nil, ErrFIDO2BridgeRunning}, []error{<-errs, <-errs})
	assert.Equal(t, int32(1), opened.Load(), "only one start may open the TPM")

	require.NoError(t, svc.StopPhoneBridge())
	assert.Equal(t, opened.Load(), closed.Load(), "every opened TPM must be closed")
}

// TestStopPhoneBridge_Concurrent stops the bridge from several goroutines
// while the phone sends requests and the window reads the status.
func TestStopPhoneBridge_Concurrent(t *testing.T) {
	svc := NewFIDO2Service(nil)
	svc.SetContext(t.Context())
	svc.SetClientFunc(func() xkms.Client { return &mockCAClient{} })

	for range 50 {
		require.NoError(t, svc.StartPhoneBridge())
		const stops = 4
		errs := make(chan error, stops)
		var wg sync.WaitGroup
		for range stops {
			wg.Go(func() { errs <- svc.StopPhoneBridge() })
			wg.Go(func() {
				_, err := svc.HandleBridgeRequest("remote.unknown", nil)
				assert.Error(t, err)
			})
			wg.Go(func() {
				status := svc.GetBridgeStatus()
				assert.Equal(t, status.Running, !status.StartedAt.IsZero())
			})
		}
		wg.Wait()
		close(errs)

		var stopped int
		for err := range errs {
			if err == nil {
				stopped++
				continue
			}
			require.ErrorIs(t, err, ErrFIDO2BridgeStopped)
		}
		require.Equal(t, 1, stopped, "exactly one stop ends the bridge")
	}
}
