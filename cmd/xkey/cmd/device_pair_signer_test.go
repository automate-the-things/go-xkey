// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

//go:build ble

package cmd

import (
	"context"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/attestation/attesttest"
	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/automate-the-things/go-xkey/pkg/phone"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/truststore"
)

// otherSignerDigest is a signing-certificate digest that no allowed
// application in attesttest.Applications() names.
func otherSignerDigest() []byte { return attesttest.FixedBytes(0xa5, 32) }

// signerClaims are the fixture device-key claims with the attested
// application signed by digest, on an attested boot state.
func signerClaims(digest []byte) *xkms.AndroidAttestationExtensionOptions {
	claims := attesttest.DeviceKeyClaims()
	claims.RootOfTrust = attesttest.AttestedBootState()
	claims.ApplicationID.SignatureDigests = [][]byte{digest}
	return claims
}

// newSignerPairFlow is newPairFlow with the phone's attested application
// signed by digest. newPairFlow's own phone is left idle on its transport;
// pairing reaches only the phone built here.
func newSignerPairFlow(t *testing.T, ca *attesttest.CA, digest []byte) *pairFlow {
	t.Helper()
	flow := newPairFlow(t, ca, ca, nil)

	dak := attesttest.NewDAKWithClaims(t, ca, attesttest.GenesisChallenge(), xkms.AndroidSecurityLevelStrongBox, signerClaims(digest))
	device := attesttest.NewPhone(t, dak)
	device.Name = "Test Pixel"

	initiator, responder := attesttest.NewMemTransportPair()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	done := make(chan error, 1)
	device.Serve(ctx, t, responder, false, 2, done)

	flow.device, flow.done = device, done
	pairSeams.newTransport = func(*phone.BLETransportConfig) (pairingTransport, error) {
		flow.link = &fakePairingTransport{
			MemTransport: initiator,
			device:       phone.ScanResult{Address: "AA:BB:CC:DD:EE:FF", LocalName: "Test Pixel"},
		}
		return flow.link, nil
	}
	return flow
}

// TestRunDevicePair_RefusesAPhoneSignedByAnotherSigner drives the whole
// command with a phone whose attestation chain is trusted but whose attested
// application is signed by a certificate allowed_applications does not name:
// the pairing is refused with the application denial and nothing is written.
func TestRunDevicePair_RefusesAPhoneSignedByAnotherSigner(t *testing.T) {
	ca := attesttest.NewCA(t, "Trusted Attestation Root")
	flow := newSignerPairFlow(t, ca, otherSignerDigest())

	err := runDevicePair(pairCommand(t), nil)

	require.ErrorIs(t, err, pairing.ErrApplicationDenied)
	assert.Nil(t, flow.saved, "nothing may be written for a phone signed by another signer")
	assert.Equal(t, 0, flow.saves)
	require.NotNil(t, flow.link)
	assert.False(t, flow.link.keptTrust, "a refused phone must not keep the BlueZ trust granted to connect")
	require.NoError(t, <-flow.done, "the phone simulator must have served both exchanges")
}

// TestRunDevicePair_PairsThePhoneSignedByTheAllowedSigner is the control:
// the same phone with the allowed signer pairs and is saved.
func TestRunDevicePair_PairsThePhoneSignedByTheAllowedSigner(t *testing.T) {
	ca := attesttest.NewCA(t, "Trusted Attestation Root")
	flow := newSignerPairFlow(t, ca, attesttest.AppSigningDigest())

	require.NoError(t, runDevicePair(pairCommand(t), nil))

	require.NotNil(t, flow.saved)
	assert.Equal(t, 1, flow.saves)
	require.Len(t, flow.saved.Devices, 1)
	assert.True(t, flow.link.keptTrust, "a saved pairing keeps the BlueZ trust")
	require.NoError(t, <-flow.done)
}

// pairedSignerPhone pairs a phone signed by the allowed signer through
// runDevicePair, then installs the resulting record as the real devices file,
// with allowed_applications in it, and the phone's root in the real trust
// store, so later reconnects verify against loadPairingAttestationTrust.
// errDevicesFileFull is the injected failure to write the devices file.
var errDevicesFileFull = errors.New("no space left for the devices file")

// TestRunDevicePair_FailedSaveKeepsNoTrust: the phone attests and is
// accepted, but its record cannot be written. The command reports the save
// error and leaves the BlueZ trust for the link's Close to revoke.
func TestRunDevicePair_FailedSaveKeepsNoTrust(t *testing.T) {
	ca := attesttest.NewCA(t, "Trusted Attestation Root")
	flow := newSignerPairFlow(t, ca, attesttest.AppSigningDigest())
	saves := 0
	pairSeams.saveDevices = func(cfg *DevicesConfig) error {
		saves++
		require.Len(t, cfg.Devices, 1)
		assert.NotEmpty(t, cfg.Devices[0].DeviceFingerprint, "the attestation must have succeeded")
		return errDevicesFileFull
	}

	err := runDevicePair(pairCommand(t), nil)

	require.ErrorIs(t, err, ErrDeviceConfigSaveFailed)
	require.ErrorIs(t, err, errDevicesFileFull)
	assert.Equal(t, 1, saves)
	assert.False(t, flow.link.keptTrust, "a pairing that was not saved must not keep the BlueZ trust")
	require.NoError(t, <-flow.done)
}

func pairedSignerPhone(t *testing.T) (*attesttest.CA, *attesttest.Phone, PairedDevice) {
	t.Helper()
	isolatedBackupHome(t)
	ca := attesttest.NewCA(t, "Trusted Attestation Root")
	flow := newSignerPairFlow(t, ca, attesttest.AppSigningDigest())
	// The legacy plaintext key form, so the reconnect needs no barrier.
	pairSeams.openBarrier = func(*cobra.Command) (pairing.NoiseKeyBarrier, func(), error) {
		return nil, func() {}, nil
	}
	require.NoError(t, runDevicePair(pairCommand(t), nil))
	require.NoError(t, <-flow.done)
	require.NotNil(t, flow.saved)
	require.Len(t, flow.saved.Devices, 1)
	record := flow.saved.Devices[0]

	useEmptyStatusList(t)
	configureTrustStorePath(t)
	store, err := openTrustStore()
	require.NoError(t, err)
	require.NoError(t, store.AddCertificateWithOptions(ca.Cert,
		&truststore.AddCertificateOptions{Purpose: truststore.PurposeAndroidHardware}))
	require.NoError(t, store.Close())

	require.NoError(t, saveDevicesConfig(&DevicesConfig{
		Devices:           []PairedDevice{record},
		DefaultDevice:     record.Name,
		AttestationPolicy: &AttestationPolicy{ApplicationPolicy: attesttest.Applications()},
	}))

	flow.device.EchoFingerprint = flow.device.DAK.Fingerprint()
	return ca, flow.device, record
}

// resignDAK is device's persistent key with a fresh certificate whose
// attested application is signed by digest: the same key, so the same
// fingerprint, attesting another signer.
func resignDAK(t *testing.T, ca *attesttest.CA, dak *attesttest.DAK, digest []byte) *attesttest.DAK {
	t.Helper()
	leafDER := attesttest.AttestedLeafDERWithClaims(t, ca, dak.Key, attesttest.GenesisChallenge(),
		xkms.AndroidSecurityLevelStrongBox, signerClaims(digest))
	leaf, err := x509.ParseCertificate(leafDER)
	require.NoError(t, err)
	return &attesttest.DAK{Key: dak.Key, Leaf: leaf, Chain: [][]byte{leafDER, ca.Cert.Raw}, FP: dak.Fingerprint()}
}

// serveReconnect serves one reconnect exchange (the re-attestation) from
// device and returns the desktop end of the link.
func serveReconnect(t *testing.T, device *attesttest.Phone) (*attesttest.MemTransport, chan error) {
	t.Helper()
	initiator, responder := attesttest.NewMemTransportPair()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	done := make(chan error, 1)
	device.Serve(ctx, t, responder, true, 1, done)
	return initiator, done
}

// withPhoneLink swaps the phone-link seam for the test.
func withPhoneLink(t *testing.T, link phoneLinkOpeners) {
	t.Helper()
	previous := phoneLink
	phoneLink = link
	t.Cleanup(func() { phoneLink = previous })
}

// TestOpenDeviceSession_RefusesAPairedPhoneThatNowAttestsAnotherSigner: a
// phone paired under the allowed signer reconnects through the phone-link
// seam; while it still attests that signer the session opens, and once its
// key attests another signer the session is refused.
func TestOpenDeviceSession_RefusesAPairedPhoneThatNowAttestsAnotherSigner(t *testing.T) {
	ca, device, record := pairedSignerPhone(t)

	open := func() (*fakePairingTransport, error) {
		initiator, done := serveReconnect(t, device)
		link := &fakePairingTransport{MemTransport: initiator}
		withPhoneLink(t, phoneLinkOpeners{
			transport: func(*phone.BLETransportConfig) (pairingTransport, error) { return link, nil },
		})
		session, cleanup, err := openDeviceSession(context.Background(), &record, discardLogger())
		if err == nil {
			require.NotNil(t, session)
			cleanup()
		}
		require.NoError(t, <-done, "phone responder failed")
		return link, err
	}

	link, err := open()
	require.NoError(t, err, "the paired phone under its allowed signer must reconnect")
	assert.Equal(t, record.Address, link.connected, "the session must have connected through the seam")

	device.DAK = resignDAK(t, ca, device.DAK, otherSignerDigest())
	_, err = open()
	require.ErrorIs(t, err, pairing.ErrApplicationDenied)
}

// TestFIDO2PhoneBackend_RefusesAPairedPhoneThatNowAttestsAnotherSigner: the
// FIDO2 phone backend is built through the phone-link seam, and its live
// attestor refuses the paired phone once its key attests another signer.
func TestFIDO2PhoneBackend_RefusesAPairedPhoneThatNowAttestsAnotherSigner(t *testing.T) {
	ca, device, record := pairedSignerPhone(t)
	device.DAK = resignDAK(t, ca, device.DAK, otherSignerDigest())

	initiator, done := serveReconnect(t, device)
	built := 0
	withPhoneLink(t, phoneLinkOpeners{
		backend: func(cfg *phone.PhoneKeyBackendConfig) (*phone.PhoneKeyBackend, error) {
			built++
			return phone.NewPhoneKeyBackendWithTransport(cfg, initiator)
		},
	})

	backend, err := createFIDO2PhoneKeyBackend(&FIDO2Config{PhoneDevice: record.Name}, discardLogger())

	require.Nil(t, backend)
	require.ErrorIs(t, err, pairing.ErrApplicationDenied)
	assert.Equal(t, 1, built, "the backend must be built through the phone-link seam")
	require.NoError(t, <-done, "phone responder failed")
}
