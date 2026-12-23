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

package cmd

import (
	"errors"
	"io/fs"
	"log/slog"
	"os"

	"github.com/automate-the-things/go-xkey/pkg/pairing"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// statAttestationTPM is os.Stat, replaceable in tests.
var statAttestationTPM = os.Stat

// attestationTPMOpenErr says why the attestation TPM at devicePath did not
// open, so the phone's remote.attestDevice gets the right answer: nil when
// openErr is nil, pairingproto.ErrTPMNotConfigured when the host has no TPM
// device node (-32010), and pairingproto.ErrTPMUnavailable wrapping openErr
// when it has one that would not open (-32009). An empty devicePath is the
// default device.
func attestationTPMOpenErr(devicePath string, openErr error) error {
	if openErr == nil {
		return nil
	}
	if devicePath == "" {
		devicePath = defaultTPMDevice
	}
	if _, err := statAttestationTPM(devicePath); errors.Is(err, fs.ErrNotExist) {
		return pairingproto.ErrTPMNotConfigured
	}
	return &pairingproto.SentinelCauseError{Sentinel: pairingproto.ErrTPMUnavailable, Cause: openErr}
}

// attestationModeLine is the banner line that says what the phone's
// remote.attestDevice is answered with.
func attestationModeLine(mode pairing.AttestationMode, tpmModule xkms.TrustedPlatformModule, tpmOpenErr error) string {
	switch {
	case tpmModule != nil && mode != pairing.AttestationModeSoftware:
		return "Attestation mode: TPM2 (hardware)"
	case mode == pairing.AttestationModeSoftware:
		return "Attestation mode: none (no TPM evidence; --attestation-mode software does not use the TPM)"
	case errors.Is(tpmOpenErr, pairingproto.ErrTPMUnavailable):
		return "Attestation mode: none (no TPM evidence; this host has a TPM that xkey cannot open)"
	default:
		return "Attestation mode: none (no TPM evidence)"
	}
}

// logNoDeviceAttestation records, at start-up, that the phone will get no
// device attestation from this host, and why.
func logNoDeviceAttestation(logger *slog.Logger, tpmOpenErr error) {
	logger.Warn("TPM2 not available; no device attestation is given to the phone",
		slog.String("error", tpmOpenErr.Error()))
}
