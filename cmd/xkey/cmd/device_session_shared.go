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

package cmd

import (
	"errors"
	"log/slog"
	"os"

	"github.com/automate-the-things/go-xkey/pkg/attestation"
	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
	secure "github.com/jeremyhahn/go-xkms/sdk/go/secure"
)

// Not ble-gated: neither function touches Bluetooth, and go-xkms#1306 needs
// them from `xkey device relay` (TCP, no ble tag required) as well as from
// the ble-gated surfaces that reach a phone through openDeviceSession or
// newPairedDeviceBackendConfig (device_session.go). They used to live there
// only because every caller happened to be BLE at the time they were written.

// ErrSessionKeyDecode means the stored pairing keys will not decode, so
// the pairing record is unusable and re-pairing is the only fix.
var ErrSessionKeyDecode = errors.New("device: stored pairing key is malformed")

// unsealDeviceLocalKey resolves device's local Noise static private key for
// the surfaces that reach the phone through openDeviceSession or
// newPairedDeviceBackendConfig rather than through a device command with its
// own --barrier-password flags (#42): OATH sync, backup, sharing, attest,
// phone enrollment, and the FIDO2 phone backend.
//
// A legacy plaintext record (IsSealedNoiseKey false) is read with no barrier
// at all -- these surfaces predate #42 and must keep working unattended for
// an existing pairing with no barrier configured. A sealed record needs the
// barrier open, so this opens one from XKEY_BARRIER_PASSWORD -- the one
// source that does not need a *cobra.Command threaded through this whole call
// graph -- and closes it again immediately: nothing else in these flows needs
// it once the key is in hand. There is no fallback to reading a sealed record
// as plaintext: with no password available, this refuses via
// pairing.ErrNoiseKeyFormMismatch before ever calling UnsealLocalNoiseKey
// (which would refuse the same way, since it also has no barrier).
//
// open is the barrier the calling command already holds, or nil. The FIDO2
// daemon has one with barrier storage, or opens the pairing's own with its
// configured password (openPairingBarrier). When it is the barrier of the
// pairing records it unseals the key, so the password is not needed a second
// time.
func unsealDeviceLocalKey(device *PairedDevice, open *openedBarrier, logger *slog.Logger) (*secure.Buffer, error) {
	if !pairing.IsSealedNoiseKey(device.LocalNoisePrivateKey) {
		return pairing.UnsealLocalNoiseKey(nil, device.LocalNoisePrivateKey)
	}
	if barrier := open.forPairingRecords(); barrier != nil {
		return pairing.UnsealLocalNoiseKey(barrier, device.LocalNoisePrivateKey)
	}

	password := os.Getenv("XKEY_BARRIER_PASSWORD")
	if password == "" {
		return nil, &SentinelCauseError{Sentinel: ErrSessionKeyDecode, Cause: pairing.ErrNoiseKeyFormMismatch}
	}
	barrier, closeBarrier, err := openDeviceBarrierWithPassword(password)
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrSessionKeyDecode, Cause: err}
	}
	defer closeBarrier()

	return pairing.UnsealLocalNoiseKey(barrier, device.LocalNoisePrivateKey)
}

// forPairingRecords returns the open barrier when it is the one the pairing
// keys are sealed under, else nil: under sudo the records are the invoking
// user's, and so is their barrier (resolveInvokingUserHome).
func (b *openedBarrier) forPairingRecords() pairing.NoiseKeyBarrier {
	if b == nil {
		return nil
	}
	home, err := resolveInvokingUserHome()
	if err != nil || !sameDirectory(home.DataDir(), b.dir) {
		return nil
	}
	barrier, ok := b.backend.(pairing.NoiseKeyBarrier)
	if !ok {
		return nil
	}
	return barrier
}

// newLiveAttestor builds the verifier the phone backend calls after its
// handshake, for surfaces that connect through PhoneKeyBackend rather than
// openDeviceSession (#129) -- and, since go-xkms#1306, the verifier
// TCPPairingConfig.LiveAttest and BLEPeripheralConfig.LiveAttest run on a
// phone-INITIATED connection.
//
// The trust loader is passed rather than a pool: attestation.NewLiveAttestor
// calls it per connection, so a root installed with `xkey trust` between
// connections takes effect instead of a stale pool refusing a device the
// machine now trusts.
func newLiveAttestor(device *PairedDevice, logger *slog.Logger) pairingproto.LiveAttestFunc {
	return attestation.NewLiveAttestor(
		attestation.DeviceBindingFor(*device), loadPairingAttestationTrust, logger)
}
