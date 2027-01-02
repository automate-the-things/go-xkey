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
	"errors"
	"fmt"
	"log/slog"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/automate-the-things/go-xkey/pkg/attestation"
	"github.com/automate-the-things/go-xkey/pkg/phone"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

var (
	// ErrDeviceNoAnswer means device status --check got no answer from a
	// paired phone.
	ErrDeviceNoAnswer = errors.New("device: the phone did not answer")

	// ErrDeviceIdentityCheckFailed means the phone that answered device status
	// --check did not prove that it is the paired phone.
	ErrDeviceIdentityCheckFailed = errors.New("device: the phone failed the identity check")

	// ErrDeviceNotChecked means device status --check ended before it could
	// say anything about the phone.
	ErrDeviceNotChecked = errors.New("device: the phone was not checked")

	// ErrDeviceNoReport means the phone passed the identity check and then did
	// not report about itself: it refused, fell silent, or sent a report that
	// cannot be read.
	ErrDeviceNoReport = errors.New("device: the phone did not report its information")
)

// Status lines of device status --check.
const (
	phoneStatusAnswered       = "Connected (the phone answered and passed the identity check)"
	phoneStatusNoReport       = "Connected (the phone passed the identity check but did not report its information)"
	phoneStatusNoAnswer       = "No answer (the phone did not answer)"
	phoneStatusIdentityFailed = "Identity check failed (the phone did not prove that it is the paired phone)"
	phoneStatusNotChecked     = "Not checked (this computer could not try to reach the phone)"
	phoneStatusStopped        = "Not checked (the check was stopped)"
)

// phoneCheckTimeout limits the wait for one phone, from the scan to its report.
var phoneCheckTimeout = 60 * time.Second

func init() {
	askPairedPhone = checkPairedPhone
}

// phoneCheckError is why the check of one phone failed. Its text can hold text
// of the phone, so it is printed on one line and without control characters.
type phoneCheckError struct {
	device string
	reason error
	cause  error
}

// Error implements the error interface.
func (e *phoneCheckError) Error() string {
	return printableText(fmt.Sprintf("%s: %v: %v", e.device, e.reason, e.cause))
}

// Unwrap returns the reason and the cause for errors.Is / errors.As.
func (e *phoneCheckError) Unwrap() []error {
	return []error{e.reason, e.cause}
}

// checkPairedPhone connects to device with the checks of every phone key
// backend, asks it about itself and closes the connection.
func checkPairedPhone(ctx context.Context, device *PairedDevice, logger *slog.Logger) phoneCheck {
	failed := func(status string, reason, cause error) phoneCheck {
		return phoneCheck{
			status:  status,
			err:     &phoneCheckError{device: device.Name, reason: reason, cause: cause},
			stopped: errors.Is(cause, context.Canceled),
		}
	}

	cfg, err := newPairedDeviceBackendConfig(device, phoneCheckTimeout, logger)
	if err != nil {
		return failed(phoneStatusNotChecked, ErrDeviceNotChecked, err)
	}

	// The handshake reports a failure inside the live attestation like any
	// other connection error. Keeping the verifier's own result tells the two
	// apart; the verifier and its decision are unchanged.
	var attestErr error
	if attest := cfg.LiveAttest; attest != nil {
		cfg.LiveAttest = func(ctx context.Context, exchange pairingproto.RPCExchange, binding []byte) error {
			attestErr = attest(ctx, exchange, binding)
			return attestErr
		}
	}

	backend, err := phoneLink.backend(cfg)
	if err != nil {
		if errors.Is(err, phone.ErrBLEUnavailable) {
			err = errors.Join(ErrDeviceBLEUnavailable, err)
		}
		return failed(phoneStatusNotChecked, ErrDeviceNotChecked, err)
	}
	defer func() {
		if err := backend.Close(); err != nil {
			logger.Warn("device status: failed to close the phone connection", "device", device.Name, "error", err)
		}
	}()

	// Signals are caught only while the phone is asked: a password prompt for
	// the pairing key comes before this, and Ctrl-C ends it as usual.
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, stop := signal.NotifyContext(ctx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	askCtx, cancel := context.WithTimeout(ctx, phoneCheckTimeout)
	defer cancel()

	// withCancel makes sure a stopped check is seen as one, whatever error
	// the interrupted call returned.
	withCancel := func(err error) error {
		if ctx.Err() != nil && !errors.Is(err, context.Canceled) {
			return errors.Join(context.Canceled, err)
		}
		return err
	}

	if err := backend.Connect(askCtx); err != nil {
		err = withCancel(err)
		switch {
		case failedIdentityCheck(err, attestErr):
			if attestErr != nil && !errors.Is(err, attestErr) {
				err = errors.Join(attestErr, err)
			}
			return failed(phoneStatusIdentityFailed, ErrDeviceIdentityCheckFailed, err)
		case errors.Is(err, context.Canceled):
			return failed(phoneStatusStopped, ErrDeviceNotChecked, err)
		case errors.Is(err, phone.ErrAdapterDisabled), errors.Is(err, phone.ErrBLEUnavailable):
			return failed(phoneStatusNotChecked, ErrDeviceNotChecked, err)
		default:
			return failed(phoneStatusNoAnswer, ErrDeviceNoAnswer, err)
		}
	}

	info, err := backend.GetDeviceInfo(askCtx)
	if err != nil {
		err = withCancel(err)
		if errors.Is(err, context.Canceled) {
			return failed(phoneStatusStopped, ErrDeviceNotChecked, err)
		}
		return failed(phoneStatusNoReport, ErrDeviceNoReport, err)
	}
	return phoneCheck{status: phoneStatusAnswered, report: phoneReport(info)}
}

// failedIdentityCheck says whether a failed connect means that the phone is
// not proved to be the paired one, and not that it did not answer. attestErr
// is the result of the live attestation, nil when the connect did not get
// that far.
func failedIdentityCheck(err, attestErr error) bool {
	// A phone that falls silent during the attestation did not answer. Every
	// other failure there leaves its identity unproved.
	if attestErr != nil {
		return !errors.Is(attestErr, context.DeadlineExceeded) && !errors.Is(attestErr, context.Canceled)
	}
	if errors.Is(err, phone.ErrUntrustedDevice) ||
		errors.Is(err, phone.ErrStaticKeyMismatch) ||
		errors.Is(err, phone.ErrLiveAttestationUnavailable) ||
		errors.Is(err, attestation.ErrDeviceAttestVerifyFailed) {
		return true
	}
	if !errors.Is(err, phone.ErrNoiseHandshakeFailed) {
		return false
	}
	// The handshake has one error for a link that failed and for a message
	// that did not verify. Only its detail says which step it was; a step it
	// does not name as a send or a receive counts as a failed check.
	var step *pairingproto.DetailError
	if !errors.As(err, &step) {
		return true
	}
	return !strings.HasPrefix(step.Detail, ": send ") && !strings.HasPrefix(step.Detail, ": recv ")
}

// phoneReport is what the phone said about itself, one line for each fact. The
// text comes from the phone, so control characters are taken out.
func phoneReport(info *pairingproto.GetInfoResult) []string {
	text := func(value string) string {
		if value = strings.TrimSpace(printableText(value)); value == "" {
			return "(not reported)"
		}
		return value
	}
	algorithms := make([]string, 0, len(info.SupportedAlgorithms))
	for _, id := range info.SupportedAlgorithms {
		algorithms = append(algorithms, coseAlgorithmName(id))
	}
	return []string{
		"Reported by the phone:",
		"  Name:        " + text(info.DeviceName),
		"  Version:     " + text(info.Version),
		fmt.Sprintf("  Credentials: %d of %d", info.CurrentCredentials, info.MaxCredentials),
		"  Algorithms:  " + text(strings.Join(algorithms, ", ")),
	}
}

// coseAlgorithmName names a COSE algorithm identifier.
func coseAlgorithmName(id int) string {
	switch id {
	case -7:
		return "ES256"
	case -8:
		return "EdDSA"
	case -35:
		return "ES384"
	case -36:
		return "ES512"
	case -257:
		return "RS256"
	default:
		return fmt.Sprintf("COSE %d", id)
	}
}
