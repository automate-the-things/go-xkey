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
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/attestation"
	"github.com/automate-the-things/go-xkey/pkg/attestation/attesttest"
	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/automate-the-things/go-xkey/pkg/phone"
	"github.com/jeremyhahn/go-xkms/sdk/go/bootstrap"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// statusLink is the desktop's end of a link that records its close.
type statusLink struct {
	*attesttest.MemTransport
	closed     atomic.Bool
	receiveErr error
}

func (l *statusLink) Receive(ctx context.Context) ([]byte, error) {
	if l.receiveErr != nil {
		return nil, l.receiveErr
	}
	return l.MemTransport.Receive(ctx)
}

func (l *statusLink) Close() error {
	l.closed.Store(true)
	return l.MemTransport.Close()
}

// statusPhone is a phone that also answers getInfo, which attesttest.Phone
// does not. Its handshake and its attestation are real.
type statusPhone struct {
	dak     *attesttest.DAK
	key     *bootstrap.NoiseStaticKey
	unknown bool   // says that it does not know the desktop
	silent  string // the method it does not answer
	refuse  string // the message it refuses getInfo with
	info    pairingproto.GetInfoResult
}

func newStatusPhone(t *testing.T, dak *attesttest.DAK) *statusPhone {
	t.Helper()
	key, err := bootstrap.GenerateNoiseStaticKey()
	require.NoError(t, err)
	t.Cleanup(key.Destroy)
	return &statusPhone{dak: dak, key: key, info: pairingproto.GetInfoResult{
		Version: "3.1.4", DeviceName: "Reported Pixel", SupportedAlgorithms: []int{-7, -9999},
		MaxCredentials: 50, CurrentCredentials: 12,
	}}
}

// serve answers one connection until the test ends and returns the desktop's
// end of it.
func (p *statusPhone) serve(t *testing.T) *statusLink {
	t.Helper()
	initiator, responder := attesttest.NewMemTransportPair()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- p.run(ctx, responder) }()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return &statusLink{MemTransport: initiator}
}

func (p *statusPhone) run(ctx context.Context, tr *attesttest.MemTransport) error {
	identity, err := tr.Receive(ctx)
	if err != nil {
		return err
	}
	desktop := identity[1:]
	if p.unknown {
		return tr.Send(ctx, []byte{pairingproto.IdentityAckUnknown})
	}
	if err := tr.Send(ctx, append([]byte{pairingproto.IdentityAckKnown}, p.dak.Fingerprint()...)); err != nil {
		return err
	}

	prologue := attesttest.Prologue(desktop, p.dak.Fingerprint())
	session, err := bootstrap.NewNoiseSession(&bootstrap.NoiseSessionConfig{LocalStaticKey: p.key, Prologue: prologue})
	if err != nil {
		return err
	}
	if err := session.InitHandshake(); err != nil {
		return err
	}
	first, err := tr.Receive(ctx)
	if err != nil {
		return err
	}
	second, _, err := session.HandshakeMessage(first)
	if err != nil {
		return err
	}
	if err := tr.Send(ctx, second); err != nil {
		return err
	}
	third, err := tr.Receive(ctx)
	if err != nil {
		return err
	}
	if _, _, err := session.HandshakeMessage(third); err != nil {
		return err
	}

	binding := attesttest.ChannelBinding(desktop, p.key.PublicBytes(), prologue)
	for {
		sealed, err := tr.Receive(ctx)
		if err != nil {
			return err
		}
		plain, err := session.Decrypt(sealed)
		if err != nil {
			return err
		}
		answer, err := p.answer(plain, binding)
		if err != nil {
			return err
		}
		if answer == nil {
			continue
		}
		if sealed, err = session.Encrypt(answer); err != nil {
			return err
		}
		if err := tr.Send(ctx, sealed); err != nil {
			return err
		}
	}
}

// answer is the phone's response to one request, nil when it stays silent.
func (p *statusPhone) answer(plain, binding []byte) ([]byte, error) {
	req, err := pairingproto.DecodeRequest(plain)
	if err != nil {
		return nil, err
	}
	switch {
	case req.Method == p.silent:
		return nil, nil
	case req.Method == pairingproto.MethodGetInfo && p.refuse != "":
		return pairingproto.EncodeErrorResponse(req.ID, req.Generation,
			pairingproto.ErrorCodeUserCancelled, p.refuse, nil)
	case req.Method == pairingproto.MethodGetInfo:
		return pairingproto.EncodeResponse(req.ID, req.Generation, &p.info)
	case req.Method == pairingproto.MethodLocalAttestDevice:
		raw, err := json.Marshal(req.Params)
		if err != nil {
			return nil, err
		}
		var params pairingproto.LocalAttestDeviceParams
		if err := json.Unmarshal(raw, &params); err != nil {
			return nil, err
		}
		signature, err := p.dak.SignRaw(params.Purpose, params.Nonce, binding)
		if err != nil {
			return nil, err
		}
		return pairingproto.EncodeResponse(req.ID, req.Generation, &pairingproto.LocalAttestDeviceResult{
			ProtocolVersion: pairingproto.AttestProtocolV2, Format: "android-keystore",
			CertificateChain: p.dak.Chain, SecurityLevel: "strongbox", Nonce: params.Nonce,
			Purpose: params.Purpose, Signature: signature, SignatureAlgorithm: pairingproto.AttestSignatureES256,
		})
	}
	return nil, errors.New("unexpected method " + req.Method)
}

// statusRecord is record as the pairing of a phone with key, under name.
func statusRecord(record PairedDevice, name string, key *bootstrap.NoiseStaticKey) PairedDevice {
	record.Name = name
	record.Address = "address of " + name
	record.NoisePublicKey = base64.StdEncoding.EncodeToString(key.PublicBytes())
	return record
}

// statusCheck runs device status --check over records. links holds the link to
// each phone by its name; the names are returned in the order they were asked.
func statusCheck(t *testing.T, links map[string]*statusLink, records ...PairedDevice) (out string, asked []string, err error) {
	t.Helper()
	require.NoError(t, saveDevicesConfig(&DevicesConfig{
		Devices:           records,
		AttestationPolicy: &AttestationPolicy{ApplicationPolicy: attesttest.Applications()},
	}))
	withPhoneLink(t, phoneLinkOpeners{
		backend: func(cfg *phone.PhoneKeyBackendConfig) (*phone.PhoneKeyBackend, error) {
			for _, earlier := range asked {
				assert.True(t, links[earlier].closed.Load(), "%s must be closed before the next phone is asked", earlier)
			}
			name := strings.TrimPrefix(cfg.DeviceAddress, "address of ")
			asked = append(asked, name)
			assert.True(t, cfg.RequireLiveAttestation, "the live attestation must be required")
			assert.NotEmpty(t, cfg.ExpectedRemoteStatic)
			assert.NotEmpty(t, cfg.ExpectedDeviceFingerprint)
			return phone.NewPhoneKeyBackendWithTransport(cfg, links[name])
		},
	})
	require.NoError(t, setFlagForTest(t, deviceStatusCmd.Flags(), "check", "true"))

	var buf bytes.Buffer
	deviceStatusCmd.SetOut(&buf)
	t.Cleanup(func() { deviceStatusCmd.SetOut(nil) })
	err = runDeviceStatus(deviceStatusCmd, nil)
	for _, name := range asked {
		assert.True(t, links[name].closed.Load(), "the connection to %s must be closed", name)
	}
	return buf.String(), asked, err
}

// shortPhoneCheck limits the wait for a phone that stays silent.
func shortPhoneCheck(t *testing.T, limit time.Duration) {
	t.Helper()
	previous := phoneCheckTimeout
	phoneCheckTimeout = limit
	t.Cleanup(func() { phoneCheckTimeout = previous })
}

// silentLink is a link with nobody at the other end.
func silentLink() *statusLink {
	initiator, _ := attesttest.NewMemTransportPair()
	return &statusLink{MemTransport: initiator}
}

func TestDeviceStatusCheck_ShowsWhatThePhoneReports(t *testing.T) {
	_, device, record := pairedSignerPhone(t)
	handset := newStatusPhone(t, device.DAK)
	handset.info.DeviceName = "Pixel\x1b[2J\n  Status:     forged\u202e"

	out, asked, err := statusCheck(t, map[string]*statusLink{"Office": handset.serve(t)},
		statusRecord(record, "Office", handset.key))

	require.NoError(t, err)
	assert.Equal(t, []string{"Office"}, asked)
	assert.Contains(t, out, "  Status:     "+phoneStatusAnswered+"\n")
	assert.Contains(t, out, "  Name:        Pixel [2J   Status:     forged\n")
	assert.Contains(t, out, "  Version:     3.1.4\n")
	assert.Contains(t, out, "  Credentials: 12 of 50\n")
	assert.Contains(t, out, "  Algorithms:  ES256, COSE -9999\n")
	assert.NotContains(t, out, "\x1b")
	assert.NotContains(t, out, "\u202e")
	assert.NotContains(t, out, "connection not checked")
}

// TestDeviceStatusCheck_SaysWhyAPhoneFailed: a phone that does not answer and
// one that is not proved to be the paired phone get different status lines.
func TestDeviceStatusCheck_SaysWhyAPhoneFailed(t *testing.T) {
	ca, device, record := pairedSignerPhone(t)
	paired := newStatusPhone(t, device.DAK)
	like := func(change func(*statusPhone)) *statusPhone {
		other := *paired
		change(&other)
		return &other
	}

	tests := []struct {
		name   string
		link   *statusLink
		limit  time.Duration
		status string
		want   []error
	}{
		{"silent phone", silentLink(), 50 * time.Millisecond, phoneStatusNoAnswer,
			[]error{ErrDeviceNoAnswer, context.DeadlineExceeded}},
		{"link lost in the handshake", &statusLink{MemTransport: silentLink().MemTransport, receiveErr: io.ErrUnexpectedEOF},
			time.Minute, phoneStatusNoAnswer, []error{ErrDeviceNoAnswer, phone.ErrNoiseHandshakeFailed}},
		{"silent in the attestation", like(func(p *statusPhone) { p.silent = pairingproto.MethodLocalAttestDevice }).serve(t),
			2 * time.Second, phoneStatusNoAnswer, []error{ErrDeviceNoAnswer, context.DeadlineExceeded}},
		{"another key", newStatusPhone(t, device.DAK).serve(t), time.Minute, phoneStatusIdentityFailed,
			[]error{ErrDeviceIdentityCheckFailed, phone.ErrNoiseHandshakeFailed}},
		{"phone that does not know the desktop", like(func(p *statusPhone) { p.unknown = true }).serve(t),
			time.Minute, phoneStatusIdentityFailed, []error{ErrDeviceIdentityCheckFailed, phone.ErrUntrustedDevice}},
		{"another signer", like(func(p *statusPhone) { p.dak = resignDAK(t, ca, device.DAK, otherSignerDigest()) }).serve(t),
			time.Minute, phoneStatusIdentityFailed,
			[]error{ErrDeviceIdentityCheckFailed, attestation.ErrDeviceAttestVerifyFailed, pairing.ErrApplicationDenied}},
		{"phone that refuses to report", like(func(p *statusPhone) { p.refuse = "no\x1b[2J\nway" }).serve(t),
			time.Minute, phoneStatusNoReport, []error{ErrDeviceNoReport, pairingproto.ErrUserCancelled}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			shortPhoneCheck(t, tt.limit)
			out, _, err := statusCheck(t, map[string]*statusLink{"Office": tt.link},
				statusRecord(record, "Office", paired.key))

			require.Error(t, err)
			for _, want := range tt.want {
				require.ErrorIs(t, err, want)
			}
			assert.Contains(t, out, "  Status:     "+tt.status+"\n")
			assert.NotContains(t, out, "Reported by the phone")
			assert.NotContains(t, err.Error(), "\x1b")
			assert.NotContains(t, err.Error(), "\n")
		})
	}
}

// TestDeviceStatusCheck_AsksThePhoneAfterAFailedOne: the first phone does not
// answer, the second is still asked, and the command fails.
func TestDeviceStatusCheck_AsksThePhoneAfterAFailedOne(t *testing.T) {
	_, device, record := pairedSignerPhone(t)
	handset := newStatusPhone(t, device.DAK)
	lost := silentLink()
	lost.receiveErr = io.ErrUnexpectedEOF

	out, asked, err := statusCheck(t, map[string]*statusLink{"Lost": lost, "Office": handset.serve(t)},
		statusRecord(record, "Lost", handset.key), statusRecord(record, "Office", handset.key))

	require.ErrorIs(t, err, ErrDeviceNoAnswer)
	assert.Equal(t, []string{"Lost", "Office"}, asked)
	assert.Contains(t, out, phoneStatusNoAnswer)
	assert.Contains(t, out, phoneStatusAnswered)
	assert.Contains(t, err.Error(), "Lost: ")
	assert.NotContains(t, err.Error(), "Office: ")
}

func TestDeviceStatusCheck_AsksOnlyTheNamedPhone(t *testing.T) {
	_, device, record := pairedSignerPhone(t)
	handset := newStatusPhone(t, device.DAK)
	require.NoError(t, setFlagForTest(t, deviceStatusCmd.Flags(), "device", "Office"))

	_, asked, err := statusCheck(t, map[string]*statusLink{"Office": handset.serve(t)},
		statusRecord(record, "Home", handset.key), statusRecord(record, "Office", handset.key))

	require.NoError(t, err)
	assert.Equal(t, []string{"Office"}, asked)
}

// TestDeviceStatusCheck_InterruptEndsTheCommand: Ctrl-C while the first phone
// is asked ends the command, and the second phone is not asked.
func TestDeviceStatusCheck_InterruptEndsTheCommand(t *testing.T) {
	_, device, record := pairedSignerPhone(t)
	handset := newStatusPhone(t, device.DAK)
	initiator, responder := attesttest.NewMemTransportPair()
	waiting, ended := context.WithCancel(context.Background())
	defer ended()
	signalled := make(chan error, 1)
	go func() {
		// The first message shows that the command is waiting for the phone.
		_, err := responder.Receive(waiting)
		if err == nil {
			var self *os.Process
			if self, err = os.FindProcess(os.Getpid()); err == nil {
				err = self.Signal(os.Interrupt)
			}
		}
		signalled <- err
	}()

	out, asked, err := statusCheck(t, map[string]*statusLink{"Silent": {MemTransport: initiator}},
		statusRecord(record, "Silent", handset.key), statusRecord(record, "Office", handset.key))

	ended()
	require.NoError(t, <-signalled, "the command must ask the first phone")
	require.ErrorIs(t, err, context.Canceled)
	require.ErrorIs(t, err, ErrDeviceNotChecked)
	assert.Equal(t, []string{"Silent"}, asked)
	assert.Contains(t, out, phoneStatusStopped)
	assert.NotContains(t, out, "Device: Office")
}

// TestDeviceStatusCheck_BluetoothUnavailable: without a link the phone is not
// said to be checked, and not blamed for it.
func TestDeviceStatusCheck_BluetoothUnavailable(t *testing.T) {
	_, _, _ = pairedSignerPhone(t)
	withPhoneLink(t, phoneLinkOpeners{
		backend: func(*phone.PhoneKeyBackendConfig) (*phone.PhoneKeyBackend, error) {
			return nil, phone.ErrBLEUnavailable
		},
	})
	require.NoError(t, setFlagForTest(t, deviceStatusCmd.Flags(), "check", "true"))
	var out bytes.Buffer
	deviceStatusCmd.SetOut(&out)
	t.Cleanup(func() { deviceStatusCmd.SetOut(nil) })

	err := runDeviceStatus(deviceStatusCmd, nil)

	require.ErrorIs(t, err, ErrDeviceBLEUnavailable)
	require.ErrorIs(t, err, ErrDeviceNotChecked)
	assert.Contains(t, out.String(), phoneStatusNotChecked)
}

// TestDeviceStatus_ContactsNoPhoneWithoutCheck: the plain command never opens
// the phone link.
func TestDeviceStatus_ContactsNoPhoneWithoutCheck(t *testing.T) {
	_, _, _ = pairedSignerPhone(t)
	opened := 0
	withPhoneLink(t, phoneLinkOpeners{
		transport: func(*phone.BLETransportConfig) (pairingTransport, error) {
			opened++
			return nil, phone.ErrBLEUnavailable
		},
		backend: func(*phone.PhoneKeyBackendConfig) (*phone.PhoneKeyBackend, error) {
			opened++
			return nil, phone.ErrBLEUnavailable
		},
	})
	var out bytes.Buffer
	deviceStatusCmd.SetOut(&out)
	t.Cleanup(func() { deviceStatusCmd.SetOut(nil) })

	require.NoError(t, runDeviceStatus(deviceStatusCmd, nil))

	assert.Zero(t, opened)
	assert.Contains(t, out.String(), "Paired (stored pairing record; connection not checked)")
}
