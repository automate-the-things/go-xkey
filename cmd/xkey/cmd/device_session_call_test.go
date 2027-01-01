// Copyright (c) 2026 Jeremy Hahn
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
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/attestation"
	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/jeremyhahn/go-xkms/sdk/go/bootstrap"
	"github.com/jeremyhahn/go-xkms/sdk/go/fipstest"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// sessionPhone answers each encrypted request through respond, which sees
// the phone's half of the Noise session.
type sessionPhone struct {
	respond func(phone *bootstrap.NoiseSession, sent []byte) ([]byte, error)
	phone   *bootstrap.NoiseSession
	calls   int
}

func (p *sessionPhone) Send(context.Context, []byte) error { return nil }

func (p *sessionPhone) Receive(context.Context) ([]byte, error) {
	return nil, errors.New("sessionPhone: Receive is not used by Call")
}

func (p *sessionPhone) SendAndReceive(_ context.Context, message []byte) ([]byte, error) {
	p.calls++
	return p.respond(p.phone, message)
}

func (p *sessionPhone) IsConnected() bool { return true }
func (p *sessionPhone) Close() error      { return nil }

// handshakenSessions runs a full Noise XX handshake between a laptop and a
// phone session. It returns false when the test was re-run outside FIPS mode.
func handshakenSessions(t *testing.T) (laptop, phone *bootstrap.NoiseSession, ok bool) {
	t.Helper()
	laptop, err := bootstrap.NewNoiseSession(&bootstrap.NoiseSessionConfig{IsInitiator: true})
	if !fipstest.OutsideFIPSAfterRefusal(t, err, bootstrap.ErrNoiseFIPSUnsupported) {
		return nil, nil, false
	}
	require.NoError(t, err)
	phone, err = bootstrap.NewNoiseSession(&bootstrap.NoiseSessionConfig{IsInitiator: false})
	require.NoError(t, err)

	require.NoError(t, laptop.InitHandshake())
	require.NoError(t, phone.InitHandshake())
	msg1, _, err := laptop.HandshakeMessage(nil)
	require.NoError(t, err)
	msg2, _, err := phone.HandshakeMessage(msg1)
	require.NoError(t, err)
	msg3, complete, err := laptop.HandshakeMessage(msg2)
	require.NoError(t, err)
	require.True(t, complete)
	_, complete, err = phone.HandshakeMessage(msg3)
	require.NoError(t, err)
	require.True(t, complete)
	return laptop, phone, true
}

// callThroughPhone opens a session on a fresh handshake and runs one Call.
func callThroughPhone(t *testing.T, params any, respond func(*bootstrap.NoiseSession, []byte) ([]byte, error)) ([]byte, *sessionPhone, bool, error) {
	t.Helper()
	laptop, phone, ok := handshakenSessions(t)
	if !ok {
		return nil, nil, false, nil
	}
	tr := &sessionPhone{respond: respond, phone: phone}
	s := &deviceSession{channel: pairing.NewNoiseChannel(tr, laptop), logger: slog.Default()}
	result, err := s.Call(context.Background(), pairingproto.MethodLocalOATHList, params)
	return result, tr, true, err
}

// readRequest decrypts and decodes what the laptop sent.
func readRequest(t *testing.T, phone *bootstrap.NoiseSession, sent []byte) *pairingproto.Request {
	t.Helper()
	plaintext, err := phone.Decrypt(sent)
	require.NoError(t, err)
	req, err := pairingproto.DecodeRequest(plaintext)
	require.NoError(t, err)
	return req
}

func TestDeviceSessionCall_ReturnsThePhonesResult(t *testing.T) {
	var seen *pairingproto.Request
	result, tr, ok, err := callThroughPhone(t, map[string]string{"filter": "github"},
		func(phone *bootstrap.NoiseSession, sent []byte) ([]byte, error) {
			seen = readRequest(t, phone, sent)
			reply, err := pairingproto.EncodeResponse(seen.ID, seen.Generation, map[string]int{"count": 2})
			require.NoError(t, err)
			return phone.Encrypt(reply)
		})
	if !ok {
		return
	}
	require.NoError(t, err)
	assert.Equal(t, 1, tr.calls)
	require.NotNil(t, seen)
	assert.Equal(t, pairingproto.MethodLocalOATHList, seen.Method)
	params, err := json.Marshal(seen.Params)
	require.NoError(t, err)
	assert.JSONEq(t, `{"filter":"github"}`, string(params))
	assert.JSONEq(t, `{"count":2}`, string(result))
}

func TestDeviceSessionCall_PhoneRefusalIsAnError(t *testing.T) {
	result, _, ok, err := callThroughPhone(t, nil,
		func(phone *bootstrap.NoiseSession, sent []byte) ([]byte, error) {
			req := readRequest(t, phone, sent)
			reply, err := pairingproto.EncodeErrorResponse(req.ID, req.Generation, -32036, "not on this platform", nil)
			require.NoError(t, err)
			return phone.Encrypt(reply)
		})
	if !ok {
		return
	}
	require.ErrorIs(t, err, ErrSessionRPC)
	assert.Contains(t, err.Error(), pairingproto.MethodLocalOATHList+" returned -32036: not on this platform")
	assert.Nil(t, result, "a refusal must never read as an empty answer")
}

func TestDeviceSessionCall_TransportFailure(t *testing.T) {
	_, _, ok, err := callThroughPhone(t, nil, func(*bootstrap.NoiseSession, []byte) ([]byte, error) {
		return nil, errors.New("link lost")
	})
	if !ok {
		return
	}
	require.Error(t, err)
	assert.Contains(t, err.Error(), pairingproto.MethodLocalOATHList+" failed")
	assert.Contains(t, err.Error(), "link lost")
}

func TestDeviceSessionCall_UndecryptableReply(t *testing.T) {
	_, _, ok, err := callThroughPhone(t, nil, func(*bootstrap.NoiseSession, []byte) ([]byte, error) {
		return []byte("plaintext the phone never encrypted"), nil
	})
	if !ok {
		return
	}
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to decrypt the "+pairingproto.MethodLocalOATHList+" response")
}

func TestDeviceSessionCall_UndecodableReply(t *testing.T) {
	_, _, ok, err := callThroughPhone(t, nil, func(phone *bootstrap.NoiseSession, sent []byte) ([]byte, error) {
		readRequest(t, phone, sent)
		return phone.Encrypt([]byte("not json"))
	})
	if !ok {
		return
	}
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to decode the "+pairingproto.MethodLocalOATHList+" response")
}

func TestDeviceSessionCall_UnencodableParamsNeverReachThePhone(t *testing.T) {
	_, tr, ok, err := callThroughPhone(t, make(chan int), func(*bootstrap.NoiseSession, []byte) ([]byte, error) {
		return nil, errors.New("must not be called")
	})
	if !ok {
		return
	}
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to encode "+pairingproto.MethodLocalOATHList)
	assert.Zero(t, tr.calls)
}

func TestDeviceSessionCall_SessionWithoutHandshakeCannotEncrypt(t *testing.T) {
	laptop, err := bootstrap.NewNoiseSession(&bootstrap.NoiseSessionConfig{IsInitiator: true})
	if !fipstest.OutsideFIPSAfterRefusal(t, err, bootstrap.ErrNoiseFIPSUnsupported) {
		return
	}
	require.NoError(t, err)
	tr := &sessionPhone{respond: func(*bootstrap.NoiseSession, []byte) ([]byte, error) {
		return nil, errors.New("must not be called")
	}}
	s := &deviceSession{channel: pairing.NewNoiseChannel(tr, laptop), logger: slog.Default()}

	_, err = s.Call(context.Background(), pairingproto.MethodLocalOATHList, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to encrypt "+pairingproto.MethodLocalOATHList)
	assert.Zero(t, tr.calls)
}

func TestEnforceReattestation_LegacyRecordIsRefusedBeforeTheTrustStore(t *testing.T) {
	deviceInfoTestHome(t)
	writePreflightDevices(t, "devices: [unterminated\n")
	tr := &sessionPhone{respond: func(*bootstrap.NoiseSession, []byte) ([]byte, error) {
		return nil, errors.New("must not be called")
	}}

	err := enforceReattestation(context.Background(), pairing.NewNoiseChannel(tr, nil), &PairedDevice{Name: "Old Phone"}, slog.Default())
	require.ErrorIs(t, err, attestation.ErrDeviceAttestationVersionUnsupported)
	assert.Zero(t, tr.calls)
}

func TestEnforceReattestation_UnreadableDevicesConfigStopsTheProof(t *testing.T) {
	deviceInfoTestHome(t)
	writePreflightDevices(t, "devices: [unterminated\n")
	tr := &sessionPhone{respond: func(*bootstrap.NoiseSession, []byte) ([]byte, error) {
		return nil, errors.New("must not be called")
	}}
	device := &PairedDevice{
		Name:                       "Phone",
		DeviceFingerprint:          strings.Repeat("ab", pairingproto.AttestFingerprintSize),
		AttestationProtocolVersion: pairingproto.AttestProtocolV2,
	}

	err := enforceReattestation(context.Background(), pairing.NewNoiseChannel(tr, nil), device, slog.Default())
	require.ErrorIs(t, err, ErrDeviceConfigLoadFailed)
	assert.Zero(t, tr.calls)
}
