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
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	"github.com/automate-the-things/go-xkey/pkg/pairing"
	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	software "github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/pairingproto"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	pkgxkms "github.com/jeremyhahn/go-xkms/pkg/xkms"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

const (
	shareAsymKeyID = "my-key"
	shareSymKeyID  = "sym-key"
	shareBothKeyID = "both-key"
)

// startShareXKMSd serves an in-process xkmsd that holds an ECDSA key
// (shareAsymKeyID) and an exportable AES-256 key (shareSymKeyID) in its
// "software" backend, and points the CLI at it. shareBothKeyID has a public key
// and key material: it is an ECDSA key whose export is answered with the
// material of shareSymKeyID, as the backend exports no asymmetric key.
func startShareXKMSd(t *testing.T) {
	t.Helper()

	sw, err := software.NewBackend(&software.Config{KeyStorage: storage.NewMemory()})
	require.NoError(t, err)
	be, err := pkgxkms.New(&pkgxkms.BackendConfig{Backend: sw, CertStorage: storage.NewMemory()})
	require.NoError(t, err)
	svc, err := pkgxkms.NewService(&pkgxkms.ServiceConfig{
		Backends:       map[string]pkgxkms.Backend{"software": be},
		DefaultBackend: "software",
		KeyUseAudit:    xkms.NewQRDBAuditRingBuffer(16),
	})
	require.NoError(t, err)

	ctx := context.Background()
	_, err = svc.GenerateKey(ctx, &transport.GenerateKeyRequest{
		Backend: "software", KeyID: shareAsymKeyID, Algorithm: "ecdsa", Curve: "P-256",
	})
	require.NoError(t, err)
	_, err = svc.GenerateKey(ctx, &transport.GenerateKeyRequest{
		Backend: "software", KeyID: shareSymKeyID, Algorithm: "symmetric", KeySize: 256, Exportable: true,
	})
	require.NoError(t, err)
	_, err = svc.GenerateKey(ctx, &transport.GenerateKeyRequest{
		Backend: "software", KeyID: shareBothKeyID, Algorithm: "ecdsa", Curve: "P-256",
	})
	require.NoError(t, err)

	address, _ := startTestXKMSdService(t, svc, func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		if export, ok := req.(*pb.ExportKeyMaterialRequest); ok && export.GetKeyId() == shareBothKeyID {
			export.KeyId = shareSymKeyID
		}
		return handler(ctx, req)
	})
	c704dEnableXKMSd(t, address)
}

// runShareAgainstXKMSd pairs a phone, stores the policy, serves the keys and
// runs `device share software <keyID>` against the scripted transport.
func runShareAgainstXKMSd(t *testing.T, tr *fakeDeviceTransport, keyID string, public, symmetric bool) (string, error) {
	t.Helper()
	deviceInfoTestHome(t)
	isolatedBackupHome(t)
	pairTestDevice(t, "Test Phone")
	useFakeTransport(t, tr)
	startShareXKMSd(t)

	store, err := loadSharingPolicyStore()
	require.NoError(t, err)
	require.NoError(t, store.SetPolicy(&pairing.SharingPolicy{
		Backend: "software", KeyID: keyID, AllowShare: true,
		SharePublic: public, ShareSymmetric: symmetric,
	}))

	var out bytes.Buffer
	cmd := deviceShareTestCmd()
	require.NoError(t, cmd.Flags().Set("label", "laptop key"))
	cmd.SetOut(&out)
	err = runDeviceShare(cmd, []string{"software", keyID})
	return out.String(), err
}

func TestRunDeviceShare_PublicKeyAcceptedByPhone(t *testing.T) {
	tr := &fakeDeviceTransport{results: map[string]any{
		pairingproto.MethodLocalSharePublicKey: pairingproto.LocalSharePublicKeyResult{Accepted: true, ImportID: "imp-1"},
	}}
	out, err := runShareAgainstXKMSd(t, tr, shareAsymKeyID, true, false)
	require.NoError(t, err)

	assert.Contains(t, out, `Sharing key "my-key" (backend: software) with device "Test Phone"`)
	assert.Contains(t, out, "Public key accepted (import ID: imp-1)")
	assert.Contains(t, out, "Key sharing completed successfully.")
	assert.NotContains(t, out, "symmetric")
	assert.True(t, tr.connected)
	assert.True(t, tr.closed)

	require.Len(t, tr.wire, 1)
	assert.Equal(t, pairingproto.MethodLocalSharePublicKey, tr.requests[0].Method)
	var params pairingproto.LocalSharePublicKeyParams
	require.NoError(t, json.Unmarshal(tr.wire[0], &params))
	assert.Equal(t, "software", params.Backend)
	assert.Equal(t, shareAsymKeyID, params.KeyID)
	assert.Equal(t, "laptop key", params.Label)
	assert.Contains(t, string(params.PublicKeyPEM), "PUBLIC KEY")
}

func TestRunDeviceShare_PublicKeyRejectedByPhone(t *testing.T) {
	tr := &fakeDeviceTransport{results: map[string]any{
		pairingproto.MethodLocalSharePublicKey: pairingproto.LocalSharePublicKeyResult{Accepted: false},
	}}
	out, err := runShareAgainstXKMSd(t, tr, shareAsymKeyID, true, false)
	require.ErrorIs(t, err, ErrShareRejected)
	assert.ErrorContains(t, err, "public key")
	assert.Contains(t, out, "Public key rejected by phone.")
	assert.NotContains(t, out, "accepted")
	assert.NotContains(t, out, "successfully")
}

func TestRunDeviceShare_SymmetricKeyAcceptedByPhone(t *testing.T) {
	tr := &fakeDeviceTransport{results: map[string]any{
		pairingproto.MethodLocalShareSymmetric: pairingproto.LocalShareSymmetricResult{Accepted: true, ImportID: "imp-sym"},
	}}
	out, err := runShareAgainstXKMSd(t, tr, shareSymKeyID, false, true)
	require.NoError(t, err)

	assert.Contains(t, out, "Sending symmetric key material to phone...")
	assert.Contains(t, out, "Symmetric key accepted (import ID: imp-sym)")
	assert.Contains(t, out, "Key sharing completed successfully.")
	assert.NotContains(t, out, "Sending public key")

	require.Len(t, tr.wire, 1)
	assert.Equal(t, pairingproto.MethodLocalShareSymmetric, tr.requests[0].Method)
	var params pairingproto.LocalShareSymmetricParams
	require.NoError(t, json.Unmarshal(tr.wire[0], &params))
	assert.Equal(t, shareSymKeyID, params.KeyID)
	assert.Len(t, params.WrappedKey, 32, "the AES-256 key material must reach the phone whole")
	assert.Equal(t, "laptop key", params.Label)
}

func TestRunDeviceShare_SymmetricKeyRejectedByPhone(t *testing.T) {
	tr := &fakeDeviceTransport{results: map[string]any{
		pairingproto.MethodLocalShareSymmetric: pairingproto.LocalShareSymmetricResult{Accepted: false},
	}}
	out, err := runShareAgainstXKMSd(t, tr, shareSymKeyID, false, true)
	require.ErrorIs(t, err, ErrShareRejected)
	assert.ErrorContains(t, err, "symmetric key")
	assert.Contains(t, out, "Symmetric key rejected by phone.")
	assert.NotContains(t, out, "successfully")
}

// A phone that refuses the public key is not sent the key material after it.
func TestRunDeviceShare_RejectedPublicKeyStopsTheShare(t *testing.T) {
	tr := &fakeDeviceTransport{results: map[string]any{
		pairingproto.MethodLocalSharePublicKey: pairingproto.LocalSharePublicKeyResult{Accepted: false},
		pairingproto.MethodLocalShareSymmetric: pairingproto.LocalShareSymmetricResult{Accepted: true, ImportID: "imp-2"},
	}}
	out, err := runShareAgainstXKMSd(t, tr, shareBothKeyID, true, true)
	require.ErrorIs(t, err, ErrShareRejected)
	assert.ErrorContains(t, err, "public key")
	assert.NotContains(t, out, "Sending symmetric key material")
	assert.NotContains(t, out, "successfully")
	require.Len(t, tr.requests, 1)
	assert.Equal(t, pairingproto.MethodLocalSharePublicKey, tr.requests[0].Method)
}

func TestRunDeviceShare_ConnectFailure(t *testing.T) {
	tr := &fakeDeviceTransport{connectErr: errors.New("radio off")}
	out, err := runShareAgainstXKMSd(t, tr, shareAsymKeyID, true, false)
	require.ErrorIs(t, err, ErrShareConnectFailed)
	assert.Contains(t, err.Error(), "radio off")
	assert.Empty(t, tr.requests, "nothing is sent when the phone never connects")
	assert.NotContains(t, out, "completed successfully")
}

func TestRunDeviceShare_PublicSendFailure(t *testing.T) {
	tr := &fakeDeviceTransport{sendErr: errors.New("link dropped")}
	_, err := runShareAgainstXKMSd(t, tr, shareAsymKeyID, true, false)
	require.ErrorIs(t, err, ErrShareRequestFailed)
	assert.Contains(t, err.Error(), "link dropped")
}

func TestRunDeviceShare_PublicRPCError(t *testing.T) {
	tr := &fakeDeviceTransport{rpcErrors: map[string]*pairingproto.RPCError{
		pairingproto.MethodLocalSharePublicKey: {Code: 7, Message: "user declined"},
	}}
	_, err := runShareAgainstXKMSd(t, tr, shareAsymKeyID, true, false)
	require.ErrorIs(t, err, ErrShareRequestFailed)
	assert.Contains(t, err.Error(), "[7] user declined")
}

func TestRunDeviceShare_PublicResultUndecodable(t *testing.T) {
	tr := &fakeDeviceTransport{results: map[string]any{
		pairingproto.MethodLocalSharePublicKey: "not an object",
	}}
	_, err := runShareAgainstXKMSd(t, tr, shareAsymKeyID, true, false)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to decode share result")
}

func TestRunDeviceShare_SymmetricSendFailure(t *testing.T) {
	tr := &fakeDeviceTransport{sendErr: errors.New("link dropped")}
	_, err := runShareAgainstXKMSd(t, tr, shareSymKeyID, false, true)
	require.ErrorIs(t, err, ErrShareRequestFailed)
	assert.Contains(t, err.Error(), "link dropped")
}

func TestRunDeviceShare_SymmetricRPCError(t *testing.T) {
	tr := &fakeDeviceTransport{rpcErrors: map[string]*pairingproto.RPCError{
		pairingproto.MethodLocalShareSymmetric: {Code: 9, Message: "vault locked"},
	}}
	_, err := runShareAgainstXKMSd(t, tr, shareSymKeyID, false, true)
	require.ErrorIs(t, err, ErrShareRequestFailed)
	assert.Contains(t, err.Error(), "[9] vault locked")
}

func TestRunDeviceShare_SymmetricResultUndecodable(t *testing.T) {
	tr := &fakeDeviceTransport{results: map[string]any{
		pairingproto.MethodLocalShareSymmetric: 42,
	}}
	_, err := runShareAgainstXKMSd(t, tr, shareSymKeyID, false, true)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "failed to decode share result")
}

func TestRunDeviceShare_UnknownKeyFailsBeforeThePhone(t *testing.T) {
	tr := &fakeDeviceTransport{}
	_, err := runShareAgainstXKMSd(t, tr, "absent-key", true, false)
	require.ErrorIs(t, err, ErrShareKeyLoadFailed)
	assert.False(t, tr.connected, "an unreadable key must fail before any radio work")
}
