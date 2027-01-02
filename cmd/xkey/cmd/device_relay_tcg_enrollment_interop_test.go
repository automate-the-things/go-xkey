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
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	gotpm2 "github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/internal/tcgwiretest"
	"github.com/automate-the-things/go-xkey/pkg/pairing"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// The enrollment proof itself (TCP pairing, then the four enrollment
// requests from the handset through the relay to a bridge over a software
// TPM) is pkg/pairing's TestBridge_TCGEnrollmentInterop_PairedOverTCP. What
// is left here is what only this package can test: that the relay's
// unexported dispatcher, listenRequestHandler, hands the phone's enrollment
// requests to the bridge with their ID and generation intact.

const relayTCGFixtureDir = "../../../pkg/pairing/testdata/tcg-enrollment"

func TestListenRequestHandler_TCGEnrollmentInterop_DispatchesToBridge(t *testing.T) {
	var codes map[string]int
	codesJSON, err := os.ReadFile(filepath.Join(relayTCGFixtureDir, "error-codes.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(codesJSON, &codes))

	logger := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))

	methods := []string{
		pairingproto.MethodRemoteGetTCGCSRIDevID,
		pairingproto.MethodRemoteActivateCredential,
		pairingproto.MethodRemoteGetAttestationQuote,
		pairingproto.MethodRemoteStoreEnrollmentCerts,
	}

	// The two refusals only the bridge can give: no TPM configured, and a
	// TPM that could not be opened. A dispatcher that answered these
	// methods itself, or dropped them, could give neither.
	for _, tc := range []struct {
		name string
		cfg  *pairing.BridgeConfig
		code string
	}{
		{"no TPM", &pairing.BridgeConfig{Logger: logger}, "ATTESTATION_UNSUPPORTED"},
		{"TPM unreachable", &pairing.BridgeConfig{Logger: logger, TPMOpenErr: os.ErrPermission}, "ATTESTATION_FAILED"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			bridge, err := pairing.NewBridge(&baseSDKClient{}, tc.cfg)
			require.NoError(t, err)
			handler, err := newListenRequestHandler(logger, nil, nil, pairing.AttestationModeSoftware, bridge)
			require.NoError(t, err)

			for i, method := range methods {
				params, err := os.ReadFile(filepath.Join(relayTCGFixtureDir, method+".request.json"))
				require.NoError(t, err)
				// Each request has its own nonzero generation, far from
				// its ID, so an echo of one as the other is caught.
				id, generation := uint64(i+1), uint64(0x7e57_0000+3*(i+1))
				request, err := json.Marshal(&tcgwiretest.Request{
					JSONRPC:    tcgwiretest.JSONRPC,
					ID:         id,
					Generation: generation,
					Method:     method,
					Params:     json.RawMessage(params),
				})
				require.NoError(t, err)

				reply, err := handler.HandleRequest(context.Background(), request)
				require.NoError(t, err)
				resp, err := tcgwiretest.DecodeResponse(reply)
				require.NoError(t, err, "the relay's reply must be one the handset reads: %s", reply)
				assert.Equal(t, id, resp.ID, "%s: the relay must echo the request's ID", method)
				assert.Equal(t, generation, resp.Generation, "%s: the relay must echo the request's generation, not its ID", method)
				require.NotNil(t, resp.Error, "%s: %s must fail", tc.name, method)
				assert.Empty(t, resp.Result)
				assert.Equal(t, codes[tc.code], resp.Error.Code, "%s: %s must answer the bridge's %s", tc.name, method, tc.code)
			}
		})
	}
}

// tcgCall is one call the dispatcher's bridge made into the TPM: the
// enroller method and the byte arguments it was given.
type tcgCall struct {
	method string
	args   [][]byte
}

// recordingTCGEnroller records every TPM call the bridge makes. Each
// enrollment method reaches a different first TPM operation, so the record
// shows which bridge handler a request was routed to. It answers
// remote.activateCredential and remote.storeEnrollmentCerts with a
// method-specific success and fails the other two at a known step.
type recordingTCGEnroller struct {
	calls  []tcgCall
	secret []byte
}

var errRecordingTCGEnroller = errors.New("recording enroller: refused")

func (r *recordingTCGEnroller) record(method string, args ...[]byte) {
	r.calls = append(r.calls, tcgCall{method: method, args: args})
}

func (r *recordingTCGEnroller) EKCertificate() (*x509.Certificate, error) {
	r.record("EKCertificate")
	return nil, errRecordingTCGEnroller
}

func (r *recordingTCGEnroller) IAKAttributes() (*xkms.KeyAttributes, error) {
	r.record("IAKAttributes")
	return &xkms.KeyAttributes{TPMAttributes: &xkms.TPMAttributes{HashAlg: gotpm2.TPMAlgSHA256}}, nil
}

func (r *recordingTCGEnroller) IDevIDAttributes() (*xkms.KeyAttributes, error) {
	r.record("IDevIDAttributes")
	return nil, errRecordingTCGEnroller
}

func (r *recordingTCGEnroller) CreateTCG_CSR_IDEVID(*x509.Certificate, *xkms.KeyAttributes, *xkms.KeyAttributes) (xkms.TCG_CSR_IDEVID, error) {
	r.record("CreateTCG_CSR_IDEVID")
	return xkms.TCG_CSR_IDEVID{}, errRecordingTCGEnroller
}

func (r *recordingTCGEnroller) ActivateCredential(credentialBlob, encryptedSecret []byte) ([]byte, error) {
	r.record("ActivateCredential", credentialBlob, encryptedSecret)
	return append([]byte(nil), r.secret...), nil
}

func (r *recordingTCGEnroller) Quote(pcrs []uint, nonce []byte) (xkms.Quote, error) {
	indices := make([]byte, len(pcrs))
	for i, pcr := range pcrs {
		indices[i] = byte(pcr)
	}
	r.record("Quote", indices, nonce)
	return xkms.Quote{}, errRecordingTCGEnroller
}

func (r *recordingTCGEnroller) FixedProperties() (*xkms.PropertiesFixed, error) {
	r.record("FixedProperties")
	return nil, errRecordingTCGEnroller
}

func (r *recordingTCGEnroller) ProvisionIAKCert(_ []byte, cert *x509.Certificate) error {
	r.record("ProvisionIAKCert", cert.Raw)
	return nil
}

func (r *recordingTCGEnroller) ProvisionIDevIDCert(_ []byte, cert *x509.Certificate) error {
	r.record("ProvisionIDevIDCert", cert.Raw)
	return nil
}

// IAKCertificate and IDevIDCertificate are the reads a certificate store
// makes to roll back a failed pair; they hold nothing and are not recorded.
func (r *recordingTCGEnroller) IAKCertificate() (*x509.Certificate, error) {
	return nil, xkms.ErrTPMIAKCertNotFound
}

func (r *recordingTCGEnroller) IDevIDCertificate() (*x509.Certificate, error) {
	return nil, xkms.ErrTPMIDevIDCertNotFound
}

func (r *recordingTCGEnroller) DeleteIAKCertificate([]byte) error {
	r.record("DeleteIAKCertificate")
	return nil
}

// relayTCGTestCert returns the DER of a fresh self-signed certificate.
func relayTCGTestCert(t *testing.T, cn string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	return der
}

// relayTCGParams reads a fixture's params and replaces the named byte
// fields, which must already be in the fixture, so the field names on the
// wire stay the handset's.
func relayTCGParams(t *testing.T, method string, replace map[string]any) json.RawMessage {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(relayTCGFixtureDir, method+".request.json"))
	require.NoError(t, err)
	if len(replace) == 0 {
		return raw
	}
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &fields))
	for name, value := range replace {
		require.Contains(t, fields, name, "%s fixture must carry %q", method, name)
		encoded, err := json.Marshal(value)
		require.NoError(t, err)
		fields[name] = encoded
	}
	out, err := json.Marshal(fields)
	require.NoError(t, err)
	return out
}

// TestListenRequestHandler_TCGEnrollmentInterop_RoutesEachMethod drives each
// enrollment request through the production dispatcher to a bridge over a
// recording TPM, and checks that each reached its own handler: the TPM
// operations it made, with the request's own arguments, and the
// method-specific result. A dispatcher that sent every request to one
// handler, or swapped two, records the wrong operations.
func TestListenRequestHandler_TCGEnrollmentInterop_RoutesEachMethod(t *testing.T) {
	var codes map[string]int
	codesJSON, err := os.ReadFile(filepath.Join(relayTCGFixtureDir, "error-codes.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(codesJSON, &codes))

	logger := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	tpm := &recordingTCGEnroller{secret: []byte("activate-credential-secret")}
	bridge, err := pairing.NewBridge(&baseSDKClient{}, &pairing.BridgeConfig{Logger: logger, TPM: tpm})
	require.NoError(t, err)
	handler, err := newListenRequestHandler(logger, nil, nil, pairing.AttestationModeSoftware, bridge)
	require.NoError(t, err)

	// The fixture's certificate bytes are placeholders that do not parse;
	// real DER lets remote.storeEnrollmentCerts reach the TPM.
	iakDER := relayTCGTestCert(t, "IAK")
	idevidDER := relayTCGTestCert(t, "IDevID")
	chainDER := relayTCGTestCert(t, "CA")

	var activateParams pairingproto.RemoteActivateCredentialParams
	require.NoError(t, json.Unmarshal(relayTCGParams(t, pairingproto.MethodRemoteActivateCredential, nil), &activateParams))
	var quoteParams pairingproto.RemoteGetAttestationQuoteParams
	require.NoError(t, json.Unmarshal(relayTCGParams(t, pairingproto.MethodRemoteGetAttestationQuote, nil), &quoteParams))
	quotePCRs := make([]byte, len(quoteParams.PCRIndices))
	for i, pcr := range quoteParams.PCRIndices {
		quotePCRs[i] = byte(pcr)
	}

	for i, tc := range []struct {
		method  string
		replace map[string]any
		calls   []tcgCall
		code    string
		check   func(t *testing.T, result json.RawMessage)
	}{
		{
			method: pairingproto.MethodRemoteGetTCGCSRIDevID,
			calls:  []tcgCall{{method: "EKCertificate"}},
			code:   "ATTESTATION_FAILED",
		},
		{
			method: pairingproto.MethodRemoteActivateCredential,
			calls: []tcgCall{{method: "ActivateCredential", args: [][]byte{
				activateParams.CredentialBlob, activateParams.EncryptedSecret,
			}}},
			check: func(t *testing.T, result json.RawMessage) {
				var got pairingproto.RemoteActivateCredentialResult
				require.NoError(t, json.Unmarshal(result, &got))
				assert.Equal(t, tpm.secret, got.DecryptedSecret)
			},
		},
		{
			method: pairingproto.MethodRemoteGetAttestationQuote,
			calls: []tcgCall{
				{method: "IAKAttributes"},
				{method: "Quote", args: [][]byte{quotePCRs, quoteParams.Nonce}},
			},
			code: "ATTESTATION_FAILED",
		},
		{
			method: pairingproto.MethodRemoteStoreEnrollmentCerts,
			replace: map[string]any{
				"iakCert":    iakDER,
				"idevidCert": idevidDER,
				"chain":      [][]byte{chainDER},
			},
			calls: []tcgCall{
				{method: "ProvisionIAKCert", args: [][]byte{iakDER}},
				{method: "ProvisionIDevIDCert", args: [][]byte{idevidDER}},
			},
			check: func(t *testing.T, result json.RawMessage) {
				var got pairingproto.RemoteStoreEnrollmentCertsResult
				require.NoError(t, json.Unmarshal(result, &got))
				assert.True(t, got.Stored)
				iakSum, idevidSum := sha256.Sum256(iakDER), sha256.Sum256(idevidDER)
				assert.Equal(t, hex.EncodeToString(iakSum[:]), got.IAKCertFingerprint)
				assert.Equal(t, hex.EncodeToString(idevidSum[:]), got.IDevIDCertFingerprint)
			},
		},
	} {
		t.Run(tc.method, func(t *testing.T) {
			tpm.calls = nil
			id, generation := uint64(i+1), uint64(0x7e57_1000+5*(i+1))
			request, err := json.Marshal(&tcgwiretest.Request{
				JSONRPC:    tcgwiretest.JSONRPC,
				ID:         id,
				Generation: generation,
				Method:     tc.method,
				Params:     relayTCGParams(t, tc.method, tc.replace),
			})
			require.NoError(t, err)

			reply, err := handler.HandleRequest(context.Background(), request)
			require.NoError(t, err)
			resp, err := tcgwiretest.DecodeResponse(reply)
			require.NoError(t, err, "the relay's reply must be one the handset reads: %s", reply)
			assert.Equal(t, id, resp.ID)
			assert.Equal(t, generation, resp.Generation)
			assert.Equal(t, tc.calls, tpm.calls, "%s must reach its own bridge handler", tc.method)

			if tc.check == nil {
				require.NotNil(t, resp.Error, "%s must fail at the recording TPM", tc.method)
				assert.Equal(t, codes[tc.code], resp.Error.Code)
				return
			}
			require.Nil(t, resp.Error, "%s must succeed", tc.method)
			tc.check(t, resp.Result)
		})
	}
}

// noEKCertEnroller is a TPM whose certificate store holds no manufacturer EK
// certificate, as the SDK reports it.
type noEKCertEnroller struct{ *recordingTCGEnroller }

func (n noEKCertEnroller) EKCertificate() (*x509.Certificate, error) {
	n.record("EKCertificate")
	return nil, xkms.ErrTPMEndorsementCertNotFound
}

// TestListenRequestHandler_TCGEnrollmentInterop_MissingEKCertRefused pins the
// desktop's answer to remote.getTCGCSRIDevID on a TPM with no EK certificate,
// as the Tenant ruled it (2026-12-17): a -32010 ATTESTATION_UNSUPPORTED
// refusal. xkey-android's pinned
// remote.getTCGCSRIDevID.result.without-ekCert.json, a result with ekCert
// left out, is superseded by that ruling and xkey-android is changing it;
// pkg/pairing's interop test asserts the refusal end to end.
func TestListenRequestHandler_TCGEnrollmentInterop_MissingEKCertRefused(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
	tpm := noEKCertEnroller{&recordingTCGEnroller{}}
	bridge, err := pairing.NewBridge(&baseSDKClient{}, &pairing.BridgeConfig{Logger: logger, TPM: tpm})
	require.NoError(t, err)
	handler, err := newListenRequestHandler(logger, nil, nil, pairing.AttestationModeSoftware, bridge)
	require.NoError(t, err)

	request, err := json.Marshal(&tcgwiretest.Request{
		JSONRPC:    tcgwiretest.JSONRPC,
		ID:         7,
		Generation: 0x7e57_2000,
		Method:     pairingproto.MethodRemoteGetTCGCSRIDevID,
		Params:     relayTCGParams(t, pairingproto.MethodRemoteGetTCGCSRIDevID, nil),
	})
	require.NoError(t, err)
	reply, err := handler.HandleRequest(context.Background(), request)
	require.NoError(t, err)
	resp, err := tcgwiretest.DecodeResponse(reply)
	require.NoError(t, err, "the relay's reply must be one the handset reads: %s", reply)
	assert.Equal(t, uint64(7), resp.ID)
	assert.Equal(t, uint64(0x7e57_2000), resp.Generation)
	assert.Equal(t, []tcgCall{{method: "EKCertificate"}}, tpm.calls)
	require.NotNil(t, resp.Error, "a TPM with no EK certificate must be refused, not answered with a CSR")
	assert.Empty(t, resp.Result)
	assert.JSONEq(t, `{"code": -32010, "message": "the TPM has no endorsement key certificate"}`, string(resp.RawError),
		"the desktop's refusal: the SDK's EK-certificate-not-found as ATTESTATION_UNSUPPORTED")
}
