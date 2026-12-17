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

//go:build tpm_simulator

package pairing

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	gotpm2 "github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkmstpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/sdk/go/bootstrap"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// This file proves the desktop half of IAK and IDevID enrollment against the
// phone's wire format (SPEC row tcg-enrollment-interop). The fixtures under
// testdata/tcg-enrollment are xkey-android's own, copied byte for byte with
// their checksums: they fix the JSON shape of every message and the error
// codes both sides share. Their byte values are bound to the TPM that made
// them, so none is ever sent: the test acts as the phone's CA and makes the
// credential challenge, the quote nonce and both certificates fresh, against
// the software TPM the bridge is given.

const tcgFixtureDir = "testdata/tcg-enrollment"

// tcgEnrollmentMethods are the four enrollment requests, in the order the
// phone sends them.
var tcgEnrollmentMethods = []string{
	pairingproto.MethodRemoteGetTCGCSRIDevID,
	pairingproto.MethodRemoteActivateCredential,
	pairingproto.MethodRemoteGetAttestationQuote,
	pairingproto.MethodRemoteStoreEnrollmentCerts,
}

// verifyTCGFixtureChecksums checks every file SHA256SUMS lists against its
// recorded digest, and that no file in the directory is left unlisted.
func verifyTCGFixtureChecksums(t *testing.T) {
	t.Helper()

	sums, err := os.ReadFile(filepath.Join(tcgFixtureDir, "SHA256SUMS"))
	require.NoError(t, err)

	listed := map[string]bool{}
	sawSource := false
	scanner := bufio.NewScanner(bytes.NewReader(sums))
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "#") {
			sawSource = sawSource || strings.Contains(line, "SOURCE")
			continue
		}
		if strings.TrimSpace(line) == "" {
			continue
		}
		want, name, ok := strings.Cut(line, "  ")
		require.True(t, ok, "malformed SHA256SUMS line %q", line)
		data, err := os.ReadFile(filepath.Join(tcgFixtureDir, name))
		require.NoError(t, err)
		got := sha256.Sum256(data)
		assert.Equal(t, want, hex.EncodeToString(got[:]), "fixture %s differs from the copy of xkey-android's", name)
		listed[name] = true
	}
	require.NoError(t, scanner.Err())
	assert.True(t, sawSource, "SHA256SUMS must name the xkey-android commit the fixtures came from")

	entries, err := os.ReadDir(tcgFixtureDir)
	require.NoError(t, err)
	for _, e := range entries {
		if e.Name() == "SHA256SUMS" {
			continue
		}
		assert.True(t, listed[e.Name()], "fixture %s has no checksum", e.Name())
	}
}

// loadTCGFixture reads one fixture JSON object.
func loadTCGFixture(t *testing.T, name string) map[string]json.RawMessage {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(tcgFixtureDir, name))
	require.NoError(t, err)
	var obj map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(data, &obj), "fixture %s must be a JSON object", name)
	return obj
}

// jsonShape reduces a JSON value to its shape: object keys and the kind of
// every value, recursively, with an array described by its first element.
// Two messages with the same shape differ only in their values.
func jsonShape(t *testing.T, raw json.RawMessage) interface{} {
	t.Helper()
	trimmed := bytes.TrimSpace(raw)
	require.NotEmpty(t, trimmed)
	switch trimmed[0] {
	case '{':
		var obj map[string]json.RawMessage
		require.NoError(t, json.Unmarshal(trimmed, &obj))
		shape := make(map[string]interface{}, len(obj))
		for k, v := range obj {
			shape[k] = jsonShape(t, v)
		}
		return shape
	case '[':
		var arr []json.RawMessage
		require.NoError(t, json.Unmarshal(trimmed, &arr))
		if len(arr) == 0 {
			return "array"
		}
		return []interface{}{jsonShape(t, arr[0])}
	case '"':
		return "string"
	case 't', 'f':
		return "bool"
	case 'n':
		return "null"
	default:
		return "number"
	}
}

// assertFixtureShape asserts a live message has exactly the fixture's shape.
func assertFixtureShape(t *testing.T, fixture string, live json.RawMessage) {
	t.Helper()
	want, err := json.Marshal(loadTCGFixture(t, fixture))
	require.NoError(t, err)
	assert.Equal(t, jsonShape(t, want), jsonShape(t, live), "the desktop's message must have the shape of xkey-android's %s", fixture)
}

// phoneRequest builds a request body in the phone's shape: the fixture's
// fields, with each value named in fresh replaced. A fresh field the fixture
// does not have is a test error: the phone never sends it.
func phoneRequest(t *testing.T, fixture string, fresh map[string]interface{}) json.RawMessage {
	t.Helper()
	body := loadTCGFixture(t, fixture)
	for k, v := range fresh {
		_, ok := body[k]
		require.True(t, ok, "the phone's %s has no field %q", fixture, k)
		encoded, err := json.Marshal(v)
		require.NoError(t, err)
		body[k] = encoded
	}
	out, err := json.Marshal(body)
	require.NoError(t, err)
	return out
}

// assertDesktopReadsPhoneRequest asserts every field of the phone's request
// fixture is one the desktop's params type declares: a field the desktop
// silently dropped would be an interop defect.
func assertDesktopReadsPhoneRequest(t *testing.T, fixture string, params interface{}) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(tcgFixtureDir, fixture))
	require.NoError(t, err)
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	assert.NoError(t, dec.Decode(params), "the desktop must know every field of the phone's %s", fixture)
}

// tcgPhone is the phone's end of a paired TCP connection: the Noise
// responder, speaking the pairing transport's 2-byte length-prefixed frames.
type tcgPhone struct {
	t       *testing.T
	conn    net.Conn
	session *bootstrap.NoiseSession
	nextID  uint64
}

func (p *tcgPhone) writeFrame(payload []byte) {
	p.t.Helper()
	frame := make([]byte, tcpFrameHeaderSize+len(payload))
	binary.BigEndian.PutUint16(frame, uint16(len(payload)))
	copy(frame[tcpFrameHeaderSize:], payload)
	require.NoError(p.t, p.conn.SetWriteDeadline(time.Now().Add(30*time.Second)))
	_, err := p.conn.Write(frame)
	require.NoError(p.t, err)
}

func (p *tcgPhone) readFrame() []byte {
	p.t.Helper()
	require.NoError(p.t, p.conn.SetReadDeadline(time.Now().Add(60*time.Second)))
	header := make([]byte, tcpFrameHeaderSize)
	_, err := io.ReadFull(p.conn, header)
	require.NoError(p.t, err)
	payload := make([]byte, binary.BigEndian.Uint16(header))
	_, err = io.ReadFull(p.conn, payload)
	require.NoError(p.t, err)
	return payload
}

// call sends one JSON-RPC request through the Noise session, as the phone
// does, and returns the desktop's response to it.
func (p *tcgPhone) call(method string, params json.RawMessage) *pairingproto.Response {
	p.t.Helper()
	p.nextID++
	req := &pairingproto.Request{
		JSONRPC:    pairingproto.JSONRPCVersion,
		ID:         p.nextID,
		Generation: p.nextID,
		Method:     method,
		Params:     params,
	}
	plaintext, err := json.Marshal(req)
	require.NoError(p.t, err)
	ciphertext, err := p.session.Encrypt(plaintext)
	require.NoError(p.t, err)
	p.writeFrame(ciphertext)

	reply, err := p.session.Decrypt(p.readFrame())
	require.NoError(p.t, err)
	var resp pairingproto.Response
	require.NoError(p.t, json.Unmarshal(reply, &resp))
	require.Equal(p.t, req.ID, resp.ID, "the desktop must answer the request it was sent")
	require.Equal(p.t, req.Generation, resp.Generation)
	return &resp
}

// pairOverTCP pairs a desktop running handler with a phone over a real TCP
// connection: the phone listens, the desktop dials with the pairing
// TCPTransport, the two run the Noise XX handshake over it (desktop as
// initiator), and the desktop's MessageRouter then serves the phone's
// requests with handler.
func pairOverTCP(t *testing.T, handler RequestHandler) *tcgPhone {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })

	type accepted struct {
		conn net.Conn
		err  error
	}
	acceptCh := make(chan accepted, 1)
	go func() {
		conn, err := listener.Accept()
		acceptCh <- accepted{conn, err}
	}()

	transport, err := NewTCPTransport(&TCPTransportConfig{
		Address:          listener.Addr().String(),
		ConnectTimeout:   5 * time.Second,
		OperationTimeout: 60 * time.Second,
		Logger:           testLogger(),
	})
	require.NoError(t, err)
	require.NoError(t, transport.Connect(context.Background()))
	t.Cleanup(func() { _ = transport.Close() })

	acc := <-acceptCh
	require.NoError(t, acc.err)
	t.Cleanup(func() { _ = acc.conn.Close() })

	desktop, err := bootstrap.NewNoiseSession(&bootstrap.NoiseSessionConfig{IsInitiator: true})
	require.NoError(t, err)
	phoneSession, err := bootstrap.NewNoiseSession(&bootstrap.NoiseSessionConfig{IsInitiator: false})
	require.NoError(t, err)
	require.NoError(t, desktop.InitHandshake())
	require.NoError(t, phoneSession.InitHandshake())

	phone := &tcgPhone{t: t, conn: acc.conn, session: phoneSession}
	ctx := context.Background()

	msg1, _, err := desktop.HandshakeMessage(nil)
	require.NoError(t, err)
	require.NoError(t, transport.Send(ctx, msg1))

	msg2, _, err := phoneSession.HandshakeMessage(phone.readFrame())
	require.NoError(t, err)
	phone.writeFrame(msg2)

	got2, err := transport.Receive(ctx)
	require.NoError(t, err)
	msg3, complete, err := desktop.HandshakeMessage(got2)
	require.NoError(t, err)
	require.True(t, complete)
	require.NoError(t, transport.Send(ctx, msg3))

	_, complete, err = phoneSession.HandshakeMessage(phone.readFrame())
	require.NoError(t, err)
	require.True(t, complete, "the phone must complete the Noise handshake")
	require.Equal(t, desktop.RemoteStaticPublicKey(), phoneSession.LocalStaticPublicKey(),
		"the desktop must have authenticated the phone's static key")

	router := NewMessageRouter(transport, desktop, handler, testLogger())
	router.Start()
	t.Cleanup(func() {
		router.Stop()
		_ = transport.Close()
		router.Join(10 * time.Second)
	})

	return phone
}

// issueEnrollmentCert is the phone's CA issuing a certificate over a key the
// TPM attested to.
func issueEnrollmentCert(t *testing.T, cn string, pub crypto.PublicKey, ca *x509.Certificate, caKey crypto.Signer) []byte {
	t.Helper()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, pub, caKey)
	require.NoError(t, err)
	return der
}

// publicKeyFromArea turns a TPMT_PUBLIC off the wire into a crypto key, as
// the phone's CA does with the CSR's public areas.
func publicKeyFromArea(t *testing.T, area []byte) crypto.PublicKey {
	t.Helper()
	pub, err := gotpm2.Unmarshal[gotpm2.TPMTPublic](area)
	require.NoError(t, err, "the public area must be a TPMT_PUBLIC")
	key, err := gotpm2.Pub(*pub)
	require.NoError(t, err)
	return key
}

// verifyQuoteOverNonce checks a quote as the phone's CA does: a
// TPM-generated quote carrying nonce, whose PCR digest is SHA-256 over the
// reported PCR values in index order, signed by the IAK.
func verifyQuoteOverNonce(quoted, signature []byte, iak crypto.PublicKey, nonce []byte, pcrValues map[int][]byte) error {
	info, err := gotpm2.Unmarshal[gotpm2.TPMSAttest](quoted)
	if err != nil {
		return err
	}
	if info.Magic != gotpm2.TPMGeneratedValue || info.Type != gotpm2.TPMSTAttestQuote {
		return errors.New("attestation is not a TPM-generated quote")
	}
	if !bytes.Equal(info.ExtraData.Buffer, nonce) {
		return errors.New("quote does not carry the nonce")
	}
	quoteInfo, err := info.Attested.Quote()
	if err != nil {
		return err
	}
	indices := make([]int, 0, len(pcrValues))
	for i := range pcrValues {
		indices = append(indices, i)
	}
	sort.Ints(indices)
	digest := sha256.New()
	for _, i := range indices {
		digest.Write(pcrValues[i])
	}
	if !bytes.Equal(quoteInfo.PCRDigest.Buffer, digest.Sum(nil)) {
		return errors.New("quote PCR digest does not match the PCR values")
	}
	signed := sha256.Sum256(quoted)
	switch key := iak.(type) {
	case *rsa.PublicKey:
		return rsa.VerifyPSS(key, crypto.SHA256, signed[:], signature, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto})
	case *ecdsa.PublicKey:
		if !ecdsa.VerifyASN1(key, signed[:], signature) {
			return errors.New("ECDSA quote signature does not verify")
		}
		return nil
	default:
		return fmt.Errorf("unexpected IAK key type %T", iak)
	}
}

// TestBridge_TCGEnrollmentInterop_OverTCPNoise drives the desktop's four
// enrollment handlers exactly as xkey-android does: paired over TCP, through
// the Noise session, with requests in the phone's message shapes, against a
// bridge whose BridgeConfig.TPM is a software TPM.
func TestBridge_TCGEnrollmentInterop_OverTCPNoise(t *testing.T) {
	verifyTCGFixtureChecksums(t)
	if !noiseOutsideFIPS(t) {
		return
	}

	// The phone's error codes are the desktop's.
	var codes map[string]int
	codesJSON, err := os.ReadFile(filepath.Join(tcgFixtureDir, "error-codes.json"))
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(codesJSON, &codes))
	assert.Equal(t, map[string]int{
		"ATTESTATION_UNSUPPORTED": pairingproto.ErrorCodeAttestUnsupported,
		"ATTESTATION_FAILED":      pairingproto.ErrorCodeAttestFailed,
		"BACKEND_DENIED":          pairingproto.ErrorCodeBackendDenied,
		"INVALID_ALGORITHM":       pairingproto.ErrorCodeUnsupportedAlg,
		"INVALID_PARAMS":          pairingproto.ErrorCodeInvalidParams,
	}, codes, "the desktop's JSON-RPC codes must be the phone's ErrorCodes")

	// Every field the phone sends is one the desktop reads.
	assertDesktopReadsPhoneRequest(t, "remote.getTCGCSRIDevID.request.json", &pairingproto.RemoteGetTCGCSRIDevIDParams{})
	assertDesktopReadsPhoneRequest(t, "remote.activateCredential.request.json", &pairingproto.RemoteActivateCredentialParams{})
	assertDesktopReadsPhoneRequest(t, "remote.getAttestationQuote.request.json", &pairingproto.RemoteGetAttestationQuoteParams{})
	assertDesktopReadsPhoneRequest(t, "remote.storeEnrollmentCerts.request.json", &pairingproto.RemoteStoreEnrollmentCertsParams{})

	tpm := enrollmentTPM(t)
	bridge, err := NewBridge(&mockTransportClient{}, &BridgeConfig{Logger: testLogger(), TPM: tpm})
	require.NoError(t, err)
	phone := pairOverTCP(t, bridge)

	// 1. remote.getTCGCSRIDevID: the phone's CA receives the CSR, the EK
	// certificate and both public areas.
	resp := phone.call(pairingproto.MethodRemoteGetTCGCSRIDevID, phoneRequest(t, "remote.getTCGCSRIDevID.request.json", nil))
	require.Nil(t, resp.Error, "a bridge with a TPM must answer remote.getTCGCSRIDevID")
	assertFixtureShape(t, "remote.getTCGCSRIDevID.result.json", resp.Result)
	csrResult := decodeResult[pairingproto.RemoteGetTCGCSRIDevIDResult](t, resp)
	ekCert, err := x509.ParseCertificate(csrResult.EKCert)
	require.NoError(t, err, "the EK certificate must be DER the phone can parse")
	iakPub := publicKeyFromArea(t, csrResult.IAKPublicKey)
	idevidPub := publicKeyFromArea(t, csrResult.IDevIDPublicKey)

	// 2. remote.activateCredential: a fresh TPM2_MakeCredential challenge to
	// the EK the certificate names, bound to the IAK's Name from the wire.
	iakName, err := xkmstpm2.ActivationKeyName(csrResult.IAKPublicKey)
	require.NoError(t, err)
	challenge, secret, err := xkmstpm2.NewCredentialChallenge(ekCert.PublicKey, iakName)
	require.NoError(t, err)
	require.NotEmpty(t, secret)
	resp = phone.call(pairingproto.MethodRemoteActivateCredential, phoneRequest(t, "remote.activateCredential.request.json", map[string]interface{}{
		"credentialBlob":  challenge.CredentialBlob,
		"encryptedSecret": challenge.EncryptedSecret,
	}))
	require.Nil(t, resp.Error, "the TPM holding the EK and IAK must answer the challenge")
	assertFixtureShape(t, "remote.activateCredential.result.json", resp.Result)
	activated := decodeResult[pairingproto.RemoteActivateCredentialResult](t, resp)
	assert.Equal(t, secret, activated.DecryptedSecret, "the recovered secret must be the challenge's secret")

	// 3. remote.getAttestationQuote over a fresh nonce.
	nonce := make([]byte, 32)
	_, err = rand.Read(nonce)
	require.NoError(t, err)
	resp = phone.call(pairingproto.MethodRemoteGetAttestationQuote, phoneRequest(t, "remote.getAttestationQuote.request.json", map[string]interface{}{
		"nonce": nonce,
	}))
	require.Nil(t, resp.Error, "a bridge with a TPM must produce a quote")
	assertFixtureShape(t, "remote.getAttestationQuote.result.json", resp.Result)
	quote := decodeResult[pairingproto.RemoteGetAttestationQuoteResult](t, resp)
	assert.Equal(t, nonce, quote.Nonce)
	var quoteReq pairingproto.RemoteGetAttestationQuoteParams
	require.NoError(t, json.Unmarshal(phoneRequest(t, "remote.getAttestationQuote.request.json", nil), &quoteReq))
	require.Len(t, quote.PCRValues, len(quoteReq.PCRIndices), "every requested PCR must be reported")
	for _, i := range quoteReq.PCRIndices {
		assert.Contains(t, quote.PCRValues, i, "PCR %s must be reported", strconv.Itoa(i))
	}
	assert.NoError(t, verifyQuoteOverNonce(quote.Quoted, quote.Signature, iakPub, nonce, quote.PCRValues),
		"the quote must verify over the fresh nonce with the IAK from the CSR")

	// 4. remote.storeEnrollmentCerts: the phone's CA issues both certificates
	// over the keys the TPM attested to, and the desktop stores them.
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "phone enrollment CA"},
		NotBefore:             time.Now().Add(-time.Minute),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caKey.Public(), caKey)
	require.NoError(t, err)
	caCert, err := x509.ParseCertificate(caDER)
	require.NoError(t, err)
	iakDER := issueEnrollmentCert(t, "iak", iakPub, caCert, caKey)
	idevidDER := issueEnrollmentCert(t, "idevid", idevidPub, caCert, caKey)

	resp = phone.call(pairingproto.MethodRemoteStoreEnrollmentCerts, phoneRequest(t, "remote.storeEnrollmentCerts.request.json", map[string]interface{}{
		"iakCert":    iakDER,
		"idevidCert": idevidDER,
		"chain":      [][]byte{caDER},
	}))
	require.Nil(t, resp.Error, "the desktop must store the CA's certificates")
	assertFixtureShape(t, "remote.storeEnrollmentCerts.result.json", resp.Result)
	stored := decodeResult[pairingproto.RemoteStoreEnrollmentCertsResult](t, resp)
	assert.True(t, stored.Stored)
	iakSum, idevidSum := sha256.Sum256(iakDER), sha256.Sum256(idevidDER)
	assert.Equal(t, hex.EncodeToString(iakSum[:]), stored.IAKCertFingerprint)
	assert.Equal(t, hex.EncodeToString(idevidSum[:]), stored.IDevIDCertFingerprint)

	readIAK, err := tpm.IAKCertificate()
	require.NoError(t, err, "the stored IAK certificate must read back")
	assert.Equal(t, iakDER, readIAK.Raw, "the IAK certificate must read back as stored")
	readIDevID, err := tpm.IDevIDCertificate()
	require.NoError(t, err, "the stored IDevID certificate must read back")
	assert.Equal(t, idevidDER, readIDevID.Raw, "the IDevID certificate must read back as stored")

	// A desktop with no TPM answers every enrollment request with the phone's
	// ATTESTATION_UNSUPPORTED; one whose TPM could not be opened answers with
	// ATTESTATION_FAILED (ErrTPMUnavailable), so the phone can tell the two
	// apart.
	requests := map[string]json.RawMessage{
		pairingproto.MethodRemoteGetTCGCSRIDevID:      phoneRequest(t, "remote.getTCGCSRIDevID.request.json", nil),
		pairingproto.MethodRemoteActivateCredential:   phoneRequest(t, "remote.activateCredential.request.json", map[string]interface{}{"credentialBlob": challenge.CredentialBlob, "encryptedSecret": challenge.EncryptedSecret}),
		pairingproto.MethodRemoteGetAttestationQuote:  phoneRequest(t, "remote.getAttestationQuote.request.json", map[string]interface{}{"nonce": nonce}),
		pairingproto.MethodRemoteStoreEnrollmentCerts: phoneRequest(t, "remote.storeEnrollmentCerts.request.json", map[string]interface{}{"iakCert": iakDER, "idevidCert": idevidDER, "chain": [][]byte{caDER}}),
	}
	for _, desktop := range []struct {
		name string
		cfg  *BridgeConfig
		code string
	}{
		{"no TPM", &BridgeConfig{Logger: testLogger()}, "ATTESTATION_UNSUPPORTED"},
		{"TPM unreachable", &BridgeConfig{Logger: testLogger(), TPMOpenErr: os.ErrPermission}, "ATTESTATION_FAILED"},
	} {
		noTPM, err := NewBridge(&mockTransportClient{}, desktop.cfg)
		require.NoError(t, err)
		noTPMPhone := pairOverTCP(t, noTPM)
		for _, method := range tcgEnrollmentMethods {
			resp := noTPMPhone.call(method, requests[method])
			require.NotNil(t, resp.Error, "%s: %s must fail", desktop.name, method)
			assert.Empty(t, resp.Result)
			assert.Equal(t, codes[desktop.code], resp.Error.Code, "%s: %s must answer %s", desktop.name, method, desktop.code)
		}
	}
}
