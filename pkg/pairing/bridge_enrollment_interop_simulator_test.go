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
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	gotpm2 "github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	// The phone's CA side (ActivationKeyName, NewCredentialChallenge) is not
	// exported by sdk/go/tpm2 at the pinned version, so it comes from pkg/tpm2.
	xkmstpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/sdk/go/bootstrap"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
	sdktpm2 "github.com/jeremyhahn/go-xkms/sdk/go/tpm2"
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

// tcgFixtureMethods returns the enrollment methods the phone's fixtures are
// named for, in the order the fixtures' README lists their request files
// (the order the phone sends them), and checks that list against the
// request files actually present.
func tcgFixtureMethods(t *testing.T) []string {
	t.Helper()
	readme, err := os.ReadFile(filepath.Join(tcgFixtureDir, "README.md"))
	require.NoError(t, err)
	var methods []string
	for _, m := range regexp.MustCompile("`(remote\\.[A-Za-z]+)\\.request\\.json`").FindAllSubmatch(readme, -1) {
		methods = append(methods, string(m[1]))
	}

	entries, err := os.ReadDir(tcgFixtureDir)
	require.NoError(t, err)
	var fromFiles []string
	for _, e := range entries {
		if method, ok := strings.CutSuffix(e.Name(), ".request.json"); ok {
			fromFiles = append(fromFiles, method)
		}
	}
	require.NotEmpty(t, methods)
	require.ElementsMatch(t, fromFiles, methods, "the README must list every request fixture")
	return methods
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
// TCPTransport and runs the production pairingproto.PerformHandshake
// (identity frame, then Noise XX as initiator) against the phone, and the desktop's MessageRouter then serves the phone's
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
	require.NoError(t, phoneSession.InitHandshake())

	phone := &tcgPhone{t: t, conn: acc.conn, session: phoneSession}

	// The desktop runs the production handshake, identity frame included,
	// exactly as pkg/phone does over TCP. The phone answers the identity
	// frame as a phone meeting this desktop for the first time (unknown,
	// empty prologue), then completes Noise XX as the responder.
	desktopKey := desktop.LocalStaticPublicKey()
	handshakeDone := make(chan error, 1)
	go func() {
		handshakeDone <- pairingproto.PerformHandshake(context.Background(), &pairingproto.HandshakeConfig{
			Transport:            transport,
			Session:              desktop,
			Logger:               testLogger(),
			LocalStaticPublicKey: desktopKey,
		})
	}()

	identity := phone.readFrame()
	require.Len(t, identity, pairingproto.IdentityMsgSize, "the desktop must open with its identity frame")
	require.Equal(t, byte(pairingproto.IdentityMsgVersion), identity[0])
	require.Equal(t, desktopKey, identity[1:], "the identity frame must carry the desktop's static key")
	phone.writeFrame([]byte{pairingproto.IdentityAckUnknown})

	msg2, _, err := phoneSession.HandshakeMessage(phone.readFrame())
	require.NoError(t, err)
	phone.writeFrame(msg2)

	_, complete, err := phoneSession.HandshakeMessage(phone.readFrame())
	require.NoError(t, err)
	require.True(t, complete, "the phone must complete the Noise handshake")
	require.NoError(t, <-handshakeDone, "the desktop's handshake must succeed")
	require.Equal(t, desktop.RemoteStaticPublicKey(), phoneSession.LocalStaticPublicKey(),
		"the desktop must have authenticated the phone's static key")
	require.Equal(t, desktopKey, phoneSession.RemoteStaticPublicKey(),
		"the phone must have authenticated the key the identity frame named")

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
// TPM-generated quote carrying nonce, selecting exactly the requested bank
// and PCRs, whose PCR digest is SHA-256 over the
// reported PCR values in index order, signed by the IAK.
func verifyQuoteOverNonce(quoted, signature []byte, iak crypto.PublicKey, nonce []byte, bank string, indices []int, pcrValues map[int][]byte) error {
	bankAlg, ok := map[string]gotpm2.TPMAlgID{
		"sha1":   gotpm2.TPMAlgSHA1,
		"sha256": gotpm2.TPMAlgSHA256,
		"sha384": gotpm2.TPMAlgSHA384,
		"sha512": gotpm2.TPMAlgSHA512,
	}[bank]
	if !ok {
		return fmt.Errorf("unknown PCR bank %q", bank)
	}
	want := append([]int(nil), indices...)
	sort.Ints(want)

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

	// The TPM signed over exactly one selection: the requested bank and the
	// requested PCRs, no more and no fewer.
	selections := quoteInfo.PCRSelect.PCRSelections
	if len(selections) != 1 {
		return fmt.Errorf("quote selects %d PCR banks, want 1", len(selections))
	}
	if selections[0].Hash != bankAlg {
		return fmt.Errorf("quote selects bank %v, want %s", selections[0].Hash, bank)
	}
	var selected []int
	for byteIndex, bits := range selections[0].PCRSelect {
		for bit := 0; bit < 8; bit++ {
			if bits&(1<<bit) != 0 {
				selected = append(selected, byteIndex*8+bit)
			}
		}
	}
	if fmt.Sprint(selected) != fmt.Sprint(want) {
		return fmt.Errorf("quote selects PCRs %v, want %v", selected, want)
	}
	if len(pcrValues) != len(want) {
		return fmt.Errorf("%d PCR values reported, want %d", len(pcrValues), len(want))
	}

	digest := sha256.New()
	for _, i := range want {
		value, ok := pcrValues[i]
		if !ok {
			return fmt.Errorf("PCR %d is selected but not reported", i)
		}
		digest.Write(value)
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

// assertDesktopWritesFixture asserts the desktop's result type reads every
// field of a result fixture and, marshalled, writes the fixture back: the
// same fields, the same encodings, and an omitted field still omitted.
func assertDesktopWritesFixture(t *testing.T, fixture string, result interface{}) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(tcgFixtureDir, fixture))
	require.NoError(t, err)
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	require.NoError(t, dec.Decode(result), "the desktop must know every field of the phone's %s", fixture)
	written, err := json.Marshal(result)
	require.NoError(t, err)
	assert.JSONEq(t, string(data), string(written), "the desktop's result must marshal to the phone's %s", fixture)
}

// assertFixtureBytesEqual asserts a value the desktop marshalled equals a
// fixture as JSON.
func assertFixtureBytesEqual(t *testing.T, fixture string, written []byte) {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(tcgFixtureDir, fixture))
	require.NoError(t, err)
	assert.JSONEq(t, string(data), string(written), "the desktop's result must marshal to the phone's %s", fixture)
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

	// The methods sent are the ones the phone's fixtures are named for, and
	// the desktop's method constants must be those names.
	methods := tcgFixtureMethods(t)
	require.Equal(t, []string{
		pairingproto.MethodRemoteGetTCGCSRIDevID,
		pairingproto.MethodRemoteActivateCredential,
		pairingproto.MethodRemoteGetAttestationQuote,
		pairingproto.MethodRemoteStoreEnrollmentCerts,
	}, methods, "the desktop's enrollment methods must be the phone's")
	getCSR, activate, getQuote, storeCerts := methods[0], methods[1], methods[2], methods[3]
	request := func(method string) string { return method + ".request.json" }
	result := func(method string) string { return method + ".result.json" }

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
	assertDesktopReadsPhoneRequest(t, request(getCSR), &pairingproto.RemoteGetTCGCSRIDevIDParams{})
	assertDesktopReadsPhoneRequest(t, request(activate), &pairingproto.RemoteActivateCredentialParams{})
	assertDesktopReadsPhoneRequest(t, request(getQuote), &pairingproto.RemoteGetAttestationQuoteParams{})
	assertDesktopReadsPhoneRequest(t, request(storeCerts), &pairingproto.RemoteStoreEnrollmentCertsParams{})

	// Every result the phone reads, including the two variants a live
	// simulator cannot produce here (a TPM with no EK certificate, and a
	// store that did not happen), is exactly what the desktop's result types
	// write.
	assertDesktopWritesFixture(t, result(getCSR), &pairingproto.RemoteGetTCGCSRIDevIDResult{})
	assertDesktopWritesFixture(t, getCSR+".result.without-ekCert.json", &pairingproto.RemoteGetTCGCSRIDevIDResult{})
	assertDesktopWritesFixture(t, result(activate), &pairingproto.RemoteActivateCredentialResult{})
	assertDesktopWritesFixture(t, result(getQuote), &pairingproto.RemoteGetAttestationQuoteResult{})
	assertDesktopWritesFixture(t, result(storeCerts), &pairingproto.RemoteStoreEnrollmentCertsResult{})
	assertDesktopWritesFixture(t, storeCerts+".result.not-stored.json", &pairingproto.RemoteStoreEnrollmentCertsResult{})
	notStored, err := json.Marshal(&pairingproto.RemoteStoreEnrollmentCertsResult{Stored: false})
	require.NoError(t, err)
	assertFixtureBytesEqual(t, storeCerts+".result.not-stored.json", notStored)

	tpm := enrollmentTPM(t)
	bridge, err := NewBridge(&mockTransportClient{}, &BridgeConfig{Logger: testLogger(), TPM: tpm})
	require.NoError(t, err)
	phone := pairOverTCP(t, bridge)

	// 1. remote.getTCGCSRIDevID: the phone's CA receives the CSR, the EK
	// certificate and both public areas, and enrolls from what the signed
	// CSR itself carries: the loose fields must be the CSR's own.
	resp := phone.call(getCSR, phoneRequest(t, request(getCSR), nil))
	require.Nil(t, resp.Error, "a bridge with a TPM must answer %s", getCSR)
	assertFixtureShape(t, result(getCSR), resp.Result)
	csrResult := decodeResult[pairingproto.RemoteGetTCGCSRIDevIDResult](t, resp)
	parsedCSR, err := sdktpm2.UnmarshalIDevIDCSR(csrResult.CSR)
	require.NoError(t, err, "the CSR must parse as a TCG-CSR-IDEVID")
	csr, err := sdktpm2.UnpackIDevIDCSR(parsedCSR)
	require.NoError(t, err, "the CSR must unpack into its TCG fields")
	require.Equal(t, csrResult.EKCert, csr.CsrContents.EkCert, "the EK certificate must be the one inside the CSR")
	require.Equal(t, csrResult.IAKPublicKey, csr.CsrContents.AttestPub, "the IAK public area must be the one inside the CSR")
	require.Equal(t, csrResult.IDevIDPublicKey, csr.CsrContents.SigningPub, "the IDevID public area must be the one inside the CSR")
	ekCert, err := x509.ParseCertificate(csr.CsrContents.EkCert)
	require.NoError(t, err, "the EK certificate must be DER the phone can parse")
	iakPub := publicKeyFromArea(t, csr.CsrContents.AttestPub)
	idevidPub := publicKeyFromArea(t, csr.CsrContents.SigningPub)

	// 2. remote.activateCredential: a fresh TPM2_MakeCredential challenge to
	// the EK the CSR names, bound to the Name of the CSR's IAK.
	iakName, err := xkmstpm2.ActivationKeyName(csr.CsrContents.AttestPub)
	require.NoError(t, err)
	challenge, secret, err := xkmstpm2.NewCredentialChallenge(ekCert.PublicKey, iakName)
	require.NoError(t, err)
	require.NotEmpty(t, secret)
	activateParams := phoneRequest(t, request(activate), map[string]interface{}{
		"credentialBlob":  challenge.CredentialBlob,
		"encryptedSecret": challenge.EncryptedSecret,
	})
	resp = phone.call(activate, activateParams)
	require.Nil(t, resp.Error, "the TPM holding the EK and IAK must answer the challenge")
	assertFixtureShape(t, result(activate), resp.Result)
	activated := decodeResult[pairingproto.RemoteActivateCredentialResult](t, resp)
	assert.Equal(t, secret, activated.DecryptedSecret, "the recovered secret must be the challenge's secret")

	// 3. remote.getAttestationQuote over a fresh nonce.
	nonce := make([]byte, 32)
	_, err = rand.Read(nonce)
	require.NoError(t, err)
	quoteParams := phoneRequest(t, request(getQuote), map[string]interface{}{"nonce": nonce})
	resp = phone.call(getQuote, quoteParams)
	require.Nil(t, resp.Error, "a bridge with a TPM must produce a quote")
	assertFixtureShape(t, result(getQuote), resp.Result)
	quote := decodeResult[pairingproto.RemoteGetAttestationQuoteResult](t, resp)
	assert.Equal(t, nonce, quote.Nonce)
	var quoteReq pairingproto.RemoteGetAttestationQuoteParams
	require.NoError(t, json.Unmarshal(quoteParams, &quoteReq))
	require.NotEmpty(t, quoteReq.PCRIndices)
	assert.Equal(t, quoteReq.PCRBank, quote.PCRBank, "the quote must be over the requested bank")
	assert.NoError(t, verifyQuoteOverNonce(quote.Quoted, quote.Signature, iakPub, nonce, quote.PCRBank, quoteReq.PCRIndices, quote.PCRValues),
		"the quote must select the requested bank and PCRs and verify over the fresh nonce with the CSR's IAK")

	// 4. remote.storeEnrollmentCerts: the phone's CA issues both certificates
	// over the keys the CSR attests to, and the desktop stores them.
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

	storeParams := phoneRequest(t, request(storeCerts), map[string]interface{}{
		"iakCert":    iakDER,
		"idevidCert": idevidDER,
		"chain":      [][]byte{caDER},
	})
	resp = phone.call(storeCerts, storeParams)
	require.Nil(t, resp.Error, "the desktop must store the CA's certificates")
	assertFixtureShape(t, result(storeCerts), resp.Result)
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
		getCSR:     phoneRequest(t, request(getCSR), nil),
		activate:   activateParams,
		getQuote:   quoteParams,
		storeCerts: storeParams,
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
		for _, method := range methods {
			resp := noTPMPhone.call(method, requests[method])
			require.NotNil(t, resp.Error, "%s: %s must fail", desktop.name, method)
			assert.Empty(t, resp.Result)
			assert.Equal(t, codes[desktop.code], resp.Error.Code, "%s: %s must answer %s", desktop.name, method, desktop.code)
		}
	}
}
