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

package pairing_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	gotpm2 "github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/internal/tcgwiretest"
	"github.com/automate-the-things/go-xkey/internal/tpmparams"
	"github.com/automate-the-things/go-xkey/pkg/attestation"
	"github.com/automate-the-things/go-xkey/pkg/attestation/attesttest"
	"github.com/automate-the-things/go-xkey/pkg/pairing"
	"github.com/automate-the-things/go-xkey/pkg/phone"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/bootstrap"
	"github.com/jeremyhahn/go-xkms/sdk/go/fipstest"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
	sdktpm2 "github.com/jeremyhahn/go-xkms/sdk/go/tpm2"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// This file proves the desktop half of IAK and IDevID enrollment against the
// phone's wire format (SPEC row tcg-enrollment-interop). The fixtures under
// pkg/pairing/testdata/tcg-enrollment are xkey-android's own, copied byte for
// byte with their checksums: they fix the JSON shape of every message and the
// error codes both sides share. Their byte values are bound to the TPM that
// made them, so none is ever sent: the test acts as the phone's CA and makes
// the credential challenge, the quote nonce and both certificates fresh,
// against the software TPM the bridge is given. The CA side is written here
// with the public go-tpm API and the standard library, as a CA outside
// go-xkms would write it.
//
// The handset and the desktop first pair over TCP, as `xkey device pair`
// does: the desktop dials, initiates Noise, has the handset confirm, and
// verifies its pairing attestation; the record it writes from that, and the
// desktop key the handset stores, are all the rest starts from. The
// enrollment requests then travel the path the phone uses in production,
// `xkey device relay`: the desktop listens with phone.TCPPairingServer under
// the Noise key sealed in the record, pinned to the handset key the record
// holds, the handset dials it, initiates Noise and pins the desktop key it
// stored, and the relay hands every request to the bridge. The relay's own
// dispatcher, listenRequestHandler, is unexported in cmd/xkey/cmd, and its
// dispatch of these methods is tested there.

const tcgFixtureDir = "testdata/tcg-enrollment"

// tcgNoXKMSClient is the bridge's xkmsd client. The enrollment methods are
// served by the bridge's TPM alone and never reach xkmsd, so any call on it
// is a defect: it panics on the nil interface it embeds.
type tcgNoXKMSClient struct{ transport.Client }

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
// tcgFixtureRepository is the repository the pinned fixtures are copied from.
const tcgFixtureRepository = "automate-the-things/xkey-android"

// tcgFixtureSource is the provenance SHA256SUMS records for the fixtures:
// enough to fetch the exact files again.
type tcgFixtureSource struct {
	Repository string // owner/name
	Revision   string // a full 40-hex commit ID
	Path       string // the fixture directory within the repository
}

var tcgFullCommitID = regexp.MustCompile(`^[0-9a-f]{40}$`)

// parseTCGFixtureSource reads the one "# SOURCE <repository> <revision>
// <path>" line of a SHA256SUMS manifest and checks each field: the
// repository must be xkey-android's, the revision a full commit ID (a branch,
// tag or short ID can move or become ambiguous), and the path a relative
// directory inside the repository.
func parseTCGFixtureSource(sums []byte) (tcgFixtureSource, error) {
	var lines []string
	for _, line := range strings.Split(string(sums), "\n") {
		fields := strings.Fields(strings.TrimPrefix(line, "#"))
		if strings.HasPrefix(line, "#") && len(fields) > 0 && fields[0] == "SOURCE" {
			lines = append(lines, line)
		}
	}
	if len(lines) != 1 {
		return tcgFixtureSource{}, fmt.Errorf("want exactly one \"# SOURCE\" line, got %d", len(lines))
	}
	fields := strings.Fields(strings.TrimPrefix(lines[0], "#"))
	if len(fields) != 4 {
		return tcgFixtureSource{}, fmt.Errorf("source line %q: want \"# SOURCE <repository> <revision> <path>\"", lines[0])
	}
	src := tcgFixtureSource{Repository: fields[1], Revision: fields[2], Path: fields[3]}
	if src.Repository != tcgFixtureRepository {
		return tcgFixtureSource{}, fmt.Errorf("source repository is %q, want %q", src.Repository, tcgFixtureRepository)
	}
	if !tcgFullCommitID.MatchString(src.Revision) {
		return tcgFixtureSource{}, fmt.Errorf("source revision %q is not a full 40-hex commit ID", src.Revision)
	}
	if clean := filepath.ToSlash(filepath.Clean(src.Path)); filepath.IsAbs(src.Path) || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return tcgFixtureSource{}, fmt.Errorf("source path %q is not a directory inside the repository", src.Path)
	}
	return src, nil
}

func verifyTCGFixtureChecksums(t *testing.T) {
	t.Helper()

	sums, err := os.ReadFile(filepath.Join(tcgFixtureDir, "SHA256SUMS"))
	require.NoError(t, err)

	_, err = parseTCGFixtureSource(sums)
	require.NoError(t, err, "SHA256SUMS must name the xkey-android repository, commit and path the fixtures came from")

	listed := map[string]bool{}
	scanner := bufio.NewScanner(bytes.NewReader(sums))
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "#") {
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

	entries, err := os.ReadDir(tcgFixtureDir)
	require.NoError(t, err)
	for _, e := range entries {
		if e.Name() == "SHA256SUMS" {
			continue
		}
		assert.True(t, listed[e.Name()], "fixture %s has no checksum", e.Name())
	}
}

// TestBridge_TCGEnrollmentInterop_FixtureSource holds SHA256SUMS to a
// provenance line that reproduces the copy: a bare marker, a short or symbolic
// revision, or a missing path must not pass.
func TestBridge_TCGEnrollmentInterop_FixtureSource(t *testing.T) {
	sums, err := os.ReadFile(filepath.Join(tcgFixtureDir, "SHA256SUMS"))
	require.NoError(t, err)
	src, err := parseTCGFixtureSource(sums)
	require.NoError(t, err)
	assert.Equal(t, tcgFixtureRepository, src.Repository)

	const (
		commit = "d988a73c8cf8c46ec332e48b9a4c3782b0e09a5d"
		digest = "0000000000000000000000000000000000000000000000000000000000000000  README.md\n"
	)
	for name, manifest := range map[string]string{
		"no source line":   digest,
		"bare SOURCE":      "# SOURCE\n" + digest,
		"SOURCE in prose":  "# the SOURCE is elsewhere\n" + digest,
		"short revision":   "# SOURCE " + tcgFixtureRepository + " d988a73 app/src/test/resources/tcg-enrollment/\n" + digest,
		"branch revision":  "# SOURCE " + tcgFixtureRepository + " main app/src/test/resources/tcg-enrollment/\n" + digest,
		"upper-case hex":   "# SOURCE " + tcgFixtureRepository + " " + strings.ToUpper(commit) + " app/src/test/resources/tcg-enrollment/\n" + digest,
		"no path":          "# SOURCE " + tcgFixtureRepository + " " + commit + "\n" + digest,
		"absolute path":    "# SOURCE " + tcgFixtureRepository + " " + commit + " /etc/\n" + digest,
		"escaping path":    "# SOURCE " + tcgFixtureRepository + " " + commit + " ../elsewhere/\n" + digest,
		"other repository": "# SOURCE someone/else " + commit + " app/src/test/resources/tcg-enrollment/\n" + digest,
		"extra field":      "# SOURCE " + tcgFixtureRepository + " " + commit + " app/ extra\n" + digest,
		"two source lines": "# SOURCE " + tcgFixtureRepository + " " + commit + " app/\n# SOURCE " + tcgFixtureRepository + " " + commit + " app/\n" + digest,
	} {
		_, err := parseTCGFixtureSource([]byte(manifest))
		assert.Error(t, err, "%s: the provenance check must refuse %q", name, manifest)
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
	shape, err := shapeOfJSON(raw)
	require.NoError(t, err)
	return shape
}

// shapeOfJSON is jsonShape for a caller that returns its error.
func shapeOfJSON(raw json.RawMessage) (interface{}, error) {
	trimmed := bytes.TrimSpace(raw)
	if !json.Valid(trimmed) {
		return nil, fmt.Errorf("not a JSON value: %q", trimmed)
	}
	switch trimmed[0] {
	case '{':
		var obj map[string]json.RawMessage
		if err := json.Unmarshal(trimmed, &obj); err != nil {
			return nil, err
		}
		shape := make(map[string]interface{}, len(obj))
		for k, v := range obj {
			member, err := shapeOfJSON(v)
			if err != nil {
				return nil, err
			}
			shape[k] = member
		}
		return shape, nil
	case '[':
		var arr []json.RawMessage
		if err := json.Unmarshal(trimmed, &arr); err != nil {
			return nil, err
		}
		if len(arr) == 0 {
			return "array", nil
		}
		first, err := shapeOfJSON(arr[0])
		if err != nil {
			return nil, err
		}
		return []interface{}{first}, nil
	case '"':
		return "string", nil
	case 't', 'f':
		return "bool", nil
	case 'n':
		return "null", nil
	default:
		return "number", nil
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

// interopLogger discards everything below an error.
func interopLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError}))
}

// phoneMember decodes one member of a successful live result the way
// xkey-android reads it: by its exact member name, into a plain value, with
// no desktop result type involved. Decoding with the desktop's own types
// would undo a swap of two members' JSON names (iakPublicKey and
// idevidPublicKey, or the two certificate fingerprints) that the phone would
// receive under the wrong names.
func phoneMember[T any](t *testing.T, resp *tcgWireResponse, name string) T {
	t.Helper()
	require.NotNil(t, resp)
	require.Nil(t, resp.Error, "expected success but got error: %v", resp.Error)
	var members map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(resp.Result, &members), "the result must be a JSON object")
	raw, ok := members[name]
	require.True(t, ok, "the result has no %q member", name)
	require.NotEqual(t, "null", string(bytes.TrimSpace(raw)), "member %q must not be null", name)
	var value T
	require.NoError(t, json.Unmarshal(raw, &value), "member %q must decode as the phone reads it", name)
	return value
}

// tcgPhone is the phone's end of a paired TCP connection to the desktop's
// relay: the Noise initiator, speaking the pairing transport's 2-byte
// length-prefixed frames.
type tcgPhone struct {
	t       *testing.T
	conn    net.Conn
	session *bootstrap.NoiseSession
	nextID  uint64
	// generation is the handset's request generation counter. It is kept
	// apart from the request IDs, and starts far from them, so that a
	// desktop echoing the ID as the generation (or the reverse) is caught.
	generation uint64
}

// The handset's own JSON-RPC 2.0 envelope and its exact-name decoders,
// shared with cmd/xkey/cmd's relay dispatch test.
const tcgWireJSONRPC = tcgwiretest.JSONRPC

type (
	tcgWireRequest  = tcgwiretest.Request
	tcgWireResponse = tcgwiretest.Response
)

var (
	tcgDecodeWireRequest  = tcgwiretest.DecodeRequest
	tcgDecodeWireResponse = tcgwiretest.DecodeResponse
)

// tcgFrameHeaderSize is the pairing transport's 2-byte big-endian length
// prefix, which the relay's TCP framing shares.
const tcgFrameHeaderSize = 2

// tcgGenerationBase is where the handset's generation counter starts; the
// IDs start at 1, so no generation the test sends equals any ID it sends.
const tcgGenerationBase = 0x7e57_0000

func (p *tcgPhone) writeFrame(payload []byte) {
	p.t.Helper()
	frame := make([]byte, tcgFrameHeaderSize+len(payload))
	binary.BigEndian.PutUint16(frame, uint16(len(payload)))
	copy(frame[tcgFrameHeaderSize:], payload)
	require.NoError(p.t, p.conn.SetWriteDeadline(time.Now().Add(30*time.Second)))
	_, err := p.conn.Write(frame)
	require.NoError(p.t, err)
}

func (p *tcgPhone) readFrame() []byte {
	p.t.Helper()
	require.NoError(p.t, p.conn.SetReadDeadline(time.Now().Add(60*time.Second)))
	header := make([]byte, tcgFrameHeaderSize)
	_, err := io.ReadFull(p.conn, header)
	require.NoError(p.t, err)
	payload := make([]byte, binary.BigEndian.Uint16(header))
	_, err = io.ReadFull(p.conn, payload)
	require.NoError(p.t, err)
	return payload
}

// call sends one JSON-RPC request through the Noise session, as the phone
// does, and returns the desktop's response to it.
func (p *tcgPhone) call(method string, params json.RawMessage) *tcgWireResponse {
	p.t.Helper()
	p.nextID++
	if p.generation == 0 {
		p.generation = tcgGenerationBase
	}
	p.generation += 3
	require.NotEqual(p.t, p.nextID, p.generation, "the request's generation must not be its ID")
	req := &tcgWireRequest{
		JSONRPC:    tcgWireJSONRPC,
		ID:         p.nextID,
		Generation: p.generation,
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
	resp, err := tcgDecodeWireResponse(reply)
	require.NoError(p.t, err, "%s: the desktop's reply must be a JSON-RPC 2.0 response the handset can read", method)
	require.Equal(p.t, tcgWireJSONRPC, resp.JSONRPC, "%s: the desktop must answer JSON-RPC 2.0", method)
	require.Equal(p.t, req.ID, resp.ID, "%s: the desktop must echo the request's ID", method)
	require.Equal(p.t, req.Generation, resp.Generation, "%s: the desktop must echo the request's generation, not its ID", method)
	require.True(p.t, (resp.Error == nil) != (len(resp.Result) == 0), "%s: the reply must carry exactly one of result and error", method)
	return resp
}

// tcgHandset is xkey-android: a persistent Noise identity and a persistent
// attested device key (DAK) chaining to a root the desktop trusts. It knows
// nothing about the desktop until the two pair.
type tcgHandset struct {
	ca        *attesttest.CA
	dak       *attesttest.DAK
	staticKey *bootstrap.NoiseStaticKey
	staticPub []byte

	// desktopPub is the desktop's Noise static public key, which the
	// handset stores when it pairs and pins on every later connection.
	desktopPub []byte

	// serving counts servePairing calls still running, which use
	// staticKey: the key must not be destroyed while one does.
	serving atomic.Int32
}

func newTCGHandset(t *testing.T) *tcgHandset {
	t.Helper()
	ca := attesttest.NewCA(t, "tcg-enrollment interop attestation root")
	dak := attesttest.NewDAK(t, ca, attesttest.GenesisChallenge(), xkms.AndroidSecurityLevelStrongBox, attesttest.AttestedBootState())
	key, err := bootstrap.GenerateNoiseStaticKey()
	require.NoError(t, err)
	h := &tcgHandset{ca: ca, dak: dak, staticKey: key, staticPub: key.PublicBytes()}
	t.Cleanup(func() {
		// Every path out of pairOverTCP joins the handset's goroutine
		// before this runs. If one did not, the handshake could still be
		// using the key: report it and leave the key rather than race.
		if n := h.serving.Load(); n != 0 {
			t.Errorf("the handset key would be destroyed while %d pairing goroutine(s) still use it", n)
			return
		}
		key.Destroy()
	})
	return h
}

// trust is the desktop's attestation trust material for the handset: the
// root its DAK chains to and the application allow-list.
func (h *tcgHandset) trust() (*xkms.AndroidDeviceTrust, error) {
	return &xkms.AndroidDeviceTrust{
		Roots:        h.ca.Pool(),
		Applications: attesttest.Applications(),
		Revocation:   attesttest.NoRevocations(),
	}, nil
}

// attest is the handset's local.attestDevice answer: the challenge signed
// with its attested key over the channel binding the handset derived itself,
// never one it was handed. It returns errors rather than failing the test,
// as it also runs on the handset's pairing goroutine.
func (h *tcgHandset) attest(params *pairingproto.LocalAttestDeviceParams, binding []byte) (*pairingproto.LocalAttestDeviceResult, error) {
	if params.ProtocolVersion != pairingproto.AttestProtocolV2 {
		return nil, fmt.Errorf("the desktop asked for attestation protocol version %d", params.ProtocolVersion)
	}
	sig, err := h.dak.SignRaw(params.Purpose, params.Nonce, binding)
	if err != nil {
		return nil, err
	}
	return &pairingproto.LocalAttestDeviceResult{
		ProtocolVersion:    pairingproto.AttestProtocolV2,
		Format:             "android-keystore",
		CertificateChain:   h.dak.Chain,
		SecurityLevel:      "strongbox",
		Nonce:              params.Nonce,
		Purpose:            params.Purpose,
		Signature:          sig,
		SignatureAlgorithm: pairingproto.AttestSignatureES256,
	}, nil
}

// errTCGHandsetPairing is the handset refusing something in the desktop's
// side of pairing.
var errTCGHandsetPairing = errors.New("the handset refused the pairing")

// tcgReadRequest reads and decrypts one JSON-RPC request.
func tcgReadRequest(conn net.Conn, session *bootstrap.NoiseSession) (*tcgWireRequest, error) {
	ciphertext, err := tcgReadFrame(conn)
	if err != nil {
		return nil, err
	}
	plaintext, err := session.Decrypt(ciphertext)
	if err != nil {
		return nil, err
	}
	return tcgDecodeWireRequest(plaintext)
}

// tcgDecodeParams decodes a request's generic params into the wire struct.
func tcgDecodeParams(req *tcgWireRequest, into any) error {
	return json.Unmarshal(req.Params, into)
}

// tcgRespond encrypts and sends the answer to req.
func tcgRespond(conn net.Conn, session *bootstrap.NoiseSession, req *tcgWireRequest, result any) error {
	encoded, err := json.Marshal(result)
	if err != nil {
		return err
	}
	answer, err := json.Marshal(&tcgWireResponse{
		JSONRPC:    tcgWireJSONRPC,
		ID:         req.ID,
		Generation: req.Generation,
		Result:     encoded,
	})
	if err != nil {
		return err
	}
	ciphertext, err := session.Encrypt(answer)
	if err != nil {
		return err
	}
	return tcgWriteFrame(conn, ciphertext)
}

// servePairing is the handset's side of `xkey device pair` over TCP. It
// accepts the desktop's connection on ln, answers the identity frame as a
// handset that has never seen this desktop, runs Noise XX as the responder
// under its persistent key, confirms the pairing, and answers the pairing
// attestation over the channel binding it derives itself. Only then does it
// store the desktop key the handshake authenticated.
func (h *tcgHandset) servePairing(conn net.Conn) error {
	h.serving.Add(1)
	defer h.serving.Add(-1)
	defer func() { _ = conn.Close() }()

	id, err := tcgReadFrame(conn)
	if err != nil {
		return err
	}
	if len(id) != pairingproto.IdentityMsgSize || id[0] != pairingproto.IdentityMsgVersion {
		return fmt.Errorf("%w: bad identity frame of %d bytes", errTCGHandsetPairing, len(id))
	}
	if err := tcgWriteFrame(conn, []byte{pairingproto.IdentityAckUnknown}); err != nil {
		return err
	}

	session, err := bootstrap.NewNoiseSession(&bootstrap.NoiseSessionConfig{LocalStaticKey: h.staticKey})
	if err != nil {
		return err
	}
	if err := session.InitHandshake(); err != nil {
		return err
	}
	msg1, err := tcgReadFrame(conn)
	if err != nil {
		return err
	}
	msg2, complete, err := session.HandshakeMessage(msg1)
	if err != nil {
		return err
	}
	if complete {
		return fmt.Errorf("%w: the handshake completed on its first message", errTCGHandsetPairing)
	}
	if err := tcgWriteFrame(conn, msg2); err != nil {
		return err
	}
	msg3, err := tcgReadFrame(conn)
	if err != nil {
		return err
	}
	if _, complete, err = session.HandshakeMessage(msg3); err != nil {
		return err
	}
	if !complete {
		return fmt.Errorf("%w: the handshake did not complete on its third message", errTCGHandsetPairing)
	}
	desktopPub := append([]byte(nil), session.RemoteStaticPublicKey()...)
	if !bytes.Equal(desktopPub, id[1:]) {
		return fmt.Errorf("%w: the identity frame names a key the handshake did not authenticate", errTCGHandsetPairing)
	}

	req, err := tcgReadRequest(conn, session)
	if err != nil {
		return err
	}
	if req.Method != pairingproto.MethodPairingConfirm {
		return fmt.Errorf("%w: expected %s, got %q", errTCGHandsetPairing, pairingproto.MethodPairingConfirm, req.Method)
	}
	var confirm pairingproto.PairingConfirmParams
	if err := tcgDecodeParams(req, &confirm); err != nil {
		return err
	}
	if confirm.PublicKeyHex != hex.EncodeToString(desktopPub) {
		return fmt.Errorf("%w: pairing.confirm names a key the handshake did not authenticate", errTCGHandsetPairing)
	}
	if err := tcgRespond(conn, session, req, &pairingproto.PairingConfirmResult{Confirmed: true, DeviceName: "tcg-enrollment phone"}); err != nil {
		return err
	}

	req, err = tcgReadRequest(conn, session)
	if err != nil {
		return err
	}
	if req.Method != pairingproto.MethodLocalAttestDevice {
		return fmt.Errorf("%w: expected %s, got %q", errTCGHandsetPairing, pairingproto.MethodLocalAttestDevice, req.Method)
	}
	var params pairingproto.LocalAttestDeviceParams
	if err := tcgDecodeParams(req, &params); err != nil {
		return err
	}
	if params.Purpose != pairingproto.AttestPurposePair {
		return fmt.Errorf("%w: pairing attestation for purpose %q", errTCGHandsetPairing, params.Purpose)
	}
	answer, err := h.attest(&params, attesttest.ChannelBinding(desktopPub, h.staticPub, nil))
	if err != nil {
		return err
	}
	if err := tcgRespond(conn, session, req, answer); err != nil {
		return err
	}

	h.desktopPub = desktopPub
	return nil
}

// tcgBarrier is the desktop's barrier: AES-256-GCM under a random key,
// standing in for the barrier `xkey device pair` seals the desktop's Noise
// key under and `xkey device relay` unseals it from.
type tcgBarrier struct{ aead cipher.AEAD }

func newTCGBarrier(t *testing.T) *tcgBarrier {
	t.Helper()
	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)
	block, err := aes.NewCipher(key)
	require.NoError(t, err)
	aead, err := cipher.NewGCM(block)
	require.NoError(t, err)
	return &tcgBarrier{aead: aead}
}

func (b *tcgBarrier) Encrypt(plaintext []byte) ([]byte, error) {
	nonce := make([]byte, b.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return b.aead.Seal(nonce, nonce, plaintext, nil), nil
}

func (b *tcgBarrier) Decrypt(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < b.aead.NonceSize() {
		return nil, errors.New("sealed value shorter than its nonce")
	}
	nonce, sealed := ciphertext[:b.aead.NonceSize()], ciphertext[b.aead.NonceSize():]
	return b.aead.Open(nil, nonce, sealed, nil)
}

// tcgDesktop is the desktop after pairing: its barrier and the record
// `xkey device pair` wrote for the handset, which is all `xkey device relay`
// starts from: the handset's Noise key it pins, the attested identity live
// attestation is judged against, and the desktop's own sealed Noise key.
type tcgDesktop struct {
	barrier *tcgBarrier
	record  pairing.PairedDevice
}

// pairOverTCP is `xkey device pair` with the handset over TCP, as
// device_pair.go runs it: the desktop generates its Noise key, dials the
// handset with pairing.TCPTransport, runs the identity exchange and Noise XX
// as the initiator, has the handset confirm, and verifies the handset's
// pairing attestation with attestation.AttestOverSession. The record is
// built from what that verified, and the handset stores the desktop key the
// handshake authenticated.
func pairOverTCP(t *testing.T, handset *tcgHandset) *tcgDesktop {
	t.Helper()
	logger := interopLogger()

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	// The handset serves pairing on its own goroutine, using its static
	// key. On every exit path, a failed assertion included, cleanup closes
	// the listener and the accepted connection to unblock it, then joins
	// it, before newTCGHandset's cleanup (registered earlier, so run later)
	// destroys the key.
	var (
		connMu      sync.Mutex
		handsetConn net.Conn
	)
	handsetDone := make(chan error, 1)
	handsetExited := make(chan struct{})
	go func() {
		defer close(handsetExited)
		conn, err := ln.Accept()
		if err != nil {
			handsetDone <- err
			return
		}
		connMu.Lock()
		handsetConn = conn
		connMu.Unlock()
		handsetDone <- handset.servePairing(conn)
	}()
	t.Cleanup(func() {
		_ = ln.Close()
		connMu.Lock()
		if handsetConn != nil {
			_ = handsetConn.Close()
		}
		connMu.Unlock()
		<-handsetExited
	})

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	localKey, err := bootstrap.GenerateNoiseStaticKey()
	require.NoError(t, err)
	defer localKey.Destroy()
	session, err := bootstrap.NewNoiseSession(&bootstrap.NoiseSessionConfig{LocalStaticKey: localKey, IsInitiator: true})
	require.NoError(t, err)

	transport, err := pairing.NewTCPTransport(&pairing.TCPTransportConfig{TCPEnabled: true, Address: ln.Addr().String(), Logger: logger})
	require.NoError(t, err)
	defer func() { _ = transport.Close() }()
	require.NoError(t, transport.Connect(ctx), "the desktop must reach the handset over TCP")
	require.NoError(t, pairingproto.PerformHandshake(ctx, &pairingproto.HandshakeConfig{
		Transport:            transport,
		Session:              session,
		Logger:               logger,
		LocalStaticPublicKey: session.LocalStaticPublicKey(),
	}), "the pairing handshake must complete")

	confirmPlaintext, err := pairingproto.EncodeRequest(pairingproto.NewRequest(pairingproto.MethodPairingConfirm, &pairingproto.PairingConfirmParams{
		DeviceName:   "tcg-enrollment desktop",
		PublicKeyHex: hex.EncodeToString(session.LocalStaticPublicKey()),
	}))
	require.NoError(t, err)
	confirmCiphertext, err := session.Encrypt(confirmPlaintext)
	require.NoError(t, err)
	replyCiphertext, err := transport.SendAndReceive(ctx, confirmCiphertext)
	require.NoError(t, err)
	replyPlaintext, err := session.Decrypt(replyCiphertext)
	require.NoError(t, err)
	reply, err := pairingproto.DecodeResponse(replyPlaintext)
	require.NoError(t, err)
	require.Nil(t, reply.Error, "the handset must confirm the pairing")
	var confirmed pairingproto.PairingConfirmResult
	require.NoError(t, json.Unmarshal(reply.Result, &confirmed))
	require.True(t, confirmed.Confirmed, "the handset must confirm the pairing")

	verified, err := attestation.AttestOverSession(ctx, pairing.NewNoiseChannel(transport, session), mustTrust(t, handset), pairingproto.AttestPurposePair, logger)
	require.NoError(t, err, "the desktop must verify the handset's pairing attestation")
	require.NoError(t, <-handsetDone, "the handset's side of pairing must succeed")

	desktop := &tcgDesktop{barrier: newTCGBarrier(t)}
	require.NoError(t, bootstrap.WithNoisePrivateKey(localKey, func(private []byte) error {
		sealed, err := pairing.SealLocalNoiseKey(desktop.barrier, private)
		desktop.record.LocalNoisePrivateKey = sealed
		return err
	}))
	desktop.record.Name = confirmed.DeviceName
	desktop.record.Address = ln.Addr().String()
	desktop.record.NoisePublicKey = base64.StdEncoding.EncodeToString(session.RemoteStaticPublicKey())
	desktop.record.PairedAt = time.Now().UTC()
	attestation.ApplyVerifiedAttestation(&desktop.record, verified.Result)

	// What pairing recorded is the handset's identity as the wire proved it,
	// and the handset holds the key the desktop paired under.
	require.Equal(t, base64.StdEncoding.EncodeToString(handset.staticPub), desktop.record.NoisePublicKey,
		"the record must pin the handset's Noise key")
	require.Equal(t, hex.EncodeToString(handset.dak.Fingerprint()), desktop.record.DeviceFingerprint,
		"the record must bind the handset's attested key")
	require.Equal(t, pairingproto.AttestProtocolV2, desktop.record.AttestationProtocolVersion)
	require.Equal(t, localKey.PublicBytes(), handset.desktopPub, "the handset must store the key the desktop paired under")
	return desktop
}

// mustTrust is the desktop's trust material for the handset.
func mustTrust(t *testing.T, handset *tcgHandset) *xkms.AndroidDeviceTrust {
	t.Helper()
	trust, err := handset.trust()
	require.NoError(t, err)
	return trust
}

// withNewKey is a desktop holding the same pairing record under a different
// Noise key: what an impostor relay presents to the paired handset.
func (d *tcgDesktop) withNewKey(t *testing.T) *tcgDesktop {
	t.Helper()
	key, err := bootstrap.GenerateNoiseStaticKey()
	require.NoError(t, err)
	defer key.Destroy()
	impostor := &tcgDesktop{barrier: d.barrier, record: d.record}
	require.NoError(t, bootstrap.WithNoisePrivateKey(key, func(private []byte) error {
		sealed, err := pairing.SealLocalNoiseKey(impostor.barrier, private)
		impostor.record.LocalNoisePrivateKey = sealed
		return err
	}))
	return impostor
}

// tcgBridgeHandler is the relay's dispatch of an enrollment request: decode
// it and hand it to the bridge, as listenRequestHandler.handleViaBridge
// does. listenRequestHandler is unexported in cmd/xkey/cmd, where its own
// dispatch of these methods to the bridge is tested.
type tcgBridgeHandler struct{ bridge *pairing.Bridge }

func (h tcgBridgeHandler) HandleRequest(ctx context.Context, request []byte) ([]byte, error) {
	req, err := pairingproto.DecodeRequest(request)
	if err != nil {
		return pairingproto.EncodeErrorResponse(0, 0, pairingproto.ErrorCodeParseError, "Failed to parse request", nil)
	}
	resp := h.bridge.HandleRequest(ctx, req)
	if resp == nil {
		return pairingproto.EncodeErrorResponse(req.ID, req.Generation, pairingproto.ErrorCodeInternalError, "Bridge returned no response", nil)
	}
	return json.Marshal(resp)
}

// startTCGRelay runs `xkey device relay` from the desktop's pairing record,
// as runDeviceRelay builds it: the desktop's Noise key unsealed from the
// record, a phone.TCPPairingServer that listens under it, accepts only the
// Noise key the record pins, and requires a verified live attestation judged
// by attestation.NewLiveAttestor against the record's binding before serving
// any request, which it hands to the bridge. It returns the relay's address.
func startTCGRelay(t *testing.T, desktop *tcgDesktop, handset *tcgHandset, bridge *pairing.Bridge) string {
	t.Helper()
	logger := interopLogger()

	expectedRemoteStatic, err := base64.StdEncoding.DecodeString(desktop.record.NoisePublicKey)
	require.NoError(t, err)
	private, err := pairing.UnsealLocalNoiseKey(desktop.barrier, desktop.record.LocalNoisePrivateKey)
	require.NoError(t, err, "the relay must unseal the desktop's paired Noise key")
	defer private.Destroy()
	localStaticKey, err := bootstrap.LoadNoiseStaticKeyFromBuffer(private)
	require.NoError(t, err)

	server, err := phone.NewTCPPairingServer(&phone.TCPPairingConfig{
		TCPEnabled:           true,
		ListenAddr:           "127.0.0.1:0",
		LocalStaticKey:       localStaticKey,
		OwnsStaticKey:        true,
		ExpectedRemoteStatic: expectedRemoteStatic,
		RequestHandler:       tcgBridgeHandler{bridge: bridge},
		Logger:               logger,
		LiveAttest:           attestation.NewLiveAttestor(attestation.DeviceBindingFor(desktop.record), handset.trust, logger),
		RequestTimeout:       60 * time.Second,
	})
	if err != nil {
		localStaticKey.Destroy()
	}
	require.NoError(t, err)
	if err := server.Start(); err != nil {
		// The server owns the key from construction, so Stop is what
		// releases it on a failed start, as runDeviceRelay does.
		require.NoError(t, errors.Join(err, server.Stop()), "starting the relay")
	}
	t.Cleanup(func() { assert.NoError(t, server.Stop(), "stopping the relay") })
	return server.Addr()
}

// errTCGIdentityAck is a relay answering the handset's identity frame with
// anything but the one-byte UNKNOWN acknowledgement.
var errTCGIdentityAck = errors.New("unexpected identity acknowledgement")

// errTCGRelayKeyRefused is the handset breaking off the handshake while it
// processes the relay's second message, the one that carries the relay's
// static key: before it sends the third message, and so before the relay
// learns the handset's own static key.
var errTCGRelayKeyRefused = errors.New("the handset refused the relay's second handshake message")

// errTCGPinNotEnforced is a handshake that completed with a relay key other
// than the pinned one. It deliberately does not wrap
// bootstrap.ErrNoiseStaticKeyMismatch: a pin found wrong only after the
// handshake is a pin Noise did not enforce.
var errTCGPinNotEnforced = errors.New("the handshake completed under a key other than the pinned one")

func tcgWriteFrame(conn net.Conn, payload []byte) error {
	frame := make([]byte, tcgFrameHeaderSize+len(payload))
	binary.BigEndian.PutUint16(frame, uint16(len(payload)))
	copy(frame[tcgFrameHeaderSize:], payload)
	if err := conn.SetWriteDeadline(time.Now().Add(30 * time.Second)); err != nil {
		return err
	}
	_, err := conn.Write(frame)
	return err
}

func tcgReadFrame(conn net.Conn) ([]byte, error) {
	if err := conn.SetReadDeadline(time.Now().Add(60 * time.Second)); err != nil {
		return nil, err
	}
	header := make([]byte, tcgFrameHeaderSize)
	if _, err := io.ReadFull(conn, header); err != nil {
		return nil, err
	}
	payload := make([]byte, binary.BigEndian.Uint16(header))
	if _, err := io.ReadFull(conn, payload); err != nil {
		return nil, err
	}
	return payload, nil
}

// dialRelay is the handset connecting to the desktop's relay, as
// xkey-android does: it dials, names its own static key in the identity
// frame, and initiates Noise XX with its persistent key. pinned is the
// desktop key the handset stored at pairing; a nil pin pins nothing. A relay
// under any other key is refused while the handset processes the second
// handshake message (errTCGRelayKeyRefused), before it sends the third. Once
// the handshake is done the handset answers the relay's live-attestation
// challenge with its attested device key, bound to this session.
func (h *tcgHandset) dialRelay(t *testing.T, addr string, pinned []byte) (*tcgPhone, error) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		return nil, err
	}
	t.Cleanup(func() { _ = conn.Close() })

	// Identity exchange: the relay keeps no trusted-device store of its own
	// (it is pinned to this handset already), so it acknowledges UNKNOWN and
	// both ends run Noise with an empty prologue.
	if err := tcgWriteFrame(conn, append([]byte{pairingproto.IdentityMsgVersion}, h.staticPub...)); err != nil {
		return nil, err
	}
	ack, err := tcgReadFrame(conn)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(ack, []byte{pairingproto.IdentityAckUnknown}) {
		return nil, fmt.Errorf("%w: %x", errTCGIdentityAck, ack)
	}

	session, err := bootstrap.NewNoiseSession(&bootstrap.NoiseSessionConfig{
		LocalStaticKey:       h.staticKey,
		ExpectedRemoteStatic: pinned,
		IsInitiator:          true,
	})
	if err != nil {
		return nil, err
	}
	if err := session.InitHandshake(); err != nil {
		return nil, err
	}
	msg1, _, err := session.HandshakeMessage(nil)
	if err != nil {
		return nil, err
	}
	if err := tcgWriteFrame(conn, msg1); err != nil {
		return nil, err
	}
	msg2, err := tcgReadFrame(conn)
	if err != nil {
		return nil, err
	}
	msg3, complete, err := session.HandshakeMessage(msg2)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errTCGRelayKeyRefused, err)
	}
	if !complete {
		return nil, errors.New("the handset's handshake did not complete on its third message")
	}
	if err := tcgWriteFrame(conn, msg3); err != nil {
		return nil, err
	}
	desktopPub := session.RemoteStaticPublicKey()
	if pinned != nil && !bytes.Equal(desktopPub, pinned) {
		return nil, fmt.Errorf("%w: %x", errTCGPinNotEnforced, desktopPub)
	}

	// Live attestation: before serving anything, the relay challenges the
	// handset to sign a fresh nonce with the attested key, bound to this
	// session. The handset derives the channel binding itself.
	req, err := tcgReadRequest(conn, session)
	if err != nil {
		return nil, err
	}
	if req.Method != pairingproto.MethodLocalAttestDevice {
		return nil, fmt.Errorf("the relay's first request on a paired connection must be the liveness challenge, got %q", req.Method)
	}
	var params pairingproto.LocalAttestDeviceParams
	if err := tcgDecodeParams(req, &params); err != nil {
		return nil, err
	}
	require.Equal(t, pairingproto.AttestPurposeReattest, params.Purpose)
	answer, err := h.attest(&params, attesttest.ChannelBinding(h.staticPub, desktopPub, nil))
	if err != nil {
		return nil, err
	}
	if err := tcgRespond(conn, session, req, answer); err != nil {
		return nil, err
	}
	return &tcgPhone{t: t, conn: conn, session: session}, nil
}

// connectPaired is the handset's enrollment connection to the relay at addr,
// pinned to the desktop key it stored at pairing.
func connectPaired(t *testing.T, handset *tcgHandset, addr string) *tcgPhone {
	t.Helper()
	require.NotEmpty(t, handset.desktopPub, "the handset must have paired before it enrolls")
	p, err := handset.dialRelay(t, addr, handset.desktopPub)
	require.NoError(t, err, "the handset must accept the relay holding the desktop key it paired with")
	require.Equal(t, handset.desktopPub, p.session.RemoteStaticPublicKey())
	return p
}

// tcgNoiseOutsideFIPS reports whether Noise is available, skipping the test
// when the FIPS build refuses it.
func tcgNoiseOutsideFIPS(t *testing.T) bool {
	t.Helper()
	_, err := bootstrap.NewNoiseSession(&bootstrap.NoiseSessionConfig{IsInitiator: true})
	if !fipstest.OutsideFIPSAfterRefusal(t, err, bootstrap.ErrNoiseFIPSUnsupported) {
		return false
	}
	require.NoError(t, err)
	return true
}

// newCredentialChallenge is the phone's CA making a TPM2_MakeCredential
// challenge with the public go-tpm API: secret, sealed to the EK the
// certificate names, released only to a TPM that also holds the object
// called iakName.
func newCredentialChallenge(t *testing.T, ekPub crypto.PublicKey, iakName []byte) (credentialBlob, encryptedSecret, secret []byte) {
	t.Helper()

	// The EK's public area, in the TCG default EK templates, is what the TPM
	// imports the seed under.
	var ekArea gotpm2.TPMTPublic
	switch key := ekPub.(type) {
	case *rsa.PublicKey:
		require.Equal(t, 65537, key.E, "the default RSA EK template has the default exponent")
		require.Equal(t, 2048, key.N.BitLen(), "the default RSA EK template is RSA-2048")
		ekArea = gotpm2.RSAEKTemplate
		ekArea.Unique = gotpm2.NewTPMUPublicID(gotpm2.TPMAlgRSA, &gotpm2.TPM2BPublicKeyRSA{Buffer: key.N.Bytes()})
	case *ecdsa.PublicKey:
		require.Equal(t, elliptic.P256(), key.Curve, "the default ECC EK template is NIST P-256")
		// Bytes is the uncompressed SEC 1 point 0x04 || X || Y, each
		// coordinate 32 bytes for P-256.
		point, err := key.Bytes()
		require.NoError(t, err)
		require.Len(t, point, 65, "an uncompressed P-256 point is 65 bytes")
		ekArea = gotpm2.ECCEKTemplate
		ekArea.Unique = gotpm2.NewTPMUPublicID(gotpm2.TPMAlgECC, &gotpm2.TPMSECCPoint{
			X: gotpm2.TPM2BECCParameter{Buffer: point[1:33]},
			Y: gotpm2.TPM2BECCParameter{Buffer: point[33:65]},
		})
	default:
		require.Failf(t, "unexpected EK key type", "%T", ekPub)
	}
	encapsulationKey, err := gotpm2.ImportEncapsulationKey(&ekArea)
	require.NoError(t, err)

	secret = make([]byte, 32)
	_, err = rand.Read(secret)
	require.NoError(t, err)
	credentialBlob, encryptedSecret, err = gotpm2.CreateCredential(rand.Reader, encapsulationKey, iakName, secret)
	require.NoError(t, err)
	return credentialBlob, encryptedSecret, secret
}

// tcgCSR is what the phone's CA checks in a TCG-CSR-IDEVID before it will
// certify either key in it.
type tcgCSR struct {
	raw         []byte // the whole TCG-CSR-IDEVID as received
	hashAlgoID  uint32 // TCG_IDEVID_CONTENT.hashAlgoId
	signature   []byte // the CSR's signature, as unpacked
	iakArea     []byte // TCG_IDEVID_CONTENT.attestPub
	idevidArea  []byte // TCG_IDEVID_CONTENT.signingPub
	certifyInfo []byte // TCG_IDEVID_CONTENT.sgnCertifyInfo
	certifySig  []byte // TCG_IDEVID_CONTENT.sgnCertifyInfoSignature
}

// verifyCSRAsCA checks a TCG-CSR-IDEVID as a verifying CA does before it
// issues anything (TCG TPM 2.0 Keys for Device Identity and Attestation,
// 6.2.2, single-pass IAK and IDevID): both public areas are DevID keys of the
// right kind, the IDevID signed the CSR contents, and the IAK certified the
// IDevID with TPM2_Certify, so the IDevID lives in the TPM the IAK does.
func verifyCSRAsCA(csr tcgCSR) error {
	iak, err := gotpm2.Unmarshal[gotpm2.TPMTPublic](csr.iakArea)
	if err != nil {
		return fmt.Errorf("IAK public area: %w", err)
	}
	idevid, err := gotpm2.Unmarshal[gotpm2.TPMTPublic](csr.idevidArea)
	if err != nil {
		return fmt.Errorf("IDevID public area: %w", err)
	}

	// The IAK is a restricted signing key, the IDevID an unrestricted one,
	// and neither can leave the TPM or decrypt.
	ia, da := iak.ObjectAttributes, idevid.ObjectAttributes
	if !ia.Restricted || !ia.SignEncrypt || ia.Decrypt || !ia.FixedTPM || !ia.FixedParent || !ia.SensitiveDataOrigin {
		return fmt.Errorf("IAK is not a restricted, TPM-resident, TPM-generated signing key: %+v", ia)
	}
	if da.Restricted || !da.SignEncrypt || da.Decrypt || !da.FixedTPM || !da.FixedParent || !da.SensitiveDataOrigin {
		return fmt.Errorf("IDevID is not an unrestricted, TPM-resident, TPM-generated signing key: %+v", da)
	}

	// The CSR signature: over TCG_IDEVID_CONTENT exactly as sent, which is
	// the contents-size bytes after the three 4-byte header fields, in the
	// hash the CSR names, by the IDevID.
	const header = 12
	if len(csr.raw) < header {
		return errors.New("CSR is shorter than its header")
	}
	contentsSize := uint64(binary.BigEndian.Uint32(csr.raw[4:8]))
	sigSize := uint64(binary.BigEndian.Uint32(csr.raw[8:12]))
	if uint64(len(csr.raw)) != header+contentsSize+sigSize {
		return fmt.Errorf("CSR is %d bytes, its header says %d", len(csr.raw), header+contentsSize+sigSize)
	}
	signed := csr.raw[header : header+contentsSize]
	if !bytes.Equal(csr.raw[header+contentsSize:], csr.signature) {
		return errors.New("the CSR's trailing signature is not the one it unpacks to")
	}
	if csr.hashAlgoID > 0xffff {
		return fmt.Errorf("hash algorithm %#x is not a TPM algorithm", csr.hashAlgoID)
	}
	csrHash, err := gotpm2.TPMIAlgHash(csr.hashAlgoID).Hash()
	if err != nil {
		return fmt.Errorf("CSR hash algorithm: %w", err)
	}
	if err := verifyTPMKeySignature(idevid, csrHash, signed, csr.signature, false); err != nil {
		return fmt.Errorf("CSR signature by the IDevID: %w", err)
	}

	// The certification: a TPM-generated TPMS_ATTEST of type certify, naming
	// exactly the IDevID's public area, signed by the IAK in its own scheme.
	info, err := gotpm2.Unmarshal[gotpm2.TPMSAttest](csr.certifyInfo)
	if err != nil {
		return fmt.Errorf("certify info: %w", err)
	}
	if info.Magic != gotpm2.TPMGeneratedValue || info.Type != gotpm2.TPMSTAttestCertify {
		return errors.New("certify info is not a TPM-generated certification")
	}
	certified, err := info.Attested.Certify()
	if err != nil {
		return err
	}
	idevidName, err := gotpm2.ObjectName(idevid)
	if err != nil {
		return err
	}
	if !bytes.Equal(certified.Name.Buffer, idevidName.Buffer) {
		return errors.New("the IAK certified some other key than the CSR's IDevID")
	}
	certifyHash, err := tpmSchemeHash(iak)
	if err != nil {
		return fmt.Errorf("IAK signing scheme: %w", err)
	}
	if err := verifyTPMKeySignature(iak, certifyHash, csr.certifyInfo, csr.certifySig, true); err != nil {
		return fmt.Errorf("certification signature by the IAK: %w", err)
	}
	return nil
}

// tpmSchemeHash is the hash of a signing key's declared scheme.
func tpmSchemeHash(area *gotpm2.TPMTPublic) (crypto.Hash, error) {
	var alg gotpm2.TPMIAlgHash
	switch area.Type {
	case gotpm2.TPMAlgRSA:
		params, err := area.Parameters.RSADetail()
		if err != nil {
			return 0, err
		}
		switch params.Scheme.Scheme {
		case gotpm2.TPMAlgRSASSA:
			scheme, err := params.Scheme.Details.RSASSA()
			if err != nil {
				return 0, err
			}
			alg = scheme.HashAlg
		case gotpm2.TPMAlgRSAPSS:
			scheme, err := params.Scheme.Details.RSAPSS()
			if err != nil {
				return 0, err
			}
			alg = scheme.HashAlg
		default:
			return 0, fmt.Errorf("RSA scheme %v", params.Scheme.Scheme)
		}
	case gotpm2.TPMAlgECC:
		params, err := area.Parameters.ECCDetail()
		if err != nil {
			return 0, err
		}
		if params.Scheme.Scheme != gotpm2.TPMAlgECDSA {
			return 0, fmt.Errorf("ECC scheme %v", params.Scheme.Scheme)
		}
		scheme, err := params.Scheme.Details.ECDSA()
		if err != nil {
			return 0, err
		}
		alg = scheme.HashAlg
	default:
		return 0, fmt.Errorf("key type %v", area.Type)
	}
	return alg.Hash()
}

// verifyTPMKeySignature checks sig over hash(message) with the key a public
// area holds, in the area's declared RSA scheme (either, for a key that
// declares none). An ECDSA signature is ASN.1 DER, or r||s when rawECDSA is
// set, as the TPM's own TPMS_SIGNATURE_ECC carries it.
func verifyTPMKeySignature(area *gotpm2.TPMTPublic, hash crypto.Hash, message, sig []byte, rawECDSA bool) error {
	key, err := gotpm2.Pub(*area)
	if err != nil {
		return err
	}
	h := hash.New()
	h.Write(message)
	digest := h.Sum(nil)

	switch pub := key.(type) {
	case *rsa.PublicKey:
		params, err := area.Parameters.RSADetail()
		if err != nil {
			return err
		}
		pss := func() error {
			return rsa.VerifyPSS(pub, hash, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto})
		}
		switch params.Scheme.Scheme {
		case gotpm2.TPMAlgRSASSA:
			return rsa.VerifyPKCS1v15(pub, hash, digest, sig)
		case gotpm2.TPMAlgRSAPSS:
			return pss()
		case gotpm2.TPMAlgNull:
			if rsa.VerifyPKCS1v15(pub, hash, digest, sig) == nil {
				return nil
			}
			return pss()
		default:
			return fmt.Errorf("RSA scheme %v", params.Scheme.Scheme)
		}
	case *ecdsa.PublicKey:
		if !rawECDSA {
			if !ecdsa.VerifyASN1(pub, digest, sig) {
				return errors.New("ECDSA signature does not verify")
			}
			return nil
		}
		if len(sig) == 0 || len(sig)%2 != 0 {
			return fmt.Errorf("raw ECDSA signature of %d bytes", len(sig))
		}
		r := new(big.Int).SetBytes(sig[:len(sig)/2])
		s := new(big.Int).SetBytes(sig[len(sig)/2:])
		if !ecdsa.Verify(pub, digest, r, s) {
			return errors.New("ECDSA signature does not verify")
		}
		return nil
	default:
		return fmt.Errorf("unexpected key type %T", key)
	}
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
// and PCRs, whose PCR digest is SHA-256 over the reported PCR values in
// index order, each exactly one digest of the bank, signed by the IAK.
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

	// Each reported value must be exactly one digest of the selected bank:
	// hashing values of any other length could still be made to match.
	bankHash, err := gotpm2.TPMIAlgHash(bankAlg).Hash()
	if err != nil {
		return err
	}
	digest := sha256.New()
	for _, i := range want {
		value, ok := pcrValues[i]
		if !ok {
			return fmt.Errorf("PCR %d is selected but not reported", i)
		}
		if len(value) != bankHash.Size() {
			return fmt.Errorf("PCR %d value is %d bytes, a %s digest is %d", i, len(value), bank, bankHash.Size())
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

// The phone's fixtures for a TPM with no EK certificate: the result it reads
// when the desktop answers without ekCert, or the JSON-RPC error object it
// reads when the desktop refuses. xkey-android pins one of the two.
const (
	tcgNoEKResultFixture = "remote.getTCGCSRIDevID.result.without-ekCert.json"
	tcgNoEKErrorFixture  = "remote.getTCGCSRIDevID.error.without-ekCert.json"
)

var (
	// errPhoneExpectsNoEKResult: the phone's fixture records a result where
	// the desktop refuses.
	errPhoneExpectsNoEKResult = errors.New("the phone expects a result without ekCert, the desktop answers with an error")
	// errPhoneExpectsNoEKError: the phone's fixture records a refusal where
	// the desktop answers with a result, or another refusal.
	errPhoneExpectsNoEKError = errors.New("the phone expects a refusal the desktop does not answer with")
	// errNoEKMemberShape: both answer with a result of the same members, but
	// the phone cannot read one of the desktop's.
	errNoEKMemberShape = errors.New("a member of the desktop's result has another shape than the phone's")
	// errNoEKFixture: the fixtures do not say what the phone expects.
	errNoEKFixture = errors.New("the phone's fixtures must record exactly one answer for a TPM with no EK certificate")
)

// compareNoEKAnswer compares the desktop's answer to remote.getTCGCSRIDevID
// on a TPM with no EK certificate with the one the phone's fixtures in dir
// record. It returns nil only when both are a result of the same members, each
// of the same type and shape, or both are the same refusal.
func compareNoEKAnswer(dir string, resp *tcgWireResponse) error {
	result, resultErr := os.ReadFile(filepath.Join(dir, tcgNoEKResultFixture))
	refusal, refusalErr := os.ReadFile(filepath.Join(dir, tcgNoEKErrorFixture))
	for _, err := range []error{resultErr, refusalErr} {
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	if (resultErr == nil) == (refusalErr == nil) {
		return errNoEKFixture
	}

	if refusalErr == nil {
		var want tcgwiretest.Error
		if err := json.Unmarshal(refusal, &want); err != nil {
			return fmt.Errorf("%w: %s: %w", errNoEKFixture, tcgNoEKErrorFixture, err)
		}
		if resp.Error == nil {
			return fmt.Errorf("%w: it answers with a result", errPhoneExpectsNoEKError)
		}
		if resp.Error.Code != want.Code || resp.Error.Message != want.Message {
			return fmt.Errorf("%w: got %d %q, want %d %q", errPhoneExpectsNoEKError,
				resp.Error.Code, resp.Error.Message, want.Code, want.Message)
		}
		return nil
	}

	if resp.Error != nil {
		return fmt.Errorf("%w: %d %q", errPhoneExpectsNoEKResult, resp.Error.Code, resp.Error.Message)
	}
	var want, got map[string]json.RawMessage
	if err := json.Unmarshal(result, &want); err != nil {
		return fmt.Errorf("%w: %s: %w", errNoEKFixture, tcgNoEKResultFixture, err)
	}
	if err := json.Unmarshal(resp.Result, &got); err != nil {
		return err
	}
	wantMembers, gotMembers := slices.Sorted(maps.Keys(want)), slices.Sorted(maps.Keys(got))
	if !slices.Equal(wantMembers, gotMembers) {
		return fmt.Errorf("the desktop's result has the members %v, the phone's %v", gotMembers, wantMembers)
	}
	for _, member := range wantMembers {
		wantShape, err := shapeOfJSON(want[member])
		if err != nil {
			return fmt.Errorf("%w: %s: %s: %w", errNoEKFixture, tcgNoEKResultFixture, member, err)
		}
		gotShape, err := shapeOfJSON(got[member])
		if err != nil {
			return fmt.Errorf("%s: %w", member, err)
		}
		if !reflect.DeepEqual(wantShape, gotShape) {
			return fmt.Errorf("%w: %s is %v, the phone's %v", errNoEKMemberShape, member, gotShape, wantShape)
		}
	}
	return nil
}

// TestCompareNoEKAnswer proves the comparison fails when one side expects a
// result and the other a refusal, in both directions, and passes only when
// they agree. The result is the phone's pinned fixture; the refusals are
// inputs made up for this test, since xkey-android pins none.
func TestCompareNoEKAnswer(t *testing.T) {
	pinned, err := os.ReadFile(filepath.Join(tcgFixtureDir, tcgNoEKResultFixture))
	require.NoError(t, err)
	withEK, err := os.ReadFile(filepath.Join(tcgFixtureDir, "remote.getTCGCSRIDevID.result.json"))
	require.NoError(t, err)
	refusal := []byte(`{"code":-32010,"message":"no EK"}`)
	answerResult := &tcgWireResponse{Result: pinned}
	answerRefusal := &tcgWireResponse{Error: &tcgwiretest.Error{Code: -32010, Message: "no EK"}}

	for _, tt := range []struct {
		name            string
		result, refusal []byte
		resp            *tcgWireResponse
		wantErr         error
	}{
		{"phone expects a result, desktop answers with one", pinned, nil, answerResult, nil},
		{"phone expects a result, desktop refuses", pinned, nil, answerRefusal, errPhoneExpectsNoEKResult},
		{"phone expects the refusal, desktop refuses", nil, refusal, answerRefusal, nil},
		{"phone expects a refusal, desktop answers with a result", nil, refusal, answerResult, errPhoneExpectsNoEKError},
		{"phone expects another code", nil, []byte(`{"code":-32009,"message":"no EK"}`), answerRefusal, errPhoneExpectsNoEKError},
		{"phone expects another message", nil, []byte(`{"code":-32010,"message":"other"}`), answerRefusal, errPhoneExpectsNoEKError},
		{"no fixture", nil, nil, answerRefusal, errNoEKFixture},
		{"both fixtures", pinned, refusal, answerRefusal, errNoEKFixture},
		{"refusal fixture is not JSON", nil, []byte("x"), answerRefusal, errNoEKFixture},
		{"result fixture is not JSON", []byte("x"), nil, answerResult, errNoEKFixture},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			if tt.result != nil {
				require.NoError(t, os.WriteFile(filepath.Join(dir, tcgNoEKResultFixture), tt.result, 0o600))
			}
			if tt.refusal != nil {
				require.NoError(t, os.WriteFile(filepath.Join(dir, tcgNoEKErrorFixture), tt.refusal, 0o600))
			}
			err := compareNoEKAnswer(dir, tt.resp)
			if tt.wantErr == nil {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, tt.wantErr)
		})
	}

	t.Run("desktop's result has an ekCert the phone's has not", func(t *testing.T) {
		require.Error(t, compareNoEKAnswer(tcgFixtureDir, &tcgWireResponse{Result: withEK}))
	})
}

// TestCompareNoEKAnswer_MemberShape proves the comparison reads past the
// names of the members. The results are inputs made up for this test.
func TestCompareNoEKAnswer_MemberShape(t *testing.T) {
	const phone = `{"csr":"AA==","count":1,"info":{"bank":"sha256"},"pcrs":[0,1]}`
	for _, tt := range []struct {
		name, desktop string
		wantErr       error
	}{
		{"other values", `{"pcrs":[7],"info":{"bank":"sha1"},"count":2,"csr":"BB=="}`, nil},
		{"a number for a string", `{"csr":1,"count":1,"info":{"bank":"sha256"},"pcrs":[0,1]}`, errNoEKMemberShape},
		{"null for a string", `{"csr":null,"count":1,"info":{"bank":"sha256"},"pcrs":[0,1]}`, errNoEKMemberShape},
		{"a string for a number", `{"csr":"AA==","count":"1","info":{"bank":"sha256"},"pcrs":[0,1]}`, errNoEKMemberShape},
		{"another member inside an object", `{"csr":"AA==","count":1,"info":{"alg":"sha256"},"pcrs":[0,1]}`, errNoEKMemberShape},
		{"another type inside an object", `{"csr":"AA==","count":1,"info":{"bank":11},"pcrs":[0,1]}`, errNoEKMemberShape},
		{"an array of strings for one of numbers", `{"csr":"AA==","count":1,"info":{"bank":"sha256"},"pcrs":["0"]}`, errNoEKMemberShape},
	} {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.WriteFile(filepath.Join(dir, tcgNoEKResultFixture), []byte(phone), 0o600))
			require.ErrorIs(t, compareNoEKAnswer(dir, &tcgWireResponse{Result: json.RawMessage(tt.desktop)}), tt.wantErr)
		})
	}
}

// assertNoEKRefusalMatchesPhone checks the desktop's refusal of
// remote.getTCGCSRIDevID on a TPM with no EK certificate, and compares it
// with the phone's fixture for that case.
//
// The two sides do not agree today: the ruling of 2026-12-17 makes the
// desktop refuse with -32010 ATTESTATION_UNSUPPORTED, and the pinned
// xkey-android revision still records a result. The comparison therefore has
// to report exactly that difference. It fails on any other one, and as soon
// as xkey-android's refusal is pinned: then require no error here.
func assertNoEKRefusalMatchesPhone(t *testing.T, resp *tcgWireResponse, codes map[string]int) {
	t.Helper()
	require.NotNil(t, resp.Error, "a TPM with no EK certificate must be refused")
	assert.Empty(t, resp.Result, "a refusal carries no result")
	assert.Equal(t, codes["ATTESTATION_UNSUPPORTED"], resp.Error.Code,
		"the refusal must be the phone's ATTESTATION_UNSUPPORTED")
	require.ErrorIs(t, compareNoEKAnswer(tcgFixtureDir, resp), errPhoneExpectsNoEKResult,
		"the known difference between the phone's fixture and the desktop has changed")
}

// tcgEnrollmentTPM is enrollmentTPM for the external test package: a
// provisioned simulator-backed TPM, opened by the production OpenTPMEnroller
// over a persistent store, that owns a complete device identity once
// publishEK runs: an EK with a certificate the CA can see, the IAK that
// Provision creates, and an IDevID minted on top of both.
//
// closeTPM closes that TPM, and reopen opens it again through
// OpenTPMEnroller over the same store, whose certificates it must read back.
// openAsRelay opens the same provisioned simulator with the parameters of an
// attestation path of the relay, over the persistent store under a
// directory: a fresh one holds no EK certificate, so the EK certificate
// lookup is NV RAM's, in which no EK certificate index has been defined.
func tcgEnrollmentTPM(t *testing.T) (
	tpm sdktpm2.TrustedPlatformModule,
	closeTPM func(),
	reopen func() sdktpm2.TrustedPlatformModule,
	publishEK func() *x509.Certificate,
	openAsRelay func(*xkms.TPMParams, string) sdktpm2.TrustedPlatformModule,
) {
	t.Helper()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))

	sim, err := sdktpm2.OpenSimulator()
	require.NoError(t, err, "TPM simulator must be available; build with -tags tpm_simulator")
	// Release the process-global simulator on every exit path. A cleanup
	// registered only after the fixture finished would be skipped when an
	// earlier require fails, and the next simulator test would block on the
	// simulator lock until the test binary times out.
	t.Cleanup(func() { assert.NoError(t, sim.Close(), "closing the TPM simulator") })

	// The enrollment TPM is the relay's, opened by the production
	// OpenTPMEnroller over the relay's persistent store, with only its TPM
	// constructor pointed at the simulator, which it provisions the first
	// time. lastParams is what the last open built, store included.
	var lastParams *xkms.TPMParams
	pairing.SetNewEnrollerTPM(t, func(params *xkms.TPMParams) (xkms.TrustedPlatformModule, error) {
		require.NotNil(t, params.CertStore, "OpenTPMEnroller must open the TPM over a certificate store")
		params.Transport = sim.Transport()
		params.Logger = logger
		lastParams = params
		opened, err := sdktpm2.NewTPM2(params)
		if errors.Is(err, sdktpm2.ErrNotInitialized) && opened != nil {
			err = opened.Provision(nil)
		}
		return opened, err
	})
	// OpenTPMEnroller refuses a device node that does not exist; the
	// simulator's transport is what is opened.
	device := filepath.Join(t.TempDir(), "tpmrm0")
	require.NoError(t, os.WriteFile(device, nil, 0o600))
	storeDir := filepath.Join(t.TempDir(), "tpm")
	openEnroller := func() (sdktpm2.TrustedPlatformModule, func()) {
		t.Helper()
		enroller, err := pairing.OpenTPMEnroller(&pairing.TPMEnrollerConfig{Device: device, StoreDir: storeDir, Logger: logger})
		require.NoError(t, err, "OpenTPMEnroller must open the provisioned simulator")
		opened, ok := enroller.(sdktpm2.TrustedPlatformModule)
		require.True(t, ok, "OpenTPMEnroller must hand back the TPM")
		closed := false
		closeIt := func() {
			if !closed {
				closed = true
				assert.NoError(t, enroller.Close(), "closing the enrollment TPM")
			}
		}
		t.Cleanup(closeIt)
		return opened, closeIt
	}
	tpm, closeTPM = openEnroller()
	reopen = func() sdktpm2.TrustedPlatformModule {
		t.Helper()
		reopened, _ := openEnroller()
		return reopened
	}

	// openAsRelay opens the simulator as initTPMForAttestation (cmd/xkey,
	// out of reach of this package) opens the host TPM: with the parameters
	// of one of its paths, over the persistent store under dir, whose
	// certificate store keeps the IAK and IDevID certificates the pkg/tpm2
	// defaults name no NV handle for.
	openAsRelay = func(params *xkms.TPMParams, dir string) sdktpm2.TrustedPlatformModule {
		t.Helper()
		require.Nil(t, params.CertStore, "the relay's parameters carry no store of their own")
		params.Transport = sim.Transport()
		params.Logger = logger
		relayTPM, err := tpmparams.OpenStored(params, dir, sdktpm2.NewTPM2)
		if relayTPM != nil {
			t.Cleanup(func() { assert.NoError(t, relayTPM.Close(), "closing the relay's TPM") })
		}
		require.NoError(t, err, "the provisioned simulator must open with the relay's parameters")
		require.NotNil(t, params.CertStore, "the relay's TPM must open over a certificate store")
		return relayTPM
	}

	// The simulator has no manufacturer EK certificate in NV RAM, so the
	// relay's certificate store, where the TPM looks after NV RAM, stands in
	// for the manufacturer. A CSR without an EK certificate is not a CSR a CA
	// can act on, so this is required, not convenience.
	certStore := lastParams.CertStore

	// publishEK plays the manufacturer: its CA issues an EK certificate over
	// the TPM's real EK public key, the certificate store publishes it, and
	// the TPM mints the IDevID that the CSR binds to the IAK. Until it runs
	// the TPM has no EK certificate, so a caller can first drive a request
	// through the real SDK's empty certificate store.
	publishEK = func() *x509.Certificate {
		t.Helper()
		ekPub, err := tpm.EKRSA()
		require.NoError(t, err, "the provisioned EK must be readable")
		ekAttrs, err := tpm.EKAttributes()
		require.NoError(t, err)
		root, rootKey := tcgManufacturerCA(t)
		require.NoError(t, certStore.Save(ekAttrs, tcgManufacturerEKCert(t, ekPub, root, rootKey)))

		ekCert, err := tpm.EKCertificate()
		require.NoError(t, err, "the bridge reads the EK certificate through the TPM")

		iakAttrs, err := tpm.IAKAttributes()
		require.NoError(t, err, "provisioning must leave a usable IAK behind")

		_, _, err = tpm.CreateIDevID(iakAttrs, ekCert, nil)
		require.NoError(t, err, "the TPM must be able to mint an IDevID")
		return root
	}
	return tpm, closeTPM, reopen, publishEK, openAsRelay
}

// tcgManufacturerEKCert issues, from a manufacturer CA, a certificate over
// the TPM's real EK public key, standing in for the certificate a TPM vendor
// ships in NV RAM.
func tcgManufacturerEKCert(t *testing.T, pub crypto.PublicKey, issuer *x509.Certificate, issuerKey crypto.Signer) *x509.Certificate {
	t.Helper()

	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "test-ek"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageKeyEncipherment,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, pub, issuerKey)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// tcgManufacturerCA returns a self-signed test TPM manufacturer root and its
// key. Every call makes a new key under the same name, so a second CA is an
// impostor whose certificates differ from the real root's only in signature.
func tcgManufacturerCA(t *testing.T) (*x509.Certificate, crypto.Signer) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{Organization: []string{"Test TPM Manufacturer"}, CommonName: "test manufacturer EK root"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert, key
}

// verifyEKCertAsPhone is the phone's check of a received EK certificate: it
// must chain to the manufacturer root the phone trusts before the phone
// encrypts a credential challenge to its key. An EK certificate carries no
// extended key usage, so any is accepted.
func verifyEKCertAsPhone(ekCert, manufacturerRoot *x509.Certificate) error {
	roots := x509.NewCertPool()
	roots.AddCert(manufacturerRoot)
	_, err := ekCert.Verify(x509.VerifyOptions{
		Roots:     roots,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
	return err
}

// tcgNilEKCertTPM is the software TPM as a TPMEnroller that reports no EK
// certificate without an error. The SDK's own report of an empty certificate
// store is driven through the real simulator-backed TPM instead.
type tcgNilEKCertTPM struct{ pairing.TPMEnroller }

func (tcgNilEKCertTPM) EKCertificate() (*x509.Certificate, error) {
	return nil, nil
}

// TestBridge_TCGEnrollmentInterop_PairedOverTCP drives the desktop's four
// enrollment handlers exactly as xkey-android does: the handset pairs with
// the desktop over TCP, then dials the desktop's relay as the Noise
// initiator, pinning the desktop key it stored, and sends the requests in
// the phone's message shapes through the Noise session to a bridge whose
// BridgeConfig.TPM is a software TPM.
func TestBridge_TCGEnrollmentInterop_PairedOverTCP(t *testing.T) {
	verifyTCGFixtureChecksums(t)
	if !tcgNoiseOutsideFIPS(t) {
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

	// Every result the phone reads, including the variant a live simulator
	// cannot produce here (a store that did not happen), is exactly what the
	// desktop's result types write. The pinned result for a TPM with no EK
	// certificate is not one the desktop sends: that case is driven below.
	assertDesktopWritesFixture(t, result(getCSR), &pairingproto.RemoteGetTCGCSRIDevIDResult{})
	assertDesktopWritesFixture(t, result(activate), &pairingproto.RemoteActivateCredentialResult{})
	assertDesktopWritesFixture(t, result(getQuote), &pairingproto.RemoteGetAttestationQuoteResult{})
	assertDesktopWritesFixture(t, result(storeCerts), &pairingproto.RemoteStoreEnrollmentCertsResult{})
	assertDesktopWritesFixture(t, storeCerts+".result.not-stored.json", &pairingproto.RemoteStoreEnrollmentCertsResult{})
	notStored, err := json.Marshal(&pairingproto.RemoteStoreEnrollmentCertsResult{Stored: false})
	require.NoError(t, err)
	assertFixtureBytesEqual(t, storeCerts+".result.not-stored.json", notStored)

	// Pairing: `xkey device pair` over TCP. The record it writes and the
	// desktop key the handset stores are all the enrollment starts from.
	handset := newTCGHandset(t)
	desktop := pairOverTCP(t, handset)

	// The enrollment connection is a run of `xkey device relay` from that
	// record. The handset dials it and pins the desktop key it stored at
	// pairing; the relay pins the handset key and attested identity the
	// record holds.
	tpm, closeTPM, reopen, publishEK, openAsRelay := tcgEnrollmentTPM(t)
	bridge, err := pairing.NewBridge(tcgNoXKMSClient{}, &pairing.BridgeConfig{Logger: interopLogger(), TPM: tpm})
	require.NoError(t, err)
	device := connectPaired(t, handset, startTCGRelay(t, desktop, handset, bridge))

	// 0. Before the manufacturer's EK certificate is published, the real
	// SDK's certificate store has none: whatever error the SDK returns for
	// that, the desktop must refuse remote.getTCGCSRIDevID with -32010
	// ATTESTATION_UNSUPPORTED (Tenant ruling 2026-12-17), not -32009.
	resp := device.call(getCSR, phoneRequest(t, request(getCSR), nil))
	require.NotNil(t, resp.Error, "a TPM with no EK certificate must refuse %s", getCSR)
	assert.Empty(t, resp.Result)
	assert.Equal(t, -32010, resp.Error.Code, "the real SDK's empty certificate store must reach the phone as -32010")
	assert.Equal(t, codes["ATTESTATION_UNSUPPORTED"], resp.Error.Code)
	assert.Equal(t, "the TPM has no endorsement key certificate", resp.Error.Message)
	assertNoEKRefusalMatchesPhone(t, resp, codes)

	// The relay opens the host TPM over its persistent store, whose
	// certificate store holds no EK certificate, so its EK certificate lookup
	// is NV RAM's. Opened that way, each with the parameters of a path the
	// relay takes, the provisioned simulator, which has no EK certificate
	// index defined, must be refused alike.
	for _, relayTPM := range []struct {
		name   string
		params *xkms.TPMParams
	}{
		// The enrollment TPM (OpenTPMEnroller) over an empty store is the
		// TPM step 0 refused.
		// --tpm-enrollment with attestation mode auto or tpm2: the bridge
		// shares the TPM initTPMForAttestation opened, with the configured
		// --tpm-pcr-bank.
		{"attestation TPM (initTPMForAttestation), default PCR bank", tpmparams.Host("", pairing.DefaultTPMEnrollerHash, "", nil)},
		{"attestation TPM (initTPMForAttestation), --tpm-pcr-bank sha256", tpmparams.Host("", pairing.DefaultTPMEnrollerHash, "sha256", nil)},
	} {
		relayBridge, err := pairing.NewBridge(tcgNoXKMSClient{}, &pairing.BridgeConfig{Logger: interopLogger(), TPM: openAsRelay(relayTPM.params, t.TempDir())})
		require.NoError(t, err)
		relayPhone := connectPaired(t, handset, startTCGRelay(t, desktop, handset, relayBridge))
		resp := relayPhone.call(getCSR, phoneRequest(t, request(getCSR), nil))
		require.NotNil(t, resp.Error, "%s: a TPM with no EK certificate index must refuse %s", relayTPM.name, getCSR)
		assert.Empty(t, resp.Result)
		assert.Equal(t, -32010, resp.Error.Code, "%s: a missing NV EK certificate must reach the phone as -32010", relayTPM.name)
		assert.Equal(t, "the TPM has no endorsement key certificate", resp.Error.Message, relayTPM.name)
		assertNoEKRefusalMatchesPhone(t, resp, codes)
	}
	manufacturerRoot := publishEK()

	// 1. remote.getTCGCSRIDevID: the phone's CA receives the CSR, the EK
	// certificate and both public areas, and enrolls from what the signed
	// CSR itself carries: the loose fields must be the CSR's own.
	resp = device.call(getCSR, phoneRequest(t, request(getCSR), nil))
	require.Nil(t, resp.Error, "a bridge with a TPM must answer %s", getCSR)
	assertFixtureShape(t, result(getCSR), resp.Result)
	csrDER := phoneMember[[]byte](t, resp, "csr")
	parsedCSR, err := sdktpm2.UnmarshalIDevIDCSR(csrDER)
	require.NoError(t, err, "the CSR must parse as a TCG-CSR-IDEVID")
	csr, err := sdktpm2.UnpackIDevIDCSR(parsedCSR)
	require.NoError(t, err, "the CSR must unpack into its TCG fields")
	require.Equal(t, phoneMember[[]byte](t, resp, "ekCert"), csr.CsrContents.EkCert, "ekCert must be the EK certificate inside the CSR")
	require.Equal(t, phoneMember[[]byte](t, resp, "iakPublicKey"), csr.CsrContents.AttestPub, "iakPublicKey must be the IAK public area inside the CSR")
	require.Equal(t, phoneMember[[]byte](t, resp, "idevidPublicKey"), csr.CsrContents.SigningPub, "idevidPublicKey must be the IDevID public area inside the CSR")
	require.NoError(t, verifyCSRAsCA(tcgCSR{
		raw:         csrDER,
		hashAlgoID:  csr.CsrContents.HashAlgoId,
		signature:   csr.Signature,
		iakArea:     csr.CsrContents.AttestPub,
		idevidArea:  csr.CsrContents.SigningPub,
		certifyInfo: csr.CsrContents.SgnCertifyInfo,
		certifySig:  csr.CsrContents.SgnCertifyInfoSig,
	}), "the CSR must be signed by its IDevID, which its IAK must have certified")
	ekCert, err := x509.ParseCertificate(csr.CsrContents.EkCert)
	require.NoError(t, err, "the EK certificate must be DER the phone can parse")
	// The phone trusts the EK only once its certificate chains to the
	// manufacturer's root; a certificate over the same EK under the same
	// issuer name, signed by any other key, must not pass that check.
	require.NoError(t, verifyEKCertAsPhone(ekCert, manufacturerRoot),
		"the EK certificate must verify against the manufacturer root before the phone challenges its key")
	impostorRoot, impostorKey := tcgManufacturerCA(t)
	require.Equal(t, manufacturerRoot.RawSubject, impostorRoot.RawSubject)
	require.Error(t, verifyEKCertAsPhone(tcgManufacturerEKCert(t, ekCert.PublicKey, impostorRoot, impostorKey), manufacturerRoot),
		"an EK certificate not signed by the manufacturer root must fail the phone's check")
	iakPub := publicKeyFromArea(t, csr.CsrContents.AttestPub)
	idevidPub := publicKeyFromArea(t, csr.CsrContents.SigningPub)

	// 2. remote.activateCredential: a fresh TPM2_MakeCredential challenge to
	// the EK the CSR names, bound to the Name of the CSR's IAK.
	iakArea, err := gotpm2.Unmarshal[gotpm2.TPMTPublic](csr.CsrContents.AttestPub)
	require.NoError(t, err)
	iakName, err := gotpm2.ObjectName(iakArea)
	require.NoError(t, err)
	credentialBlob, encryptedSecret, secret := newCredentialChallenge(t, ekCert.PublicKey, iakName.Buffer)
	activateParams := phoneRequest(t, request(activate), map[string]interface{}{
		"credentialBlob":  credentialBlob,
		"encryptedSecret": encryptedSecret,
	})
	resp = device.call(activate, activateParams)
	require.Nil(t, resp.Error, "the TPM holding the EK and IAK must answer the challenge")
	assertFixtureShape(t, result(activate), resp.Result)
	assert.Equal(t, secret, phoneMember[[]byte](t, resp, "decryptedSecret"), "the recovered secret must be the challenge's secret")

	// 3. remote.getAttestationQuote over a fresh nonce.
	nonce := make([]byte, 32)
	_, err = rand.Read(nonce)
	require.NoError(t, err)
	quoteParams := phoneRequest(t, request(getQuote), map[string]interface{}{"nonce": nonce})
	resp = device.call(getQuote, quoteParams)
	require.Nil(t, resp.Error, "a bridge with a TPM must produce a quote")
	assertFixtureShape(t, result(getQuote), resp.Result)
	quotePCRBank := phoneMember[string](t, resp, "pcrBank")
	assert.Equal(t, nonce, phoneMember[[]byte](t, resp, "nonce"))
	var quoteReq pairingproto.RemoteGetAttestationQuoteParams
	require.NoError(t, json.Unmarshal(quoteParams, &quoteReq))
	require.NotEmpty(t, quoteReq.PCRIndices)
	assert.Equal(t, quoteReq.PCRBank, quotePCRBank, "the quote must be over the requested bank")
	assert.NoError(t, verifyQuoteOverNonce(phoneMember[[]byte](t, resp, "quoted"), phoneMember[[]byte](t, resp, "signature"),
		iakPub, nonce, quotePCRBank, quoteReq.PCRIndices, phoneMember[map[int][]byte](t, resp, "pcrValues")),
		"the quote must select the requested bank and PCRs and verify over the fresh nonce with the CSR's IAK")

	// 4. remote.storeEnrollmentCerts: the phone's CA, having verified the CSR,
	// the credential activation and the quote, issues both certificates over
	// the keys the CSR attests to, and the desktop stores them.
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
	resp = device.call(storeCerts, storeParams)
	require.Nil(t, resp.Error, "the desktop must store the CA's certificates")
	assertFixtureShape(t, result(storeCerts), resp.Result)
	assert.True(t, phoneMember[bool](t, resp, "stored"))
	iakSum, idevidSum := sha256.Sum256(iakDER), sha256.Sum256(idevidDER)
	assert.Equal(t, hex.EncodeToString(iakSum[:]), phoneMember[string](t, resp, "iakCertFingerprint"), "iakCertFingerprint must be the IAK certificate's")
	assert.Equal(t, hex.EncodeToString(idevidSum[:]), phoneMember[string](t, resp, "idevidCertFingerprint"), "idevidCertFingerprint must be the IDevID certificate's")

	// The relay's TPM keeps both certificates in its persistent store: the
	// TPM the relay enrolled through reads them back (and, at the end of
	// this test, so does the TPM OpenTPMEnroller reopens over that store).
	readBackPair := func(name string, reader sdktpm2.TrustedPlatformModule) {
		t.Helper()
		readIAK, err := reader.IAKCertificate()
		require.NoError(t, err, "%s: the stored IAK certificate must read back", name)
		assert.Equal(t, iakDER, readIAK.Raw, "%s: the IAK certificate must read back as stored", name)
		readIDevID, err := reader.IDevIDCertificate()
		require.NoError(t, err, "%s: the stored IDevID certificate must read back", name)
		assert.Equal(t, idevidDER, readIDevID.Raw, "%s: the IDevID certificate must read back as stored", name)
	}
	readBackPair("the relay's TPM", tpm)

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
	for _, relay := range []struct {
		name string
		cfg  *pairing.BridgeConfig
		code string
	}{
		{"no TPM", &pairing.BridgeConfig{Logger: interopLogger()}, "ATTESTATION_UNSUPPORTED"},
		{"TPM unreachable", &pairing.BridgeConfig{Logger: interopLogger(), TPMOpenErr: os.ErrPermission}, "ATTESTATION_FAILED"},
	} {
		noTPM, err := pairing.NewBridge(tcgNoXKMSClient{}, relay.cfg)
		require.NoError(t, err)
		noTPMPhone := connectPaired(t, handset, startTCGRelay(t, desktop, handset, noTPM))
		for _, method := range methods {
			resp := noTPMPhone.call(method, requests[method])
			require.NotNil(t, resp.Error, "%s: %s must fail", relay.name, method)
			assert.Empty(t, resp.Result)
			assert.Equal(t, codes[relay.code], resp.Error.Code, "%s: %s must answer %s", relay.name, method, relay.code)
		}
	}

	// A TPM with no EK certificate. The Tenant's ruling (2026-12-17): the
	// desktop refuses remote.getTCGCSRIDevID with -32010
	// ATTESTATION_UNSUPPORTED, whether the SDK reports the certificate as not
	// found or returns none, since a CSR without an EK certificate is not one
	// a CA can act on. Each refusal is compared with the phone's fixture for
	// the case (assertNoEKRefusalMatchesPhone).
	// The SDK's not-found error is driven through the real TPM in step 0;
	// a TPMEnroller that returns no certificate and no error is refused alike.
	for _, noEKTPM := range []struct {
		name string
		tpm  pairing.TPMEnroller
	}{
		{"no EK certificate", tcgNilEKCertTPM{TPMEnroller: tpm}},
	} {
		noEK, err := pairing.NewBridge(tcgNoXKMSClient{}, &pairing.BridgeConfig{Logger: interopLogger(), TPM: noEKTPM.tpm})
		require.NoError(t, err)
		noEKPhone := connectPaired(t, handset, startTCGRelay(t, desktop, handset, noEK))
		resp := noEKPhone.call(getCSR, requests[getCSR])
		require.NotNil(t, resp.Error, "%s: the desktop must refuse %s", noEKTPM.name, getCSR)
		assert.Empty(t, resp.Result)
		assert.Equal(t, codes["ATTESTATION_UNSUPPORTED"], resp.Error.Code,
			"%s: the desktop must refuse with ATTESTATION_UNSUPPORTED (-32010)", noEKTPM.name)
		assert.Equal(t, -32010, resp.Error.Code, "%s: the ruled code is -32010", noEKTPM.name)
		assert.Equal(t, "the TPM has no endorsement key certificate", resp.Error.Message, noEKTPM.name)
		assertNoEKRefusalMatchesPhone(t, resp, codes)
	}

	// A relay under any other desktop key is not the desktop the handset
	// paired with, even holding the same record: the paired handset refuses
	// it while processing the relay's second handshake message, before it
	// sends the third, so the impostor never completes a session.
	impostor := desktop.withNewKey(t)
	_, err = handset.dialRelay(t, startTCGRelay(t, impostor, handset, bridge), handset.desktopPub)
	require.ErrorIs(t, err, errTCGRelayKeyRefused,
		"the paired handset must refuse a desktop key other than the one it stored at the second handshake message")
	require.ErrorIs(t, err, bootstrap.ErrNoiseStaticKeyMismatch,
		"the refusal must be the handshake's pin check")
	// The same relay serves a handset that pins nothing, so the refusal
	// above is the handset's pin, not a broken relay.
	unpinned, err := handset.dialRelay(t, startTCGRelay(t, impostor, handset, bridge), nil)
	require.NoError(t, err)
	resp = unpinned.call(getCSR, requests[getCSR])
	require.Nil(t, resp.Error, "the impostor relay must serve a handset that does not pin it")

	// 5. A second store whose IDevID write fails keeps the first pair: the
	// TPM refuses an IDevID certificate over a key other than the IDevID's,
	// after the new IAK certificate was written, and the IAK slot is put
	// back. The TPM then reads back the first pair, and so does the TPM
	// OpenTPMEnroller reopens over the same store once this one is closed.
	resp = device.call(storeCerts, phoneRequest(t, request(storeCerts), map[string]interface{}{
		"iakCert":    issueEnrollmentCert(t, "iak", iakPub, caCert, caKey),
		"idevidCert": issueEnrollmentCert(t, "idevid", iakPub, caCert, caKey),
		"chain":      [][]byte{caDER},
	}))
	require.NotNil(t, resp.Error, "an IDevID certificate over the wrong key must not be stored")
	assert.Empty(t, resp.Result)
	readBackPair("the relay's TPM after a failed second store", tpm)
	closeTPM()
	readBackPair("the enrollment TPM reopened over its store", reopen())
}
