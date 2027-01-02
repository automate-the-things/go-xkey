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

package pairing

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	gotpm2 "github.com/google/go-tpm/tpm2"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mockTPMEnroller implements TPMEnroller with per-method configurable
// responses, and records the certificates handed to the Provision* methods
// so a test can assert exactly what reached "the TPM".
type mockTPMEnroller struct {
	ekCert    *x509.Certificate
	ekCertErr error

	iakAttrs    *xkms.KeyAttributes
	iakAttrsErr error

	idevidAttrs    *xkms.KeyAttributes
	idevidAttrsErr error

	csr    xkms.TCG_CSR_IDEVID
	csrErr error

	activateSecret []byte
	activateErr    error

	quote    xkms.Quote
	quoteErr error

	fixedProps    *xkms.PropertiesFixed
	fixedPropsErr error

	provisionIAKErr    error
	provisionIDevIDErr error
	provisionedIAK     *x509.Certificate
	provisionedIDevID  *x509.Certificate

	// storedIAK and storedIDevID are the certificates the TPM currently
	// holds: a successful Provision* replaces one, DeleteIAKCertificate
	// clears it, and the readers return it (errMockCertNotFound when nil).
	storedIAK    *x509.Certificate
	storedIDevID *x509.Certificate
	// failIDevIDCN fails ProvisionIDevIDCert only for a certificate with
	// this common name, so a rollback's re-store of the previous one works.
	failIDevIDCN string
}

// errMockCertNotFound is what the library answers for an empty slot.
var errMockCertNotFound = fmt.Errorf("mock: %w", xkms.ErrTPMIAKCertNotFound)

func (m *mockTPMEnroller) EKCertificate() (*x509.Certificate, error) { return m.ekCert, m.ekCertErr }
func (m *mockTPMEnroller) IAKAttributes() (*xkms.KeyAttributes, error) {
	return m.iakAttrs, m.iakAttrsErr
}
func (m *mockTPMEnroller) IDevIDAttributes() (*xkms.KeyAttributes, error) {
	return m.idevidAttrs, m.idevidAttrsErr
}
func (m *mockTPMEnroller) CreateTCG_CSR_IDEVID(*x509.Certificate, *xkms.KeyAttributes, *xkms.KeyAttributes) (xkms.TCG_CSR_IDEVID, error) {
	return m.csr, m.csrErr
}
func (m *mockTPMEnroller) ActivateCredential([]byte, []byte) ([]byte, error) {
	return m.activateSecret, m.activateErr
}
func (m *mockTPMEnroller) Quote([]uint, []byte) (xkms.Quote, error) {
	return m.quote, m.quoteErr
}
func (m *mockTPMEnroller) FixedProperties() (*xkms.PropertiesFixed, error) {
	return m.fixedProps, m.fixedPropsErr
}
func (m *mockTPMEnroller) ProvisionIAKCert(_ []byte, cert *x509.Certificate) error {
	m.provisionedIAK = cert
	if m.provisionIAKErr != nil {
		return m.provisionIAKErr
	}
	m.storedIAK = cert
	return nil
}
func (m *mockTPMEnroller) ProvisionIDevIDCert(_ []byte, cert *x509.Certificate) error {
	m.provisionedIDevID = cert
	if m.provisionIDevIDErr != nil {
		return m.provisionIDevIDErr
	}
	if m.failIDevIDCN != "" && cert.Subject.CommonName == m.failIDevIDCN {
		return errors.New("mock: IDevID write failed")
	}
	m.storedIDevID = cert
	return nil
}
func (m *mockTPMEnroller) IAKCertificate() (*x509.Certificate, error) {
	if m.storedIAK == nil {
		return nil, errMockCertNotFound
	}
	return m.storedIAK, nil
}
func (m *mockTPMEnroller) IDevIDCertificate() (*x509.Certificate, error) {
	if m.storedIDevID == nil {
		return nil, errMockCertNotFound
	}
	return m.storedIDevID, nil
}
func (m *mockTPMEnroller) DeleteIAKCertificate([]byte) error {
	m.storedIAK = nil
	return nil
}

var _ TPMEnroller = (*mockTPMEnroller)(nil)

// tpm2BPublicFromBytes builds a non-empty TPM2B_PUBLIC whose Bytes() returns
// exactly raw, without needing a well-formed TPMT_PUBLIC — publicArea only
// looks at whether Bytes() is empty.
func tpm2BPublicFromBytes(raw []byte) gotpm2.TPM2BPublic {
	return gotpm2.BytesAs2B[gotpm2.TPMTPublic, *gotpm2.TPMTPublic](raw)
}

// selfSignedTestCert builds a minimal self-signed certificate for use as
// fixture DER bytes; the tests here only need something that parses as
// valid X.509, not a real attestation chain.
func selfSignedTestCert(t *testing.T, cn string) *x509.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		BasicConstraintsValid: true,
		IsCA:                  true,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

func newTestBridgeWithTPM(t *testing.T, tpm TPMEnroller) *Bridge {
	t.Helper()
	b, err := NewBridge(&mockTransportClient{}, &BridgeConfig{
		Logger: testLogger(),
		TPM:    tpm,
	})
	require.NoError(t, err)
	return b
}

// untouchableTPM is a TPMEnroller whose every method fails the test: a
// handler that hands it to the TPM after its backend authorization should
// have refused the request is caught here, not in a later assertion.
type untouchableTPM struct {
	TPMEnroller
	t *testing.T
}

func (u untouchableTPM) touched(method string) {
	u.t.Fatalf("TPM %s called on a refused enrollment request", method)
}
func (u untouchableTPM) EKCertificate() (*x509.Certificate, error) {
	u.touched("EKCertificate")
	return nil, nil
}
func (u untouchableTPM) IAKAttributes() (*xkms.KeyAttributes, error) {
	u.touched("IAKAttributes")
	return nil, nil
}
func (u untouchableTPM) ActivateCredential([]byte, []byte) ([]byte, error) {
	u.touched("ActivateCredential")
	return nil, nil
}
func (u untouchableTPM) ProvisionIAKCert([]byte, *x509.Certificate) error {
	u.touched("ProvisionIAKCert")
	return nil
}

// enrollmentOperations lists the four host enrollment handlers with a request
// for each that names the given backend and is otherwise well formed.
func enrollmentOperations(t *testing.T, backend string) map[string]func(*Bridge) error {
	t.Helper()
	ctx := context.Background()
	marshal := func(v any) json.RawMessage {
		raw, err := json.Marshal(v)
		require.NoError(t, err)
		return raw
	}
	cert := selfSignedTestCert(t, "enrollment").Raw
	return map[string]func(*Bridge) error{
		"getTCGCSRIDevID": func(b *Bridge) error {
			_, err := b.handleGetTCGCSRIDevID(ctx, marshal(pairingproto.RemoteGetTCGCSRIDevIDParams{Backend: backend}))
			return err
		},
		"activateCredential": func(b *Bridge) error {
			_, err := b.handleActivateCredential(ctx, marshal(pairingproto.RemoteActivateCredentialParams{
				Backend: backend, CredentialBlob: []byte{1}, EncryptedSecret: []byte{2},
			}))
			return err
		},
		"getAttestationQuote": func(b *Bridge) error {
			_, err := b.handleGetAttestationQuote(ctx, marshal(pairingproto.RemoteGetAttestationQuoteParams{
				Backend: backend, PCRIndices: []int{0}, Nonce: []byte{3},
			}))
			return err
		},
		"storeEnrollmentCerts": func(b *Bridge) error {
			_, err := b.handleStoreEnrollmentCerts(ctx, marshal(pairingproto.RemoteStoreEnrollmentCertsParams{
				Backend: backend, IAKCert: cert, IDevIDCert: cert,
			}))
			return err
		},
	}
}

// A policy that denies tpm2 but permits another backend must refuse every
// host enrollment operation, whichever backend name the phone sends, before
// the TPM is touched: all four are served by the host TPM.
func TestEnrollmentOperations_PolicyDenyingTPM2RefusesEveryBackendName(t *testing.T) {
	for _, requested := range []string{"", BackendTPM2, "pkcs11"} {
		for name, op := range enrollmentOperations(t, requested) {
			t.Run(name+"/backend="+requested, func(t *testing.T) {
				b, err := NewBridge(&mockTransportClient{}, &BridgeConfig{
					Logger:          testLogger(),
					TPM:             untouchableTPM{t: t},
					AllowedBackends: []string{"pkcs11"},
					DeniedBackends:  []string{BackendTPM2},
				})
				require.NoError(t, err)
				require.True(t, b.isBackendAllowed("pkcs11"), "the policy under test must permit the other backend")

				err = op(b)
				require.Error(t, err)
				if requested == "pkcs11" {
					assert.ErrorIs(t, err, pairingproto.ErrBridgeInvalidParams)
				} else {
					assert.ErrorIs(t, err, pairingproto.ErrBridgeBackendDenied)
				}
			})
		}
	}
}

// policyDenialAudit records the policy denials the bridge audits and fails to
// write them with cryptoErr.
type policyDenialAudit struct {
	mockTPMAuditLogger
	cryptoErr error
	denials   []string
}

func (m *policyDenialAudit) LogCryptoOperation(op audit.OperationType, backend, _, _, _ string, success bool, err error, _ int64) error {
	if op == audit.OpPolicyDenied && !success && errors.Is(err, pairingproto.ErrBridgeBackendDenied) {
		m.denials = append(m.denials, backend)
	}
	return m.cryptoErr
}

// A policy that denies the host TPM is audited once for every enrollment
// request, whichever backend name the request carries: a conflicting name
// changes the answer, not the audit trail. A denial that cannot be audited
// fails the request with the audit error.
func TestEnrollmentOperations_HostTPMDenialIsAuditedForEveryBackendName(t *testing.T) {
	errAuditWrite := errors.New("audit store unavailable")
	for _, requested := range []string{"", BackendTPM2, "pkcs11"} {
		for name, op := range enrollmentOperations(t, requested) {
			for _, cryptoErr := range []error{nil, errAuditWrite} {
				t.Run(fmt.Sprintf("%s/backend=%s/auditErr=%v", name, requested, cryptoErr), func(t *testing.T) {
					auditLog := &policyDenialAudit{cryptoErr: cryptoErr}
					b, err := NewBridge(&mockTransportClient{}, &BridgeConfig{
						Logger:         testLogger(),
						TPM:            untouchableTPM{t: t},
						DeniedBackends: []string{BackendTPM2},
						AuditLogger:    auditLog,
					})
					require.NoError(t, err)

					err = op(b)
					switch {
					case cryptoErr != nil:
						require.ErrorIs(t, err, cryptoErr)
					case requested == "pkcs11":
						require.ErrorIs(t, err, pairingproto.ErrBridgeInvalidParams)
					default:
						require.ErrorIs(t, err, pairingproto.ErrBridgeBackendDenied)
					}
					assert.Equal(t, []string{BackendTPM2}, auditLog.denials)
				})
			}
		}
	}
}

// A request naming a backend other than tpm2 conflicts with the host TPM that
// would serve it and is refused before any TPM call, even under a policy that
// permits both backends.
func TestEnrollmentOperations_ConflictingBackendNameRefused(t *testing.T) {
	for name, op := range enrollmentOperations(t, "pkcs11") {
		t.Run(name, func(t *testing.T) {
			b := newTestBridgeWithTPM(t, untouchableTPM{t: t})
			require.True(t, b.isBackendAllowed("pkcs11"))
			require.True(t, b.isBackendAllowed(BackendTPM2))

			err := op(b)
			require.Error(t, err)
			assert.ErrorIs(t, err, pairingproto.ErrBridgeInvalidParams)
			assert.Contains(t, err.Error(), "pkcs11")
		})
	}
}

// --- certFingerprint ---

func TestCertFingerprint_Deterministic(t *testing.T) {
	cert := selfSignedTestCert(t, "fingerprint-test")

	fp1 := certFingerprint(cert)
	fp2 := certFingerprint(cert)
	assert.Equal(t, fp1, fp2)
	assert.Len(t, fp1, 64, "SHA-256 hex digest is 64 characters")
}

func TestCertFingerprint_DiffersByCertificate(t *testing.T) {
	a := selfSignedTestCert(t, "cert-a")
	b := selfSignedTestCert(t, "cert-b")
	assert.NotEqual(t, certFingerprint(a), certFingerprint(b))
}

// --- pcrSelection ---

func TestPCRSelection_ValidIndices(t *testing.T) {
	pcrs, err := pcrSelection([]int{0, 7, 23})
	require.NoError(t, err)
	assert.Equal(t, []uint{0, 7, 23}, pcrs)
}

func TestPCRSelection_Empty(t *testing.T) {
	pcrs, err := pcrSelection(nil)
	assert.Nil(t, pcrs)
	assert.ErrorIs(t, err, pairingproto.ErrBridgeInvalidParams)
}

func TestPCRSelection_NegativeIndex(t *testing.T) {
	pcrs, err := pcrSelection([]int{-1})
	assert.Nil(t, pcrs)
	assert.ErrorIs(t, err, pairingproto.ErrBridgeInvalidParams)
}

func TestPCRSelection_IndexTooLarge(t *testing.T) {
	pcrs, err := pcrSelection([]int{maxPCRIndex + 1})
	assert.Nil(t, pcrs)
	assert.ErrorIs(t, err, pairingproto.ErrBridgeInvalidParams)
}

func TestPCRSelection_BoundaryIndex(t *testing.T) {
	pcrs, err := pcrSelection([]int{maxPCRIndex})
	require.NoError(t, err)
	assert.Equal(t, []uint{maxPCRIndex}, pcrs)
}

// --- pcrBankName ---

func TestPCRBankName_KnownAlgorithms(t *testing.T) {
	tests := []struct {
		alg  gotpm2.TPMIAlgHash
		name string
	}{
		{gotpm2.TPMAlgSHA1, "sha1"},
		{gotpm2.TPMAlgSHA256, "sha256"},
		{gotpm2.TPMAlgSHA384, "sha384"},
		{gotpm2.TPMAlgSHA512, "sha512"},
	}
	for _, tt := range tests {
		got, err := pcrBankName(tt.alg)
		require.NoError(t, err)
		assert.Equal(t, tt.name, got)
	}
}

func TestPCRBankName_Unsupported(t *testing.T) {
	_, err := pcrBankName(gotpm2.TPMAlgNull)
	assert.ErrorIs(t, err, pairingproto.ErrUnsupportedAlgorithm)
}

// --- pcrValues ---

func TestPCRValues_ReturnsRequestedBank(t *testing.T) {
	encoded, err := xkms.EncodePCRs([]xkms.PCRBank{
		{Algorithm: "sha1", PCRs: []xkms.PCR{{ID: 0, Value: []byte{0x01}}}},
		{Algorithm: "sha256", PCRs: []xkms.PCR{
			{ID: 0, Value: []byte{0xAA}},
			{ID: 7, Value: []byte{0xBB}},
		}},
	})
	require.NoError(t, err)

	values, err := pcrValues(encoded, "sha256")
	require.NoError(t, err)
	assert.Equal(t, map[int][]byte{0: {0xAA}, 7: {0xBB}}, values)
}

func TestPCRValues_BankNameCaseInsensitive(t *testing.T) {
	encoded, err := xkms.EncodePCRs([]xkms.PCRBank{
		{Algorithm: "SHA256", PCRs: []xkms.PCR{{ID: 3, Value: []byte{0x09}}}},
	})
	require.NoError(t, err)

	values, err := pcrValues(encoded, "sha256")
	require.NoError(t, err)
	assert.Equal(t, map[int][]byte{3: {0x09}}, values)
}

func TestPCRValues_BankNotFound(t *testing.T) {
	encoded, err := xkms.EncodePCRs([]xkms.PCRBank{
		{Algorithm: "sha1", PCRs: []xkms.PCR{{ID: 0, Value: []byte{0x01}}}},
	})
	require.NoError(t, err)

	_, err = pcrValues(encoded, "sha384")
	assert.ErrorIs(t, err, pairingproto.ErrPCRBankUnavailable)
	assert.ErrorIs(t, err, pairingproto.ErrTPMOperationFailed)
}

func TestPCRValues_UndecodableInput(t *testing.T) {
	_, err := pcrValues([]byte("not gob data"), "sha256")
	assert.Error(t, err)
	assert.ErrorIs(t, err, pairingproto.ErrTPMOperationFailed)
}

// --- handleStoreEnrollmentCerts ---

func TestHandleStoreEnrollmentCerts_Success(t *testing.T) {
	tpm := &mockTPMEnroller{}
	b := newTestBridgeWithTPM(t, tpm)

	iak := selfSignedTestCert(t, "iak")
	idevid := selfSignedTestCert(t, "idevid")
	chainCert := selfSignedTestCert(t, "intermediate")

	params, err := json.Marshal(pairingproto.RemoteStoreEnrollmentCertsParams{
		IAKCert:    iak.Raw,
		IDevIDCert: idevid.Raw,
		Chain:      [][]byte{chainCert.Raw},
	})
	require.NoError(t, err)

	result, err := b.handleStoreEnrollmentCerts(context.Background(), params)
	require.NoError(t, err)

	res, ok := result.(*pairingproto.RemoteStoreEnrollmentCertsResult)
	require.True(t, ok)
	assert.True(t, res.Stored)
	assert.Equal(t, certFingerprint(iak), res.IAKCertFingerprint)
	assert.Equal(t, certFingerprint(idevid), res.IDevIDCertFingerprint)
	assert.Equal(t, iak.Raw, tpm.provisionedIAK.Raw)
	assert.Equal(t, idevid.Raw, tpm.provisionedIDevID.Raw)
}

func TestHandleStoreEnrollmentCerts_InvalidParams(t *testing.T) {
	b := newTestBridgeWithTPM(t, &mockTPMEnroller{})

	_, err := b.handleStoreEnrollmentCerts(context.Background(), json.RawMessage(`{not-json`))
	assert.ErrorIs(t, err, pairingproto.ErrBridgeInvalidParams)
}

func TestHandleStoreEnrollmentCerts_BackendDenied(t *testing.T) {
	tpm := &mockTPMEnroller{}
	b, err := NewBridge(&mockTransportClient{}, &BridgeConfig{
		Logger:         testLogger(),
		TPM:            tpm,
		DeniedBackends: []string{BackendTPM2},
	})
	require.NoError(t, err)

	params, err := json.Marshal(pairingproto.RemoteStoreEnrollmentCertsParams{
		IAKCert:    []byte{0x01},
		IDevIDCert: []byte{0x01},
	})
	require.NoError(t, err)

	_, err = b.handleStoreEnrollmentCerts(context.Background(), params)
	require.Error(t, err)
	assert.Nil(t, tpm.provisionedIAK, "a denied backend must never reach the TPM")
}

func TestHandleStoreEnrollmentCerts_TPMNotConfigured(t *testing.T) {
	b := newTestBridgeWithTPM(t, nil)

	params, err := json.Marshal(pairingproto.RemoteStoreEnrollmentCertsParams{
		IAKCert:    []byte{0x01},
		IDevIDCert: []byte{0x01},
	})
	require.NoError(t, err)

	_, err = b.handleStoreEnrollmentCerts(context.Background(), params)
	assert.ErrorIs(t, err, pairingproto.ErrTPMNotConfigured)
}

func TestHandleStoreEnrollmentCerts_MissingCerts(t *testing.T) {
	b := newTestBridgeWithTPM(t, &mockTPMEnroller{})

	tests := []struct {
		name   string
		params pairingproto.RemoteStoreEnrollmentCertsParams
	}{
		{"missing IAK cert", pairingproto.RemoteStoreEnrollmentCertsParams{IDevIDCert: []byte{0x01}}},
		{"missing IDevID cert", pairingproto.RemoteStoreEnrollmentCertsParams{IAKCert: []byte{0x01}}},
		{"both missing", pairingproto.RemoteStoreEnrollmentCertsParams{}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			raw, err := json.Marshal(tt.params)
			require.NoError(t, err)

			_, err = b.handleStoreEnrollmentCerts(context.Background(), raw)
			assert.ErrorIs(t, err, pairingproto.ErrBridgeInvalidParams)
		})
	}
}

func TestHandleStoreEnrollmentCerts_IAKCertDoesNotParse(t *testing.T) {
	b := newTestBridgeWithTPM(t, &mockTPMEnroller{})
	idevid := selfSignedTestCert(t, "idevid")

	params, err := json.Marshal(pairingproto.RemoteStoreEnrollmentCertsParams{
		IAKCert:    []byte("not a certificate"),
		IDevIDCert: idevid.Raw,
	})
	require.NoError(t, err)

	_, err = b.handleStoreEnrollmentCerts(context.Background(), params)
	assert.ErrorIs(t, err, pairingproto.ErrInvalidCertificate)
}

func TestHandleStoreEnrollmentCerts_IDevIDCertDoesNotParse(t *testing.T) {
	b := newTestBridgeWithTPM(t, &mockTPMEnroller{})
	iak := selfSignedTestCert(t, "iak")

	params, err := json.Marshal(pairingproto.RemoteStoreEnrollmentCertsParams{
		IAKCert:    iak.Raw,
		IDevIDCert: []byte("not a certificate"),
	})
	require.NoError(t, err)

	_, err = b.handleStoreEnrollmentCerts(context.Background(), params)
	assert.ErrorIs(t, err, pairingproto.ErrInvalidCertificate)
}

func TestHandleStoreEnrollmentCerts_ChainCertDoesNotParse(t *testing.T) {
	b := newTestBridgeWithTPM(t, &mockTPMEnroller{})
	iak := selfSignedTestCert(t, "iak")
	idevid := selfSignedTestCert(t, "idevid")

	params, err := json.Marshal(pairingproto.RemoteStoreEnrollmentCertsParams{
		IAKCert:    iak.Raw,
		IDevIDCert: idevid.Raw,
		Chain:      [][]byte{[]byte("garbage")},
	})
	require.NoError(t, err)

	_, err = b.handleStoreEnrollmentCerts(context.Background(), params)
	assert.ErrorIs(t, err, pairingproto.ErrInvalidCertificate)
}

func TestHandleStoreEnrollmentCerts_ProvisionIAKFails(t *testing.T) {
	tpm := &mockTPMEnroller{provisionIAKErr: errors.New("nvram full")}
	b := newTestBridgeWithTPM(t, tpm)
	iak := selfSignedTestCert(t, "iak")
	idevid := selfSignedTestCert(t, "idevid")

	params, err := json.Marshal(pairingproto.RemoteStoreEnrollmentCertsParams{
		IAKCert:    iak.Raw,
		IDevIDCert: idevid.Raw,
	})
	require.NoError(t, err)

	_, err = b.handleStoreEnrollmentCerts(context.Background(), params)
	assert.ErrorIs(t, err, pairingproto.ErrTPMOperationFailed)
	assert.Nil(t, tpm.provisionedIDevID, "IDevID must not be provisioned after an IAK failure")
}

func TestHandleStoreEnrollmentCerts_ProvisionIDevIDFails(t *testing.T) {
	tpm := &mockTPMEnroller{provisionIDevIDErr: errors.New("nvram full")}
	b := newTestBridgeWithTPM(t, tpm)
	iak := selfSignedTestCert(t, "iak")
	idevid := selfSignedTestCert(t, "idevid")

	params, err := json.Marshal(pairingproto.RemoteStoreEnrollmentCertsParams{
		IAKCert:    iak.Raw,
		IDevIDCert: idevid.Raw,
	})
	require.NoError(t, err)

	_, err = b.handleStoreEnrollmentCerts(context.Background(), params)
	assert.ErrorIs(t, err, pairingproto.ErrTPMOperationFailed)
	assert.NotNil(t, tpm.provisionedIAK, "the IAK cert was provisioned before the IDevID failure")
}

// TestHandleStoreEnrollmentCerts_SecondWriteFailureKeepsThePreviousPair
// stores one pair, then fails the IDevID write of the next: the TPM must
// still read back the first pair, not the new IAK beside the old IDevID.
func TestHandleStoreEnrollmentCerts_SecondWriteFailureKeepsThePreviousPair(t *testing.T) {
	store := func(b *Bridge, iak, idevid *x509.Certificate) error {
		params, err := json.Marshal(pairingproto.RemoteStoreEnrollmentCertsParams{IAKCert: iak.Raw, IDevIDCert: idevid.Raw})
		require.NoError(t, err)
		_, err = b.handleStoreEnrollmentCerts(context.Background(), params)
		return err
	}

	t.Run("previous pair restored", func(t *testing.T) {
		tpm := &mockTPMEnroller{failIDevIDCN: "idevid-2"}
		b := newTestBridgeWithTPM(t, tpm)
		iak1, idevid1 := selfSignedTestCert(t, "iak-1"), selfSignedTestCert(t, "idevid-1")
		require.NoError(t, store(b, iak1, idevid1))

		err := store(b, selfSignedTestCert(t, "iak-2"), selfSignedTestCert(t, "idevid-2"))
		require.ErrorIs(t, err, pairingproto.ErrTPMOperationFailed)

		gotIAK, err := tpm.IAKCertificate()
		require.NoError(t, err)
		gotIDevID, err := tpm.IDevIDCertificate()
		require.NoError(t, err)
		assert.Equal(t, iak1.Raw, gotIAK.Raw, "the previous IAK certificate is back")
		assert.Equal(t, idevid1.Raw, gotIDevID.Raw, "the previous IDevID certificate is kept")
	})

	t.Run("no previous pair leaves none", func(t *testing.T) {
		tpm := &mockTPMEnroller{failIDevIDCN: "idevid-2"}
		b := newTestBridgeWithTPM(t, tpm)

		err := store(b, selfSignedTestCert(t, "iak-2"), selfSignedTestCert(t, "idevid-2"))
		require.ErrorIs(t, err, pairingproto.ErrTPMOperationFailed)

		_, err = tpm.IAKCertificate()
		assert.ErrorIs(t, err, errMockCertNotFound, "the new IAK certificate is not left alone")
	})
}

// --- publicArea ---

func TestPublicArea_NilAttrs(t *testing.T) {
	_, err := publicArea(nil)
	assert.ErrorIs(t, err, pairingproto.ErrTPMKeyNotProvisioned)
	assert.ErrorIs(t, err, pairingproto.ErrTPMOperationFailed)
}

func TestPublicArea_NilTPMAttributes(t *testing.T) {
	_, err := publicArea(&xkms.KeyAttributes{})
	assert.ErrorIs(t, err, pairingproto.ErrTPMKeyNotProvisioned)
}

func TestPublicArea_EmptyBPublic(t *testing.T) {
	attrs := &xkms.KeyAttributes{TPMAttributes: &xkms.TPMAttributes{}}
	_, err := publicArea(attrs)
	assert.ErrorIs(t, err, pairingproto.ErrTPMKeyNotProvisioned)
}

func TestPublicArea_Success(t *testing.T) {
	raw := []byte{0x01, 0x02, 0x03, 0x04}
	attrs := &xkms.KeyAttributes{TPMAttributes: &xkms.TPMAttributes{
		BPublic: tpm2BPublicFromBytes(raw),
	}}
	got, err := publicArea(attrs)
	require.NoError(t, err)
	assert.Equal(t, raw, got)
}

// --- buildTCGCSRIDevID ---

func validIAKAttrs() *xkms.KeyAttributes {
	return &xkms.KeyAttributes{TPMAttributes: &xkms.TPMAttributes{
		BPublic: tpm2BPublicFromBytes([]byte{0xAA, 0xAA}),
		HashAlg: gotpm2.TPMAlgSHA256,
	}}
}

func validIDevIDAttrs() *xkms.KeyAttributes {
	return &xkms.KeyAttributes{TPMAttributes: &xkms.TPMAttributes{
		BPublic: tpm2BPublicFromBytes([]byte{0xBB, 0xBB}),
	}}
}

func TestBuildTCGCSRIDevID_EKCertificateError(t *testing.T) {
	tpm := &mockTPMEnroller{ekCertErr: errors.New("ek unreadable")}
	_, err := buildTCGCSRIDevID(tpm)
	assert.ErrorIs(t, err, pairingproto.ErrTPMOperationFailed)
}

func TestBuildTCGCSRIDevID_EKCertificateMissing(t *testing.T) {
	tpm := &mockTPMEnroller{ekCert: nil}
	_, err := buildTCGCSRIDevID(tpm)
	assert.ErrorIs(t, err, pairingproto.ErrEKCertificateMissing)
	code, msg := mapErrorToRPC(err)
	assert.Equal(t, pairingproto.ErrorCodeAttestUnsupported, code)
	assert.Equal(t, "the TPM has no endorsement key certificate", msg)
}

// The SDK's EK-certificate-not-found is the same missing EK as a nil
// certificate, and is refused with the same -32010 ATTESTATION_UNSUPPORTED,
// not -32009 ATTESTATION_FAILED.
func TestBuildTCGCSRIDevID_EKCertificateNotFound(t *testing.T) {
	tpm := &mockTPMEnroller{ekCertErr: fmt.Errorf("read EK NV index: %w", xkms.ErrTPMEndorsementCertNotFound)}
	_, err := buildTCGCSRIDevID(tpm)
	assert.ErrorIs(t, err, pairingproto.ErrEKCertificateMissing)
	assert.ErrorIs(t, err, xkms.ErrTPMEndorsementCertNotFound, "the SDK's cause must be kept")
	code, msg := mapErrorToRPC(err)
	assert.Equal(t, pairingproto.ErrorCodeAttestUnsupported, code)
	assert.Equal(t, "the TPM has no endorsement key certificate", msg)
}

func TestBuildTCGCSRIDevID_IAKAttributesError(t *testing.T) {
	ek := selfSignedTestCert(t, "ek")
	tpm := &mockTPMEnroller{ekCert: ek, iakAttrsErr: errors.New("iak unreadable")}
	_, err := buildTCGCSRIDevID(tpm)
	assert.ErrorIs(t, err, pairingproto.ErrTPMOperationFailed)
}

func TestBuildTCGCSRIDevID_IDevIDAttributesError(t *testing.T) {
	ek := selfSignedTestCert(t, "ek")
	tpm := &mockTPMEnroller{ekCert: ek, iakAttrs: validIAKAttrs(), idevidAttrsErr: errors.New("idevid unreadable")}
	_, err := buildTCGCSRIDevID(tpm)
	assert.ErrorIs(t, err, pairingproto.ErrTPMOperationFailed)
}

func TestBuildTCGCSRIDevID_IAKPublicAreaError(t *testing.T) {
	ek := selfSignedTestCert(t, "ek")
	tpm := &mockTPMEnroller{
		ekCert:      ek,
		iakAttrs:    &xkms.KeyAttributes{}, // no TPMAttributes
		idevidAttrs: validIDevIDAttrs(),
	}
	_, err := buildTCGCSRIDevID(tpm)
	assert.ErrorIs(t, err, pairingproto.ErrTPMKeyNotProvisioned)
}

func TestBuildTCGCSRIDevID_IDevIDPublicAreaError(t *testing.T) {
	ek := selfSignedTestCert(t, "ek")
	tpm := &mockTPMEnroller{
		ekCert:      ek,
		iakAttrs:    validIAKAttrs(),
		idevidAttrs: &xkms.KeyAttributes{},
	}
	_, err := buildTCGCSRIDevID(tpm)
	assert.ErrorIs(t, err, pairingproto.ErrTPMKeyNotProvisioned)
}

func TestBuildTCGCSRIDevID_CreateCSRError(t *testing.T) {
	ek := selfSignedTestCert(t, "ek")
	tpm := &mockTPMEnroller{
		ekCert:      ek,
		iakAttrs:    validIAKAttrs(),
		idevidAttrs: validIDevIDAttrs(),
		csrErr:      errors.New("csr build failed"),
	}
	_, err := buildTCGCSRIDevID(tpm)
	assert.ErrorIs(t, err, pairingproto.ErrTPMOperationFailed)
}

func TestBuildTCGCSRIDevID_FixedPropertiesError(t *testing.T) {
	ek := selfSignedTestCert(t, "ek")
	tpm := &mockTPMEnroller{
		ekCert:        ek,
		iakAttrs:      validIAKAttrs(),
		idevidAttrs:   validIDevIDAttrs(),
		fixedPropsErr: errors.New("properties unreadable"),
	}
	_, err := buildTCGCSRIDevID(tpm)
	assert.ErrorIs(t, err, pairingproto.ErrTPMOperationFailed)
}

func TestBuildTCGCSRIDevID_Success(t *testing.T) {
	ek := selfSignedTestCert(t, "ek")
	tpm := &mockTPMEnroller{
		ekCert:      ek,
		iakAttrs:    validIAKAttrs(),
		idevidAttrs: validIDevIDAttrs(),
		fixedProps:  &xkms.PropertiesFixed{Manufacturer: "ACME"},
	}
	result, err := buildTCGCSRIDevID(tpm)
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, ek.Raw, result.EKCert)
	assert.Equal(t, []byte{0xAA, 0xAA}, result.IAKPublicKey)
	assert.Equal(t, []byte{0xBB, 0xBB}, result.IDevIDPublicKey)
	assert.Equal(t, "ACME", result.PlatformManufacturer)
	assert.NotEmpty(t, result.CSR)
}

func TestBuildTCGCSRIDevID_NilFixedProperties(t *testing.T) {
	ek := selfSignedTestCert(t, "ek")
	tpm := &mockTPMEnroller{
		ekCert:      ek,
		iakAttrs:    validIAKAttrs(),
		idevidAttrs: validIDevIDAttrs(),
		fixedProps:  nil,
	}
	result, err := buildTCGCSRIDevID(tpm)
	require.NoError(t, err)
	assert.Empty(t, result.PlatformManufacturer)
}

// --- handleGetTCGCSRIDevID ---

func TestHandleGetTCGCSRIDevID_Success(t *testing.T) {
	ek := selfSignedTestCert(t, "ek")
	tpm := &mockTPMEnroller{
		ekCert:      ek,
		iakAttrs:    validIAKAttrs(),
		idevidAttrs: validIDevIDAttrs(),
		fixedProps:  &xkms.PropertiesFixed{Manufacturer: "ACME"},
	}
	b := newTestBridgeWithTPM(t, tpm)

	params, err := json.Marshal(pairingproto.RemoteGetTCGCSRIDevIDParams{})
	require.NoError(t, err)

	result, err := b.handleGetTCGCSRIDevID(context.Background(), params)
	require.NoError(t, err)
	res, ok := result.(*pairingproto.RemoteGetTCGCSRIDevIDResult)
	require.True(t, ok)
	assert.NotEmpty(t, res.CSR)
}

func TestHandleGetTCGCSRIDevID_InvalidParams(t *testing.T) {
	b := newTestBridgeWithTPM(t, &mockTPMEnroller{})
	_, err := b.handleGetTCGCSRIDevID(context.Background(), json.RawMessage(`{not-json`))
	assert.ErrorIs(t, err, pairingproto.ErrBridgeInvalidParams)
}

func TestHandleGetTCGCSRIDevID_BackendDenied(t *testing.T) {
	b, err := NewBridge(&mockTransportClient{}, &BridgeConfig{
		Logger:         testLogger(),
		TPM:            &mockTPMEnroller{},
		DeniedBackends: []string{BackendTPM2},
	})
	require.NoError(t, err)

	params, err := json.Marshal(pairingproto.RemoteGetTCGCSRIDevIDParams{})
	require.NoError(t, err)

	_, err = b.handleGetTCGCSRIDevID(context.Background(), params)
	require.Error(t, err)
}

func TestHandleGetTCGCSRIDevID_TPMNotConfigured(t *testing.T) {
	b := newTestBridgeWithTPM(t, nil)
	params, err := json.Marshal(pairingproto.RemoteGetTCGCSRIDevIDParams{})
	require.NoError(t, err)

	_, err = b.handleGetTCGCSRIDevID(context.Background(), params)
	assert.ErrorIs(t, err, pairingproto.ErrTPMNotConfigured)
}

func TestHandleGetTCGCSRIDevID_BuildFails(t *testing.T) {
	tpm := &mockTPMEnroller{ekCertErr: errors.New("ek unreadable")}
	b := newTestBridgeWithTPM(t, tpm)
	params, err := json.Marshal(pairingproto.RemoteGetTCGCSRIDevIDParams{})
	require.NoError(t, err)

	_, err = b.handleGetTCGCSRIDevID(context.Background(), params)
	assert.ErrorIs(t, err, pairingproto.ErrTPMOperationFailed)
}

// --- handleActivateCredential ---

func TestHandleActivateCredential_Success(t *testing.T) {
	tpm := &mockTPMEnroller{activateSecret: []byte("recovered-secret")}
	b := newTestBridgeWithTPM(t, tpm)

	params, err := json.Marshal(pairingproto.RemoteActivateCredentialParams{
		CredentialBlob:  []byte{0x01},
		EncryptedSecret: []byte{0x02},
	})
	require.NoError(t, err)

	result, err := b.handleActivateCredential(context.Background(), params)
	require.NoError(t, err)
	res, ok := result.(*pairingproto.RemoteActivateCredentialResult)
	require.True(t, ok)
	assert.Equal(t, []byte("recovered-secret"), res.DecryptedSecret)
}

func TestHandleActivateCredential_SecretWipedAfterEncoding(t *testing.T) {
	tpmSecret := []byte("recovered-secret")
	b := newTestBridgeWithTPM(t, &mockTPMEnroller{activateSecret: tpmSecret})

	resp := b.HandleRequest(context.Background(), newRemoteRequest(pairingproto.MethodRemoteActivateCredential, pairingproto.RemoteActivateCredentialParams{
		CredentialBlob:  []byte{0x01},
		EncryptedSecret: []byte{0x02},
	}))

	result := decodeResult[pairingproto.RemoteActivateCredentialResult](t, resp)
	assert.Equal(t, []byte("recovered-secret"), result.DecryptedSecret)
	assert.Equal(t, make([]byte, len(tpmSecret)), tpmSecret)
}

func TestHandleActivateCredential_AuditFailureWipesSecret(t *testing.T) {
	tpmSecret := []byte("recovered-secret")
	b, err := NewBridge(&mockTransportClient{}, &BridgeConfig{
		Logger:      testLogger(),
		TPM:         &mockTPMEnroller{activateSecret: tpmSecret},
		AuditLogger: &mockAuditLogger{logErr: errors.New("audit sink unavailable")},
	})
	require.NoError(t, err)

	params, err := json.Marshal(pairingproto.RemoteActivateCredentialParams{
		CredentialBlob:  []byte{0x01},
		EncryptedSecret: []byte{0x02},
	})
	require.NoError(t, err)

	_, err = b.handleActivateCredential(context.Background(), params)
	require.Error(t, err)
	assert.Equal(t, make([]byte, len(tpmSecret)), tpmSecret)
}

func TestHandleActivateCredential_InvalidParams(t *testing.T) {
	b := newTestBridgeWithTPM(t, &mockTPMEnroller{})
	_, err := b.handleActivateCredential(context.Background(), json.RawMessage(`{not-json`))
	assert.ErrorIs(t, err, pairingproto.ErrBridgeInvalidParams)
}

func TestHandleActivateCredential_MissingFields(t *testing.T) {
	b := newTestBridgeWithTPM(t, &mockTPMEnroller{})

	tests := []pairingproto.RemoteActivateCredentialParams{
		{EncryptedSecret: []byte{0x01}},
		{CredentialBlob: []byte{0x01}},
		{},
	}
	for _, tt := range tests {
		params, err := json.Marshal(tt)
		require.NoError(t, err)
		_, err = b.handleActivateCredential(context.Background(), params)
		assert.ErrorIs(t, err, pairingproto.ErrBridgeInvalidParams)
	}
}

func TestHandleActivateCredential_TPMNotConfigured(t *testing.T) {
	b := newTestBridgeWithTPM(t, nil)
	params, err := json.Marshal(pairingproto.RemoteActivateCredentialParams{
		CredentialBlob:  []byte{0x01},
		EncryptedSecret: []byte{0x02},
	})
	require.NoError(t, err)

	_, err = b.handleActivateCredential(context.Background(), params)
	assert.ErrorIs(t, err, pairingproto.ErrTPMNotConfigured)
}

func TestHandleActivateCredential_ActivateFails(t *testing.T) {
	tpm := &mockTPMEnroller{activateErr: errors.New("bad blob")}
	b := newTestBridgeWithTPM(t, tpm)

	params, err := json.Marshal(pairingproto.RemoteActivateCredentialParams{
		CredentialBlob:  []byte{0x01},
		EncryptedSecret: []byte{0x02},
	})
	require.NoError(t, err)

	_, err = b.handleActivateCredential(context.Background(), params)
	assert.ErrorIs(t, err, pairingproto.ErrTPMOperationFailed)
}

// --- handleGetAttestationQuote ---

func quoteReadyIAKAttrs() *xkms.KeyAttributes {
	return &xkms.KeyAttributes{TPMAttributes: &xkms.TPMAttributes{
		HashAlg: gotpm2.TPMAlgSHA256,
	}}
}

func encodedSHA256PCRs(t *testing.T) []byte {
	t.Helper()
	encoded, err := xkms.EncodePCRs([]xkms.PCRBank{
		{Algorithm: "sha256", PCRs: []xkms.PCR{{ID: 0, Value: []byte{0x01}}}},
	})
	require.NoError(t, err)
	return encoded
}

func TestHandleGetAttestationQuote_Success(t *testing.T) {
	tpm := &mockTPMEnroller{
		iakAttrs: quoteReadyIAKAttrs(),
		quote: xkms.Quote{
			Quoted:    []byte("quoted"),
			Signature: []byte("sig"),
			PCRs:      encodedSHA256PCRs(t),
		},
	}
	b := newTestBridgeWithTPM(t, tpm)

	params, err := json.Marshal(pairingproto.RemoteGetAttestationQuoteParams{
		Nonce:      []byte("nonce"),
		PCRIndices: []int{0, 7},
	})
	require.NoError(t, err)

	result, err := b.handleGetAttestationQuote(context.Background(), params)
	require.NoError(t, err)
	res, ok := result.(*pairingproto.RemoteGetAttestationQuoteResult)
	require.True(t, ok)
	assert.Equal(t, "sha256", res.PCRBank)
	assert.Equal(t, map[int][]byte{0: {0x01}}, res.PCRValues)
}

func TestHandleGetAttestationQuote_InvalidParams(t *testing.T) {
	b := newTestBridgeWithTPM(t, &mockTPMEnroller{})
	_, err := b.handleGetAttestationQuote(context.Background(), json.RawMessage(`{not-json`))
	assert.ErrorIs(t, err, pairingproto.ErrBridgeInvalidParams)
}

func TestHandleGetAttestationQuote_BackendDenied(t *testing.T) {
	b, err := NewBridge(&mockTransportClient{}, &BridgeConfig{
		Logger:         testLogger(),
		TPM:            &mockTPMEnroller{},
		DeniedBackends: []string{BackendTPM2},
	})
	require.NoError(t, err)

	params, err := json.Marshal(pairingproto.RemoteGetAttestationQuoteParams{Nonce: []byte("n"), PCRIndices: []int{0}})
	require.NoError(t, err)

	_, err = b.handleGetAttestationQuote(context.Background(), params)
	require.Error(t, err)
}

func TestHandleGetAttestationQuote_TPMNotConfigured(t *testing.T) {
	b := newTestBridgeWithTPM(t, nil)
	params, err := json.Marshal(pairingproto.RemoteGetAttestationQuoteParams{Nonce: []byte("n"), PCRIndices: []int{0}})
	require.NoError(t, err)

	_, err = b.handleGetAttestationQuote(context.Background(), params)
	assert.ErrorIs(t, err, pairingproto.ErrTPMNotConfigured)
}

func TestHandleGetAttestationQuote_InvalidPCRIndices(t *testing.T) {
	b := newTestBridgeWithTPM(t, &mockTPMEnroller{})
	params, err := json.Marshal(pairingproto.RemoteGetAttestationQuoteParams{Nonce: []byte("n"), PCRIndices: []int{-1}})
	require.NoError(t, err)

	_, err = b.handleGetAttestationQuote(context.Background(), params)
	assert.ErrorIs(t, err, pairingproto.ErrBridgeInvalidParams)
}

func TestHandleGetAttestationQuote_MissingNonce(t *testing.T) {
	b := newTestBridgeWithTPM(t, &mockTPMEnroller{})
	params, err := json.Marshal(pairingproto.RemoteGetAttestationQuoteParams{PCRIndices: []int{0}})
	require.NoError(t, err)

	_, err = b.handleGetAttestationQuote(context.Background(), params)
	assert.ErrorIs(t, err, pairingproto.ErrBridgeInvalidParams)
}

func TestHandleGetAttestationQuote_IAKAttributesError(t *testing.T) {
	tpm := &mockTPMEnroller{iakAttrsErr: errors.New("unreadable")}
	b := newTestBridgeWithTPM(t, tpm)
	params, err := json.Marshal(pairingproto.RemoteGetAttestationQuoteParams{Nonce: []byte("n"), PCRIndices: []int{0}})
	require.NoError(t, err)

	_, err = b.handleGetAttestationQuote(context.Background(), params)
	assert.ErrorIs(t, err, pairingproto.ErrTPMOperationFailed)
}

func TestHandleGetAttestationQuote_IAKAttributesNilTPMAttributes(t *testing.T) {
	tpm := &mockTPMEnroller{iakAttrs: &xkms.KeyAttributes{}}
	b := newTestBridgeWithTPM(t, tpm)
	params, err := json.Marshal(pairingproto.RemoteGetAttestationQuoteParams{Nonce: []byte("n"), PCRIndices: []int{0}})
	require.NoError(t, err)

	_, err = b.handleGetAttestationQuote(context.Background(), params)
	assert.ErrorIs(t, err, pairingproto.ErrTPMKeyNotProvisioned)
}

func TestHandleGetAttestationQuote_UnsupportedSigningAlgorithm(t *testing.T) {
	tpm := &mockTPMEnroller{iakAttrs: &xkms.KeyAttributes{TPMAttributes: &xkms.TPMAttributes{
		HashAlg: gotpm2.TPMAlgNull,
	}}}
	b := newTestBridgeWithTPM(t, tpm)
	params, err := json.Marshal(pairingproto.RemoteGetAttestationQuoteParams{Nonce: []byte("n"), PCRIndices: []int{0}})
	require.NoError(t, err)

	_, err = b.handleGetAttestationQuote(context.Background(), params)
	assert.ErrorIs(t, err, pairingproto.ErrUnsupportedAlgorithm)
}

func TestHandleGetAttestationQuote_BankMismatch(t *testing.T) {
	tpm := &mockTPMEnroller{iakAttrs: quoteReadyIAKAttrs()} // signs with sha256
	b := newTestBridgeWithTPM(t, tpm)
	params, err := json.Marshal(pairingproto.RemoteGetAttestationQuoteParams{
		Nonce: []byte("n"), PCRIndices: []int{0}, PCRBank: "sha384",
	})
	require.NoError(t, err)

	_, err = b.handleGetAttestationQuote(context.Background(), params)
	assert.ErrorIs(t, err, pairingproto.ErrUnsupportedAlgorithm)
}

func TestHandleGetAttestationQuote_QuoteFails(t *testing.T) {
	tpm := &mockTPMEnroller{
		iakAttrs: quoteReadyIAKAttrs(),
		quoteErr: errors.New("quote failed"),
	}
	b := newTestBridgeWithTPM(t, tpm)
	params, err := json.Marshal(pairingproto.RemoteGetAttestationQuoteParams{Nonce: []byte("n"), PCRIndices: []int{0}})
	require.NoError(t, err)

	_, err = b.handleGetAttestationQuote(context.Background(), params)
	assert.ErrorIs(t, err, pairingproto.ErrTPMOperationFailed)
}

func TestHandleGetAttestationQuote_PCRValuesBankUnavailable(t *testing.T) {
	encoded, err := xkms.EncodePCRs([]xkms.PCRBank{
		{Algorithm: "sha1", PCRs: []xkms.PCR{{ID: 0, Value: []byte{0x01}}}},
	})
	require.NoError(t, err)

	tpm := &mockTPMEnroller{
		iakAttrs: quoteReadyIAKAttrs(),
		quote:    xkms.Quote{PCRs: encoded},
	}
	b := newTestBridgeWithTPM(t, tpm)
	params, err := json.Marshal(pairingproto.RemoteGetAttestationQuoteParams{Nonce: []byte("n"), PCRIndices: []int{0}})
	require.NoError(t, err)

	_, err = b.handleGetAttestationQuote(context.Background(), params)
	assert.ErrorIs(t, err, pairingproto.ErrPCRBankUnavailable)
}

// --- logTPM ---

// mockAuditLogger implements audit.Logger, recording only what these tests
// need (LogTPMOperation) and failing loudly if an unexpected method is hit.
type mockTPMAuditLogger struct {
	logTPMErr   error
	logTPMCalls int
}

func (m *mockTPMAuditLogger) Log(audit.Entry) error { return errNotImplemented }
func (m *mockTPMAuditLogger) LogKeyOperation(audit.OperationType, string, string, bool, error, int64) error {
	return errNotImplemented
}
func (m *mockTPMAuditLogger) LogCryptoOperation(audit.OperationType, string, string, string, string, bool, error, int64) error {
	return errNotImplemented
}
func (m *mockTPMAuditLogger) LogConnectionEvent(audit.OperationType, string, string, map[string]any) error {
	return errNotImplemented
}
func (m *mockTPMAuditLogger) LogServiceEvent(audit.OperationType, map[string]any) error {
	return errNotImplemented
}
func (m *mockTPMAuditLogger) LogPINOperation(audit.OperationType, string, bool, error, map[string]any) error {
	return errNotImplemented
}
func (m *mockTPMAuditLogger) LogTPMOperation(audit.OperationType, bool, error, map[string]any) error {
	m.logTPMCalls++
	return m.logTPMErr
}
func (m *mockTPMAuditLogger) LogPasswordStoreOperation(audit.OperationType, string, bool, error, map[string]any) error {
	return errNotImplemented
}
func (m *mockTPMAuditLogger) LogUserPresenceEvent(audit.OperationType, string, bool, map[string]any) error {
	return errNotImplemented
}

var _ audit.Logger = (*mockTPMAuditLogger)(nil)

func TestLogTPM_NoAuditLoggerIsANoop(t *testing.T) {
	b := newTestBridgeWithTPM(t, &mockTPMEnroller{})
	assert.NoError(t, b.logTPM(audit.OpTPMProvisioned, "remote.test", true, nil))
}

func TestLogTPM_DelegatesToAuditLogger(t *testing.T) {
	al := &mockTPMAuditLogger{}
	b, err := NewBridge(&mockTransportClient{}, &BridgeConfig{
		Logger:      testLogger(),
		TPM:         &mockTPMEnroller{},
		AuditLogger: al,
	})
	require.NoError(t, err)

	require.NoError(t, b.logTPM(audit.OpTPMProvisioned, "remote.test", true, nil))
	assert.Equal(t, 1, al.logTPMCalls)
}

func TestLogTPM_PropagatesAuditWriteFailure(t *testing.T) {
	al := &mockTPMAuditLogger{logTPMErr: errors.New("audit store unavailable")}
	b, err := NewBridge(&mockTransportClient{}, &BridgeConfig{
		Logger:      testLogger(),
		TPM:         &mockTPMEnroller{},
		AuditLogger: al,
	})
	require.NoError(t, err)

	err = b.logTPM(audit.OpTPMProvisioned, "remote.test", false, errors.New("cause"))
	assert.Error(t, err)
}

// --- handleAttestDevice ---

// recordingTPMAuditLogger records every TPM audit entry, so a test can check
// that remote.attestDevice is audited as a success or as a failure.
type recordingTPMAuditLogger struct {
	mockTPMAuditLogger
	entries []recordedTPMAudit
}

type recordedTPMAudit struct {
	op      audit.OperationType
	success bool
	err     error
	method  any
}

func (m *recordingTPMAuditLogger) LogTPMOperation(op audit.OperationType, success bool, err error, details map[string]any) error {
	m.entries = append(m.entries, recordedTPMAudit{op: op, success: success, err: err, method: details["method"]})
	return m.logTPMErr
}

func attestDeviceRequest() *pairingproto.Request {
	nonce := make([]byte, attestationNonceSize)
	for i := range nonce {
		nonce[i] = byte(0xA0 + i)
	}
	return newRemoteRequest(pairingproto.MethodRemoteAttestDevice, pairingproto.RemoteAttestDeviceParams{Nonce: nonce})
}

// wireJSON is the response as the phone receives it.
func wireJSON(t *testing.T, resp *pairingproto.Response) map[string]json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(resp)
	require.NoError(t, err)
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &fields))
	return fields
}

func TestHandleAttestDevice_TPMQuote(t *testing.T) {
	tpm := &mockTPMEnroller{
		quote: xkms.Quote{
			Quoted:    []byte("quoted"),
			Signature: []byte("sig"),
			PCRs:      encodedSHA256PCRs(t),
		},
		ekCert:     &x509.Certificate{Raw: []byte("ek-der")},
		fixedProps: &xkms.PropertiesFixed{FwMajor: 1, FwMinor: 2},
	}
	al := &recordingTPMAuditLogger{}
	b, err := NewBridge(&mockTransportClient{}, &BridgeConfig{Logger: testLogger(), TPM: tpm, AuditLogger: al})
	require.NoError(t, err)

	req := attestDeviceRequest()
	resp := b.HandleRequest(context.Background(), req)
	require.Nil(t, resp.Error)

	result := decodeResult[pairingproto.RemoteAttestDeviceResult](t, resp)
	assert.Equal(t, "tpm2", result.Format)
	assert.Equal(t, "hardware", result.SecurityLevel)
	assert.Equal(t, req.Params.(pairingproto.RemoteAttestDeviceParams).Nonce, result.Nonce)
	assert.Equal(t, []byte("quoted"), result.QuoteData)
	assert.Equal(t, []byte("sig"), result.QuoteSignature)
	assert.Equal(t, map[int][]byte{0: {0x01}}, result.PlatformPCRs)
	assert.Equal(t, [][]byte{[]byte("ek-der")}, result.CertificateChain)
	assert.Equal(t, "1.2", result.FirmwareVersion)

	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(wireJSON(t, resp)["result"], &fields))
	assert.NotContains(t, fields, "bootStateVerified", "xkey cannot verify a boot state")
	assert.Contains(t, fields, "quoteData")

	require.Len(t, al.entries, 1)
	assert.Equal(t, audit.OpDeviceAttested, al.entries[0].op)
	assert.True(t, al.entries[0].success)
	assert.Equal(t, pairingproto.MethodRemoteAttestDevice, al.entries[0].method)
}

func TestHandleAttestDevice_NoTPMAnswersUnsupported(t *testing.T) {
	al := &recordingTPMAuditLogger{}
	b, err := NewBridge(&mockTransportClient{}, &BridgeConfig{Logger: testLogger(), AuditLogger: al})
	require.NoError(t, err)

	req := attestDeviceRequest()
	resp := b.HandleRequest(context.Background(), req)
	assertErrorResponse(t, resp, req.ID, req.Generation, pairingproto.ErrorCodeAttestUnsupported)
	assert.NotContains(t, wireJSON(t, resp), "result")

	require.Len(t, al.entries, 1)
	assert.False(t, al.entries[0].success)
	assert.ErrorIs(t, al.entries[0].err, pairingproto.ErrTPMNotConfigured)
}

func TestHandleAttestDevice_TPMThatWillNotOpenAnswersFailed(t *testing.T) {
	b, err := NewBridge(&mockTransportClient{}, &BridgeConfig{
		Logger:     testLogger(),
		TPMOpenErr: errors.New("open /dev/tpmrm0: permission denied"),
	})
	require.NoError(t, err)

	req := attestDeviceRequest()
	resp := b.HandleRequest(context.Background(), req)
	assertErrorResponse(t, resp, req.ID, req.Generation, pairingproto.ErrorCodeAttestFailed)
	assert.NotContains(t, resp.Error.Message, "/dev/tpmrm0", "the device path stays in the log")
	assert.NotContains(t, wireJSON(t, resp), "result")
}

func TestHandleAttestDevice_QuoteFailsIsAuditedAsFailure(t *testing.T) {
	quoteErr := errors.New("quote refused")
	al := &recordingTPMAuditLogger{}
	b, err := NewBridge(&mockTransportClient{}, &BridgeConfig{
		Logger:      testLogger(),
		TPM:         &mockTPMEnroller{quoteErr: quoteErr},
		AuditLogger: al,
	})
	require.NoError(t, err)

	req := attestDeviceRequest()
	resp := b.HandleRequest(context.Background(), req)
	assertErrorResponse(t, resp, req.ID, req.Generation, pairingproto.ErrorCodeAttestFailed)
	assert.NotContains(t, resp.Error.Message, "quote refused")
	assert.NotContains(t, wireJSON(t, resp), "result")

	require.Len(t, al.entries, 1)
	assert.Equal(t, audit.OpDeviceAttested, al.entries[0].op)
	assert.False(t, al.entries[0].success)
	assert.ErrorIs(t, al.entries[0].err, quoteErr)
}

func TestHandleAttestDevice_FailureAuditErrorKeepsTheAnswer(t *testing.T) {
	al := &recordingTPMAuditLogger{mockTPMAuditLogger: mockTPMAuditLogger{logTPMErr: errors.New("audit store unavailable")}}
	b, err := NewBridge(&mockTransportClient{}, &BridgeConfig{
		Logger:      testLogger(),
		TPM:         &mockTPMEnroller{quoteErr: errors.New("quote refused")},
		AuditLogger: al,
	})
	require.NoError(t, err)

	_, err = b.handleAttestDevice(context.Background(), mustJSON(t, pairingproto.RemoteAttestDeviceParams{Nonce: make([]byte, 32)}))
	assert.ErrorIs(t, err, pairingproto.ErrTPMOperationFailed)
}

func TestHandleAttestDevice_SuccessAuditErrorFailsTheRequest(t *testing.T) {
	auditErr := errors.New("audit store unavailable")
	b, err := NewBridge(&mockTransportClient{}, &BridgeConfig{
		Logger:      testLogger(),
		TPM:         &mockTPMEnroller{},
		AuditLogger: &mockTPMAuditLogger{logTPMErr: auditErr},
	})
	require.NoError(t, err)

	result, err := b.handleAttestDevice(context.Background(), mustJSON(t, pairingproto.RemoteAttestDeviceParams{Nonce: make([]byte, 32)}))
	assert.ErrorIs(t, err, auditErr)
	assert.Nil(t, result)
}

func TestHandleAttestDevice_BackendDeniedNeverTouchesTPM(t *testing.T) {
	b, err := NewBridge(&mockTransportClient{}, &BridgeConfig{
		Logger:         testLogger(),
		TPM:            untouchableTPM{t: t},
		DeniedBackends: []string{BackendTPM2},
	})
	require.NoError(t, err)

	_, err = b.handleAttestDevice(context.Background(), mustJSON(t, pairingproto.RemoteAttestDeviceParams{Nonce: make([]byte, 32)}))
	assert.ErrorIs(t, err, pairingproto.ErrBridgeBackendDenied)
}

func mustJSON(t *testing.T, v any) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	return raw
}
