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

package services

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/automate-the-things/go-xkey/internal/tpmpolicyfake"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"

	"github.com/automate-the-things/go-xkey/pkg/backendregistry"
	"github.com/automate-the-things/go-xkey/pkg/pivslot"
	"github.com/jeremyhahn/go-xkms/sdk/go/backend/software"
	pkgstorage "github.com/jeremyhahn/go-xkms/sdk/go/storage"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mockPIVClient implements transport.Client with configurable PIV method responses.
// Non-PIV methods return errMockNotImplemented.
type mockPIVClient struct {
	// Fake serves the TPM policy API, which these tests do not exercise.
	*tpmpolicyfake.Fake

	// CryptoPolicyService and DeviceService complete transport.Client;
	// these tests never call them.
	transport.CryptoPolicyService
	transport.DeviceService

	// OIDCCredentialService completes transport.Client; these tests never
	// call it.
	transport.OIDCCredentialService

	// TrustRootService completes transport.Client; these tests never call
	// it.
	transport.TrustRootService

	// SigningKeyService and AttestationAppraisalService complete
	// transport.Client; these tests never call them.
	transport.SigningKeyService
	transport.AttestationAppraisalService

	// ReleaseSigningService completes transport.Client; these tests never
	// call it.
	transport.ReleaseSigningService

	listPIVSlotsResp *transport.ListPIVSlotsResponse
	listPIVSlotsErr  error

	getPIVCertResp *transport.GetPIVCertificateResponse
	getPIVCertErr  error

	storePIVCertErr error

	deletePIVCertErr error

	generatePIVKeyResp *transport.GeneratePIVKeyResponse
	generatePIVKeyErr  error

	importPIVCertErr error

	exportPIVCertResp *transport.GetPIVCertificateResponse
	exportPIVCertErr  error

	generatePIVCSRResp *transport.GeneratePIVCSRResponse
	generatePIVCSRErr  error

	// listKeysResp/listKeysErr make the key listing expressible. Before #313
	// ListKeys always failed here, so DeleteCertificate's success path could
	// not be reached at all -- the only reachable outcome was the one where the
	// listing error was discarded and success reported anyway.
	listKeysResp *transport.ListKeysResponse
	listKeysErr  error

	// deleteKeyResp/deleteKeyErr make the remote key-delete call expressible,
	// completing the DeleteCertificate remote success path alongside
	// listKeysResp above.
	deleteKeyResp *transport.DeleteKeyResponse
	deleteKeyErr  error
}

// OfflineSigningRequests completes transport.Client; these tests never call
// it.
func (m *mockPIVClient) OfflineSigningRequests(context.Context, *transport.OfflineSigningRequestsRequest) (*transport.OfflineSigningRequestsResponse, error) {
	return nil, errors.ErrUnsupported
}

// ImportIssuedCA completes transport.Client; these tests never call it.
func (m *mockPIVClient) ImportIssuedCA(context.Context, *transport.ImportIssuedCARequest) (*transport.ImportIssuedCAResponse, error) {
	return nil, errors.ErrUnsupported
}

// CompleteDeviceEnrollment completes transport.Client; these tests never
// call it.
func (m *mockPIVClient) CompleteDeviceEnrollment(context.Context, *transport.CompleteDeviceEnrollmentRequest) (*transport.CompleteDeviceEnrollmentResponse, error) {
	return nil, errors.ErrUnsupported
}

var errMockNotImplemented = errors.New("mock: not implemented")

func (m *mockPIVClient) Connect(_ context.Context) error { return errMockNotImplemented }
func (m *mockPIVClient) Close() error                    { return errMockNotImplemented }
func (m *mockPIVClient) Health(_ context.Context) (*transport.HealthResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) Algorithms(_ context.Context) (*transport.AlgorithmsResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) ListBackends(_ context.Context, _ ...transport.ListOption) (*transport.ListBackendsResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) GetBackend(_ context.Context, _ string) (*transport.BackendInfo, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) GenerateKey(_ context.Context, _ *transport.GenerateKeyRequest) (*transport.GenerateKeyResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) ListKeys(_ context.Context, _ string, _ ...transport.ListOption) (*transport.ListKeysResponse, error) {
	if m.listKeysResp != nil || m.listKeysErr != nil {
		return m.listKeysResp, m.listKeysErr
	}
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) GetKey(_ context.Context, _, _ string) (*transport.GetKeyResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) DeleteKey(_ context.Context, _, _ string) (*transport.DeleteKeyResponse, error) {
	if m.deleteKeyResp != nil || m.deleteKeyErr != nil {
		return m.deleteKeyResp, m.deleteKeyErr
	}
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) Sign(_ context.Context, _ *transport.SignRequest) (*transport.SignResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) Verify(_ context.Context, _ *transport.VerifyRequest) (*transport.VerifyResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) Encrypt(_ context.Context, _ *transport.EncryptRequest) (*transport.EncryptResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) Decrypt(_ context.Context, _ *transport.DecryptRequest) (*transport.DecryptResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) EncryptAsym(_ context.Context, _ *transport.EncryptAsymRequest) (*transport.EncryptAsymResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) DeriveKey(_ context.Context, _ *transport.DeriveKeyRequest) (*transport.DeriveKeyResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) GetCertificate(_ context.Context, _, _ string) (*transport.GetCertificateResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) SaveCertificate(_ context.Context, _ *transport.SaveCertificateRequest) error {
	return errMockNotImplemented
}
func (m *mockPIVClient) DeleteCertificate(_ context.Context, _, _ string) error {
	return errMockNotImplemented
}
func (m *mockPIVClient) CertificateExists(_ context.Context, _, _ string) (bool, error) {
	return false, errMockNotImplemented
}
func (m *mockPIVClient) ImportKey(_ context.Context, _ *transport.ImportKeyRequest) (*transport.ImportKeyResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) ExportKey(_ context.Context, _ *transport.ExportKeyRequest) (*transport.ExportKeyResponse, error) {
	return nil, errMockNotImplemented
}

// The key-version API is not exercised by these tests.

func (m *mockPIVClient) ListKeyVersions(context.Context, *transport.ListKeyVersionsRequest) (*transport.ListKeyVersionsResponse, error) {
	return nil, nil
}

func (m *mockPIVClient) EnableKeyVersion(context.Context, *transport.KeyVersionRequest) (*transport.KeyVersionStateResponse, error) {
	return nil, nil
}

func (m *mockPIVClient) DisableKeyVersion(context.Context, *transport.KeyVersionRequest) (*transport.KeyVersionStateResponse, error) {
	return nil, nil
}

func (m *mockPIVClient) RetireKeyVersion(context.Context, *transport.KeyVersionRequest) (*transport.KeyVersionStateResponse, error) {
	return nil, nil
}

func (m *mockPIVClient) EnableAllKeyVersions(context.Context, *transport.AllKeyVersionsRequest) (*transport.AllKeyVersionsResponse, error) {
	return nil, nil
}

func (m *mockPIVClient) DisableAllKeyVersions(context.Context, *transport.AllKeyVersionsRequest) (*transport.AllKeyVersionsResponse, error) {
	return nil, nil
}

func (m *mockPIVClient) RotateScopeKeys(context.Context, *transport.RotateScopeKeysRequest) (*transport.RotateScopeKeysResponse, error) {
	return nil, nil
}

func (m *mockPIVClient) RotateKey(_ context.Context, _ *transport.RotateKeyRequest) (*transport.RotateKeyResponse, error) {
	return nil, errMockNotImplemented
}

func (m *mockPIVClient) CreateOTAImageKey(_ context.Context, _ *transport.OTAImageKeyRequest) (*transport.GenerateKeyResponse, error) {
	return nil, nil
}

func (m *mockPIVClient) RotateOTAImageKey(_ context.Context, _ *transport.OTAImageKeyRequest) (*transport.RotateKeyResponse, error) {
	return nil, nil
}

func (m *mockPIVClient) ExportOTAImagePublicKey(_ context.Context, _ *transport.OTAImageKeyRequest) (*transport.OTAImagePublicKeyResponse, error) {
	return nil, nil
}

func (m *mockPIVClient) SignOTAImage(_ context.Context, _ *transport.OTAImageSignRequest) (*transport.SignResponse, error) {
	return nil, nil
}
func (m *mockPIVClient) GetImportParameters(_ context.Context, _ *transport.GetImportParametersRequest) (*transport.GetImportParametersResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) WrapKey(_ context.Context, _ *transport.WrapKeyRequest) (*transport.WrapKeyResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) UnwrapKey(_ context.Context, _ *transport.UnwrapKeyRequest) (*transport.UnwrapKeyResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) WrapKeyByID(_ context.Context, _ *transport.WrapKeyByIDRequest) (*transport.WrapKeyByIDResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) UnwrapKeyByID(_ context.Context, _ *transport.UnwrapKeyByIDRequest) (*transport.UnwrapKeyByIDResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) ExportKeyMaterial(_ context.Context, _ *transport.ExportKeyMaterialRequest) (*transport.ExportKeyMaterialResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) DeriveKeyECDH(_ context.Context, _ *transport.DeriveKeyECDHRequest) (*transport.DeriveKeyECDHResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) CopyKey(_ context.Context, _ *transport.CopyKeyRequest) (*transport.CopyKeyResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) ListCertificates(_ context.Context, _ string, _ ...transport.ListOption) (*transport.ListCertificatesResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) SaveCertificateChain(_ context.Context, _ *transport.SaveCertificateChainRequest) error {
	return errMockNotImplemented
}
func (m *mockPIVClient) GetCertificateChain(_ context.Context, _, _ string) (*transport.GetCertificateChainResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) GetTLSCertificate(_ context.Context, _, _ string) (*transport.GetTLSCertificateResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) Seal(_ context.Context, _ *transport.SealRequest) (*transport.SealResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) Unseal(_ context.Context, _ *transport.UnsealRequest) (*transport.UnsealResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) CanSeal(_ context.Context, _ string) (*transport.CanSealResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) AttestKey(_ context.Context, _ *transport.AttestKeyRequest) (*transport.AttestKeyResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) CreateUser(_ context.Context, _ *transport.CreateUserRequest) (*transport.GetUserResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) BindUserCert(_ context.Context, _, _ string, _ int64) error {
	return errMockNotImplemented
}
func (m *mockPIVClient) ListUsers(_ context.Context, _ ...transport.ListOption) (*transport.ListUsersResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) GetUser(_ context.Context, _ string) (*transport.GetUserResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) DeleteUser(_ context.Context, _ string) error {
	return errMockNotImplemented
}
func (m *mockPIVClient) EnableUser(_ context.Context, _ string) error {
	return errMockNotImplemented
}
func (m *mockPIVClient) DisableUser(_ context.Context, _ string) error {
	return errMockNotImplemented
}
func (m *mockPIVClient) ListUserCredentials(_ context.Context, _ string) (*transport.ListUserCredentialsResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) BeginRegistration(_ context.Context, _ *transport.BeginRegistrationRequest) (*transport.BeginRegistrationResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) FinishRegistration(_ context.Context, _ *transport.FinishRegistrationRequest) (*transport.FinishRegistrationResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) BeginAuthentication(_ context.Context, _ *transport.BeginAuthenticationRequest) (*transport.BeginAuthenticationResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) FinishAuthentication(_ context.Context, _ *transport.FinishAuthenticationRequest) (*transport.FinishAuthenticationResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) GetInvite(_ context.Context, _ *transport.GetInviteRequest) (*transport.GetInviteResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) BeginInviteRegistration(_ context.Context, _ *transport.BeginInviteRegistrationRequest) (*transport.BeginInviteRegistrationResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) FinishInviteRegistration(_ context.Context, _ *transport.FinishInviteRegistrationRequest) (*transport.FinishInviteRegistrationResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) ActivateInvitePIV(_ context.Context, _ *transport.ActivateInvitePIVRequest) (*transport.ActivateInvitePIVResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) GetCABundle(_ context.Context, _ *transport.GetCABundleRequest) (*transport.GetCABundleResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) GetCACertificate(_ context.Context, _ *transport.GetCACertificateRequest) (*transport.GetCACertificateResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) SignCSR(_ context.Context, _ *transport.SignCSRRequest) (*transport.SignCSRResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) IssueCertificate(_ context.Context, _ *transport.IssueCertificateRequest) (*transport.IssueCertificateResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) RevokeCertificate(_ context.Context, _ *transport.RevokeCertificateRequest) (*transport.RevokeCertificateResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) GenerateCRL(_ context.Context, _ *transport.GenerateCRLRequest) (*transport.GenerateCRLResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) IsRevoked(_ context.Context, _ *transport.IsRevokedRequest) (*transport.IsRevokedResponse, error) {
	return nil, errMockNotImplemented
}

// TCGCAService stub implementations
func (m *mockPIVClient) IssueEKCertificate(_ context.Context, _ *transport.IssueEKCertificateRequest) (*transport.IssueEKCertificateResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) IssueAKCertificate(_ context.Context, _ *transport.IssueAKCertificateRequest) (*transport.IssueAKCertificateResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) SignTCGCSR(_ context.Context, _ *transport.SignTCGCSRRequest) (*transport.SignTCGCSRResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) EnrollDevice(_ context.Context, _ *transport.EnrollDeviceRequest) (*transport.EnrollDeviceResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) IssueLAKCertificate(_ context.Context, _ *transport.IssueLAKCertificateRequest) (*transport.IssueLAKCertificateResponse, error) {
	return nil, errMockNotImplemented
}

// PIV method implementations with configurable responses.

func (m *mockPIVClient) ListPIVSlots(_ context.Context, _ *transport.ListPIVSlotsRequest) (*transport.ListPIVSlotsResponse, error) {
	return m.listPIVSlotsResp, m.listPIVSlotsErr
}

func (m *mockPIVClient) GetPIVCertificate(_ context.Context, _ *transport.GetPIVCertificateRequest) (*transport.GetPIVCertificateResponse, error) {
	return m.getPIVCertResp, m.getPIVCertErr
}

func (m *mockPIVClient) StorePIVCertificate(_ context.Context, _ *transport.StorePIVCertificateRequest) error {
	return m.storePIVCertErr
}

func (m *mockPIVClient) DeletePIVCertificate(_ context.Context, _ *transport.DeletePIVCertificateRequest) error {
	return m.deletePIVCertErr
}

func (m *mockPIVClient) GeneratePIVKey(_ context.Context, _ *transport.GeneratePIVKeyRequest) (*transport.GeneratePIVKeyResponse, error) {
	return m.generatePIVKeyResp, m.generatePIVKeyErr
}

func (m *mockPIVClient) ImportPIVCertificate(_ context.Context, _ *transport.StorePIVCertificateRequest) error {
	return m.importPIVCertErr
}

func (m *mockPIVClient) ExportPIVCertificate(_ context.Context, _ *transport.GetPIVCertificateRequest) (*transport.GetPIVCertificateResponse, error) {
	return m.exportPIVCertResp, m.exportPIVCertErr
}

func (m *mockPIVClient) GeneratePIVCSR(_ context.Context, _ *transport.GeneratePIVCSRRequest) (*transport.GeneratePIVCSRResponse, error) {
	return m.generatePIVCSRResp, m.generatePIVCSRErr
}

func (m *mockPIVClient) BootstrapListenerKeys(_ context.Context) (*transport.BootstrapListenerKeysResponse, error) {
	return nil, errMockNotImplemented
}

// PIN operations stub implementations
func (m *mockPIVClient) SetSOPIN(_ context.Context, _ *transport.SetSOPINRequest) error {
	return errMockNotImplemented
}
func (m *mockPIVClient) SetUserPIN(_ context.Context, _ *transport.SetUserPINRequest) error {
	return errMockNotImplemented
}
func (m *mockPIVClient) ChangeSOPIN(_ context.Context, _ *transport.ChangeSOPINRequest) error {
	return errMockNotImplemented
}
func (m *mockPIVClient) ChangeUserPIN(_ context.Context, _ *transport.ChangeUserPINRequest) error {
	return errMockNotImplemented
}
func (m *mockPIVClient) VerifySOPIN(_ context.Context, _ *transport.VerifySOPINRequest) error {
	return errMockNotImplemented
}
func (m *mockPIVClient) VerifyUserPIN(_ context.Context, _ *transport.VerifyUserPINRequest) error {
	return errMockNotImplemented
}
func (m *mockPIVClient) GetLockoutStatus(_ context.Context) (*transport.LockoutStatusResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) ResetLockout(_ context.Context, _ *transport.ResetLockoutRequest) error {
	return errMockNotImplemented
}

// generatePIVCertPEM creates a self-signed ECDSA P-256 certificate PEM for testing.
func generatePIVCertPEM(t *testing.T, cn string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	return pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: certDER,
	})
}

// initTestPIVManager sets up the PIV manager singleton with an in-memory
// storage backend for unit testing. It registers a cleanup to reset the
// singleton after the test completes.
func initTestPIVManager(t *testing.T) {
	t.Helper()
	xkms.XKMSResetPIV()

	daos, err := xkms.NewBackendDAOFactory(xkms.NewStorageMemory())
	require.NoError(t, err)
	pivStore, err := xkms.NewPIVFileBackend(&xkms.PIVFileStorageConfig{DAOs: daos})
	require.NoError(t, err)

	err = xkms.InitializePIV(&xkms.PIVManagerConfig{
		Stores: map[string]xkms.PIVCertificateStorage{
			"software": pivStore,
		},
	})
	require.NoError(t, err)

	t.Cleanup(func() {
		xkms.XKMSResetPIV()
	})
}

// Compile-time check that mockPIVClient satisfies the Client interface.
var _ transport.Client = (*mockPIVClient)(nil)

// --- Constructor and SetContext ---

func TestNewPIVService(t *testing.T) {
	svc := NewPIVService(nil, "")
	assert.NotNil(t, svc)
	assert.Nil(t, svc.client)
	assert.Equal(t, "", svc.backend)
	assert.Equal(t, "software", svc.localBackend)
}

func TestNewPIVService_WithParams(t *testing.T) {
	client := &mockPIVClient{}
	svc := NewPIVService(client, "software")
	assert.NotNil(t, svc)
	assert.Equal(t, "software", svc.backend)
}

func TestPIVService_SetContext(t *testing.T) {
	svc := NewPIVService(nil, "")
	svc.SetContext(context.Background())
	assert.NotNil(t, svc.ctx)
}

func TestPIVService_SetClient(t *testing.T) {
	svc := NewPIVService(nil, "")
	assert.Nil(t, svc.client)

	client := &mockPIVClient{}
	svc.SetClient(client)
	assert.NotNil(t, svc.client)
}

func TestPIVService_SetLocalEnabled(t *testing.T) {
	svc := NewPIVService(nil, "")
	assert.False(t, svc.localEnabled)
	svc.SetLocalEnabled(true)
	assert.True(t, svc.localEnabled)
}

func TestPIVService_SetLocalBackend(t *testing.T) {
	svc := NewPIVService(nil, "")
	assert.Equal(t, "software", svc.localBackend)
	svc.SetLocalBackend("tpm2")
	assert.Equal(t, "tpm2", svc.localBackend)
}

// --- SetBackend ---

func TestPIVService_SetBackend_UpdatesBothBackends(t *testing.T) {
	svc := NewPIVService(nil, "software")
	svc.SetBackend("tpm2")
	assert.Equal(t, "tpm2", svc.backend)
	assert.Equal(t, "tpm2", svc.localBackend)
}

func TestPIVService_SetBackend_NotifiesCCID(t *testing.T) {
	svc := NewPIVService(nil, "software")

	var notified string
	svc.SetCCIDNotifier(func(backend string) {
		notified = backend
	})

	svc.SetBackend("pkcs11")
	assert.Equal(t, "pkcs11", notified)
}

func TestPIVService_SetBackend_NilNotifier(t *testing.T) {
	svc := NewPIVService(nil, "software")
	// No notifier set — should not panic.
	svc.SetBackend("tpm2")
	assert.Equal(t, "tpm2", svc.backend)
}

// --- IsConnected ---

func TestPIVService_IsConnected_NilClient_NoLocal(t *testing.T) {
	svc := NewPIVService(nil, "software")
	assert.False(t, svc.IsConnected())
}

func TestPIVService_IsConnected_WithClient(t *testing.T) {
	svc := NewPIVService(&mockPIVClient{}, "software")
	assert.True(t, svc.IsConnected())
}

func TestPIVService_IsConnected_LocalEnabled(t *testing.T) {
	svc := NewPIVService(nil, "software")
	svc.SetLocalEnabled(true)
	assert.True(t, svc.IsConnected())
}

func TestPIVService_IsConnected_AfterSetClient(t *testing.T) {
	svc := NewPIVService(nil, "software")
	assert.False(t, svc.IsConnected())
	svc.SetClient(&mockPIVClient{})
	assert.True(t, svc.IsConnected())
	svc.SetClient(nil)
	assert.False(t, svc.IsConnected())
}

// --- GetSlots ---

// Without a server and without local PIV there is nothing to read slots from.
func TestPIVService_GetSlots_NilClient_NoLocal(t *testing.T) {
	svc := NewPIVService(nil, "")
	slots, err := svc.GetSlots()
	require.ErrorIs(t, err, ErrPIVClientNotSet)
	assert.Contains(t, err.Error(), "no PIV backend")
	assert.Nil(t, slots)
}

func TestPIVService_GetSlots_Success(t *testing.T) {
	client := &mockPIVClient{
		listPIVSlotsResp: &transport.ListPIVSlotsResponse{
			Slots: []transport.PIVSlotStatus{
				{
					Slot:        "9a",
					Name:        "PIV Authentication",
					HasCert:     true,
					Subject:     "CN=PIV Authentication",
					Algorithm:   "ECDSA",
					KeySize:     256,
					NotAfter:    "2026-01-01T00:00:00Z",
					Fingerprint: "abcdef",
				},
			},
		},
	}
	svc := NewPIVService(client, "software")
	svc.SetContext(context.Background())

	slots, err := svc.GetSlots()
	require.NoError(t, err)
	assert.Len(t, slots, 5)

	// Slot 9a should have cert info.
	assert.True(t, slots[0].HasCert)
	assert.Equal(t, "CN=PIV Authentication", slots[0].Subject)
	assert.Equal(t, "ECDSA", slots[0].Algorithm)
	assert.Equal(t, 256, slots[0].KeySize)
	assert.Equal(t, "abcdef", slots[0].Fingerprint)

	// Other slots should have no cert.
	assert.False(t, slots[1].HasCert)
	assert.False(t, slots[2].HasCert)
	assert.False(t, slots[3].HasCert)
}

func TestPIVService_GetSlots_ListError(t *testing.T) {
	client := &mockPIVClient{
		listPIVSlotsErr: errors.New("list failed"),
	}
	svc := NewPIVService(client, "software")
	svc.SetContext(context.Background())

	_, err := svc.GetSlots()
	assert.Error(t, err)
}

// --- GetCertificate ---

func TestPIVService_GetCertificate_EmptySlot(t *testing.T) {
	svc := NewPIVService(nil, "")
	_, err := svc.GetCertificate("")
	assert.True(t, errors.Is(err, ErrPIVInvalidSlot))
}

func TestPIVService_GetCertificate_NilClient_NoLocal(t *testing.T) {
	svc := NewPIVService(nil, "")
	_, err := svc.GetCertificate("9a")
	assert.True(t, errors.Is(err, ErrPIVClientNotSet))
}

func TestPIVService_GetCertificate_NoCert(t *testing.T) {
	client := &mockPIVClient{
		getPIVCertErr: errors.New("pivcert: Export slot 9a: " + xkms.ErrPIVCertificateNotFound.Error()),
	}
	svc := NewPIVService(client, "software")
	svc.SetContext(context.Background())

	_, err := svc.GetCertificate("9a")
	assert.True(t, errors.Is(err, ErrPIVNoCertificate))
}

func TestPIVService_GetCertificate_InvalidPEM(t *testing.T) {
	client := &mockPIVClient{
		getPIVCertResp: &transport.GetPIVCertificateResponse{
			Slot:        "9a",
			Certificate: []byte("not valid PEM"),
			Format:      "pem",
		},
	}
	svc := NewPIVService(client, "software")
	svc.SetContext(context.Background())

	_, err := svc.GetCertificate("9a")
	require.ErrorIs(t, err, ErrPIVInvalidPEM)
	require.NotErrorIs(t, err, ErrPIVNoCertificate)
	assert.Contains(t, err.Error(), "cannot read the certificate of slot 9a")
}

func TestPIVService_GetCertificate_InvalidDER(t *testing.T) {
	// Valid PEM envelope but garbage DER bytes inside.
	badPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: []byte("garbage DER content"),
	})
	client := &mockPIVClient{
		getPIVCertResp: &transport.GetPIVCertificateResponse{
			Slot:        "9a",
			Certificate: badPEM,
			Format:      "pem",
		},
	}
	svc := NewPIVService(client, "software")
	svc.SetContext(context.Background())

	_, err := svc.GetCertificate("9a")
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrPIVNoCertificate)
	assert.Contains(t, err.Error(), "cannot read the certificate of slot 9a")

	// The cause of the parser is still in the chain.
	_, parseErr := x509.ParseCertificate([]byte("garbage DER content"))
	require.Error(t, parseErr)
	var wrapped *WrappedError
	require.ErrorAs(t, err, &wrapped)
	assert.Equal(t, parseErr, wrapped.Err)
}

func TestPIVService_GetCertificate_Success(t *testing.T) {
	certPEM := generatePIVCertPEM(t, "PIV Authentication")
	client := &mockPIVClient{
		getPIVCertResp: &transport.GetPIVCertificateResponse{
			Slot:        "9a",
			Certificate: certPEM,
			Format:      "pem",
		},
	}
	svc := NewPIVService(client, "software")
	svc.SetContext(context.Background())

	cert, err := svc.GetCertificate("9A") // uppercase should be normalized
	require.NoError(t, err)
	assert.Equal(t, "9a", cert.Slot)
	assert.Contains(t, cert.Subject, "PIV Authentication")
	assert.Equal(t, "ECDSA", cert.Algorithm)
	assert.NotEmpty(t, cert.PEM)
	assert.NotEmpty(t, cert.Fingerprint)
	assert.NotEmpty(t, cert.SerialNumber)
}

// --- GenerateKey: validation errors ---

func TestPIVService_GenerateKey_EmptySlot(t *testing.T) {
	svc := NewPIVService(nil, "")
	result, err := svc.GenerateKey("", "ECCP256")
	assert.Nil(t, result)
	assert.True(t, errors.Is(err, ErrPIVInvalidSlot))
}

func TestPIVService_GenerateKey_InvalidAlgorithm(t *testing.T) {
	svc := NewPIVService(nil, "")
	result, err := svc.GenerateKey("9a", "INVALID")
	assert.Nil(t, result)
	assert.True(t, errors.Is(err, ErrPIVInvalidAlgorithm))
}

func TestPIVService_GenerateKey_NilClient_NoLocal(t *testing.T) {
	svc := NewPIVService(nil, "")
	result, err := svc.GenerateKey("9a", "ECCP256")
	assert.Nil(t, result)
	assert.True(t, errors.Is(err, ErrPIVClientNotSet))
}

func TestPIVService_GenerateKey_ServerError(t *testing.T) {
	client := &mockPIVClient{
		generatePIVKeyErr: errors.New("server error"),
	}
	svc := NewPIVService(client, "software")
	svc.SetContext(context.Background())

	result, err := svc.GenerateKey("9a", "ECCP256")
	assert.Nil(t, result)
	assert.Error(t, err)
}

func TestPIVService_GenerateKey_Success(t *testing.T) {
	certPEM := generatePIVCertPEM(t, "PIV Authentication")
	client := &mockPIVClient{
		generatePIVKeyResp: &transport.GeneratePIVKeyResponse{
			Slot:        "9a",
			Certificate: certPEM,
			PublicKey:   []byte("public-key-data"),
		},
	}
	svc := NewPIVService(client, "software")
	svc.SetContext(context.Background())

	result, err := svc.GenerateKey("9a", "ECCP256")
	require.NoError(t, err)
	require.NotNil(t, result)

	assert.Equal(t, "9a", result.Slot)
	assert.Equal(t, "ECCP256", result.Algorithm)
	assert.Contains(t, result.Subject, "PIV Authentication")
	assert.Contains(t, result.Message, "9a")
	assert.Contains(t, result.Message, "ECCP256")
}

func TestPIVService_GenerateKey_UnknownSlotName(t *testing.T) {
	certPEM := generatePIVCertPEM(t, "PIV Key 82")
	client := &mockPIVClient{
		generatePIVKeyResp: &transport.GeneratePIVKeyResponse{
			Slot:        "82",
			Certificate: certPEM,
		},
	}
	svc := NewPIVService(client, "software")
	svc.SetContext(context.Background())

	result, err := svc.GenerateKey("82", "ECCP256")
	require.NoError(t, err)
	require.NotNil(t, result)

	assert.Equal(t, "82", result.Slot)
	assert.Contains(t, result.Subject, "PIV Key 82")
}

func TestPIVService_GenerateKey_EmptyCertResponse(t *testing.T) {
	// Server returns empty certificate (edge case).
	client := &mockPIVClient{
		generatePIVKeyResp: &transport.GeneratePIVKeyResponse{
			Slot:        "9a",
			Certificate: nil,
		},
	}
	svc := NewPIVService(client, "software")
	svc.SetContext(context.Background())

	result, err := svc.GenerateKey("9a", "ECCP256")
	require.NoError(t, err)
	require.NotNil(t, result)

	assert.Equal(t, "9a", result.Slot)
	assert.Equal(t, 0, result.KeySize)
	assert.Empty(t, result.Subject)
}

func TestPIVService_GenerateKey_AllAlgorithms(t *testing.T) {
	algorithms := []string{"RSA2048", "RSA4096", "ECCP256", "ECCP384", "Ed25519"}
	for _, alg := range algorithms {
		t.Run(alg, func(t *testing.T) {
			certPEM := generatePIVCertPEM(t, "PIV Authentication")
			client := &mockPIVClient{
				generatePIVKeyResp: &transport.GeneratePIVKeyResponse{
					Slot:        "9a",
					Certificate: certPEM,
				},
			}
			svc := NewPIVService(client, "software")
			svc.SetContext(context.Background())

			result, err := svc.GenerateKey("9a", alg)
			require.NoError(t, err)
			require.NotNil(t, result)
			assert.Equal(t, alg, result.Algorithm)
		})
	}
}

// --- ImportCertificate ---

func TestPIVService_ImportCertificate_EmptySlot(t *testing.T) {
	svc := NewPIVService(nil, "")
	err := svc.ImportCertificate("", []byte("data"))
	assert.True(t, errors.Is(err, ErrPIVInvalidSlot))
}

func TestPIVService_ImportCertificate_EmptyPEM(t *testing.T) {
	svc := NewPIVService(nil, "")
	err := svc.ImportCertificate("9a", nil)
	assert.True(t, errors.Is(err, ErrPIVInvalidPEM))
}

func TestPIVService_ImportCertificate_NilClient_NoLocal(t *testing.T) {
	svc := NewPIVService(nil, "")
	err := svc.ImportCertificate("9a", []byte("data"))
	assert.True(t, errors.Is(err, ErrPIVClientNotSet))
}

func TestPIVService_ImportCertificate_Success(t *testing.T) {
	client := &mockPIVClient{}
	svc := NewPIVService(client, "software")
	svc.SetContext(context.Background())

	err := svc.ImportCertificate("9a", []byte("cert-data"))
	require.NoError(t, err)
}

func TestPIVService_ImportCertificate_ServerError(t *testing.T) {
	client := &mockPIVClient{
		importPIVCertErr: errors.New("import failed"),
	}
	svc := NewPIVService(client, "software")
	svc.SetContext(context.Background())

	err := svc.ImportCertificate("9a", []byte("cert-data"))
	assert.Error(t, err)
}

// --- ExportCertificate ---

func TestPIVService_ExportCertificate_EmptySlot(t *testing.T) {
	svc := NewPIVService(nil, "")
	_, err := svc.ExportCertificate("")
	assert.True(t, errors.Is(err, ErrPIVInvalidSlot))
}

func TestPIVService_ExportCertificate_NilClient_NoLocal(t *testing.T) {
	svc := NewPIVService(nil, "")
	_, err := svc.ExportCertificate("9a")
	assert.True(t, errors.Is(err, ErrPIVClientNotSet))
}

func TestPIVService_ExportCertificate_NoCert(t *testing.T) {
	client := &mockPIVClient{
		exportPIVCertErr: errors.New("pivcert: Export slot 9a: " + xkms.ErrPIVCertificateNotFound.Error()),
	}
	svc := NewPIVService(client, "software")
	svc.SetContext(context.Background())

	_, err := svc.ExportCertificate("9a")
	assert.True(t, errors.Is(err, ErrPIVNoCertificate))
}

func TestPIVService_ExportCertificate_Success(t *testing.T) {
	certPEM := generatePIVCertPEM(t, "PIV Authentication")
	client := &mockPIVClient{
		exportPIVCertResp: &transport.GetPIVCertificateResponse{
			Slot:        "9a",
			Certificate: certPEM,
			Format:      "pem",
		},
	}
	svc := NewPIVService(client, "software")
	svc.SetContext(context.Background())

	data, err := svc.ExportCertificate("9a")
	require.NoError(t, err)
	assert.Equal(t, string(certPEM), data)
}

// --- GenerateCSR ---

func TestPIVService_GenerateCSR_EmptySlot(t *testing.T) {
	svc := NewPIVService(nil, "")
	_, err := svc.GenerateCSR("", &CSRSubject{CommonName: "test"})
	assert.True(t, errors.Is(err, ErrPIVInvalidSlot))
}

func TestPIVService_GenerateCSR_NilSubject(t *testing.T) {
	svc := NewPIVService(nil, "")
	_, err := svc.GenerateCSR("9a", nil)
	assert.True(t, errors.Is(err, ErrPIVInvalidSubject))
}

func TestPIVService_GenerateCSR_EmptyCommonName(t *testing.T) {
	svc := NewPIVService(nil, "")
	_, err := svc.GenerateCSR("9a", &CSRSubject{})
	assert.True(t, errors.Is(err, ErrPIVInvalidSubject))
}

func TestPIVService_GenerateCSR_NilClient_NoLocal(t *testing.T) {
	svc := NewPIVService(nil, "")
	_, err := svc.GenerateCSR("9a", &CSRSubject{CommonName: "test"})
	assert.True(t, errors.Is(err, ErrPIVClientNotSet))
}

func TestPIVService_GenerateCSR_Success(t *testing.T) {
	csrPEM := []byte("-----BEGIN CERTIFICATE REQUEST-----\nfake\n-----END CERTIFICATE REQUEST-----\n")
	client := &mockPIVClient{
		generatePIVCSRResp: &transport.GeneratePIVCSRResponse{
			Slot: "9a",
			CSR:  csrPEM,
		},
	}
	svc := NewPIVService(client, "software")
	svc.SetContext(context.Background())

	data, err := svc.GenerateCSR("9a", &CSRSubject{
		CommonName:   "test.example.com",
		Organization: "Test Org",
	})
	require.NoError(t, err)
	assert.Equal(t, string(csrPEM), data)
}

func TestPIVService_GenerateCSR_ServerError(t *testing.T) {
	client := &mockPIVClient{
		generatePIVCSRErr: errors.New("csr failed"),
	}
	svc := NewPIVService(client, "software")
	svc.SetContext(context.Background())

	_, err := svc.GenerateCSR("9a", &CSRSubject{CommonName: "test"})
	assert.Error(t, err)
}

// --- DeleteCertificate ---

func TestPIVService_DeleteCertificate_EmptySlot(t *testing.T) {
	svc := NewPIVService(nil, "")
	err := svc.DeleteCertificate("")
	assert.True(t, errors.Is(err, ErrPIVInvalidSlot))
}

func TestPIVService_DeleteCertificate_NilClient_NoLocal(t *testing.T) {
	svc := NewPIVService(nil, "")
	err := svc.DeleteCertificate("9a")
	assert.True(t, errors.Is(err, ErrPIVClientNotSet))
}

func TestPIVService_DeleteCertificate_NoCert(t *testing.T) {
	// The shape the server actually sends for a missing certificate: the error
	// message reaches the client in the response body, carrying the sentinel's
	// own text. This used to read `errors.New("not found")`, which is the
	// fail-open #313 removes -- a bare "not found" is now a real failure,
	// pinned by the converse case below.
	client := &mockPIVClient{
		deletePIVCertErr: errors.New("pivcert: Delete slot 9a: " + xkms.ErrPIVCertificateNotFound.Error()),
		listKeysResp:     &transport.ListKeysResponse{},
	}
	svc := NewPIVService(client, "software")
	svc.SetContext(context.Background())

	err := svc.DeleteCertificate("9a")
	assert.True(t, errors.Is(err, ErrPIVNoCertificate))
}

// TestPIVService_DeleteCertificate_BareNotFoundIsARealFailure is the converse:
// an error that merely contains "not found" -- a missing backend, a missing
// key, a permission error naming a path -- must not be read as "the slot held
// no certificate, carry on deleting the key" (#313).
func TestPIVService_DeleteCertificate_BareNotFoundIsARealFailure(t *testing.T) {
	client := &mockPIVClient{
		deletePIVCertErr: errors.New("backend not found: tpm2"),
		listKeysResp:     &transport.ListKeysResponse{},
	}
	svc := NewPIVService(client, "software")
	svc.SetContext(context.Background())

	err := svc.DeleteCertificate("9a")
	require.Error(t, err)
	assert.False(t, errors.Is(err, ErrPIVNoCertificate),
		"a backend failure is not an absent certificate")
}

func TestPIVService_DeleteCertificate_Success(t *testing.T) {
	// listKeysResp is what makes this a success test. Without it the mock's
	// ListKeys fails, and before #313 the failure was discarded and nil
	// returned -- so this asserted the defect rather than the success path.
	client := &mockPIVClient{listKeysResp: &transport.ListKeysResponse{}}
	svc := NewPIVService(client, "software")
	svc.SetContext(context.Background())

	err := svc.DeleteCertificate("9a")
	require.NoError(t, err)
}

// --- certAlgorithmName ---

func TestCertAlgorithmName(t *testing.T) {
	tests := []struct {
		name string
		algo x509.PublicKeyAlgorithm
		want string
	}{
		{"RSA", x509.RSA, "RSA"},
		{"ECDSA", x509.ECDSA, "ECDSA"},
		{"Ed25519", x509.Ed25519, "Ed25519"},
		{"Unknown", x509.PublicKeyAlgorithm(99), "Unknown"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cert := &x509.Certificate{PublicKeyAlgorithm: tt.algo}
			assert.Equal(t, tt.want, certAlgorithmName(cert))
		})
	}
}

// --- Sentinel error values ---

func TestPIVServiceErrors(t *testing.T) {
	sentinels := map[string]error{
		"ErrPIVInvalidSlot":      ErrPIVInvalidSlot,
		"ErrPIVInvalidAlgorithm": ErrPIVInvalidAlgorithm,
		"ErrPIVNoCertificate":    ErrPIVNoCertificate,
		"ErrPIVInvalidPEM":       ErrPIVInvalidPEM,
		"ErrPIVInvalidSubject":   ErrPIVInvalidSubject,
		"ErrPIVClientNotSet":     ErrPIVClientNotSet,
		"ErrPIVLocalUnavailable": ErrPIVLocalUnavailable,
	}
	for name, err := range sentinels {
		t.Run(name, func(t *testing.T) {
			assert.NotNil(t, err)
			assert.NotEmpty(t, err.Error())
			assert.Contains(t, err.Error(), "piv_service:")
		})
	}
}

// --- Integration: GenerateKey then GetCertificate ---

func TestPIVService_GenerateKeyThenGetCertificate(t *testing.T) {
	certPEM := generatePIVCertPEM(t, "PIV Authentication")
	client := &mockPIVClient{
		generatePIVKeyResp: &transport.GeneratePIVKeyResponse{
			Slot:        "9a",
			Certificate: certPEM,
		},
		getPIVCertResp: &transport.GetPIVCertificateResponse{
			Slot:        "9a",
			Certificate: certPEM,
			Format:      "pem",
		},
	}
	svc := NewPIVService(client, "software")
	svc.SetContext(context.Background())

	result, err := svc.GenerateKey("9a", "ECCP256")
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.Equal(t, "9a", result.Slot)

	cert, err := svc.GetCertificate("9a")
	require.NoError(t, err)
	assert.Equal(t, "9a", cert.Slot)
	assert.Contains(t, cert.Subject, "PIV Authentication")
	assert.Equal(t, "ECDSA", cert.Algorithm)
	assert.NotEmpty(t, cert.PEM)
	assert.NotEmpty(t, cert.Fingerprint)
}

// --- Integration: GetSlots with certificate present ---

func TestPIVService_GetSlots_WithCert(t *testing.T) {
	client := &mockPIVClient{
		listPIVSlotsResp: &transport.ListPIVSlotsResponse{
			Slots: []transport.PIVSlotStatus{
				{
					Slot:    "9a",
					HasCert: true,
					Subject: "CN=PIV Authentication",
				},
			},
		},
	}
	svc := NewPIVService(client, "software")
	svc.SetContext(context.Background())

	slots, err := svc.GetSlots()
	require.NoError(t, err)
	require.Len(t, slots, 5)

	assert.True(t, slots[0].HasCert)
	assert.False(t, slots[1].HasCert)
	assert.False(t, slots[2].HasCert)
	assert.False(t, slots[3].HasCert)
}

// --- Local PIV operation tests ---

func TestPIVService_LocalGetSlots(t *testing.T) {
	initTestPIVManager(t)

	svc := NewPIVService(nil, "software")
	svc.SetLocalEnabled(true)
	svc.SetContext(context.Background())

	slots, err := svc.GetSlots()
	require.NoError(t, err)
	assert.Len(t, slots, 5)
	assert.Equal(t, "9a", slots[0].Slot)
	assert.Equal(t, "PIV Authentication", slots[0].Name)
	// No certificates stored yet.
	for _, slot := range slots {
		assert.False(t, slot.HasCert)
	}
}

func TestPIVService_LocalGenerateKey(t *testing.T) {
	initTestPIVManager(t)

	svc := NewPIVService(nil, "software")
	svc.SetLocalEnabled(true)
	svc.SetContext(context.Background())

	result, err := svc.GenerateKey("9a", "ECCP256")
	require.NoError(t, err)
	require.NotNil(t, result)

	assert.Equal(t, "9a", result.Slot)
	assert.Equal(t, "ECCP256", result.Algorithm)
	assert.NotEmpty(t, result.Subject)
	assert.Contains(t, result.Message, "9a")
	assert.Contains(t, result.Message, "ECCP256")
	assert.Greater(t, result.KeySize, 0)
}

func TestPIVService_LocalGenerateKey_InvalidAlgorithm(t *testing.T) {
	initTestPIVManager(t)

	svc := NewPIVService(nil, "software")
	svc.SetLocalEnabled(true)
	svc.SetContext(context.Background())

	result, err := svc.GenerateKey("9a", "INVALID")
	assert.Nil(t, result)
	assert.True(t, errors.Is(err, ErrPIVInvalidAlgorithm))
}

func TestPIVService_LocalGetCertificate_NoCert(t *testing.T) {
	initTestPIVManager(t)

	svc := NewPIVService(nil, "software")
	svc.SetLocalEnabled(true)
	svc.SetContext(context.Background())

	_, err := svc.GetCertificate("9a")
	assert.True(t, errors.Is(err, ErrPIVNoCertificate))
}

func TestPIVService_LocalGenerateKeyThenGetCertificate(t *testing.T) {
	initTestPIVManager(t)

	svc := NewPIVService(nil, "software")
	svc.SetLocalEnabled(true)
	svc.SetContext(context.Background())

	// Generate key in slot 9a.
	result, err := svc.GenerateKey("9a", "ECCP256")
	require.NoError(t, err)
	require.NotNil(t, result)

	// Retrieve the certificate from slot 9a.
	cert, err := svc.GetCertificate("9a")
	require.NoError(t, err)
	assert.Equal(t, "9a", cert.Slot)
	assert.Equal(t, "ECDSA", cert.Algorithm)
	assert.NotEmpty(t, cert.PEM)
	assert.NotEmpty(t, cert.Fingerprint)
	assert.NotEmpty(t, cert.Subject)
}

func TestPIVService_LocalExportCertificate(t *testing.T) {
	initTestPIVManager(t)

	svc := NewPIVService(nil, "software")
	svc.SetLocalEnabled(true)
	svc.SetContext(context.Background())

	// Generate a key first.
	_, err := svc.GenerateKey("9c", "ECCP256")
	require.NoError(t, err)

	// Export the certificate.
	data, err := svc.ExportCertificate("9c")
	require.NoError(t, err)
	assert.NotEmpty(t, data)
	assert.Contains(t, string(data), "BEGIN CERTIFICATE")
}

func TestPIVService_LocalExportCertificate_NoCert(t *testing.T) {
	initTestPIVManager(t)

	svc := NewPIVService(nil, "software")
	svc.SetLocalEnabled(true)
	svc.SetContext(context.Background())

	_, err := svc.ExportCertificate("9d")
	assert.True(t, errors.Is(err, ErrPIVNoCertificate))
}

// A device that cannot be read is not an empty slot.
func TestPIVService_GetCertificate_KeepsCause(t *testing.T) {
	check := func(t *testing.T, svc *PIVService, cause error) {
		t.Helper()
		_, err := svc.GetCertificate("9a")
		require.ErrorIs(t, err, cause)
		require.NotErrorIs(t, err, ErrPIVNoCertificate)
		_, err = svc.ExportCertificate("9a")
		require.ErrorIs(t, err, cause)
		require.NotErrorIs(t, err, ErrPIVNoCertificate)
	}

	t.Run("remote", func(t *testing.T) {
		cause := errors.New("device error")
		svc := NewPIVService(&mockPIVClient{getPIVCertErr: cause, exportPIVCertErr: cause}, "software")
		svc.SetContext(context.Background())
		check(t, svc, cause)
	})

	t.Run("local", func(t *testing.T) {
		cause := errors.New("device error")
		initTestPIVManager(t)
		require.NoError(t, xkms.RegisterPIVStore("software", &unreadablePIVStore{cause: cause}))
		svc := NewPIVService(nil, "software")
		svc.SetLocalEnabled(true)
		svc.SetContext(context.Background())
		check(t, svc, cause)
	})
}

// unreadablePIVStore is a certificate store whose device returns an error.
type unreadablePIVStore struct {
	xkms.PIVCertificateStorage
	cause error
}

func (s *unreadablePIVStore) Export(xkms.PIVSlot, xkms.PIVCertFormat) ([]byte, error) {
	return nil, s.cause
}

func (s *unreadablePIVStore) Close() error { return nil }

func TestPIVService_ExportPublicKey_EmptySlot(t *testing.T) {
	svc := NewPIVService(nil, "")
	_, err := svc.ExportPublicKey("")
	assert.True(t, errors.Is(err, ErrPIVInvalidSlot))
}

func TestPIVService_ExportPublicKey_ClientNotSet(t *testing.T) {
	svc := NewPIVService(nil, "")
	_, err := svc.ExportPublicKey("9a")
	assert.True(t, errors.Is(err, ErrPIVClientNotSet))
}

// TestPIVService_LocalExportPublicKey_ListKeysFails documents the same
// limitation as TestPIVService_LocalDeleteCertificate (#313): the test
// harness's initTestPIVManager provisions the PIV certificate store but not
// the general xkms key store xkms.ListKeys reads from, so the local path
// surfaces a wrapped "keystore: not initialized" error rather than silently
// discarding it.
func TestPIVService_LocalExportPublicKey_ListKeysFails(t *testing.T) {
	initTestPIVManager(t)

	svc := NewPIVService(nil, "software")
	svc.SetLocalEnabled(true)
	svc.SetContext(context.Background())

	_, err := svc.GenerateKey("9a", "ECCP256")
	require.NoError(t, err)

	_, err = svc.ExportPublicKey("9A") // uppercase should be normalized
	require.Error(t, err)
	assert.Contains(t, err.Error(), "export public key for slot 9a")
}

func TestPIVService_LocalDeleteCertificate(t *testing.T) {
	initTestPIVManager(t)

	svc := NewPIVService(nil, "software")
	svc.SetLocalEnabled(true)
	svc.SetContext(context.Background())

	// Generate a key first.
	_, err := svc.GenerateKey("9a", "ECCP256")
	require.NoError(t, err)

	// Delete the certificate. initTestPIVManager provisions the PIV certificate
	// store but not the key store, so the key listing that follows the
	// certificate delete fails with "keystore: not initialized". That is now
	// reported instead of discarded: the certificate is gone but the key was
	// never inspected, and DeleteCertificate's contract covers both (#313).
	err = svc.DeleteCertificate("9a")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "the key may remain")

	// The certificate half did happen.
	_, err = svc.GetCertificate("9a")
	assert.True(t, errors.Is(err, ErrPIVNoCertificate))
}

func TestPIVService_RemoteDeleteCertificate_Success(t *testing.T) {
	client := &mockPIVClient{
		listKeysResp: &transport.ListKeysResponse{
			Keys: []transport.KeyInfo{{KeyID: "piv-9a", Backend: "software"}},
		},
		deleteKeyResp: &transport.DeleteKeyResponse{Success: true},
	}
	svc := NewPIVService(client, "software")
	svc.SetContext(context.Background())

	err := svc.DeleteCertificate("9a")
	require.NoError(t, err)
}

func TestPIVService_RemoteDeleteCertificate_CertDeleteFails(t *testing.T) {
	client := &mockPIVClient{
		deletePIVCertErr: errors.New("token removed"),
	}
	svc := NewPIVService(client, "software")
	svc.SetContext(context.Background())

	err := svc.DeleteCertificate("9a")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "delete slot 9a")
}

func TestPIVService_RemoteDeleteCertificate_KeyListingFails(t *testing.T) {
	client := &mockPIVClient{
		listKeysErr: errors.New("backend unreachable"),
	}
	svc := NewPIVService(client, "software")
	svc.SetContext(context.Background())

	err := svc.DeleteCertificate("9a")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "the key may remain")
}

func TestPIVService_RemoteDeleteCertificate_KeyDeleteFails(t *testing.T) {
	client := &mockPIVClient{
		listKeysResp: &transport.ListKeysResponse{
			Keys: []transport.KeyInfo{{KeyID: "piv-9a", Backend: "software"}},
		},
		deleteKeyErr: errors.New("session closed"),
	}
	svc := NewPIVService(client, "software")
	svc.SetContext(context.Background())

	err := svc.DeleteCertificate("9a")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "delete key for slot 9a")
}

func TestPIVService_LocalDeleteCertificate_NoCert(t *testing.T) {
	initTestPIVManager(t)

	svc := NewPIVService(nil, "software")
	svc.SetLocalEnabled(true)
	svc.SetContext(context.Background())

	err := svc.DeleteCertificate("9a")
	assert.True(t, errors.Is(err, ErrPIVNoCertificate))
}

// useSoftwareKeyStoreForTest opens an xkms service whose only backend is a
// software one in memory, and routes PIV keys to it, as the app does.
func useSoftwareKeyStoreForTest(t *testing.T) xkms.ServiceBackend {
	t.Helper()
	provider, err := software.NewBackend(&software.Config{KeyStorage: pkgstorage.New()})
	require.NoError(t, err)
	backend, err := xkms.NewServiceBackend(&xkms.ServiceBackendConfig{Backend: provider, CertStorage: pkgstorage.New()})
	require.NoError(t, err)
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	require.NoError(t, xkms.ServiceInitialize(&xkms.ServiceConfig{
		Backends:       map[string]xkms.ServiceBackend{"software": backend},
		DefaultBackend: "software",
		KeyUseAudit:    xkms.NewQRDBAuditRingBuffer(16),
	}))
	service, err := xkms.Get()
	require.NoError(t, err)
	require.NoError(t, service.InitPIVBackendResolver())
	return backend
}

func TestPIVService_LocalGenerateCSR(t *testing.T) {
	initTestPIVManager(t)
	useSoftwareKeyStoreForTest(t)

	svc := NewPIVService(nil, "software")
	svc.SetLocalEnabled(true)
	svc.SetLocalBackend("software")
	svc.SetContext(context.Background())

	// Generate a key first so a signer exists for CSR generation.
	_, err := svc.GenerateKey("9a", "ECCP256")
	require.NoError(t, err)

	data, err := svc.GenerateCSR("9a", &CSRSubject{
		CommonName: "test.local", Organization: "ACME", OrganizationalUnit: "IT",
		Country: "US", State: "Ohio", Locality: "Dayton",
	})
	require.NoError(t, err)
	block, _ := pem.Decode([]byte(data))
	require.NotNil(t, block)
	assert.Equal(t, "CERTIFICATE REQUEST", block.Type)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	require.NoError(t, err)
	require.NoError(t, csr.CheckSignature())
	assert.Equal(t, "test.local", csr.Subject.CommonName)
	assert.Equal(t, []string{"ACME"}, csr.Subject.Organization)
	assert.Equal(t, []string{"IT"}, csr.Subject.OrganizationalUnit)
	assert.Equal(t, []string{"US"}, csr.Subject.Country)
	assert.Equal(t, []string{"Ohio"}, csr.Subject.Province)
	assert.Equal(t, []string{"Dayton"}, csr.Subject.Locality)
}

// fakeSlotToken is a PKCS#11 key backend with two keys: auth states slot 9a,
// and piv-9a only has the slot's key name.
type fakeSlotToken struct {
	xkms.ServiceBackend
	inSlot, named crypto.Signer
}

func (*fakeSlotToken) Type() xkms.StoreType { return xkms.StorePKCS11 }
func (*fakeSlotToken) Close() error         { return nil }

// KeyProvider answers as a real token does: slot 9a holds an ECDSA key.
func (*fakeSlotToken) KeyProvider() xkms.KeyProvider {
	return fakeSlotProvider{model: &fakeSlotModel{occupancy: map[xkms.PIVSlot]*xkms.PIVSlotOccupancyInfo{
		"9a": {Slot: "9a", Occupied: true, KeyAlgorithm: "ECDSA P-256"},
	}}}
}

// fakeSlotProvider is a key provider that knows the PIV slots of its token.
type fakeSlotProvider struct {
	xkms.KeyProvider
	model xkms.PIVSlotModel
}

func (p fakeSlotProvider) SlotModel() xkms.PIVSlotModel { return p.model }

func (*fakeSlotToken) ListKeys(context.Context) ([]*xkms.KeyAttributes, error) {
	return []*xkms.KeyAttributes{{CN: "piv-9a"}, {CN: "auth", PIVSlot: "9a"}}, nil
}

func (f *fakeSlotToken) Signer(_ context.Context, attrs *xkms.KeyAttributes) (crypto.Signer, error) {
	if attrs.PIVSlot == "9a" {
		return f.inSlot, nil
	}
	return f.named, nil
}

func TestPIVService_LocalGenerateCSR_SlotKeySignsNotTheNamedKey(t *testing.T) {
	initTestPIVManager(t)
	useSoftwareKeyStoreForTest(t)
	inSlot, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	named, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	token := &fakeSlotToken{inSlot: inSlot, named: named}
	require.NoError(t, xkms.RegisterServiceBackend("pkcs11", token))
	daos, err := xkms.NewBackendDAOFactory(xkms.NewStorageMemory())
	require.NoError(t, err)
	certs, err := xkms.NewPIVFileBackend(&xkms.PIVFileStorageConfig{DAOs: daos})
	require.NoError(t, err)
	require.NoError(t, xkms.RegisterPIVStore("pkcs11", certs))

	svc := NewPIVService(nil, "")
	svc.SetLocalEnabled(true)
	svc.SetLocalBackend("pkcs11")
	svc.SetContext(context.Background())

	data, err := svc.GenerateCSR("9A", &CSRSubject{CommonName: "test.local"})
	require.NoError(t, err)
	block, _ := pem.Decode([]byte(data))
	require.NotNil(t, block)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	require.NoError(t, err)
	assert.True(t, inSlot.PublicKey.Equal(csr.PublicKey))
}

// signerCountingToken counts how often a key of the token is asked for.
type signerCountingToken struct {
	xkms.ServiceBackend
	signers int
}

func (c *signerCountingToken) Signer(ctx context.Context, attrs *xkms.KeyAttributes) (crypto.Signer, error) {
	c.signers++
	return c.ServiceBackend.Signer(ctx, attrs)
}

const (
	tokenLibraryPath = "/opt/test/libtoken.so"
	tokenA           = "module-slot-1"
	tokenB           = "module-slot-2"
)

// newTwoTokenPIVService returns a service that knows the tokens A and B of one
// module, with B connected and a key and a certificate in slot 9a of B.
func newTwoTokenPIVService(t *testing.T) (*PIVService, *signerCountingToken) {
	t.Helper()
	initTestPIVManager(t)
	useSoftwareKeyStoreForTest(t)
	provider, err := software.NewBackend(&software.Config{KeyStorage: pkgstorage.New()})
	require.NoError(t, err)
	keys, err := xkms.NewServiceBackend(&xkms.ServiceBackendConfig{Backend: provider, CertStorage: pkgstorage.New()})
	require.NoError(t, err)
	token := &signerCountingToken{ServiceBackend: keys}
	require.NoError(t, xkms.RegisterServiceBackend("pkcs11", token))
	daos, err := xkms.NewBackendDAOFactory(xkms.NewStorageMemory())
	require.NoError(t, err)
	certs, err := xkms.NewPIVFileBackend(&xkms.PIVFileStorageConfig{DAOs: daos})
	require.NoError(t, err)
	require.NoError(t, xkms.RegisterPIVStore("pkcs11", certs))

	reg := backendregistry.NewMemoryRegistry()
	t.Cleanup(func() { _ = reg.Close() })
	for id, slot := range map[string]string{tokenA: "1", tokenB: "2"} {
		require.NoError(t, reg.Register(&backendregistry.RegisteredBackend{
			ID:       id,
			Location: backendregistry.LocationLocal,
			Category: backendregistry.CategoryPKCS11,
			Metadata: map[string]string{"library_path": tokenLibraryPath, slotBackendMetadataKey: slot},
		}))
	}

	svc := NewPIVService(nil, "")
	svc.SetLocalEnabled(true)
	svc.SetContext(context.Background())
	svc.SetRegistry(reg)
	SetPIVTokenLookup(svc, func(string) string { return "" })
	SetPIVRegisteredToken(svc, &PKCS11Token{LibraryPath: tokenLibraryPath, SlotID: 2})
	svc.SetLocalBackend(tokenB)
	_, err = svc.GenerateKey("9a", "ECCP256")
	require.NoError(t, err)
	return svc, token
}

// tokenContents returns the names of the keys and the certificates of slots 9a
// and 9c on the connected token.
func tokenContents(t *testing.T) []string {
	t.Helper()
	var contents []string
	keys, err := xkms.ListKeys(context.Background(), "pkcs11")
	require.NoError(t, err)
	for _, key := range keys {
		contents = append(contents, key.CN)
	}
	for _, slot := range []string{"9a", "9c"} {
		cert, err := xkms.GetPIVCertificate(context.Background(), &transport.GetPIVCertificateRequest{
			Backend: "pkcs11", Slot: slot, Format: "pem",
		})
		if err == nil {
			contents = append(contents, slot+string(cert.Certificate))
		}
	}
	return contents
}

// Every operation on a slot of token A is refused while token B is connected,
// and leaves B as it was. The same operation on B itself works.
func TestPIVService_LocalOperations_OtherTokenConnected(t *testing.T) {
	certPEM := generatePIVCertPEM(t, "imported cert")
	for name, operation := range map[string]func(*PIVService) error{
		"GetSlots":       func(s *PIVService) error { _, err := s.GetSlots(); return err },
		"GetCertificate": func(s *PIVService) error { _, err := s.GetCertificate("9a"); return err },
		"GenerateKey":    func(s *PIVService) error { _, err := s.GenerateKey("9c", "ECCP256"); return err },
		"GenerateKeyAdvanced": func(s *PIVService) error {
			_, err := s.GenerateKeyAdvanced(PIVGenerateOptions{Slot: "9c", Algorithm: "ECCP256", Subject: "advanced"})
			return err
		},
		"ImportCertificate": func(s *PIVService) error { return s.ImportCertificate("9c", certPEM) },
		"ExportCertificate": func(s *PIVService) error { _, err := s.ExportCertificate("9a"); return err },
		"ExportPublicKey":   func(s *PIVService) error { _, err := s.ExportPublicKey("9a"); return err },
		"GenerateCSR": func(s *PIVService) error {
			_, err := s.GenerateCSR("9a", &CSRSubject{CommonName: "test.local"})
			return err
		},
		"SelfSignExistingKey": func(s *PIVService) error { _, err := s.SelfSignExistingKey("9a", "again", 30); return err },
		"DeleteCertificate":   func(s *PIVService) error { return s.DeleteCertificate("9a") },
	} {
		t.Run(name, func(t *testing.T) {
			svc, token := newTwoTokenPIVService(t)
			before := tokenContents(t)
			require.NotEmpty(t, before)
			token.signers = 0

			svc.SetLocalBackend(tokenA)
			err := operation(svc)
			require.ErrorIs(t, err, ErrPIVOtherToken)
			assert.Contains(t, err.Error(), tokenA, "the error must name the chosen token")
			assert.Zero(t, token.signers, "no key of the connected token may be used")
			assert.Equal(t, before, tokenContents(t), "nothing may be written or deleted")

			svc.SetLocalBackend(tokenB)
			assert.NoError(t, operation(svc), "the connected token must keep working")
		})
	}
}

// Without a connected token an operation is refused, and so is the slot list:
// nobody knows what is in the slots of the token.
func TestPIVService_LocalOperations_NoTokenConnected(t *testing.T) {
	svc, token := newTwoTokenPIVService(t)
	SetPIVRegisteredToken(svc, nil)
	token.signers = 0

	_, err := svc.GenerateCSR("9a", &CSRSubject{CommonName: "test.local"})
	require.ErrorIs(t, err, ErrPIVTokenNotConnected)
	assert.Contains(t, err.Error(), tokenB)
	assert.Zero(t, token.signers)

	slots, err := svc.GetSlots()
	require.ErrorIs(t, err, ErrPIVTokenNotConnected)
	assert.Nil(t, slots)
}

// A backend ID that states no slot stands for its module, whose library comes
// from the registry entry or else from the lookup.
func TestPIVService_LocalXKMSBackend_ComparesWhatTheIDStates(t *testing.T) {
	reg := backendregistry.NewMemoryRegistry()
	t.Cleanup(func() { _ = reg.Close() })
	for id, metadata := range map[string]map[string]string{
		"configured": {"library_path": tokenLibraryPath},
		"bare":       {},
	} {
		require.NoError(t, reg.Register(&backendregistry.RegisteredBackend{
			ID: id, Location: backendregistry.LocationLocal, Category: backendregistry.CategoryPKCS11, Metadata: metadata,
		}))
	}
	svc := NewPIVService(nil, "")
	svc.SetRegistry(reg)
	svc.SetBackendTypeFn(func(id string) string {
		if id == "detected" {
			return "pkcs11"
		}
		return ""
	})

	// Without the lookup nothing is compared, also when no token is recorded.
	svc.SetLocalBackend("configured")
	name, err := svc.localXKMSBackend()
	require.NoError(t, err)
	assert.Equal(t, "pkcs11", name)

	SetPIVTokenLookup(svc, func(id string) string {
		if id == "configured" {
			return "/opt/test/unused.so"
		}
		return tokenLibraryPath
	})
	for _, id := range []string{"configured", "bare", "detected"} {
		svc.SetLocalBackend(id)
		SetPIVRegisteredToken(svc, &PKCS11Token{LibraryPath: tokenLibraryPath, SlotID: 7})
		name, err := svc.localXKMSBackend()
		require.NoError(t, err, id)
		assert.Equal(t, "pkcs11", name, id)

		SetPIVRegisteredToken(svc, &PKCS11Token{LibraryPath: "/opt/test/libother.so", SlotID: 7})
		_, err = svc.localXKMSBackend()
		assert.ErrorIs(t, err, ErrPIVOtherToken, id)
	}

	// The bare name and the backends that are no token are never refused.
	SetPIVRegisteredToken(svc, nil)
	for _, id := range []string{"pkcs11", "software", "tpm2"} {
		svc.SetLocalBackend(id)
		name, err := svc.localXKMSBackend()
		require.NoError(t, err, id)
		assert.Equal(t, id, name)
	}
}

// The service keeps its own copy of the recorded token.
func TestPIVRegisteredToken_IsACopy(t *testing.T) {
	svc := NewPIVService(nil, "")
	_, ok := PIVRegisteredToken(svc)
	assert.False(t, ok)

	token := &PKCS11Token{LibraryPath: tokenLibraryPath, SlotID: 1}
	SetPIVRegisteredToken(svc, token)
	token.SlotID = 2
	recorded, ok := PIVRegisteredToken(svc)
	assert.True(t, ok)
	assert.Equal(t, PKCS11Token{LibraryPath: tokenLibraryPath, SlotID: 1}, recorded)

	SetPIVRegisteredToken(svc, nil)
	_, ok = PIVRegisteredToken(svc)
	assert.False(t, ok)
}

// Tokens connect while the page chooses a backend and requests read both. The
// race detector reports an access without the lock.
func TestPIVService_RegisteredToken_ConcurrentWithRequests(t *testing.T) {
	svc, _ := newTwoTokenPIVService(t)
	const rounds = 200
	var wg sync.WaitGroup
	run := func(step func(round int)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for round := range rounds {
				step(round)
			}
		}()
	}
	run(func(round int) {
		SetPIVRegisteredToken(svc, nil)
		SetPIVRegisteredToken(svc, &PKCS11Token{LibraryPath: tokenLibraryPath, SlotID: uint(1 + round%2)})
	})
	run(func(round int) { svc.SetBackend([]string{tokenA, tokenB}[round%2]) })
	run(func(int) { PIVRegisteredToken(svc) })
	run(func(int) {
		name, err := svc.localXKMSBackend()
		if err == nil {
			assert.Equal(t, "pkcs11", name)
			return
		}
		assert.True(t, errors.Is(err, ErrPIVOtherToken) || errors.Is(err, ErrPIVTokenNotConnected), "%v", err)
	})
	wg.Wait()

	SetPIVRegisteredToken(svc, &PKCS11Token{LibraryPath: tokenLibraryPath, SlotID: 2})
	svc.SetBackend(tokenB)
	_, err := svc.localXKMSBackend()
	assert.NoError(t, err)
}

func TestPIVService_LocalGenerateCSR_Refusals(t *testing.T) {
	initTestPIVManager(t)
	useSoftwareKeyStoreForTest(t)

	svc := NewPIVService(nil, "software")
	svc.SetLocalEnabled(true)
	svc.SetLocalBackend("software")
	svc.SetContext(context.Background())

	_, err := svc.GenerateCSR("zz", &CSRSubject{CommonName: "test.local"})
	require.ErrorIs(t, err, ErrPIVInvalidSlot)
	_, err = svc.GenerateCSR("9a", &CSRSubject{CommonName: "test.local"})
	require.ErrorIs(t, err, pivslot.ErrKeyNotFound)
}

func TestPIVService_SelfSignExistingKey_EmptySlot(t *testing.T) {
	svc := NewPIVService(nil, "")
	_, err := svc.SelfSignExistingKey("", "cn", 0)
	assert.True(t, errors.Is(err, ErrPIVInvalidSlot))
}

func TestPIVService_SelfSignExistingKey_ClientNotSet(t *testing.T) {
	svc := NewPIVService(nil, "")
	_, err := svc.SelfSignExistingKey("9a", "cn", 0)
	assert.True(t, errors.Is(err, ErrPIVClientNotSet))
}

// TestPIVService_LocalSelfSignExistingKey_ListKeysFails documents the same
// initTestPIVManager limitation as TestPIVService_LocalExportPublicKey_ListKeysFails
// (#313): xkms.SelfSignExistingPIVKey also reads the general key store via
// xkms.ListKeys, which the PIV-only test harness never initializes.
func TestPIVService_LocalSelfSignExistingKey_ListKeysFails(t *testing.T) {
	initTestPIVManager(t)

	svc := NewPIVService(nil, "software")
	svc.SetLocalEnabled(true)
	svc.SetContext(context.Background())

	_, err := svc.SelfSignExistingKey("9a", "test.local", 30)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not initialized")
}

func TestPIVService_LocalImportCertificate(t *testing.T) {
	initTestPIVManager(t)

	svc := NewPIVService(nil, "software")
	svc.SetLocalEnabled(true)
	svc.SetContext(context.Background())

	certPEM := generatePIVCertPEM(t, "imported cert")
	err := svc.ImportCertificate("9e", certPEM)
	require.NoError(t, err)

	// Verify we can retrieve it.
	cert, err := svc.GetCertificate("9e")
	require.NoError(t, err)
	assert.Equal(t, "9e", cert.Slot)
	assert.Contains(t, cert.Subject, "imported cert")
}

func TestPIVService_RemoteOverridesLocal(t *testing.T) {
	initTestPIVManager(t)

	// Set up a remote client that returns specific data.
	client := &mockPIVClient{
		listPIVSlotsResp: &transport.ListPIVSlotsResponse{
			Slots: []transport.PIVSlotStatus{
				{
					Slot:    "9a",
					HasCert: true,
					Subject: "CN=Remote PIV",
				},
			},
		},
	}

	svc := NewPIVService(client, "software")
	svc.SetLocalEnabled(true)
	svc.SetContext(context.Background())

	// Even though local is enabled, remote client takes precedence.
	slots, err := svc.GetSlots()
	require.NoError(t, err)
	assert.Len(t, slots, 5)
	assert.True(t, slots[0].HasCert)
	assert.Equal(t, "CN=Remote PIV", slots[0].Subject)
}

func TestPIVService_FallbackToLocal(t *testing.T) {
	initTestPIVManager(t)

	// Start with a remote client.
	client := &mockPIVClient{
		listPIVSlotsResp: &transport.ListPIVSlotsResponse{
			Slots: []transport.PIVSlotStatus{
				{Slot: "9a", HasCert: true, Subject: "CN=Remote"},
			},
		},
	}

	svc := NewPIVService(client, "software")
	svc.SetLocalEnabled(true)
	svc.SetContext(context.Background())

	// Generate a local key for later verification.
	svc.SetClient(nil) // temporarily go local
	_, err := svc.GenerateKey("9a", "ECCP256")
	require.NoError(t, err)

	// Restore client - remote should be used.
	svc.SetClient(client)
	slots, err := svc.GetSlots()
	require.NoError(t, err)
	assert.Equal(t, "CN=Remote", slots[0].Subject)

	// Remove client - should fall back to local.
	svc.SetClient(nil)
	slots, err = svc.GetSlots()
	require.NoError(t, err)
	assert.True(t, slots[0].HasCert)
	assert.NotEqual(t, "CN=Remote", slots[0].Subject)
}

// A slot list that cannot be read is an error: empty slots would offer to
// generate a key where one can be in use.
func TestPIVService_ListSlots_LocalReadError(t *testing.T) {
	initTestPIVManager(t)
	svc := NewPIVService(nil, "software")
	svc.SetLocalEnabled(true)
	svc.SetContext(context.Background())

	slots, err := svc.GetSlots()
	require.NoError(t, err)
	assert.Len(t, slots, 5, "a list that was read and is empty gives the empty slots")

	// The manager stays, and only the listing of its store fails.
	cause := errors.New("storage is locked")
	xkms.XKMSResetPIV()
	require.NoError(t, xkms.InitializePIV(&xkms.PIVManagerConfig{
		Stores: map[string]xkms.PIVCertificateStorage{"software": unlistablePIVStore{err: cause}},
	}))
	slots, err = svc.GetSlots()
	require.ErrorIs(t, err, cause)
	assert.Contains(t, err.Error(), "cannot read the PIV slots")
	assert.Nil(t, slots)
}

// unlistablePIVStore is a certificate store whose slots cannot be listed.
type unlistablePIVStore struct {
	xkms.PIVCertificateStorage
	err error
}

func (s unlistablePIVStore) List() ([]xkms.PIVSlotInfo, error) { return nil, s.err }

// Close does nothing: the store holds nothing.
func (unlistablePIVStore) Close() error { return nil }

// The PIV page offers both on an empty slot F9, so the service must take both.
func TestPIVService_AttestationSlot_GenerateAndImport(t *testing.T) {
	for name, write := range map[string]func(svc *PIVService) error{
		"import": func(svc *PIVService) error {
			return svc.ImportCertificate("F9", generatePIVCertPEM(t, "attestation"))
		},
		"generation": func(svc *PIVService) error {
			_, err := svc.GenerateKeyAdvanced(PIVGenerateOptions{Slot: "F9", Algorithm: "ECCP256", Subject: "attestation"})
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			initTestPIVManager(t)
			svc := NewPIVService(nil, "software")
			svc.SetLocalEnabled(true)
			svc.SetContext(context.Background())

			require.NoError(t, write(svc))
			cert, err := svc.GetCertificate("F9")
			require.NoError(t, err)
			assert.Contains(t, cert.Subject, "attestation")
		})
	}
}

func TestPIVService_LocalGetSlots_DegradedMode(t *testing.T) {
	// Do NOT initialize the PIV manager - simulates degraded mode.
	xkms.XKMSResetPIV()
	t.Cleanup(func() { xkms.XKMSResetPIV() })

	svc := NewPIVService(nil, "software")
	svc.SetLocalEnabled(true)
	svc.SetContext(context.Background())

	// Without the PIV manager the slots are unknown, not empty.
	slots, err := svc.GetSlots()
	require.Error(t, err)
	assert.Nil(t, slots)
}

// --- Algorithm name mapping ---

func TestAlgorithmToLocalName(t *testing.T) {
	expected := map[string]string{
		"RSA2048": "rsa2048",
		"RSA4096": "rsa4096",
		"ECCP256": "ecdsap256",
		"ECCP384": "ecdsap384",
		"Ed25519": "ed25519",
	}
	for gui, local := range expected {
		t.Run(gui, func(t *testing.T) {
			got, ok := algorithmToLocalName[gui]
			assert.True(t, ok)
			assert.Equal(t, local, got)
		})
	}

	// Unknown algorithm should not be present.
	_, ok := algorithmToLocalName["INVALID"]
	assert.False(t, ok)
}

// Password operations stub implementations for mockPIVClient

func (m *mockPIVClient) PasswordAdd(_ context.Context, _ *transport.PasswordAddRequest) (*transport.PasswordAddResponse, error) {
	return nil, errMockNotImplemented
}

func (m *mockPIVClient) PasswordGet(_ context.Context, _ *transport.PasswordGetRequest) (*transport.PasswordGetResponse, error) {
	return nil, errMockNotImplemented
}

func (m *mockPIVClient) PasswordList(_ context.Context, _ *transport.PasswordListRequest) (*transport.PasswordListResponse, error) {
	return nil, errMockNotImplemented
}

func (m *mockPIVClient) PasswordUpdate(_ context.Context, _ *transport.PasswordUpdateRequest) error {
	return errMockNotImplemented
}

func (m *mockPIVClient) PasswordDelete(_ context.Context, _ *transport.PasswordDeleteRequest) error {
	return errMockNotImplemented
}

func (m *mockPIVClient) PasswordVaultStatus(context.Context) (*transport.PasswordVaultStatusResponse, error) {
	return nil, nil
}

func (m *mockPIVClient) PasswordVaultEnroll(context.Context, *transport.PasswordVaultEnrollRequest) (*transport.PasswordVaultEnrollResponse, error) {
	return nil, nil
}

func (m *mockPIVClient) PasswordVaultRotate(context.Context, *transport.PasswordVaultRotateRequest) (*transport.PasswordVaultEnrollResponse, error) {
	return nil, nil
}

func (m *mockPIVClient) PasswordVaultRemoveFactor(context.Context, *transport.PasswordVaultRemoveFactorRequest) error {
	return nil
}

func (m *mockPIVClient) PasswordVaultRecover(context.Context, *transport.PasswordVaultRecoverRequest) (*transport.PasswordVaultEnrollResponse, error) {
	return nil, nil
}

func (m *mockPIVClient) PasswordStoreUnlock(_ context.Context, _ *transport.PasswordStoreUnlockRequest) error {
	return errMockNotImplemented
}

func (m *mockPIVClient) PasswordStoreLock(_ context.Context) error {
	return errMockNotImplemented
}

func (m *mockPIVClient) PasswordStoreStatus(_ context.Context) (*transport.PasswordStoreStatusResponse, error) {
	return nil, errMockNotImplemented
}

func (m *mockPIVClient) PasswordStoreSetAccessMode(_ context.Context, _ *transport.PasswordStoreSetAccessModeRequest) error {
	return errMockNotImplemented
}

func (m *mockPIVClient) PasswordGenerate(_ context.Context, _ *transport.PasswordGenerateRequest) (*transport.PasswordGenerateResponse, error) {
	return nil, errMockNotImplemented
}

// PlatformStore operations stub implementations for mockPIVClient

func (m *mockPIVClient) SealStorePut(_ context.Context, _ *transport.SealStorePutRequest) error {
	return errMockNotImplemented
}

func (m *mockPIVClient) SealStoreGet(_ context.Context, _ *transport.SealStoreGetRequest) (*transport.SealStoreGetResponse, error) {
	return nil, errMockNotImplemented
}

func (m *mockPIVClient) SealStoreDelete(_ context.Context, _ *transport.SealStoreDeleteRequest) error {
	return errMockNotImplemented
}

func (m *mockPIVClient) SealStoreList(_ context.Context) (*transport.SealStoreListResponse, error) {
	return nil, errMockNotImplemented
}

func (m *mockPIVClient) SealStoreReseal(_ context.Context, _ *transport.SealStoreResealRequest) error {
	return errMockNotImplemented
}

func (m *mockPIVClient) SealStoreStatus(_ context.Context) (*transport.SealStoreStatusResponse, error) {
	return nil, errMockNotImplemented
}

func (m *mockPIVClient) EscrowKey(_ context.Context, _ *transport.EscrowRequest) ([]*transport.EscrowReceipt, error) {
	return nil, errMockNotImplemented
}

func (m *mockPIVClient) RecoverKey(_ context.Context, _ *transport.RecoverRequest) (*transport.RecoverResponse, error) {
	return nil, errMockNotImplemented
}

func (m *mockPIVClient) ListEscrowed(_ context.Context) ([]transport.EscrowRecord, error) {
	return nil, errMockNotImplemented
}

func (m *mockPIVClient) RevokeEscrow(_ context.Context, _ string) error {
	return errMockNotImplemented
}

// Backup operations stub implementations for mockPIVClient (go-xkms#728)

// Policy operations stub implementations for mockPIVClient

func (m *mockPIVClient) CreateTenant(_ context.Context, _ *transport.CreateTenantRequest) (*transport.CreateTenantResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) GetTenant(_ context.Context, _ string) (*transport.GetTenantResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) ListTenants(_ context.Context) (*transport.ListTenantsResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) DeleteTenant(_ context.Context, _ string) error {
	return errMockNotImplemented
}
func (m *mockPIVClient) UpdateTenantEntitlements(_ context.Context, _ *transport.UpdateTenantEntitlementsRequest) (*transport.UpdateTenantEntitlementsResponse, error) {
	return nil, nil
}
func (m *mockPIVClient) UpdateTenantQuotas(_ context.Context, _ *transport.UpdateTenantQuotasRequest) (*transport.UpdateTenantQuotasResponse, error) {
	return nil, nil
}

// CredentialManagementService stub implementations
func (m *mockPIVClient) SubmitCredential(_ context.Context, _ *transport.CredentialSubmitRequest) (*transport.CredentialSubmitResponse, error) {
	return nil, errMockNotImplemented
}
func (m *mockPIVClient) GetCredentialStrategy(_ context.Context) (*transport.CredentialStrategyResponse, error) {
	return nil, errMockNotImplemented
}

// --- BackendDisplayName tests ---

func TestPIVService_GetSlots_BackendDisplayName(t *testing.T) {
	// Create a real MemoryRegistry with a backend that has a display name.
	reg := backendregistry.NewMemoryRegistry()
	t.Cleanup(func() { reg.Close() })

	err := reg.Register(&backendregistry.RegisteredBackend{
		ID:          "software",
		Location:    backendregistry.LocationLocal,
		Category:    backendregistry.CategorySoftware,
		DisplayName: "Local Software",
	})
	require.NoError(t, err)

	// Test with remote client — slots come from mapTransportSlots.
	client := &mockPIVClient{
		listPIVSlotsResp: &transport.ListPIVSlotsResponse{
			Slots: []transport.PIVSlotStatus{
				{
					Slot:    "9a",
					Name:    "PIV Authentication",
					HasCert: true,
					Backend: "software",
				},
			},
		},
	}
	svc := NewPIVService(client, "software")
	svc.SetContext(context.Background())
	svc.SetRegistry(reg)

	slots, err := svc.GetSlots()
	require.NoError(t, err)
	require.NotEmpty(t, slots)

	// The slot with cert data should have the resolved display name.
	assert.Equal(t, "Local Software", slots[0].BackendDisplayName)
}

func TestPIVService_GetSlots_BackendDisplayName_EmptySlots(t *testing.T) {
	// Create a registry with the local backend display name.
	reg := backendregistry.NewMemoryRegistry()
	t.Cleanup(func() { reg.Close() })

	err := reg.Register(&backendregistry.RegisteredBackend{
		ID:          "software",
		Location:    backendregistry.LocationLocal,
		Category:    backendregistry.CategorySoftware,
		DisplayName: "Software",
	})
	require.NoError(t, err)

	// The list of the local backend ("software") was read and is empty.
	initTestPIVManager(t)
	svc := NewPIVService(nil, "")
	svc.SetLocalEnabled(true)
	svc.SetContext(context.Background())
	svc.SetLocalBackend("software")
	svc.SetRegistry(reg)

	slots, err := svc.GetSlots()
	require.NoError(t, err)
	require.Len(t, slots, 5)

	// All empty slots should have the local backend display name.
	for _, slot := range slots {
		assert.Equal(t, "Software", slot.BackendDisplayName)
	}
}

func TestPIVService_GetSlots_BackendDisplayName_NoRegistry(t *testing.T) {
	// Without a registry, BackendDisplayName should be empty.
	initTestPIVManager(t)
	svc := NewPIVService(nil, "software")
	svc.SetLocalEnabled(true)
	svc.SetContext(context.Background())
	slots, err := svc.GetSlots()
	require.NoError(t, err)
	require.Len(t, slots, 5)

	for _, slot := range slots {
		assert.Empty(t, slot.BackendDisplayName)
	}
}

func TestPIVService_GetSlots_BackendDisplayName_UnknownBackend(t *testing.T) {
	// Registry exists but backend ID is not registered.
	reg := backendregistry.NewMemoryRegistry()
	t.Cleanup(func() { reg.Close() })

	client := &mockPIVClient{
		listPIVSlotsResp: &transport.ListPIVSlotsResponse{
			Slots: []transport.PIVSlotStatus{
				{
					Slot:    "9a",
					Name:    "PIV Authentication",
					HasCert: true,
					Backend: "unknown-backend",
				},
			},
		},
	}
	svc := NewPIVService(client, "unknown-backend")
	svc.SetContext(context.Background())
	svc.SetRegistry(reg)

	slots, err := svc.GetSlots()
	require.NoError(t, err)

	// Unknown backend should resolve to empty display name.
	assert.Empty(t, slots[0].BackendDisplayName)
}

func TestPIVService_SetRegistry(t *testing.T) {
	svc := NewPIVService(nil, "")
	assert.Nil(t, svc.registry)

	reg := backendregistry.NewMemoryRegistry()
	t.Cleanup(func() { reg.Close() })

	svc.SetRegistry(reg)
	assert.NotNil(t, svc.registry)
}

// --- ResolveXKMSBackendName tests ---

func TestPIVService_ResolveXKMSBackendName_WithRegistry(t *testing.T) {
	reg := backendregistry.NewMemoryRegistry()
	t.Cleanup(func() { reg.Close() })

	err := reg.Register(&backendregistry.RegisteredBackend{
		ID:       "tpm2-default",
		Location: backendregistry.LocationLocal,
		Category: backendregistry.CategoryTPM2,
	})
	require.NoError(t, err)

	svc := NewPIVService(nil, "")
	svc.SetRegistry(reg)

	// Registry resolves "tpm2-default" to the category "tpm2".
	assert.Equal(t, "tpm2", svc.resolveXKMSBackendName("tpm2-default"))
}

func TestPIVService_ResolveXKMSBackendName_WithoutRegistry(t *testing.T) {
	svc := NewPIVService(nil, "")

	// No registry set — returns the raw ID unchanged.
	assert.Equal(t, "tpm2-default", svc.resolveXKMSBackendName("tpm2-default"))
}

func TestPIVService_ResolveXKMSBackendName_NotInRegistry(t *testing.T) {
	reg := backendregistry.NewMemoryRegistry()
	t.Cleanup(func() { reg.Close() })

	svc := NewPIVService(nil, "")
	svc.SetRegistry(reg)

	// ID not in registry — returns the raw ID unchanged.
	assert.Equal(t, "unknown-backend", svc.resolveXKMSBackendName("unknown-backend"))
}

func TestPIVService_SetBackendTypeFn(t *testing.T) {
	svc := NewPIVService(nil, "")
	assert.Nil(t, svc.backendTypeFn)

	svc.SetBackendTypeFn(func(id string) string { return "pkcs11" })
	require.NotNil(t, svc.backendTypeFn)
}

func TestPIVService_ResolveXKMSBackendName_FallsBackToBackendTypeFn(t *testing.T) {
	reg := backendregistry.NewMemoryRegistry()
	t.Cleanup(func() { reg.Close() })

	svc := NewPIVService(nil, "")
	svc.SetRegistry(reg)
	svc.SetBackendTypeFn(func(id string) string {
		if id == "softhsm-1" {
			return "pkcs11"
		}
		return ""
	})

	// Not in the registry, but the backend type resolver knows it.
	assert.Equal(t, "pkcs11", svc.resolveXKMSBackendName("softhsm-1"))
}

func TestPIVService_ResolveXKMSBackendName_BackendTypeFnEmpty_FallsBackToRawID(t *testing.T) {
	svc := NewPIVService(nil, "")
	svc.SetBackendTypeFn(func(id string) string { return "" })

	assert.Equal(t, "mystery-backend", svc.resolveXKMSBackendName("mystery-backend"))
}

func TestPIVService_ResolveXKMSBackendName_SameIDAndCategory(t *testing.T) {
	reg := backendregistry.NewMemoryRegistry()
	t.Cleanup(func() { reg.Close() })

	err := reg.Register(&backendregistry.RegisteredBackend{
		ID:       "software",
		Location: backendregistry.LocationLocal,
		Category: backendregistry.CategorySoftware,
	})
	require.NoError(t, err)

	svc := NewPIVService(nil, "")
	svc.SetRegistry(reg)

	// When ID and category match, no translation needed.
	assert.Equal(t, "software", svc.resolveXKMSBackendName("software"))
}

// --- GenerateKeyAdvanced tests ---

func TestPIVService_GenerateKeyAdvanced_SelfSigned(t *testing.T) {
	initTestPIVManager(t)

	certPEM := generatePIVCertPEM(t, "PIV Authentication")
	client := &mockPIVClient{
		generatePIVKeyResp: &transport.GeneratePIVKeyResponse{
			Slot:        "9a",
			Certificate: certPEM,
		},
	}
	svc := NewPIVService(client, "software")
	svc.SetContext(context.Background())

	result, err := svc.GenerateKeyAdvanced(PIVGenerateOptions{
		Slot:         "9a",
		Algorithm:    "ECCP256",
		OutputFormat: "self-signed",
		CASource:     "remote",
	})
	require.NoError(t, err)
	require.NotNil(t, result)

	assert.Equal(t, "9a", result.Slot)
	assert.Equal(t, "ECCP256", result.Algorithm)
	assert.Equal(t, "self-signed", result.OutputFormat)
	assert.NotEmpty(t, result.CertPEM)
	assert.Contains(t, result.CertPEM, "BEGIN CERTIFICATE")
}

func TestPIVService_GenerateKeyAdvanced_PublicKey(t *testing.T) {
	client := &mockPIVClient{
		generatePIVKeyResp: &transport.GeneratePIVKeyResponse{
			Slot:      "9a",
			PublicKey: []byte("-----BEGIN PUBLIC KEY-----\nMFkwEwYH\n-----END PUBLIC KEY-----\n"),
		},
	}
	svc := NewPIVService(client, "software")
	svc.SetContext(context.Background())

	result, err := svc.GenerateKeyAdvanced(PIVGenerateOptions{
		Slot:         "9a",
		Algorithm:    "ECCP256",
		OutputFormat: "public-key",
		CASource:     "remote",
	})
	require.NoError(t, err)
	require.NotNil(t, result)

	assert.Equal(t, "public-key", result.OutputFormat)
	assert.NotEmpty(t, result.PublicKeyPEM)
	assert.Empty(t, result.CertPEM)
}

func TestPIVService_GenerateKeyAdvanced_CSR(t *testing.T) {
	client := &mockPIVClient{
		generatePIVKeyResp: &transport.GeneratePIVKeyResponse{
			Slot: "9c",
			CSR:  []byte("-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----\n"),
		},
	}
	svc := NewPIVService(client, "software")
	svc.SetContext(context.Background())

	result, err := svc.GenerateKeyAdvanced(PIVGenerateOptions{
		Slot:         "9c",
		Algorithm:    "ECCP384",
		OutputFormat: "csr",
		CASource:     "remote",
	})
	require.NoError(t, err)
	require.NotNil(t, result)

	assert.Equal(t, "csr", result.OutputFormat)
	assert.NotEmpty(t, result.CSRPEM)
	assert.Contains(t, result.Message, "CSR generated")
	assert.Contains(t, result.Message, "9c")
}

func TestPIVService_GenerateKeyAdvanced_InvalidSlot(t *testing.T) {
	svc := NewPIVService(nil, "")
	result, err := svc.GenerateKeyAdvanced(PIVGenerateOptions{
		Slot:         "",
		Algorithm:    "ECCP256",
		OutputFormat: "self-signed",
	})
	assert.Nil(t, result)
	assert.True(t, errors.Is(err, ErrPIVInvalidSlot))
}

func TestPIVService_GenerateKeyAdvanced_InvalidAlgorithm(t *testing.T) {
	svc := NewPIVService(nil, "")
	result, err := svc.GenerateKeyAdvanced(PIVGenerateOptions{
		Slot:         "9a",
		Algorithm:    "INVALID",
		OutputFormat: "self-signed",
	})
	assert.Nil(t, result)
	assert.True(t, errors.Is(err, ErrPIVInvalidAlgorithm))
}

func TestPIVService_GenerateKeyAdvanced_NotConnected(t *testing.T) {
	svc := NewPIVService(nil, "")
	result, err := svc.GenerateKeyAdvanced(PIVGenerateOptions{
		Slot:         "9a",
		Algorithm:    "ECCP256",
		OutputFormat: "self-signed",
	})
	assert.Nil(t, result)
	assert.True(t, errors.Is(err, ErrPIVClientNotSet))
}

func TestPIVService_GenerateKeyAdvanced_WithSubjectFields(t *testing.T) {
	certPEM := generatePIVCertPEM(t, "Test Subject")
	client := &mockPIVClient{
		generatePIVKeyResp: &transport.GeneratePIVKeyResponse{
			Slot:        "9a",
			Certificate: certPEM,
		},
	}
	svc := NewPIVService(client, "software")
	svc.SetContext(context.Background())

	result, err := svc.GenerateKeyAdvanced(PIVGenerateOptions{
		Slot:         "9a",
		Algorithm:    "ECCP256",
		Subject:      "Test Subject",
		Organization: "Test Org",
		Country:      "US",
		OutputFormat: "self-signed",
		CASource:     "remote",
	})
	require.NoError(t, err)
	require.NotNil(t, result)

	assert.Equal(t, "self-signed", result.OutputFormat)
	assert.NotEmpty(t, result.CertPEM)
	assert.NotEmpty(t, result.Subject)
}

// --- GetCAAvailability tests ---

func TestPIVService_GetCAAvailability_NoneAvailable(t *testing.T) {
	svc := NewPIVService(nil, "")

	avail := svc.GetCAAvailability()
	assert.False(t, avail["local"])
	assert.False(t, avail["remote"])
}

func TestPIVService_GetCAAvailability_LocalOnly(t *testing.T) {
	svc := NewPIVService(nil, "")
	svc.SetLocalEnabled(true)
	svc.SetLocalCAAvailable(true)

	avail := svc.GetCAAvailability()
	assert.True(t, avail["local"])
	assert.False(t, avail["remote"])
}

func TestPIVService_GetCAAvailability_RemoteOnly(t *testing.T) {
	client := &mockPIVClient{}
	svc := NewPIVService(client, "software")

	avail := svc.GetCAAvailability()
	assert.False(t, avail["local"])
	assert.True(t, avail["remote"])
}

func TestPIVService_GetCAAvailability_Both(t *testing.T) {
	client := &mockPIVClient{}
	svc := NewPIVService(client, "software")
	svc.SetLocalEnabled(true)
	svc.SetLocalCAAvailable(true)

	avail := svc.GetCAAvailability()
	assert.True(t, avail["local"])
	assert.True(t, avail["remote"])
}

// --- SetLocalCAAvailable tests ---

func TestPIVService_SetLocalCAAvailable(t *testing.T) {
	svc := NewPIVService(nil, "")

	// Default: local not available.
	avail := svc.GetCAAvailability()
	assert.False(t, avail["local"])

	// Enable local and set CA available.
	svc.SetLocalEnabled(true)
	svc.SetLocalCAAvailable(true)

	avail = svc.GetCAAvailability()
	assert.True(t, avail["local"])

	// Disable CA availability.
	svc.SetLocalCAAvailable(false)

	avail = svc.GetCAAvailability()
	assert.False(t, avail["local"])
}
