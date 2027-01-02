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
	"encoding/base64"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/api/rest"
	"github.com/jeremyhahn/go-xkms/sdk/go/auth"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/config"
)

// sealMockClient embeds mockClient and overrides Seal, Unseal, CanSeal
// with configurable behavior for SealService tests.
type sealMockClient struct {
	mockClient
	sealFn    func(ctx context.Context, req *transport.SealRequest) (*transport.SealResponse, error)
	unsealFn  func(ctx context.Context, req *transport.UnsealRequest) (*transport.UnsealResponse, error)
	canSealFn func(ctx context.Context, backend string) (*transport.CanSealResponse, error)
}

func (m *sealMockClient) Seal(ctx context.Context, req *transport.SealRequest) (*transport.SealResponse, error) {
	if m.sealFn != nil {
		return m.sealFn(ctx, req)
	}
	return nil, ErrSealNotSupported
}

func (m *sealMockClient) Unseal(ctx context.Context, req *transport.UnsealRequest) (*transport.UnsealResponse, error) {
	if m.unsealFn != nil {
		return m.unsealFn(ctx, req)
	}
	return nil, ErrSealNotSupported
}

func (m *sealMockClient) CanSeal(ctx context.Context, backend string) (*transport.CanSealResponse, error) {
	if m.canSealFn != nil {
		return m.canSealFn(ctx, backend)
	}
	return &transport.CanSealResponse{CanSeal: false, Backend: backend}, nil
}

// defaultSealMockClient returns a sealMockClient that echoes data through
// Seal/Unseal and reports CanSeal=true for the tpm2 backend.
func defaultSealMockClient() *sealMockClient {
	return &sealMockClient{
		sealFn: func(_ context.Context, req *transport.SealRequest) (*transport.SealResponse, error) {
			return &transport.SealResponse{
				Backend:    req.Backend,
				Ciphertext: req.Data,
				TPMPublic:  []byte("tpm-public"),
				TPMPrivate: []byte("tpm-private"),
			}, nil
		},
		unsealFn: func(_ context.Context, req *transport.UnsealRequest) (*transport.UnsealResponse, error) {
			return &transport.UnsealResponse{
				Plaintext: req.Ciphertext,
			}, nil
		},
		canSealFn: func(_ context.Context, backend string) (*transport.CanSealResponse, error) {
			if backend == string(xkms.BackendTypeTPM2) {
				return &transport.CanSealResponse{CanSeal: true, Backend: backend}, nil
			}
			return &transport.CanSealResponse{CanSeal: false, Backend: backend}, nil
		},
	}
}

// newSealServiceWithMockClient creates a SealService wired to the given sealMockClient.
func newSealServiceWithMockClient(t *testing.T, mc *sealMockClient) *SealService {
	t.Helper()
	svc := NewSealService(t.TempDir())
	svc.SetClientFunc(func() xkms.Client { return mc })
	svc.SetContext(context.Background())
	return svc
}

// validSealRequest returns a SealRequest with valid base64-encoded data.
func validSealRequest() *SealRequest {
	return &SealRequest{
		Label: "test-secret",
		Data:  base64.StdEncoding.EncodeToString([]byte("hello world")),
	}
}

// ---------------------------------------------------------------------------
// Constructor & lifecycle
// ---------------------------------------------------------------------------

func TestNewSealService(t *testing.T) {
	svc := NewSealService("/tmp/test-seal")
	require.NotNil(t, svc)
	assert.NotNil(t, svc.log)
	assert.Equal(t, "/tmp/test-seal", svc.storageDir)
	assert.Equal(t, string(xkms.BackendTypeTPM2), svc.defaultBackend)
}

func TestSealService_SetContext(t *testing.T) {
	svc := NewSealService(t.TempDir())
	ctx := context.Background()
	svc.SetContext(ctx)
	assert.Equal(t, ctx, svc.ctx)
}

func TestSealService_SetTPMAccessor(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetTPMAccessor(nil)
	assert.Nil(t, svc.tpmAccessor)
}

func TestSealService_SetClientFunc(t *testing.T) {
	svc := NewSealService(t.TempDir())
	mc := defaultSealMockClient()
	svc.SetClientFunc(func() xkms.Client { return mc })
	client, err := svc.getClient()
	require.NoError(t, err)
	assert.NotNil(t, client)
}

func TestSealService_getClient_NilFunc(t *testing.T) {
	svc := NewSealService(t.TempDir())
	_, err := svc.getClient()
	assert.ErrorIs(t, err, ErrSealNoClient)
}

func TestSealService_getClient_ReturnsNil(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetClientFunc(func() xkms.Client { return nil })
	_, err := svc.getClient()
	assert.ErrorIs(t, err, ErrSealNoClient)
}

// ---------------------------------------------------------------------------
// SetDefaultBackend
// ---------------------------------------------------------------------------

func TestSealService_SetDefaultBackend(t *testing.T) {
	svc := NewSealService(t.TempDir())
	assert.Equal(t, string(xkms.BackendTypeTPM2), svc.defaultBackend)

	svc.SetDefaultBackend("software")
	assert.Equal(t, "software", svc.defaultBackend)
}

// TestSealService_SetDefaultBackend_KnownBackends verifies that known
// seal-namespace backend IDs ("tpm2", "software") are accepted as-is
// and stored without triggering auto-select.
func TestSealService_SetDefaultBackend_KnownBackends(t *testing.T) {
	tests := []struct {
		name    string
		backend string
	}{
		{"tpm2", string(xkms.BackendTypeTPM2)},
		{"software", string(xkms.BackendTypeSoftware)},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			svc := NewSealService(t.TempDir())
			svc.SetDefaultBackend(tc.backend)
			assert.Equal(t, tc.backend, svc.defaultBackend)
		})
	}
}

// TestSealService_SetDefaultBackend_InvalidBackendFallsToAutoSelect verifies
// that passing a barrier strategy name ("passphrase", "pkcs11") or any other
// unknown value to SetDefaultBackend triggers auto-select rather than pinning
// the seal service to a non-existent backend.
// This is the regression test for the "No Sealing Backends Available" bug:
// on a fresh passphrase-barrier install the wizard persisted SealerBackend="passphrase";
// on next startup SetDefaultBackend("passphrase") caused CanSeal to always
// return false because no SDK backend named "passphrase" exists.
func TestSealService_SetDefaultBackend_InvalidBackendFallsToAutoSelect(t *testing.T) {
	// Mock: only software is available.
	mc := &sealMockClient{
		canSealFn: func(_ context.Context, backend string) (*transport.CanSealResponse, error) {
			if backend == string(xkms.BackendTypeSoftware) {
				return &transport.CanSealResponse{CanSeal: true, Backend: backend}, nil
			}
			return &transport.CanSealResponse{CanSeal: false, Backend: backend}, nil
		},
	}
	svc := newSealServiceWithMockClient(t, mc)

	// Simulate startup with a config that stored the raw barrier strategy.
	for _, barrierStrategy := range []string{"passphrase", "pkcs11", "shamir", "unknown"} {
		t.Run(barrierStrategy, func(t *testing.T) {
			svc.SetDefaultBackend(barrierStrategy)
			// Auto-select should have run; the default should now be "software" (only available).
			assert.Equal(t, string(xkms.BackendTypeSoftware), svc.defaultBackend,
				"SetDefaultBackend(%q) should trigger auto-select to software", barrierStrategy)
		})
	}
}

// TestSealService_CanSeal_SoftwareBarrierPassphrase is the end-to-end
// regression test for the "No Sealing Backends Available" bug. It simulates
// the exact startup sequence on a passphrase-barrier host:
//  1. Config was saved with SealerBackend="passphrase" (old buggy path).
//  2. On startup, app.go calls SetDefaultBackend("passphrase").
//  3. CanSeal() is called by the frontend.
//
// Expected: CanSeal returns true because SetDefaultBackend auto-selects
// the software backend when the literal value is not a known seal backend ID.
func TestSealService_CanSeal_SoftwareBarrierPassphrase(t *testing.T) {
	mc := &sealMockClient{
		canSealFn: func(_ context.Context, backend string) (*transport.CanSealResponse, error) {
			if backend == string(xkms.BackendTypeSoftware) {
				return &transport.CanSealResponse{CanSeal: true, Backend: backend}, nil
			}
			return &transport.CanSealResponse{CanSeal: false, Backend: backend}, nil
		},
	}
	svc := newSealServiceWithMockClient(t, mc)

	// app.go startup path: SetDefaultBackend called with persisted config value.
	svc.SetDefaultBackend("passphrase")

	// CanSeal must return true; auto-select resolved to "software".
	ok, err := svc.CanSeal()
	require.NoError(t, err)
	assert.True(t, ok, "CanSeal should return true after SetDefaultBackend(passphrase) auto-selects software")

	// AvailableSealers must include the software backend.
	sealers := svc.AvailableSealers()
	require.Len(t, sealers, 1)
	assert.Equal(t, string(xkms.BackendTypeSoftware), sealers[0].ID)
}

// TestSealService_CanSeal_SealedBarrier_NoBackendAvailable verifies that when
// the barrier is sealed (no SDK backend reports CanSeal=true), CanSeal returns
// false and AvailableSealers returns an empty slice.
func TestSealService_CanSeal_SealedBarrier_NoBackendAvailable(t *testing.T) {
	mc := &sealMockClient{
		canSealFn: func(_ context.Context, _ string) (*transport.CanSealResponse, error) {
			return &transport.CanSealResponse{CanSeal: false}, nil
		},
	}
	svc := newSealServiceWithMockClient(t, mc)
	svc.SetDefaultBackend("passphrase") // auto-select runs but finds nothing

	ok, err := svc.CanSeal()
	require.NoError(t, err)
	assert.False(t, ok, "CanSeal should return false when no backend is available")

	sealers := svc.AvailableSealers()
	assert.Empty(t, sealers, "AvailableSealers should be empty when barrier is sealed")
}

// ---------------------------------------------------------------------------
// SetStorageDir & StorageDir
// ---------------------------------------------------------------------------

func TestSealService_SetStorageDir_Success(t *testing.T) {
	svc := NewSealService(t.TempDir())
	newDir := filepath.Join(t.TempDir(), "new-sealed")

	err := svc.setStorageDir(newDir)
	require.NoError(t, err)
	assert.Equal(t, newDir, svc.StorageDir())

	// Directory should have been created.
	info, statErr := os.Stat(newDir)
	require.NoError(t, statErr)
	assert.True(t, info.IsDir())
}

func TestSealService_SetStorageDir_EmptyDir(t *testing.T) {
	svc := NewSealService(t.TempDir())
	err := svc.setStorageDir("")
	assert.ErrorIs(t, err, ErrSealStorageDirNotSet)
}

func TestSealService_SetStorageDir_RelativeDir(t *testing.T) {
	svc := NewSealService(t.TempDir())
	err := svc.setStorageDir("relative/path")
	assert.ErrorIs(t, err, ErrSealStorageDirRelative)
}

// Wails binds each exported method of the service. Only the application may
// say where the sealed blobs are, after it has checked the data directory.
func TestSealService_StorageDirIsNotInTheBindings(t *testing.T) {
	bound := reflect.TypeOf(&SealService{})
	for i := range bound.NumMethod() {
		assert.NotContains(t, bound.Method(i).Name, "SetStorageDir")
	}

	svc := NewSealService(t.TempDir(), WithDataDirPending())
	_, err := svc.ListBlobs()
	require.ErrorIs(t, err, ErrSealStorageNotReady)
	dir := filepath.Join(t.TempDir(), "sealed")
	require.NoError(t, OpenSealStorage(svc, dir))
	assert.Equal(t, dir, svc.StorageDir())
	_, err = svc.ListBlobs()
	assert.NoError(t, err)
}

func TestSealService_SetStorageDir_WorksAfterRelocation(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())

	// Seal a blob in the original directory.
	req := validSealRequest()
	entry, err := svc.SealData(req)
	require.NoError(t, err)

	// Relocate storage.
	newDir := filepath.Join(t.TempDir(), "relocated")
	require.NoError(t, svc.setStorageDir(newDir))

	// The old blob should not be findable (it's in the old dir).
	_, err = svc.UnsealData(entry.ID, "")
	assert.ErrorIs(t, err, ErrSealBlobNotFound)

	// New blobs should go to the new directory.
	req2 := validSealRequest()
	req2.Label = "new-blob"
	entry2, err := svc.SealData(req2)
	require.NoError(t, err)

	// Verify file exists in new directory.
	path := filepath.Join(newDir, entry2.ID+".sealed.json")
	_, statErr := os.Stat(path)
	assert.NoError(t, statErr)
}

func TestSealService_StorageDir(t *testing.T) {
	dir := t.TempDir()
	svc := NewSealService(dir)
	assert.Equal(t, dir, svc.StorageDir())
}

// ---------------------------------------------------------------------------
// CanSeal
// ---------------------------------------------------------------------------

func TestSealService_CanSeal_NoClient(t *testing.T) {
	svc := NewSealService(t.TempDir())
	result, err := svc.CanSeal()
	require.ErrorIs(t, err, ErrSealNoClient)
	assert.False(t, result)
}

// TestSealService_NoClient_CallersCannotSeal checks that the callers report no
// sealing when there is no client, and that Enable keeps the reason.
func TestSealService_NoClient_CallersCannotSeal(t *testing.T) {
	svc := NewSealService(t.TempDir())
	autoUnseal := NewAutoUnsealService(svc, nil)

	assert.False(t, autoUnseal.GetStatus().Available)
	_, err := autoUnseal.Enable("strongpassphrase", "", "")
	require.ErrorIs(t, err, ErrAutoUnsealTPMNotAvailable)
	require.ErrorIs(t, err, ErrSealNoClient)

	status, err := NewPasswordProtectionService(nil, svc).GetStatus()
	require.NoError(t, err)
	assert.False(t, status.TPMAvailable)
	assert.Nil(t, svc.BestSealer())
}

func TestSealService_CanSeal_BackendAvailable(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())
	result, err := svc.CanSeal()
	require.NoError(t, err)
	assert.True(t, result)
}

func TestSealService_CanSeal_BackendNotAvailable(t *testing.T) {
	mc := &sealMockClient{
		canSealFn: func(_ context.Context, _ string) (*transport.CanSealResponse, error) {
			return &transport.CanSealResponse{CanSeal: false}, nil
		},
	}
	svc := newSealServiceWithMockClient(t, mc)
	result, err := svc.CanSeal()
	require.NoError(t, err)
	assert.False(t, result)
}

func TestSealService_CanSeal_ClientError(t *testing.T) {
	mc := &sealMockClient{
		canSealFn: func(_ context.Context, _ string) (*transport.CanSealResponse, error) {
			return nil, ErrSealNotSupported
		},
	}
	svc := newSealServiceWithMockClient(t, mc)
	result, err := svc.CanSeal()
	require.ErrorIs(t, err, ErrSealNotSupported)
	assert.False(t, result)
}

// TestSealService_BackendNotRegistered asks the SDK's embedded client for
// backends its service does not have: they are not available, without an error.
func TestSealService_BackendNotRegistered(t *testing.T) {
	initTestPIVManager(t)
	useSoftwareKeyStoreForTest(t)
	sdkService, err := xkms.Get()
	require.NoError(t, err)
	client, err := xkms.NewEmbedded(sdkService)
	require.NoError(t, err)
	_, err = client.CanSeal(context.Background(), string(xkms.BackendTypeTPM2))
	require.ErrorIs(t, err, xkms.ServiceErrBackendNotFound)

	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	svc.SetLocalClient(client)

	canSeal, err := svc.CanSeal()
	require.NoError(t, err)
	assert.False(t, canSeal)

	sealers := svc.AvailableSealers()
	for _, sealer := range sealers {
		assert.NotEqual(t, string(xkms.BackendTypeTPM2), sealer.ID)
	}
}

// remoteSealAuthenticator accepts every request of a loopback test server.
type remoteSealAuthenticator struct{ xkms.Authenticator }

func (remoteSealAuthenticator) AuthenticateHTTP(*http.Request) (*auth.Identity, error) {
	return &auth.Identity{Subject: "seal-test"}, nil
}

func (remoteSealAuthenticator) Name() string { return "seal-test" }

// TestSealService_RemoteServer asks a server that has only the software backend
// through the SDK's REST transport: the TPM is not available, without an error.
// When the server is gone, both calls report the failed connection.
func TestSealService_RemoteServer(t *testing.T) {
	initTestPIVManager(t)
	backend := useSoftwareKeyStoreForTest(t)
	sdkService, err := xkms.Get()
	require.NoError(t, err)
	api, err := rest.NewServer(&rest.Config{
		XKMSService:    sdkService,
		Backends:       map[string]xkms.ServiceBackend{string(xkms.BackendTypeSoftware): backend},
		DefaultBackend: string(xkms.BackendTypeSoftware),
		Authenticator:  remoteSealAuthenticator{},
	})
	require.NoError(t, err)
	server := httptest.NewServer(api.Handler())
	defer server.Close()

	client, err := xkms.New(&xkms.BackendConfig{Protocol: xkms.ProtocolREST, Address: server.URL})
	require.NoError(t, err)
	require.NoError(t, client.Connect(context.Background()))
	defer func() { assert.NoError(t, client.Close()) }()

	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	svc.SetClientFunc(func() xkms.Client { return client })

	svc.defaultBackend = string(xkms.BackendTypeTPM2)
	canSeal, err := svc.CanSeal()
	require.NoError(t, err)
	assert.False(t, canSeal)

	svc.defaultBackend = string(xkms.BackendTypeSoftware)
	canSeal, err = svc.CanSeal()
	require.NoError(t, err)
	assert.True(t, canSeal)

	sealers := svc.AvailableSealers()
	require.Len(t, sealers, 1)
	assert.Equal(t, string(xkms.BackendTypeSoftware), sealers[0].ID)
	assert.True(t, sealers[0].Available)
	assert.Empty(t, sealers[0].Error)

	server.Close()

	canSeal, err = svc.CanSeal()
	var netErr *net.OpError
	require.ErrorAs(t, err, &netErr)
	assert.False(t, canSeal)

	sealers = svc.AvailableSealers()
	require.Len(t, sealers, len(knownSealerMeta))
	for _, sealer := range sealers {
		assert.False(t, sealer.Available)
		assert.NotEmpty(t, sealer.Error)
	}
}

// TestSealService_AvailableSealers_OneCheckFails gives the backend whose check
// failed, or gave no answer, back with its error beside the one that works.
func TestSealService_AvailableSealers_OneCheckFails(t *testing.T) {
	for _, checkErr := range []error{ErrSealNotSupported, nil} {
		mc := &sealMockClient{
			canSealFn: func(_ context.Context, backend string) (*transport.CanSealResponse, error) {
				if backend == string(xkms.BackendTypeTPM2) {
					return nil, checkErr
				}
				return &transport.CanSealResponse{CanSeal: true, Backend: backend}, nil
			},
		}
		svc := newSealServiceWithMockClient(t, mc)

		wantErr := checkErr
		if wantErr == nil {
			wantErr = ErrSealCheckFailed
		}
		sealers := map[string]SealerInfo{}
		for _, sealer := range svc.AvailableSealers() {
			sealers[sealer.ID] = sealer
		}
		require.Len(t, sealers, 2)
		assert.True(t, sealers[string(xkms.BackendTypeSoftware)].Available)
		assert.Empty(t, sealers[string(xkms.BackendTypeSoftware)].Error)
		assert.False(t, sealers[string(xkms.BackendTypeTPM2)].Available)
		assert.Equal(t, wantErr.Error(), sealers[string(xkms.BackendTypeTPM2)].Error)

		// The TPM ranks higher, but its check failed.
		best := svc.BestSealer()
		require.NotNil(t, best)
		assert.Equal(t, string(xkms.BackendTypeSoftware), best.ID)
	}
}

// TestSealService_CanSeal_NoAnswer reports a check without an answer.
func TestSealService_CanSeal_NoAnswer(t *testing.T) {
	mc := &sealMockClient{
		canSealFn: func(_ context.Context, _ string) (*transport.CanSealResponse, error) {
			return nil, nil
		},
	}
	canSeal, err := newSealServiceWithMockClient(t, mc).CanSeal()
	require.ErrorIs(t, err, ErrSealCheckFailed)
	assert.False(t, canSeal)
}

// TestSetupWizard_ProbeEnvironment_SealerCheckFails keeps the TPM and barrier
// results beside the failed sealer check.
func TestSetupWizard_ProbeEnvironment_SealerCheckFails(t *testing.T) {
	mc := &sealMockClient{
		canSealFn: func(_ context.Context, _ string) (*transport.CanSealResponse, error) {
			return nil, ErrSealNotSupported
		},
	}
	wizard := &SetupWizardService{
		tpmStatusFn: func() (bool, bool, bool) { return true, true, false },
	}
	wizard.SetBarrierService(NewBarrierService(t.TempDir(), slog.Default()))
	wizard.SetSealService(newSealServiceWithMockClient(t, mc))

	probe, err := wizard.ProbeEnvironment()
	require.NoError(t, err)
	assert.True(t, probe.TPMAvailable)
	assert.True(t, probe.TPMDeviceExists)
	assert.NotEmpty(t, probe.BarrierStrategies)
	require.Len(t, probe.AvailableSealers, len(knownSealerMeta))
	for _, sealer := range probe.AvailableSealers {
		assert.False(t, sealer.Available)
		assert.Equal(t, ErrSealNotSupported.Error(), sealer.Error)
	}
}

// ---------------------------------------------------------------------------
// ListBlobs
// ---------------------------------------------------------------------------

func TestSealService_ListBlobs_EmptyDirectory(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())
	blobs, err := svc.ListBlobs()
	require.NoError(t, err)
	assert.Empty(t, blobs)
}

func TestSealService_ListBlobs_NonExistentDirectory(t *testing.T) {
	svc := NewSealService(filepath.Join(t.TempDir(), "nonexistent", "subdir"))
	blobs, err := svc.ListBlobs()
	require.NoError(t, err)
	assert.Empty(t, blobs)
}

func TestSealService_ListBlobs_AfterSealing(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())

	// Seal two blobs.
	req1 := validSealRequest()
	req1.Label = "first-secret"
	entry1, err := svc.SealData(req1)
	require.NoError(t, err)
	require.NotNil(t, entry1)

	// Small delay to ensure different timestamps.
	time.Sleep(10 * time.Millisecond)

	req2 := validSealRequest()
	req2.Label = "second-secret"
	entry2, err := svc.SealData(req2)
	require.NoError(t, err)
	require.NotNil(t, entry2)

	blobs, err := svc.ListBlobs()
	require.NoError(t, err)
	require.Len(t, blobs, 2)

	// Newest first.
	assert.Equal(t, "second-secret", blobs[0].Label)
	assert.Equal(t, "first-secret", blobs[1].Label)
	assert.Equal(t, string(xkms.BackendTypeTPM2), blobs[0].BackendID)
	assert.Equal(t, string(xkms.BackendTypeTPM2), blobs[1].BackendID)
}

func TestSealService_ListBlobs_SkipsNonJSON(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())

	// Create a non-JSON file in the storage directory.
	require.NoError(t, os.MkdirAll(svc.storageDir, 0700))
	require.NoError(t, os.WriteFile(
		filepath.Join(svc.storageDir, "readme.txt"),
		[]byte("not a blob"), 0600,
	))

	blobs, err := svc.ListBlobs()
	require.NoError(t, err)
	assert.Empty(t, blobs)
}

func TestSealService_ListBlobs_SkipsCorruptJSON(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())

	// Create a corrupt JSON file.
	require.NoError(t, os.MkdirAll(svc.storageDir, 0700))
	require.NoError(t, os.WriteFile(
		filepath.Join(svc.storageDir, "corrupt.json"),
		[]byte("{invalid json"), 0600,
	))

	blobs, err := svc.ListBlobs()
	require.NoError(t, err)
	assert.Empty(t, blobs)
}

func TestSealService_ListBlobs_ShowsTPMPolicyAndPassword(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())

	req := validSealRequest()
	req.TPMPolicy = "boot"
	req.Password = "test-password"
	_, err := svc.SealData(req)
	require.NoError(t, err)

	blobs, err := svc.ListBlobs()
	require.NoError(t, err)
	require.Len(t, blobs, 1)
	assert.Equal(t, "boot", blobs[0].TPMPolicy)
	assert.True(t, blobs[0].PasswordProtected)
}

func TestSealService_ListBlobs_NoPolicyByDefault(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())

	req := validSealRequest()
	_, err := svc.SealData(req)
	require.NoError(t, err)

	blobs, err := svc.ListBlobs()
	require.NoError(t, err)
	require.Len(t, blobs, 1)
	assert.Empty(t, blobs[0].TPMPolicy)
	assert.False(t, blobs[0].PasswordProtected)
}

// ---------------------------------------------------------------------------
// SealData - basic
// ---------------------------------------------------------------------------

func TestSealService_SealData_NilRequest(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())
	_, err := svc.SealData(nil)
	assert.ErrorIs(t, err, ErrSealInvalidLabel)
}

func TestSealService_SealData_EmptyLabel(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())
	req := validSealRequest()
	req.Label = ""
	_, err := svc.SealData(req)
	assert.ErrorIs(t, err, ErrSealInvalidLabel)
}

func TestSealService_SealData_EmptyData(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())
	req := &SealRequest{
		Label: "my-label",
		Data:  "",
	}
	_, err := svc.SealData(req)
	assert.ErrorIs(t, err, ErrSealInvalidData)
}

func TestSealService_SealData_InvalidBase64(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())
	req := &SealRequest{
		Label: "my-label",
		Data:  "not!valid!base64!!",
	}
	_, err := svc.SealData(req)
	assert.ErrorIs(t, err, ErrSealDecodeFailed)
}

func TestSealService_SealData_NoClientConfigured(t *testing.T) {
	svc := NewSealService(t.TempDir())
	svc.SetContext(context.Background())
	// No client func set.
	req := validSealRequest()
	_, err := svc.SealData(req)
	assert.ErrorIs(t, err, ErrSealBackendNotFound)
}

func TestSealService_SealData_SealError(t *testing.T) {
	mc := defaultSealMockClient()
	mc.sealFn = func(_ context.Context, _ *transport.SealRequest) (*transport.SealResponse, error) {
		return nil, ErrSealStorageFailed
	}
	svc := newSealServiceWithMockClient(t, mc)
	req := validSealRequest()
	_, err := svc.SealData(req)
	assert.ErrorIs(t, err, ErrSealStorageFailed)
}

func TestSealService_SealData_NilContext(t *testing.T) {
	mc := defaultSealMockClient()
	svc := NewSealService(t.TempDir())
	svc.SetClientFunc(func() xkms.Client { return mc })
	// Deliberately do NOT call SetContext.
	req := validSealRequest()
	entry, err := svc.SealData(req)
	require.NoError(t, err)
	require.NotNil(t, entry)
}

func TestSealService_SealData_WithExplicitBackend(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())

	req := validSealRequest()
	req.Backend = string(xkms.BackendTypeTPM2)

	entry, err := svc.SealData(req)
	require.NoError(t, err)
	require.NotNil(t, entry)
	assert.NotEmpty(t, entry.ID)
}

// ---------------------------------------------------------------------------
// SealData - policy types
// ---------------------------------------------------------------------------

func TestSealService_SealData_TPMPasswordIsEnforcedByTheTPM(t *testing.T) {
	var captured *transport.SealRequest
	var capturedPassword string
	mc := defaultSealMockClient()
	mc.sealFn = func(_ context.Context, req *transport.SealRequest) (*transport.SealResponse, error) {
		captured = req
		capturedPassword = string(req.Password)
		return &transport.SealResponse{Backend: req.Backend, Ciphertext: req.Data}, nil
	}
	svc := newSealServiceWithMockClient(t, mc)
	req := validSealRequest()
	req.Password = "my-secret-password"

	entry, err := svc.SealData(req)
	require.NoError(t, err)
	assert.True(t, entry.PasswordProtected)
	require.NotNil(t, captured)
	assert.Equal(t, "my-secret-password", capturedPassword, "the TPM gets the password as the object's auth value")
	assert.Nil(t, captured.Password, "the request's copy is wiped once the call returns")

	// A tpm2 blob keeps no software hash: the TPM is the only check.
	blob, loadErr := svc.loadBlobByID(entry.ID)
	require.NoError(t, loadErr)
	assert.Empty(t, blob.Password)
}

func TestSealService_SealData_SoftwarePasswordIsHashed(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())
	req := validSealRequest()
	req.Backend = "software"
	req.Password = "my-secret-password"

	entry, err := svc.SealData(req)
	require.NoError(t, err)
	assert.True(t, entry.PasswordProtected)

	blob, loadErr := svc.loadBlobByID(entry.ID)
	require.NoError(t, loadErr)
	assert.Contains(t, blob.Password, ":", "a non-TPM blob's password is checked against an argon2id hash")
}

func TestSealService_SealData_NoPolicyByDefault(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())
	req := validSealRequest()

	entry, err := svc.SealData(req)
	require.NoError(t, err)
	assert.Empty(t, entry.TPMPolicy)
}

func TestSealService_SealData_TPMPolicyWithNonTPMBackend(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())

	req := validSealRequest()
	req.TPMPolicy = xkms.TPMPolicyPlatform
	req.Backend = "software"

	_, err := svc.SealData(req)
	assert.ErrorIs(t, err, ErrSealPolicyRequiresTPM)
}

func TestSealData_RejectsUnknownStorage(t *testing.T) {
	mc := defaultSealMockClient()
	sealed := false
	mc.sealFn = func(_ context.Context, req *transport.SealRequest) (*transport.SealResponse, error) {
		sealed = true
		return &transport.SealResponse{Backend: req.Backend, Ciphertext: req.Data}, nil
	}
	svc := newSealServiceWithMockClient(t, mc)

	req := validSealRequest()
	req.StorageType = "tape"
	entry, err := svc.SealData(req)
	require.ErrorIs(t, err, ErrSealInvalidStorageType)
	assert.Nil(t, entry)
	assert.False(t, sealed, "nothing is sealed")

	blobs, err := svc.ListBlobs()
	require.NoError(t, err)
	assert.Empty(t, blobs)
}

func TestSealData_RejectsNVRAMStorage(t *testing.T) {
	mc := defaultSealMockClient()
	sealed := false
	mc.sealFn = func(_ context.Context, req *transport.SealRequest) (*transport.SealResponse, error) {
		sealed = true
		return &transport.SealResponse{Backend: req.Backend, Ciphertext: req.Data}, nil
	}
	svc := newSealServiceWithMockClient(t, mc)

	req := validSealRequest()
	req.StorageType = string(StorageTypeNVRAM)
	entry, err := svc.SealData(req)
	require.ErrorIs(t, err, ErrSealInvalidStorageType)
	assert.Nil(t, entry)
	assert.False(t, sealed, "nothing is sealed")

	blobs, err := svc.ListBlobs()
	require.NoError(t, err)
	assert.Empty(t, blobs)
}

// ---------------------------------------------------------------------------
// SealData - SDK transport field verification
// ---------------------------------------------------------------------------

func TestSealService_SealData_SDKRequestReceivesCorrectParams(t *testing.T) {
	var capturedReq *transport.SealRequest
	mc := defaultSealMockClient()
	mc.sealFn = func(_ context.Context, req *transport.SealRequest) (*transport.SealResponse, error) {
		capturedReq = req
		return &transport.SealResponse{
			Backend:    req.Backend,
			Ciphertext: req.Data,
		}, nil
	}
	svc := newSealServiceWithMockClient(t, mc)

	req := &SealRequest{
		Label:     "param-test",
		Data:      base64.StdEncoding.EncodeToString([]byte("my-data")),
		TPMPolicy: "boot",
	}
	entry, err := svc.SealData(req)
	require.NoError(t, err)
	require.NotNil(t, capturedReq)

	assert.Equal(t, string(xkms.BackendTypeTPM2), capturedReq.Backend)
	assert.Equal(t, []byte("my-data"), capturedReq.Data)
	assert.Equal(t, "boot", capturedReq.TPMPolicy)
	assert.Equal(t, sealedObjectPrefix+entry.ID, capturedReq.KeyID, "every tpm2 blob is sealed as an object of its own")
}

func TestSealService_SealData_TPMFieldsPreserved(t *testing.T) {
	mc := &sealMockClient{
		sealFn: func(_ context.Context, req *transport.SealRequest) (*transport.SealResponse, error) {
			return &transport.SealResponse{
				Backend:    req.Backend,
				Ciphertext: req.Data,
				Nonce:      []byte("test-nonce"),
				Tag:        []byte("test-tag"),
				TPMPublic:  []byte("tpm-pub-area"),
				TPMPrivate: []byte("tpm-priv-area"),
				WrappedDEK: []byte("wrapped-dek"),
				KeyID:      "srk-001",
				Metadata:   map[string][]byte{"tpm:ticket": []byte("ticket-data")},
			}, nil
		},
		unsealFn: func(_ context.Context, req *transport.UnsealRequest) (*transport.UnsealResponse, error) {
			// Verify all TPM fields were forwarded.
			assert.Equal(t, []byte("test-nonce"), req.Nonce)
			assert.Equal(t, []byte("test-tag"), req.Tag)
			assert.Equal(t, []byte("tpm-pub-area"), req.TPMPublic)
			assert.Equal(t, []byte("tpm-priv-area"), req.TPMPrivate)
			assert.Equal(t, []byte("wrapped-dek"), req.WrappedDEK)
			assert.Equal(t, []byte("ticket-data"), req.Metadata["tpm:ticket"])
			return &transport.UnsealResponse{Plaintext: req.Ciphertext}, nil
		},
		canSealFn: func(_ context.Context, backend string) (*transport.CanSealResponse, error) {
			return &transport.CanSealResponse{CanSeal: true, Backend: backend}, nil
		},
	}

	svc := newSealServiceWithMockClient(t, mc)

	req := validSealRequest()
	entry, err := svc.SealData(req)
	require.NoError(t, err)

	// Verify stored blob has all TPM fields.
	blob, loadErr := svc.loadBlobByID(entry.ID)
	require.NoError(t, loadErr)
	assert.Equal(t, []byte("tpm-pub-area"), blob.SealedData.TPMPublic)
	assert.Equal(t, []byte("tpm-priv-area"), blob.SealedData.TPMPrivate)
	assert.Equal(t, []byte("wrapped-dek"), blob.SealedData.WrappedDEK)
	assert.Equal(t, "srk-001", blob.SealedData.KeyID)
	assert.Equal(t, []byte("ticket-data"), blob.SealedData.Metadata["tpm:ticket"])

	// Unseal verifies the fields round-trip correctly (assertions in unsealFn).
	_, err = svc.UnsealData(entry.ID, "")
	require.NoError(t, err)
}

// ---------------------------------------------------------------------------
// UnsealData - basic
// ---------------------------------------------------------------------------

func TestSealService_UnsealData_Success(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())

	// Seal first.
	original := "hello world"
	req := &SealRequest{
		Label: "unseal-test",
		Data:  base64.StdEncoding.EncodeToString([]byte(original)),
	}
	entry, err := svc.SealData(req)
	require.NoError(t, err)

	// Unseal.
	b64result, err := svc.UnsealData(entry.ID, "")
	require.NoError(t, err)

	decoded, decErr := base64.StdEncoding.DecodeString(b64result)
	require.NoError(t, decErr)
	assert.Equal(t, original, string(decoded))
}

func TestSealService_UnsealData_EmptyID(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())
	_, err := svc.UnsealData("", "")
	assert.ErrorIs(t, err, ErrSealBlobNotFound)
}

func TestSealService_UnsealData_NonExistentID(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())
	_, err := svc.UnsealData("does-not-exist", "")
	assert.ErrorIs(t, err, ErrSealBlobNotFound)
}

func TestSealService_UnsealData_NoClientConfigured(t *testing.T) {
	// Seal with a client, then remove the client and try to unseal.
	mc := defaultSealMockClient()
	svc := newSealServiceWithMockClient(t, mc)

	req := validSealRequest()
	entry, err := svc.SealData(req)
	require.NoError(t, err)

	// Remove the client.
	svc.SetClientFunc(nil)

	_, err = svc.UnsealData(entry.ID, "")
	assert.ErrorIs(t, err, ErrSealBackendNotFound)
}

func TestSealService_UnsealData_UnsealError(t *testing.T) {
	mc := defaultSealMockClient()
	svc := newSealServiceWithMockClient(t, mc)

	// Seal first.
	req := validSealRequest()
	entry, err := svc.SealData(req)
	require.NoError(t, err)

	// Set the unseal error after sealing succeeds.
	mc.unsealFn = func(_ context.Context, _ *transport.UnsealRequest) (*transport.UnsealResponse, error) {
		return nil, ErrSealNotSupported
	}

	_, err = svc.UnsealData(entry.ID, "")
	assert.ErrorIs(t, err, ErrSealNotSupported)
}

func TestSealService_UnsealData_NilContext(t *testing.T) {
	mc := defaultSealMockClient()
	svc := NewSealService(t.TempDir())
	svc.SetClientFunc(func() xkms.Client { return mc })
	// Deliberately do NOT call SetContext.

	req := validSealRequest()
	entry, err := svc.SealData(req)
	require.NoError(t, err)

	b64result, err := svc.UnsealData(entry.ID, "")
	require.NoError(t, err)
	assert.NotEmpty(t, b64result)
}

func TestSealService_UnsealData_BackwardCompatEmptyBackend(t *testing.T) {
	mc := defaultSealMockClient()
	svc := newSealServiceWithMockClient(t, mc)

	// Create a blob file manually with empty Backend (simulates pre-Phase 3 blob).
	blob := &sealedBlobStorage{
		BackendID: "software",
		ID:        "legacy-blob",
		Label:     "legacy",
		SealedData: &xkms.SealedData{
			Backend:    "", // empty = pre-Phase 3
			Ciphertext: []byte("old-data"),
			TPMPublic:  []byte("pub"),
			TPMPrivate: []byte("priv"),
		},
		CreatedAt: time.Now(),
	}
	require.NoError(t, svc.saveBlob(blob))

	// UnsealData should fall back to the default backend (tpm2).
	b64result, err := svc.UnsealData("legacy-blob", "")
	require.NoError(t, err)

	decoded, decErr := base64.StdEncoding.DecodeString(b64result)
	require.NoError(t, decErr)
	assert.Equal(t, "old-data", string(decoded))
}

// ---------------------------------------------------------------------------
// UnsealData - password policy
// ---------------------------------------------------------------------------

func TestSealService_UnsealData_PasswordCorrect(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())

	original := "secret payload"
	req := &SealRequest{
		Label:    "password-protected",
		Data:     base64.StdEncoding.EncodeToString([]byte(original)),
		Backend:  "software",
		Password: "correct-password",
	}
	entry, err := svc.SealData(req)
	require.NoError(t, err)

	b64result, err := svc.UnsealData(entry.ID, "correct-password")
	require.NoError(t, err)

	decoded, decErr := base64.StdEncoding.DecodeString(b64result)
	require.NoError(t, decErr)
	assert.Equal(t, original, string(decoded))
}

func TestSealService_UnsealData_PasswordIncorrect(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())

	req := &SealRequest{
		Label:    "password-protected",
		Data:     base64.StdEncoding.EncodeToString([]byte("data")),
		Backend:  "software",
		Password: "correct-password",
	}
	entry, err := svc.SealData(req)
	require.NoError(t, err)

	_, err = svc.UnsealData(entry.ID, "wrong-password")
	assert.ErrorIs(t, err, ErrSealPolicyMismatch)
}

func TestSealService_UnsealData_PasswordRequired(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())

	req := &SealRequest{
		Label:    "password-protected",
		Data:     base64.StdEncoding.EncodeToString([]byte("data")),
		Backend:  "software",
		Password: "my-password",
	}
	entry, err := svc.SealData(req)
	require.NoError(t, err)

	_, err = svc.UnsealData(entry.ID, "")
	assert.ErrorIs(t, err, ErrSealPasswordRequired)
}

func TestSealService_UnsealData_NonPasswordBlobIgnoresPassword(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())

	req := validSealRequest()
	entry, err := svc.SealData(req)
	require.NoError(t, err)

	// Passing a password when blob is not password-protected should work fine.
	b64result, err := svc.UnsealData(entry.ID, "some-password")
	require.NoError(t, err)
	assert.NotEmpty(t, b64result)
}

// ---------------------------------------------------------------------------
// DeleteBlob
// ---------------------------------------------------------------------------

func TestSealService_DeleteBlob_Success(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())

	// Seal first.
	req := validSealRequest()
	entry, err := svc.SealData(req)
	require.NoError(t, err)

	// Verify file exists.
	path := svc.blobPath(entry.ID)
	_, statErr := os.Stat(path)
	require.NoError(t, statErr)

	// Delete.
	err = svc.DeleteBlob(entry.ID)
	require.NoError(t, err)

	// Verify file is removed.
	_, statErr = os.Stat(path)
	assert.True(t, os.IsNotExist(statErr))
}

func TestSealService_DeleteBlob_EmptyID(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())
	err := svc.DeleteBlob("")
	assert.ErrorIs(t, err, ErrSealBlobNotFound)
}

func TestSealService_DeleteBlob_NonExistentID(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())
	err := svc.DeleteBlob("does-not-exist")
	assert.ErrorIs(t, err, ErrSealBlobNotFound)
}

// TestValidateBlobID verifies that a frontend-supplied blob ID must match a
// strict charset before it can reach blobPath: no path separators, no ".",
// and non-empty. IDs SealData actually generates (32-character hex) are
// well inside the accepted charset, as are legacy hand-assigned IDs seen
// elsewhere in this file (e.g. "legacy-blob").
func TestValidateBlobID(t *testing.T) {
	tests := []struct {
		name    string
		id      string
		wantErr bool
	}{
		{name: "generated hex id", id: "a3f5c9e1b2d4f6a8c0e2b4d6f8a0c2e4", wantErr: false},
		{name: "legacy hand-assigned id", id: "legacy-blob", wantErr: false},
		{name: "empty", id: "", wantErr: true},
		{name: "parent directory traversal", id: "../../etc/passwd", wantErr: true},
		{name: "embedded path separator", id: "a/b", wantErr: true},
		{name: "leading dot", id: "..", wantErr: true},
		{name: "embedded dot", id: "id.with.dots", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := validateBlobID(tt.id)
			if tt.wantErr {
				assert.ErrorIs(t, err, ErrSealInvalidBlobID)
			} else {
				assert.NoError(t, err)
			}
		})
	}
}

// TestSealService_DeleteBlob_TraversalID verifies that DeleteBlob refuses a
// path traversal ID before it reaches blobPath, and that a file planted at
// the location the traversal would resolve to is left untouched.
func TestSealService_DeleteBlob_TraversalID(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())

	sentinel := filepath.Join(filepath.Dir(svc.StorageDir()), "passwd")
	require.NoError(t, os.WriteFile(sentinel, []byte("do-not-delete"), 0600))
	t.Cleanup(func() { _ = os.Remove(sentinel) })

	err := svc.DeleteBlob("../passwd")
	assert.ErrorIs(t, err, ErrSealInvalidBlobID)

	_, statErr := os.Stat(sentinel)
	require.NoError(t, statErr, "traversal ID must not delete files outside the storage directory")
}

// TestSealService_UnsealData_TraversalID verifies that UnsealData refuses a
// path traversal ID before it reaches blobPath.
func TestSealService_UnsealData_TraversalID(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())

	_, err := svc.UnsealData("../../etc/passwd", "")
	assert.ErrorIs(t, err, ErrSealInvalidBlobID)
}

// TestSealService_DeleteBlob_RealID verifies that a real, service-generated
// blob ID is unaffected by the ID validation added for path traversal
// hardening.
func TestSealService_DeleteBlob_RealID(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())

	entry, err := svc.SealData(validSealRequest())
	require.NoError(t, err)

	require.NoError(t, svc.DeleteBlob(entry.ID))
}

func TestSealService_DeleteBlob_VerifyListAfterDelete(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())

	// Seal.
	req := validSealRequest()
	entry, err := svc.SealData(req)
	require.NoError(t, err)

	// Confirm listed.
	blobs, err := svc.ListBlobs()
	require.NoError(t, err)
	require.Len(t, blobs, 1)

	// Delete.
	err = svc.DeleteBlob(entry.ID)
	require.NoError(t, err)

	// Confirm empty list.
	blobs, err = svc.ListBlobs()
	require.NoError(t, err)
	assert.Empty(t, blobs)
}

// ---------------------------------------------------------------------------
// Storage helpers
// ---------------------------------------------------------------------------

func TestSealService_blobPath(t *testing.T) {
	svc := NewSealService("/tmp/seals")
	assert.Equal(t, "/tmp/seals/abc123.sealed.json", svc.blobPath("abc123"))
}

func TestSealService_saveBlob_And_loadBlob(t *testing.T) {
	dir := t.TempDir()
	svc := NewSealService(dir)

	blob := &sealedBlobStorage{
		BackendID: "software",
		ID:        "test-blob-001",
		Label:     "test-label",
		SealedData: &xkms.SealedData{
			Backend:    xkms.BackendTypeTPM2,
			Ciphertext: []byte("sealed-data"),
			TPMPublic:  []byte("public"),
			TPMPrivate: []byte("private"),
		},
		CreatedAt: time.Now(),
	}

	// Save.
	require.NoError(t, svc.saveBlob(blob))

	// Load.
	loaded, err := svc.loadBlobByID("test-blob-001")
	require.NoError(t, err)
	assert.Equal(t, blob.ID, loaded.ID)
	assert.Equal(t, blob.Label, loaded.Label)
	assert.Equal(t, blob.SealedData.Ciphertext, loaded.SealedData.Ciphertext)
	assert.Equal(t, blob.SealedData.TPMPublic, loaded.SealedData.TPMPublic)
	assert.Equal(t, blob.SealedData.TPMPrivate, loaded.SealedData.TPMPrivate)
}

func TestSealService_loadBlobByID_NotFound(t *testing.T) {
	svc := NewSealService(t.TempDir())
	_, err := svc.loadBlobByID("nonexistent")
	assert.ErrorIs(t, err, ErrSealBlobNotFound)
}

// ---------------------------------------------------------------------------
// AvailableSealers
// ---------------------------------------------------------------------------

func TestSealService_AvailableSealers_AllAvailable(t *testing.T) {
	mc := &sealMockClient{
		canSealFn: func(_ context.Context, backend string) (*transport.CanSealResponse, error) {
			return &transport.CanSealResponse{CanSeal: true, Backend: backend}, nil
		},
	}
	svc := newSealServiceWithMockClient(t, mc)

	infos := svc.AvailableSealers()
	require.Len(t, infos, len(knownSealerMeta))

	// All should be available.
	for _, info := range infos {
		assert.True(t, info.Available, "backend %s should be available", info.ID)
	}

	// Sorted alphabetically by label.
	if len(infos) >= 2 {
		assert.LessOrEqual(t, infos[0].Label, infos[1].Label)
	}
}

func TestSealService_AvailableSealers_OnlyTPM(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())

	infos := svc.AvailableSealers()
	// Only TPM2 is available in the default mock, so only 1 entry returned.
	require.Len(t, infos, 1)

	tpmInfo := infos[0]
	assert.Equal(t, string(xkms.BackendTypeTPM2), tpmInfo.ID)
	assert.True(t, tpmInfo.Available)
	assert.True(t, tpmInfo.IsDefault)
	assert.True(t, tpmInfo.HardwareBacked)
}

func TestSealService_AvailableSealers_NoClient(t *testing.T) {
	svc := NewSealService(t.TempDir())
	infos := svc.AvailableSealers()
	// No client means no backends can be checked; empty result.
	require.Empty(t, infos)
}

func TestSealService_AvailableSealers_Details(t *testing.T) {
	mc := &sealMockClient{
		canSealFn: func(_ context.Context, backend string) (*transport.CanSealResponse, error) {
			return &transport.CanSealResponse{CanSeal: true, Backend: backend}, nil
		},
	}
	svc := newSealServiceWithMockClient(t, mc)
	infos := svc.AvailableSealers()

	require.Len(t, infos, len(knownSealerMeta))
	for _, info := range infos {
		assert.NotNil(t, info.Details)
		assert.NotEmpty(t, info.Label)
		assert.NotEmpty(t, info.Description)
	}
}

// ---------------------------------------------------------------------------
// BestSealer
// ---------------------------------------------------------------------------

func TestSealService_BestSealer_ReturnsHighestAvailable(t *testing.T) {
	svc := newSealServiceWithMockClient(t, defaultSealMockClient())
	best := svc.BestSealer()
	require.NotNil(t, best)
	assert.True(t, best.Available)
	assert.Equal(t, string(xkms.BackendTypeTPM2), best.ID)
}

func TestSealService_BestSealer_NoneAvailable(t *testing.T) {
	mc := &sealMockClient{
		canSealFn: func(_ context.Context, _ string) (*transport.CanSealResponse, error) {
			return &transport.CanSealResponse{CanSeal: false}, nil
		},
	}
	svc := newSealServiceWithMockClient(t, mc)
	best := svc.BestSealer()
	assert.Nil(t, best)
}

// ---------------------------------------------------------------------------
// autoSelectDefault
// ---------------------------------------------------------------------------

func TestSealService_AutoSelectDefault_SelectsHighestLevel(t *testing.T) {
	mc := &sealMockClient{
		canSealFn: func(_ context.Context, backend string) (*transport.CanSealResponse, error) {
			// Only software is available.
			if backend == string(xkms.BackendTypeSoftware) {
				return &transport.CanSealResponse{CanSeal: true, Backend: backend}, nil
			}
			return &transport.CanSealResponse{CanSeal: false, Backend: backend}, nil
		},
	}
	svc := newSealServiceWithMockClient(t, mc)
	svc.autoSelectDefault()
	assert.Equal(t, string(xkms.BackendTypeSoftware), svc.DefaultBackend())
}

func TestSealService_AutoSelectDefault_TPMPreferred(t *testing.T) {
	mc := &sealMockClient{
		canSealFn: func(_ context.Context, backend string) (*transport.CanSealResponse, error) {
			return &transport.CanSealResponse{CanSeal: true, Backend: backend}, nil
		},
	}
	svc := newSealServiceWithMockClient(t, mc)
	svc.autoSelectDefault()
	assert.Equal(t, string(xkms.BackendTypeTPM2), svc.DefaultBackend())
}

func TestSealService_AutoSelectDefault_NoClient(t *testing.T) {
	svc := NewSealService(t.TempDir())
	// default is tpm2.
	svc.autoSelectDefault()
	// Should not change since there's no client.
	assert.Equal(t, string(xkms.BackendTypeTPM2), svc.DefaultBackend())
}

// ---------------------------------------------------------------------------
// PCR conversion helpers
// ---------------------------------------------------------------------------

func TestHashPassword(t *testing.T) {
	hash, err := hashPassword("test-password")
	require.NoError(t, err)
	assert.Contains(t, hash, ":")
	assert.True(t, verifyPassword("test-password", hash))
	assert.False(t, verifyPassword("wrong-password", hash))
}

func TestVerifyPassword_InvalidFormat(t *testing.T) {
	assert.False(t, verifyPassword("password", "no-colon-here"))
}

func TestVerifyPassword_InvalidSaltHex(t *testing.T) {
	assert.False(t, verifyPassword("password", "not-hex:0000"))
}

func TestVerifyPassword_InvalidHashHex(t *testing.T) {
	assert.False(t, verifyPassword("password", "0000:not-hex"))
}

func TestSplitPasswordHash(t *testing.T) {
	parts := splitPasswordHash("salt:hash")
	require.NotNil(t, parts)
	assert.Equal(t, "salt", parts[0])
	assert.Equal(t, "hash", parts[1])
}

func TestSplitPasswordHash_NoColon(t *testing.T) {
	parts := splitPasswordHash("nocolon")
	assert.Nil(t, parts)
}

// ---------------------------------------------------------------------------
// Category classification
// ---------------------------------------------------------------------------

func TestClassifyCategory_SystemLabels(t *testing.T) {
	assert.Equal(t, "system", classifyCategory("password_master_key"))
	assert.Equal(t, "system", classifyCategory("auto-unseal-passphrase"))
	assert.Equal(t, "system", classifyCategory("barrier_password"))
}

func TestClassifyCategory_UserLabels(t *testing.T) {
	assert.Equal(t, "user", classifyCategory("my-secret"))
	assert.Equal(t, "user", classifyCategory("user_pin"))
}

// ---------------------------------------------------------------------------
// Error sentinel tests
// ---------------------------------------------------------------------------

func TestSealService_SealData_PolicyGate(t *testing.T) {
	tests := []struct {
		name    string
		policy  *config.PolicySection
		wantErr bool
	}{
		{"no policy (personal mode) allows", nil, false},
		{"UserCanManageSealedData false denies", &config.PolicySection{UserCanManageSealedData: false}, true},
		{"UserCanManageSealedData true allows", &config.PolicySection{UserCanManageSealedData: true}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := newSealServiceWithMockClient(t, defaultSealMockClient())
			logger := &recordingAuditLogger{}
			svc.SetAuditLogger(logger)
			svc.SetPolicy(tt.policy)

			entry, err := svc.SealData(validSealRequest())

			if tt.wantErr {
				require.Error(t, err)
				var denied *PolicyDeniedError
				require.ErrorAs(t, err, &denied)
				assert.Equal(t, "user_can_manage_sealed_data", denied.Field)
				assert.Nil(t, entry)
				assert.True(t, logger.hasPolicyDenial(), "denial must be audited")
			} else {
				require.NoError(t, err)
				require.NotNil(t, entry)
			}
		})
	}
}

func TestSealService_DeleteBlob_PolicyGate(t *testing.T) {
	tests := []struct {
		name    string
		policy  *config.PolicySection
		wantErr bool
	}{
		{"no policy (personal mode) allows", nil, false},
		{"UserCanManageSealedData false denies", &config.PolicySection{UserCanManageSealedData: false}, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc := newSealServiceWithMockClient(t, defaultSealMockClient())
			entry, err := svc.SealData(validSealRequest())
			require.NoError(t, err)

			logger := &recordingAuditLogger{}
			svc.SetAuditLogger(logger)
			svc.SetPolicy(tt.policy)

			err = svc.DeleteBlob(entry.ID)

			if tt.wantErr {
				require.Error(t, err)
				var denied *PolicyDeniedError
				require.ErrorAs(t, err, &denied)
				assert.Equal(t, "user_can_manage_sealed_data", denied.Field)
				assert.True(t, logger.hasPolicyDenial())

				_, uerr := svc.UnsealData(entry.ID, "")
				assert.NoError(t, uerr, "the blob must still be present when the delete is denied")
			} else {
				require.NoError(t, err)
			}
		})
	}
}
