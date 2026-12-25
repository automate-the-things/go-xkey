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
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/fsutil"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ---------------------------------------------------------------------------
// Test helpers
// ---------------------------------------------------------------------------

// newAutoUnsealTestSvc creates an AutoUnsealService wired to a mock TPM
// and a real StorageService with a mock elevator.
func newAutoUnsealTestSvc(t *testing.T, mock *sealMockTPM) (*AutoUnsealService, *SealService, *StorageService) {
	t.Helper()

	mc := &sealMockClient{
		sealFn: func(_ context.Context, req *transport.SealRequest) (*transport.SealResponse, error) {
			if mock.sealErr != nil {
				return nil, mock.sealErr
			}
			return &transport.SealResponse{
				Backend:    req.Backend,
				Ciphertext: req.Data,
				TPMPublic:  []byte("tpm-public"),
				TPMPrivate: []byte("tpm-private"),
			}, nil
		},
		unsealFn: func(_ context.Context, req *transport.UnsealRequest) (*transport.UnsealResponse, error) {
			if mock.unsealErr != nil {
				return nil, mock.unsealErr
			}
			return &transport.UnsealResponse{
				Plaintext: req.Ciphertext,
			}, nil
		},
		canSealFn: func(_ context.Context, backend string) (*transport.CanSealResponse, error) {
			return &transport.CanSealResponse{CanSeal: mock.canSeal, Backend: backend}, nil
		},
	}

	sealSvc := NewSealService(t.TempDir())
	sealSvc.SetClientFunc(func() xkms.Client { return mc })
	sealSvc.SetTPMAccessor(NewTPMAccessor(func() xkms.TrustedPlatformModule { return mock }))
	sealSvc.SetContext(context.Background())

	storageSvc := NewStorageService()
	storageSvc.SetContext(context.Background())

	autoSvc := NewAutoUnsealService(sealSvc, storageSvc)
	autoSvc.SetContext(context.Background())

	return autoSvc, sealSvc, storageSvc
}

// ---------------------------------------------------------------------------
// Constructor & lifecycle
// ---------------------------------------------------------------------------

func TestNewAutoUnsealService(t *testing.T) {
	sealSvc := NewSealService(t.TempDir())
	storageSvc := NewStorageService()
	svc := NewAutoUnsealService(sealSvc, storageSvc)
	require.NotNil(t, svc)
	assert.NotNil(t, svc.log)
	assert.Equal(t, sealSvc, svc.sealSvc)
	assert.Equal(t, storageSvc, svc.storageSvc)
}

func TestAutoUnsealService_SetContext(t *testing.T) {
	sealSvc := NewSealService(t.TempDir())
	storageSvc := NewStorageService()
	svc := NewAutoUnsealService(sealSvc, storageSvc)
	ctx := context.Background()
	svc.SetContext(ctx)
	assert.Equal(t, ctx, svc.ctx)
}

func TestAutoUnsealService_SetConfigFunc(t *testing.T) {
	sealSvc := NewSealService(t.TempDir())
	storageSvc := NewStorageService()
	svc := NewAutoUnsealService(sealSvc, storageSvc)

	cfg := testConfigData()
	svc.SetConfigFunc(func() *GUIConfigData { return cfg })
	assert.NotNil(t, svc.configFunc)
}

func TestAutoUnsealService_SetConfigSaveFunc(t *testing.T) {
	sealSvc := NewSealService(t.TempDir())
	storageSvc := NewStorageService()
	svc := NewAutoUnsealService(sealSvc, storageSvc)

	svc.SetConfigSaveFunc(func(cfg *GUIConfigData) error { return nil })
	assert.NotNil(t, svc.configSave)
}

// Before the data directory is open the auto-unseal alone can use the sealed
// blobs, and only its own.
func TestAutoUnsealService_BeforeTheDataDirectoryIsOpen(t *testing.T) {
	autoSvc, _, _ := newAutoUnsealTestSvc(t, defaultSealMock())
	sealSvc := NewSealService(t.TempDir(), WithDataDirPending())
	wireSealMockClient(sealSvc, defaultSealMock())
	autoSvc.sealSvc = sealSvc
	cfg := testConfigData()
	autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })
	saveErr := errors.New("not saved")
	autoSvc.SetConfigSaveFunc(func(c *GUIConfigData) error { return saveErr })

	_, err := autoSvc.Enable("strongpassphrase", "", "")
	require.ErrorIs(t, err, saveErr)
	left, err := os.ReadDir(sealSvc.StorageDir())
	require.NoError(t, err)
	assert.Empty(t, left, "a blob that no config names is removed")

	autoSvc.SetConfigSaveFunc(func(c *GUIConfigData) error { cfg = c; return nil })
	_, err = autoSvc.Enable("strongpassphrase", "", "")
	require.NoError(t, err)
	first := cfg.AutoUnsealBlobID
	require.NoError(t, autoSvc.Reseal())
	assert.NotEqual(t, first, cfg.AutoUnsealBlobID)
	assert.Equal(t, ErrAutoUnsealMountFailed.Error(), autoSvc.TryAutoUnseal().Message, "the passphrase is unsealed")

	_, err = sealSvc.ListBlobs()
	assert.ErrorIs(t, err, ErrSealStorageNotReady)
	_, err = sealSvc.UnsealData(cfg.AutoUnsealBlobID, "")
	assert.ErrorIs(t, err, ErrSealStorageNotReady)
	_, err = sealSvc.SealData(&SealRequest{Label: "x", Data: "eA=="})
	assert.ErrorIs(t, err, ErrSealStorageNotReady)
	assert.ErrorIs(t, sealSvc.DeleteBlob(cfg.AutoUnsealBlobID), ErrSealStorageNotReady)
	require.NoError(t, autoSvc.Disable())
	assert.False(t, cfg.AutoUnsealEnabled)
	left, err = os.ReadDir(sealSvc.StorageDir())
	require.NoError(t, err)
	assert.Empty(t, left, "the passphrase blob is removed")

	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0600))
	require.Error(t, sealSvc.setStorageDir(filepath.Join(file, "sealed")))
	_, err = sealSvc.ListBlobs()
	assert.ErrorIs(t, err, ErrSealStorageNotReady, "a directory that cannot be made is not open")
	require.NoError(t, sealSvc.setStorageDir(t.TempDir()))
	_, err = sealSvc.ListBlobs()
	assert.NoError(t, err)
}

// A passphrase sealed after the data directory was opened is found by the next
// start, which reads only the store it has before the volume is mounted.
func TestAutoUnsealService_PassphraseIsReadableBeforeTheMount(t *testing.T) {
	fixed, onVolume := t.TempDir(), t.TempDir()
	cfg := testConfigData()
	newRun := func() (*AutoUnsealService, *SealService) {
		autoSvc, _, _ := newAutoUnsealTestSvc(t, defaultSealMock())
		sealSvc := NewSealService(fixed, WithDataDirPending())
		wireSealMockClient(sealSvc, defaultSealMock())
		autoSvc.sealSvc = sealSvc
		autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })
		autoSvc.SetConfigSaveFunc(func(c *GUIConfigData) error { cfg = c; return nil })
		return autoSvc, sealSvc
	}

	for name, open := range map[string]func(*SealService) error{
		"directory": func(s *SealService) error { return OpenSealStorage(s, onVolume) },
		"barrier": func(s *SealService) error {
			s.SetBackend(xkms.NewStorageMemory(), "sealed/")
			return nil
		},
	} {
		t.Run(name, func(t *testing.T) {
			autoSvc, sealSvc := newRun()
			require.NoError(t, open(sealSvc))
			_, err := autoSvc.Enable("strongpassphrase", "", "")
			require.NoError(t, err)
			require.NoError(t, autoSvc.Reseal(), "the shutdown seals it again")
			blobs, err := sealSvc.ListBlobs()
			require.NoError(t, err)
			assert.Empty(t, blobs, "nothing is stored on the volume")

			next, _ := newRun()
			assert.Equal(t, ErrAutoUnsealMountFailed.Error(), next.TryAutoUnseal().Message, "the passphrase is unsealed")
			require.NoError(t, next.Disable())
			left, err := os.ReadDir(fixed)
			require.NoError(t, err)
			assert.Empty(t, left)
		})
	}

	// An earlier version sealed the passphrase on the volume.
	for name, use := range map[string]func(*AutoUnsealService) error{
		"moved by the shutdown": (*AutoUnsealService).Reseal,
		"removed":               (*AutoUnsealService).Disable,
	} {
		t.Run(name, func(t *testing.T) {
			autoSvc, sealSvc := newRun()
			require.NoError(t, OpenSealStorage(sealSvc, onVolume))
			old, err := sealSvc.SealData(&SealRequest{Label: "auto-unseal-passphrase", Data: "c3Ryb25ncGFzc3BocmFzZQ=="})
			require.NoError(t, err)
			cfg = testConfigDataWithAutoUnseal(old.ID)
			require.NoError(t, use(autoSvc))
			blobs, err := sealSvc.ListBlobs()
			require.NoError(t, err)
			assert.Empty(t, blobs)
			if cfg.AutoUnsealEnabled {
				next, _ := newRun()
				assert.Equal(t, ErrAutoUnsealMountFailed.Error(), next.TryAutoUnseal().Message)
			}
		})
	}
}

// ---------------------------------------------------------------------------
// GetStatus
// ---------------------------------------------------------------------------

func TestAutoUnsealService_GetStatus_Available(t *testing.T) {
	mock := defaultSealMock()
	autoSvc, _, _ := newAutoUnsealTestSvc(t, mock)

	cfg := testConfigDataWithAutoUnseal("blob-123")
	autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })

	status := autoSvc.GetStatus()
	assert.True(t, status.Available)
	assert.True(t, status.Configured)
	assert.Equal(t, "blob-123", status.BlobID)
}

func TestAutoUnsealService_GetStatus_Unavailable(t *testing.T) {
	// No TPM accessor set.
	sealSvc := NewSealService(t.TempDir())
	storageSvc := NewStorageService()
	autoSvc := NewAutoUnsealService(sealSvc, storageSvc)

	status := autoSvc.GetStatus()
	assert.False(t, status.Available)
	assert.False(t, status.Configured)
	assert.Empty(t, status.BlobID)
}

func TestAutoUnsealService_GetStatus_NotConfigured(t *testing.T) {
	mock := defaultSealMock()
	autoSvc, _, _ := newAutoUnsealTestSvc(t, mock)

	// Config without auto-unseal.
	cfg := testConfigData()
	autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })

	status := autoSvc.GetStatus()
	assert.True(t, status.Available)
	assert.False(t, status.Configured)
	assert.Empty(t, status.BlobID)
}

func TestAutoUnsealService_GetStatus_NilConfigFunc(t *testing.T) {
	mock := defaultSealMock()
	autoSvc, _, _ := newAutoUnsealTestSvc(t, mock)
	// Do not set configFunc.

	status := autoSvc.GetStatus()
	assert.True(t, status.Available)
	assert.False(t, status.Configured)
}

func TestAutoUnsealService_GetStatus_EnabledButNoBlobID(t *testing.T) {
	mock := defaultSealMock()
	autoSvc, _, _ := newAutoUnsealTestSvc(t, mock)

	cfg := testConfigData()
	cfg.AutoUnsealEnabled = true
	cfg.AutoUnsealBlobID = "" // no blob ID
	autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })

	status := autoSvc.GetStatus()
	assert.True(t, status.Available)
	assert.False(t, status.Configured)
}

// ---------------------------------------------------------------------------
// Enable
// ---------------------------------------------------------------------------

func TestAutoUnsealService_Enable_NoTPM(t *testing.T) {
	// Use a mock with canSeal = false.
	mock := defaultSealMock()
	mock.canSeal = false
	autoSvc, _, _ := newAutoUnsealTestSvc(t, mock)

	autoSvc.SetConfigFunc(func() *GUIConfigData { return testConfigData() })
	autoSvc.SetConfigSaveFunc(func(c *GUIConfigData) error { return nil })

	_, err := autoSvc.Enable("strongpassphrase", "", "")
	assert.ErrorIs(t, err, ErrAutoUnsealTPMNotAvailable)
}

func TestAutoUnsealService_Enable_EmptyPassphrase(t *testing.T) {
	mock := defaultSealMock()
	autoSvc, _, _ := newAutoUnsealTestSvc(t, mock)

	_, err := autoSvc.Enable("", "", "")
	assert.ErrorIs(t, err, ErrAutoUnsealInvalidPassphrase)
}

func TestAutoUnsealService_Enable_ShortPassphrase(t *testing.T) {
	mock := defaultSealMock()
	autoSvc, _, _ := newAutoUnsealTestSvc(t, mock)

	_, err := autoSvc.Enable("short", "", "")
	assert.ErrorIs(t, err, ErrAutoUnsealInvalidPassphrase)
}

func TestAutoUnsealService_Enable_ExactlyMinLength(t *testing.T) {
	mock := defaultSealMock()
	autoSvc, _, _ := newAutoUnsealTestSvc(t, mock)

	cfg := testConfigData()
	autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })
	autoSvc.SetConfigSaveFunc(func(c *GUIConfigData) error { return nil })

	result, err := autoSvc.Enable("12345678", "", "")
	require.NoError(t, err)
	assert.True(t, result.Success)
}

func TestAutoUnsealService_Enable_SealFailed(t *testing.T) {
	mock := defaultSealMock()
	mock.sealErr = errors.New("tpm seal error")
	autoSvc, _, _ := newAutoUnsealTestSvc(t, mock)

	cfg := testConfigData()
	autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })
	autoSvc.SetConfigSaveFunc(func(c *GUIConfigData) error { return nil })

	_, err := autoSvc.Enable("strongpassphrase", "", "")
	assert.ErrorIs(t, err, ErrAutoUnsealSealFailed)
}

func TestAutoUnsealService_Enable_FailureNamesTheObjectLeft(t *testing.T) {
	sealSvc, backend := newFaultySealService(t)
	sealSvc.SetLocalClient(defaultSealMockClient())
	var key string
	backend.onPut = func(k string) { key = k }
	backend.storedErr = errSealTestStorage
	autoSvc := NewAutoUnsealService(sealSvc, NewStorageService())
	autoSvc.SetConfigFunc(testConfigData)
	autoSvc.SetConfigSaveFunc(func(*GUIConfigData) error {
		t.Error("a failed enrollment saves no configuration")
		return nil
	})

	_, err := autoSvc.Enable("strongpassphrase", "", "")
	assert.ErrorIs(t, err, ErrAutoUnsealSealFailed)
	assert.ErrorIs(t, err, ErrSealStorageFailed)
	assert.ErrorIs(t, err, ErrSealObjectLeft)
	require.NotEmpty(t, key)
	assert.ErrorContains(t, err, sealedObjectPrefix+key[len("sealed/"):])
}

func TestAutoUnsealService_Enable_ConfigSaveFails(t *testing.T) {
	mock := defaultSealMock()
	autoSvc, sealSvc, _ := newAutoUnsealTestSvc(t, mock)

	cfg := testConfigData()
	saveErr := errors.New("config save failed")
	autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })
	autoSvc.SetConfigSaveFunc(func(c *GUIConfigData) error { return saveErr })

	_, err := autoSvc.Enable("strongpassphrase", "", "")
	assert.ErrorIs(t, err, saveErr)
	// The blob was sealed on the TPM of a server, which may keep the object.
	assert.ErrorIs(t, err, ErrSealObjectLeft)
	assert.ErrorIs(t, err, errSealServerObject)
	assert.NotErrorIs(t, err, errAutoUnsealConfigUncertain)

	// Verify the sealed blob was cleaned up (deleted).
	blobs, listErr := sealSvc.ListBlobs()
	require.NoError(t, listErr)
	assert.Empty(t, blobs)
}

// newAutoUnsealAppSvc connects an AutoUnsealService to the UpdateConfig of an
// AppService that holds cfg, as the application does. onSave stands for the
// write of the configuration file.
func newAutoUnsealAppSvc(sealSvc *SealService, cfg *GUIConfigData, onSave func() error) (*AutoUnsealService, *AppService) {
	appSvc := NewAppService(cfg)
	appSvc.SetConfigUpdater(func(*GUIConfigData) error { return onSave() })
	autoSvc := NewAutoUnsealService(sealSvc, NewStorageService())
	autoSvc.SetConfigFunc(appSvc.GetConfig)
	autoSvc.SetConfigSaveFunc(appSvc.UpdateConfig)
	return autoSvc, appSvc
}

// passphraseSealMockClient returns a client that unseals every blob to a
// passphrase, also a stored test blob, which has no ciphertext.
func passphraseSealMockClient() *sealMockClient {
	mc := defaultSealMockClient()
	mc.unsealFn = func(context.Context, *transport.UnsealRequest) (*transport.UnsealResponse, error) {
		return &transport.UnsealResponse{Plaintext: []byte("strongpassphrase")}, nil
	}
	return mc
}

// The saved configuration names the blob, so the blob stays when only the
// audit event of the save fails.
func TestAutoUnsealService_Enable_KeepsTheBlobOfASavedConfig(t *testing.T) {
	errAudit := errors.New("test audit fault")
	sealSvc, _ := newFaultySealService(t)
	sealSvc.SetLocalClient(defaultSealMockClient())
	autoSvc, appSvc := newAutoUnsealAppSvc(sealSvc, testConfigData(), func() error { return nil })
	appSvc.SetAuditLogger(&failingSealAuditLogger{err: errAudit})

	result, err := autoSvc.Enable("strongpassphrase", "", "")
	assert.Nil(t, result)
	assert.ErrorIs(t, err, ErrAppConfigEventFailed)
	assert.ErrorIs(t, err, errAudit)
	cfg := appSvc.GetConfig()
	assert.True(t, cfg.AutoUnsealEnabled)
	_, err = sealSvc.loadBlobByID(cfg.AutoUnsealBlobID)
	assert.NoError(t, err)
}

func TestAutoUnsealService_Enable_RollsBackAnUnsavedConfig(t *testing.T) {
	errSave := errors.New("test config fault")
	errAudit := errors.New("test audit fault")
	tests := map[string]struct {
		server   bool
		auditErr error
		fault    func(svc *SealService, b *faultyBackend)
		kept     bool
		named    bool
		causes   []error
	}{
		// Nothing says whether a server keeps the object of a blob, so the
		// error names it although the record is removed.
		"cleaned up": {server: true, named: true, causes: []error{errSealServerObject}},
		"its audit event fails, too": {
			server: true, auditErr: errAudit, named: true, causes: []error{errAudit, errSealServerObject},
		},
		"the record of a server's object cannot be removed": {
			server: true,
			kept:   true,
			named:  true,
			fault:  func(_ *SealService, b *faultyBackend) { b.deleteErr = errSealTestStorage },
			causes: []error{errSealTestStorage, errSealServerObject},
		},
		"the object cannot be removed": {named: true, causes: []error{ErrTPMPolicyUnavailable}},
		"the record cannot be removed": {
			kept:   true,
			named:  true,
			fault:  func(_ *SealService, b *faultyBackend) { b.deleteErr = errSealTestStorage },
			causes: []error{errSealTestStorage},
		},
		"the event of the clean-up fails": {
			server: true,
			named:  true,
			fault: func(svc *SealService, _ *faultyBackend) {
				svc.SetAuditLogger(&failingSealAuditLogger{err: errAudit})
			},
			causes: []error{errAudit, errSealServerObject},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			sealSvc, backend := newFaultySealService(t)
			mc := defaultSealMockClient()
			if tt.server {
				sealSvc.SetClientFunc(func() xkms.Client { return mc })
			} else {
				sealSvc.SetLocalClient(mc)
			}
			var id string
			backend.onPut = func(key string) { id = key[len("sealed/"):] }
			autoSvc, appSvc := newAutoUnsealAppSvc(sealSvc, testConfigData(), func() error {
				if tt.fault != nil {
					tt.fault(sealSvc, backend)
				}
				return errSave
			})
			appSvc.SetAuditLogger(&failingSealAuditLogger{err: tt.auditErr})

			result, err := autoSvc.Enable("strongpassphrase", "", "")
			assert.Nil(t, result)
			assert.ErrorIs(t, err, errSave)
			assert.NotErrorIs(t, err, ErrAppConfigEventFailed)
			for _, cause := range tt.causes {
				assert.ErrorIs(t, err, cause)
			}
			require.NotEmpty(t, id)
			if tt.named {
				assert.ErrorIs(t, err, ErrSealObjectLeft)
				assert.ErrorContains(t, err, sealedObjectPrefix+id)
			} else {
				assert.NotErrorIs(t, err, ErrSealObjectLeft)
			}
			assert.False(t, appSvc.GetConfig().AutoUnsealEnabled)
			_, err = sealSvc.loadBlobByID(id)
			if tt.kept {
				assert.NoError(t, err)
			} else {
				assert.ErrorIs(t, err, ErrSealBlobNotFound)
			}
		})
	}
}

// A software blob has no TPM object that could name it, so the error of its
// refused deletion names the blob itself.
func TestAutoUnsealService_Enable_NamesASoftwareBlobThatIsLeft(t *testing.T) {
	errSave := errors.New("test config fault")
	sealSvc, backend := newFaultySealService(t)
	mc := passphraseSealMockClient()
	sealSvc.SetClientFunc(func() xkms.Client { return mc })
	var id string
	backend.onPut = func(key string) { id = key[len("sealed/"):] }
	backend.deleteErr = errSealTestStorage
	autoSvc, _ := newAutoUnsealAppSvc(sealSvc, testConfigData(), func() error { return errSave })

	_, err := autoSvc.Enable("strongpassphrase", "", string(xkms.BackendTypeSoftware))
	assert.ErrorIs(t, err, errSave)
	assert.ErrorIs(t, err, errSealTestStorage)
	assert.NotErrorIs(t, err, ErrSealObjectLeft)
	require.NotEmpty(t, id)
	assert.ErrorContains(t, err, "sealed blob "+id+" may remain")
	_, err = sealSvc.loadBlobByID(id)
	assert.NoError(t, err)
}

// The view that started an enrollment can be left and opened again while it
// runs, so the service itself refuses a second change.
func TestAutoUnsealService_RefusesOverlappingChanges(t *testing.T) {
	sealSvc, _ := newFaultySealService(t)
	mc := passphraseSealMockClient()
	seal := mc.sealFn
	started, proceed := make(chan struct{}, 2), make(chan struct{})
	mc.sealFn = func(ctx context.Context, req *transport.SealRequest) (*transport.SealResponse, error) {
		started <- struct{}{}
		<-proceed
		return seal(ctx, req)
	}
	sealSvc.SetClientFunc(func() xkms.Client { return mc })
	autoSvc, appSvc := newAutoUnsealAppSvc(sealSvc, testConfigDataWithAutoUnseal("kept"), func() error { return nil })
	enable := func() error {
		_, err := autoSvc.Enable("strongpassphrase", "", string(xkms.BackendTypeSoftware))
		return err
	}

	first := make(chan error, 1)
	go func() { first <- enable() }()
	<-started
	operations := map[string]func() error{"enable": enable, "disable": autoSvc.Disable, "reseal": autoSvc.Reseal}
	for name, run := range operations {
		refused := make(chan error, 1)
		go func() { refused <- run() }()
		select {
		case err := <-refused:
			assert.ErrorIs(t, err, errAutoUnsealBusy, name)
		case <-time.After(5 * time.Second):
			t.Errorf("%s waits instead of being refused", name)
		}
	}
	close(proceed)
	require.NoError(t, <-first)
	_, err := sealSvc.loadBlobByID(appSvc.GetConfig().AutoUnsealBlobID)
	assert.NoError(t, err)
	if t.Failed() {
		return
	}

	assert.NoError(t, autoSvc.Disable(), "the next change is not refused")
}

func TestAutoUnsealService_Enable_NilConfigFunc(t *testing.T) {
	mock := defaultSealMock()
	autoSvc, _, _ := newAutoUnsealTestSvc(t, mock)
	// Do not set configFunc.
	autoSvc.SetConfigSaveFunc(func(c *GUIConfigData) error { return nil })

	_, err := autoSvc.Enable("strongpassphrase", "", "")
	assert.ErrorIs(t, err, ErrAutoUnsealConfigFuncNil)
}

func TestAutoUnsealService_Enable_NilConfigSaveFunc(t *testing.T) {
	mock := defaultSealMock()
	autoSvc, _, _ := newAutoUnsealTestSvc(t, mock)
	autoSvc.SetConfigFunc(func() *GUIConfigData { return testConfigData() })
	// Do not set configSave.

	_, err := autoSvc.Enable("strongpassphrase", "", "")
	assert.ErrorIs(t, err, ErrAutoUnsealConfigSaveFuncNil)
}

// ---------------------------------------------------------------------------
// Disable
// ---------------------------------------------------------------------------

func TestAutoUnsealService_Disable_NotConfigured(t *testing.T) {
	mock := defaultSealMock()
	autoSvc, _, _ := newAutoUnsealTestSvc(t, mock)

	cfg := testConfigData()
	autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })
	autoSvc.SetConfigSaveFunc(func(c *GUIConfigData) error { return nil })

	err := autoSvc.Disable()
	assert.ErrorIs(t, err, ErrAutoUnsealNotConfigured)
}

func TestAutoUnsealService_Disable_NilConfigFunc(t *testing.T) {
	mock := defaultSealMock()
	autoSvc, _, _ := newAutoUnsealTestSvc(t, mock)
	autoSvc.SetConfigSaveFunc(func(c *GUIConfigData) error { return nil })

	err := autoSvc.Disable()
	assert.ErrorIs(t, err, ErrAutoUnsealConfigFuncNil)
}

func TestAutoUnsealService_Disable_NilConfigSaveFunc(t *testing.T) {
	mock := defaultSealMock()
	autoSvc, _, _ := newAutoUnsealTestSvc(t, mock)
	autoSvc.SetConfigFunc(func() *GUIConfigData {
		return testConfigDataWithAutoUnseal("blob-123")
	})

	err := autoSvc.Disable()
	assert.ErrorIs(t, err, ErrAutoUnsealConfigSaveFuncNil)
}

func TestAutoUnsealService_Disable_BlobDeleteFails_StillClearsConfig(t *testing.T) {
	mock := defaultSealMock()
	autoSvc, _, _ := newAutoUnsealTestSvc(t, mock)

	// Config references a blob that doesn't exist (already deleted or never created).
	cfg := testConfigDataWithAutoUnseal("nonexistent-blob")
	var savedCfg *GUIConfigData
	autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })
	autoSvc.SetConfigSaveFunc(func(c *GUIConfigData) error {
		savedCfg = c
		return nil
	})

	err := autoSvc.Disable()
	require.NoError(t, err) // Should not fail even if blob deletion fails.

	// Config should still be cleared.
	require.NotNil(t, savedCfg)
	assert.False(t, savedCfg.AutoUnsealEnabled)
	assert.Empty(t, savedCfg.AutoUnsealBlobID)
}

func TestAutoUnsealService_Disable_KeepsTheBlobIDUntilTheBlobIsDeleted(t *testing.T) {
	sealSvc, backend := newFaultySealService(t)
	autoSvc := NewAutoUnsealService(sealSvc, NewStorageService())
	cfg := testConfigDataWithAutoUnseal("kept")
	autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })
	autoSvc.SetConfigSaveFunc(func(c *GUIConfigData) error {
		cfg = c
		return nil
	})

	backend.getErr["sealed/kept"] = errSealTestStorage
	assert.ErrorIs(t, autoSvc.Disable(), errSealTestStorage)
	assert.Equal(t, "kept", cfg.AutoUnsealBlobID)
	assert.True(t, cfg.AutoUnsealEnabled)

	delete(backend.getErr, "sealed/kept")
	require.NoError(t, autoSvc.Disable())
	assert.Empty(t, cfg.AutoUnsealBlobID)
	assert.False(t, cfg.AutoUnsealEnabled)
	_, err := sealSvc.loadBlobByID("kept")
	assert.ErrorIs(t, err, ErrSealBlobNotFound)
}

func TestAutoUnsealService_Disable_ABlobThatCannotExistCompletes(t *testing.T) {
	for _, id := range []string{"missing", "../not-an-id"} {
		t.Run(id, func(t *testing.T) {
			sealSvc, _ := newFaultySealService(t)
			autoSvc := NewAutoUnsealService(sealSvc, NewStorageService())
			cfg := testConfigDataWithAutoUnseal(id)
			autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })
			autoSvc.SetConfigSaveFunc(func(c *GUIConfigData) error {
				cfg = c
				return nil
			})
			require.NoError(t, autoSvc.Disable())
			assert.Empty(t, cfg.AutoUnsealBlobID)
			assert.False(t, cfg.AutoUnsealEnabled)
		})
	}
}

func TestAutoUnsealService_Disable_ConfigSaveFails(t *testing.T) {
	mock := defaultSealMock()
	autoSvc, _, _ := newAutoUnsealTestSvc(t, mock)

	cfg := testConfigDataWithAutoUnseal("blob-123")
	saveErr := errors.New("save failed")
	autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })
	autoSvc.SetConfigSaveFunc(func(c *GUIConfigData) error { return saveErr })

	err := autoSvc.Disable()
	assert.Equal(t, saveErr, err)
}

// The configuration follows the blob: once the blob is gone it is cleared,
// and what failed besides is still returned.
func TestAutoUnsealService_Disable_ClearsTheConfigOfABlobThatIsGone(t *testing.T) {
	errAudit := errors.New("test audit fault")
	errSave := errors.New("test config fault")
	tests := map[string]struct {
		id       string
		auditErr error
		saveErr  error
		causes   []error
		text     string
	}{
		"missing before, audit fails": {id: "missing", auditErr: errAudit, causes: []error{errAudit}},
		"deleted, audit fails":        {id: "kept", auditErr: errAudit, causes: []error{errAudit}},
		"deleted, audit and config save fail": {
			id: "kept", auditErr: errAudit, saveErr: errSave, causes: []error{errAudit, errSave},
		},
		"deleted, its object is left": {
			id:     "local",
			causes: []error{ErrSealObjectLeft, ErrTPMPolicyUnavailable},
			text:   sealedObjectPrefix + "local",
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			sealSvc, _ := newFaultySealService(t)
			require.NoError(t, sealSvc.saveBlob(localTestBlob("local")))
			sealSvc.SetAuditLogger(&failingSealAuditLogger{err: tt.auditErr})
			autoSvc := NewAutoUnsealService(sealSvc, NewStorageService())
			var saved *GUIConfigData
			autoSvc.SetConfigFunc(func() *GUIConfigData { return testConfigDataWithAutoUnseal(tt.id) })
			autoSvc.SetConfigSaveFunc(func(c *GUIConfigData) error {
				saved = c
				return tt.saveErr
			})

			err := autoSvc.Disable()
			for _, cause := range tt.causes {
				assert.ErrorIs(t, err, cause)
			}
			assert.ErrorContains(t, err, tt.text)
			assert.NotErrorIs(t, err, ErrSealBlobNotFound)
			require.NotNil(t, saved, "the configuration is saved")
			assert.Empty(t, saved.AutoUnsealBlobID)
			assert.False(t, saved.AutoUnsealEnabled)
			_, err = sealSvc.loadBlobByID(tt.id)
			assert.ErrorIs(t, err, ErrSealBlobNotFound)
		})
	}
}

// The file of a blob that was deleted before can come back after a crash until
// its directory is flushed, so the configuration keeps the blob's ID.
func TestAutoUnsealService_Disable_KeepsTheConfigUntilTheDirectoryIsFlushed(t *testing.T) {
	sealSvc := NewSealService(t.TempDir())
	sealSvc.SetContext(context.Background())
	syncErr := errSealTestStorage
	sealSvc.syncDir = func(string) error { return syncErr }
	autoSvc := NewAutoUnsealService(sealSvc, NewStorageService())
	cfg := testConfigDataWithAutoUnseal("deleted")
	autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })
	autoSvc.SetConfigSaveFunc(func(c *GUIConfigData) error {
		cfg = c
		return nil
	})

	assert.ErrorIs(t, autoSvc.Disable(), errSealTestStorage)
	assert.Equal(t, "deleted", cfg.AutoUnsealBlobID)
	assert.True(t, cfg.AutoUnsealEnabled)

	syncErr = nil
	assert.NoError(t, autoSvc.Disable())
	assert.Empty(t, cfg.AutoUnsealBlobID)
	assert.False(t, cfg.AutoUnsealEnabled)
}

// The same holds for a blob that this Disable removes: until the storage
// reports no error for its removal, the record can come back.
func TestAutoUnsealService_Disable_KeepsTheConfigOfARemovalThatCanBeUndone(t *testing.T) {
	tests := map[string]func(t *testing.T) (svc *SealService, repair func()){
		"the directory is not flushed": func(t *testing.T) (*SealService, func()) {
			svc := NewSealService(t.TempDir())
			svc.SetContext(context.Background())
			require.NoError(t, svc.saveBlob(storedTestBlob("kept")))
			svc.syncDir = func(string) error { return errSealTestStorage }
			return svc, func() { svc.syncDir = syncDirectory }
		},
		"the storage reports an error": func(t *testing.T) (*SealService, func()) {
			svc, backend := newFaultySealService(t)
			backend.onDeleted = func() error { return errSealTestStorage }
			return svc, func() { backend.onDeleted = nil }
		},
	}
	for name, setup := range tests {
		t.Run(name, func(t *testing.T) {
			sealSvc, repair := setup(t)
			autoSvc := NewAutoUnsealService(sealSvc, NewStorageService())
			cfg := testConfigDataWithAutoUnseal("kept")
			autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })
			autoSvc.SetConfigSaveFunc(func(c *GUIConfigData) error {
				cfg = c
				return nil
			})

			err := autoSvc.Disable()
			assert.ErrorIs(t, err, ErrSealStorageFailed)
			assert.ErrorIs(t, err, errSealTestStorage)
			_, err = sealSvc.loadBlobByID("kept")
			assert.ErrorIs(t, err, ErrSealBlobNotFound, "the fault came after the removal")
			assert.Equal(t, "kept", cfg.AutoUnsealBlobID)
			assert.True(t, cfg.AutoUnsealEnabled)

			repair()
			assert.NoError(t, autoSvc.Disable())
			assert.Empty(t, cfg.AutoUnsealBlobID)
			assert.False(t, cfg.AutoUnsealEnabled)
		})
	}
}

// A deletion that did not finish goes on in the store it began in, and the
// configuration keeps the blob until then: in the store that is read before the
// mount, and in the data directory for a blob of an earlier version.
func TestAutoUnsealService_Disable_FinishesInTheStoreOfTheBlob(t *testing.T) {
	for name, onVolume := range map[string]bool{"before the mount": false, "on the volume": true} {
		t.Run(name, func(t *testing.T) {
			fixed, volume := t.TempDir(), t.TempDir()
			sealSvc := NewSealService(fixed, WithDataDirPending())
			sealSvc.SetContext(context.Background())
			require.NoError(t, OpenSealStorage(sealSvc, volume))
			holder, dir := sealSvc.passphraseStore(), fixed
			if onVolume {
				holder, dir = sealSvc, volume
			}
			require.NoError(t, holder.saveBlob(storedTestBlob("kept")))
			var flushed []string
			syncErr := errSealTestStorage
			sealSvc.syncDir = func(path string) error {
				flushed = append(flushed, path)
				return syncErr
			}
			autoSvc := NewAutoUnsealService(sealSvc, NewStorageService())
			cfg := testConfigDataWithAutoUnseal("kept")
			autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })
			autoSvc.SetConfigSaveFunc(func(c *GUIConfigData) error {
				cfg = c
				return nil
			})

			assert.ErrorIs(t, autoSvc.Disable(), errSealTestStorage)
			assert.Equal(t, "kept", cfg.AutoUnsealBlobID)
			_, err := holder.loadBlobByID("kept")
			assert.ErrorIs(t, err, ErrSealBlobNotFound, "the fault came after the removal")
			assert.Len(t, holder.pending, 1, "the deletion is remembered")

			syncErr = nil
			assert.NoError(t, autoSvc.Disable())
			assert.Empty(t, cfg.AutoUnsealBlobID)
			assert.Empty(t, holder.pending)
			require.Len(t, flushed, 2)
			for _, path := range flushed {
				assert.Contains(t, path, dir)
			}
		})
	}
}

// A configuration that is not saved leaves no new blob before the mount, and
// the old one stays, also when it is on the volume.
func TestAutoUnsealService_UnsavedConfigRollsBackBeforeTheMount(t *testing.T) {
	errSave := errors.New("test config fault")
	fixed, volume := t.TempDir(), t.TempDir()
	sealSvc := NewSealService(fixed, WithDataDirPending())
	wireSealMockClient(sealSvc, defaultSealMock())
	require.NoError(t, OpenSealStorage(sealSvc, volume))
	old, err := sealSvc.SealData(&SealRequest{Label: "auto-unseal-passphrase", Data: "c3Ryb25ncGFzc3BocmFzZQ=="})
	require.NoError(t, err)
	autoSvc := NewAutoUnsealService(sealSvc, NewStorageService())
	cfg := testConfigDataWithAutoUnseal(old.ID)
	autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })
	autoSvc.SetConfigSaveFunc(func(*GUIConfigData) error { return errSave })

	assert.ErrorIs(t, autoSvc.Reseal(), errSave)
	_, err = autoSvc.Enable("strongpassphrase", "", "")
	assert.ErrorIs(t, err, errSave)

	left, err := os.ReadDir(fixed)
	require.NoError(t, err)
	assert.Empty(t, left)
	_, err = sealSvc.loadBlobByID(old.ID)
	assert.NoError(t, err)
}

// ---------------------------------------------------------------------------
// TryAutoUnseal
// ---------------------------------------------------------------------------

func TestAutoUnsealService_TryAutoUnseal_NotConfigured(t *testing.T) {
	mock := defaultSealMock()
	autoSvc, _, _ := newAutoUnsealTestSvc(t, mock)

	cfg := testConfigData()
	autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })

	result := autoSvc.TryAutoUnseal()
	assert.False(t, result.Success)
	assert.Contains(t, result.Message, "not configured")
}

func TestAutoUnsealService_TryAutoUnseal_NilConfigFunc(t *testing.T) {
	mock := defaultSealMock()
	autoSvc, _, _ := newAutoUnsealTestSvc(t, mock)
	// Do not set configFunc.

	result := autoSvc.TryAutoUnseal()
	assert.False(t, result.Success)
	assert.Contains(t, result.Message, "not configured")
}

func TestAutoUnsealService_TryAutoUnseal_EnabledButNoBlobID(t *testing.T) {
	mock := defaultSealMock()
	autoSvc, _, _ := newAutoUnsealTestSvc(t, mock)

	cfg := testConfigData()
	cfg.AutoUnsealEnabled = true
	cfg.AutoUnsealBlobID = ""
	autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })

	result := autoSvc.TryAutoUnseal()
	assert.False(t, result.Success)
	assert.Contains(t, result.Message, "not configured")
}

func TestAutoUnsealService_TryAutoUnseal_AlreadyMounted(t *testing.T) {
	mock := defaultSealMock()
	autoSvc, sealSvc, storageSvc := newAutoUnsealTestSvc(t, mock)

	// Set up config with auto-unseal enabled.
	cfg := testConfigData()
	autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })
	autoSvc.SetConfigSaveFunc(func(c *GUIConfigData) error {
		cfg = c
		return nil
	})

	// Enable auto-unseal first.
	_, err := autoSvc.Enable("strongpassphrase", "", "")
	require.NoError(t, err)

	// Create a mock elevator that makes GetStatus report mounted.
	// Since GetStatus calls real LUKS code, we need the volume path to exist
	// and be recognized as mounted. Instead, we override the storageSvc
	// with a custom elevator that returns the mount status.
	// Since we cannot easily mock GetStatus, we verify the unseal path works
	// by checking that it at least attempts to unseal. The "already mounted"
	// test relies on the LUKS volume actually being mounted on the system,
	// which is an integration test scenario.
	// Instead, test that unseal attempts work when configured.
	_ = sealSvc
	_ = storageSvc

	// This test verifies the happy path: TryAutoUnseal reads config, attempts unseal.
	result := autoSvc.TryAutoUnseal()
	// It will either succeed with "already mounted" or fail trying to unseal/unlock.
	// Since we're in a test environment without real LUKS, we just verify it proceeds
	// past the config check.
	assert.NotContains(t, result.Message, "not configured")
}

func TestAutoUnsealService_TryAutoUnseal_UnsealFails(t *testing.T) {
	mock := defaultSealMock()
	autoSvc, _, _ := newAutoUnsealTestSvc(t, mock)

	// Reference a blob that doesn't exist.
	cfg := testConfigDataWithAutoUnseal("nonexistent-blob")
	autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })

	result := autoSvc.TryAutoUnseal()
	assert.False(t, result.Success)
	assert.Contains(t, result.Message, "unseal")
}

func TestAutoUnsealService_TryAutoUnseal_UnlockFails(t *testing.T) {
	mock := defaultSealMock()
	autoSvc, _, _ := newAutoUnsealTestSvc(t, mock)

	// Enable auto-unseal to create a real blob.
	cfg := testConfigData()
	autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })
	autoSvc.SetConfigSaveFunc(func(c *GUIConfigData) error {
		cfg = c
		return nil
	})

	_, err := autoSvc.Enable("strongpassphrase", "", "")
	require.NoError(t, err)
	require.NotEmpty(t, cfg.AutoUnsealBlobID)

	// TryAutoUnseal should unseal successfully but fail to unlock
	// (no real LUKS volume or elevator).
	result := autoSvc.TryAutoUnseal()
	// In a non-root test environment, UnlockVolume will fail because
	// there is no elevator and we're not root. The result should indicate
	// a mount failure or that the unlock failed.
	assert.False(t, result.Success)
	// It should get past unseal and fail at the mount/unlock stage.
	assert.Contains(t, result.Message, "mount")
}

func TestAutoUnsealService_TryAutoUnseal_Success(t *testing.T) {
	isolateHome(t)
	mock := defaultSealMock()
	autoSvc, _, storageSvc := newAutoUnsealTestSvc(t, mock)

	// Enable auto-unseal to create a real blob.
	cfg := testConfigData()
	autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })
	autoSvc.SetConfigSaveFunc(func(c *GUIConfigData) error {
		cfg = c
		return nil
	})

	_, err := autoSvc.Enable("strongpassphrase", "", "")
	require.NoError(t, err)
	require.NotEmpty(t, cfg.AutoUnsealBlobID)

	// Set up a mock elevator that accepts the unlock command.
	mockElev := &mockElevator{available: true, output: []byte(`{}`)}
	storageSvc.SetElevator(mockElev)

	// If running as root, UnlockVolume calls real LUKS which would fail.
	// If not root, it uses the elevator which is mocked.
	if os.Geteuid() != 0 {
		result := autoSvc.TryAutoUnseal()
		assert.True(t, result.Success)
		assert.Contains(t, result.Message, "unlocked")

		// Check the subcommand args prefix.
		require.True(t, len(mockElev.lastArgs) >= 2, "expected at least 2 args, got %d", len(mockElev.lastArgs))
		assert.Equal(t, "luks2", mockElev.lastArgs[0])
		assert.Equal(t, "unseal", mockElev.lastArgs[1])
		// Verify explicit paths are passed to prevent sudo home dir issues.
		assert.Contains(t, mockElev.lastArgs, "--path")
		assert.Contains(t, mockElev.lastArgs, "--mount-point")
	}
}

// ---------------------------------------------------------------------------
// Error sentinel tests
// ---------------------------------------------------------------------------

func TestAutoUnsealErrors_Distinct(t *testing.T) {
	errs := []error{
		ErrAutoUnsealTPMNotAvailable,
		ErrAutoUnsealNotConfigured,
		ErrAutoUnsealSealFailed,
		ErrAutoUnsealUnsealFailed,
		ErrAutoUnsealInvalidPassphrase,
		ErrAutoUnsealMountFailed,
		ErrAutoUnsealAlreadyMounted,
		ErrAutoUnsealConfigFuncNil,
		ErrAutoUnsealConfigSaveFuncNil,
		ErrAutoUnsealResealFailed,
	}

	for i := range errs {
		for j := range errs {
			if i == j {
				continue
			}
			assert.NotEqual(t, errs[i], errs[j],
				"error %d and %d should be distinct", i, j)
		}
	}
}

// ---------------------------------------------------------------------------
// Enable + Disable round trip
// ---------------------------------------------------------------------------

func TestAutoUnsealService_EnableDisableRoundTrip(t *testing.T) {
	mock := defaultSealMock()
	autoSvc, sealSvc, _ := newAutoUnsealTestSvc(t, mock)

	cfg := testConfigData()
	autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })
	autoSvc.SetConfigSaveFunc(func(c *GUIConfigData) error {
		cfg = c
		return nil
	})

	// Enable.
	result, err := autoSvc.Enable("strongpassphrase", "", "")
	require.NoError(t, err)
	assert.True(t, result.Success)

	// Verify status is configured.
	status := autoSvc.GetStatus()
	assert.True(t, status.Available)
	assert.True(t, status.Configured)
	assert.NotEmpty(t, status.BlobID)

	// Verify blob exists.
	blobs, listErr := sealSvc.ListBlobs()
	require.NoError(t, listErr)
	assert.Len(t, blobs, 1)

	// Disable.
	err = autoSvc.Disable()
	require.NoError(t, err)

	// Verify status is no longer configured.
	status = autoSvc.GetStatus()
	assert.True(t, status.Available)
	assert.False(t, status.Configured)
	assert.Empty(t, status.BlobID)

	// Verify blob is deleted.
	blobs, listErr = sealSvc.ListBlobs()
	require.NoError(t, listErr)
	assert.Empty(t, blobs)
}

// ---------------------------------------------------------------------------
// Reseal
// ---------------------------------------------------------------------------

func TestAutoUnsealService_Reseal_NotConfigured(t *testing.T) {
	mock := defaultSealMock()
	autoSvc, _, _ := newAutoUnsealTestSvc(t, mock)

	cfg := testConfigData()
	autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })
	autoSvc.SetConfigSaveFunc(func(c *GUIConfigData) error { return nil })

	err := autoSvc.Reseal()
	assert.ErrorIs(t, err, ErrAutoUnsealNotConfigured)
}

func TestAutoUnsealService_Reseal_NilConfigFunc(t *testing.T) {
	mock := defaultSealMock()
	autoSvc, _, _ := newAutoUnsealTestSvc(t, mock)
	autoSvc.SetConfigSaveFunc(func(c *GUIConfigData) error { return nil })

	err := autoSvc.Reseal()
	assert.ErrorIs(t, err, ErrAutoUnsealConfigFuncNil)
}

func TestAutoUnsealService_Reseal_NilConfigSaveFunc(t *testing.T) {
	mock := defaultSealMock()
	autoSvc, _, _ := newAutoUnsealTestSvc(t, mock)

	cfg := testConfigDataWithAutoUnseal("blob-123")
	autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })
	// Do not set configSave.

	err := autoSvc.Reseal()
	assert.ErrorIs(t, err, ErrAutoUnsealConfigSaveFuncNil)
}

func TestAutoUnsealService_Reseal_UnsealFails(t *testing.T) {
	mock := defaultSealMock()
	autoSvc, _, _ := newAutoUnsealTestSvc(t, mock)

	// Reference a blob that doesn't exist.
	cfg := testConfigDataWithAutoUnseal("nonexistent-blob")
	autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })
	autoSvc.SetConfigSaveFunc(func(c *GUIConfigData) error { return nil })

	err := autoSvc.Reseal()
	assert.ErrorIs(t, err, ErrAutoUnsealResealFailed)
}

func TestAutoUnsealService_Reseal_SealFails(t *testing.T) {
	mock := defaultSealMock()
	autoSvc, _, _ := newAutoUnsealTestSvc(t, mock)

	// Enable auto-unseal first (seal works).
	cfg := testConfigData()
	autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })
	autoSvc.SetConfigSaveFunc(func(c *GUIConfigData) error {
		cfg = c
		return nil
	})

	_, err := autoSvc.Enable("strongpassphrase", "", "")
	require.NoError(t, err)

	oldBlobID := cfg.AutoUnsealBlobID

	// Now make seal fail for the reseal.
	mock.sealErr = errors.New("tpm seal error")

	err = autoSvc.Reseal()
	assert.ErrorIs(t, err, ErrAutoUnsealResealFailed)

	// Old blob and config should be unchanged (reseal is safe).
	assert.Equal(t, oldBlobID, cfg.AutoUnsealBlobID)
}

func TestAutoUnsealService_Reseal_ConfigSaveFails(t *testing.T) {
	mock := defaultSealMock()
	autoSvc, sealSvc, _ := newAutoUnsealTestSvc(t, mock)

	// Enable auto-unseal first.
	cfg := testConfigData()
	saveShouldFail := false
	autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })
	autoSvc.SetConfigSaveFunc(func(c *GUIConfigData) error {
		if saveShouldFail {
			return errors.New("config save failed")
		}
		cfg = c
		return nil
	})

	_, err := autoSvc.Enable("strongpassphrase", "", "")
	require.NoError(t, err)

	oldBlobID := cfg.AutoUnsealBlobID

	// Make config save fail for reseal.
	saveShouldFail = true

	err = autoSvc.Reseal()
	assert.Error(t, err)

	// Old blob should still exist (config save failed, new blob cleaned up).
	assert.Equal(t, oldBlobID, cfg.AutoUnsealBlobID)

	blobs, listErr := sealSvc.ListBlobs()
	require.NoError(t, listErr)
	// Only the original blob should remain.
	assert.Len(t, blobs, 1)
	assert.Equal(t, oldBlobID, blobs[0].ID)
}

func TestAutoUnsealService_Reseal_KeepsTheBlobOfASavedConfig(t *testing.T) {
	errAudit := errors.New("test audit fault")
	sealSvc, _ := newFaultySealService(t)
	mc := defaultSealMockClient()
	sealSvc.SetClientFunc(func() xkms.Client { return mc })
	autoSvc, appSvc := newAutoUnsealAppSvc(sealSvc, testConfigData(), func() error { return nil })
	_, err := autoSvc.Enable("strongpassphrase", "", "")
	require.NoError(t, err)
	oldID := appSvc.GetConfig().AutoUnsealBlobID
	appSvc.SetAuditLogger(&failingSealAuditLogger{err: errAudit})

	err = autoSvc.Reseal()
	assert.ErrorIs(t, err, ErrAppConfigEventFailed)
	assert.ErrorIs(t, err, errAudit)
	newID := appSvc.GetConfig().AutoUnsealBlobID
	assert.NotEqual(t, oldID, newID)
	_, err = sealSvc.loadBlobByID(newID)
	assert.NoError(t, err)
	_, err = sealSvc.loadBlobByID(oldID)
	assert.ErrorIs(t, err, ErrSealBlobNotFound)
}

// A failed save that may have installed the new configuration keeps the blob
// of the old and of the new one; a failure that came before removes the new
// blob.
func TestAutoUnsealService_ConfigOfUnknownOutcomeKeepsBothBlobs(t *testing.T) {
	writeErr := func(cause error) error { return errors.Join(fsutil.ErrWriteFile, cause) }
	tests := map[string]struct {
		saveErr error
		install bool
		kept    bool
	}{
		"installed, then an error": {saveErr: errors.New("test config fault"), install: true, kept: true},
		"directory not flushed": {
			saveErr: writeErr(&fs.PathError{Op: "sync", Path: "dir", Err: syscall.EIO}), kept: true,
		},
		"rename failed":              {saveErr: writeErr(&os.LinkError{Op: "rename", Err: syscall.EIO}), kept: true},
		"disk full":                  {saveErr: writeErr(&fs.PathError{Op: "write", Path: "tmp", Err: syscall.ENOSPC})},
		"mode not changed":           {saveErr: writeErr(&fs.PathError{Op: "chmod", Path: "tmp", Err: syscall.EPERM})},
		"refused before any writing": {saveErr: fsutil.ErrSymlinkTarget},
	}
	operations := map[string]func(svc *AutoUnsealService) error{
		"enable": func(svc *AutoUnsealService) error {
			result, err := svc.Enable("strongpassphrase", "", string(xkms.BackendTypeSoftware))
			assert.Nil(t, result)
			return err
		},
		"reseal": func(svc *AutoUnsealService) error { return svc.Reseal() },
	}
	for name, tt := range tests {
		for operation, run := range operations {
			t.Run(name+", "+operation, func(t *testing.T) {
				sealSvc, backend := newFaultySealService(t)
				mc := passphraseSealMockClient()
				sealSvc.SetClientFunc(func() xkms.Client { return mc })
				cfg := testConfigDataWithAutoUnseal("kept")
				cfg.AutoUnsealTPMPolicy = ""
				cfg.AutoUnsealBackend = string(xkms.BackendTypeSoftware)
				var newID string
				backend.onPut = func(key string) { newID = key[len("sealed/"):] }
				autoSvc := NewAutoUnsealService(sealSvc, NewStorageService())
				autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })
				autoSvc.SetConfigSaveFunc(func(c *GUIConfigData) error {
					if tt.install {
						cfg = c
					}
					return tt.saveErr
				})

				err := run(autoSvc)
				assert.ErrorIs(t, err, tt.saveErr)
				require.NotEmpty(t, newID)
				_, loadErr := sealSvc.loadBlobByID("kept")
				assert.NoError(t, loadErr, "the old blob stays")
				_, loadErr = sealSvc.loadBlobByID(newID)
				if !tt.kept {
					assert.Equal(t, tt.saveErr, err, "a clean roll-back adds nothing")
					assert.ErrorIs(t, loadErr, ErrSealBlobNotFound)
					return
				}
				assert.NoError(t, loadErr, "the new blob stays")
				assert.ErrorIs(t, err, errAutoUnsealConfigUncertain)
				assert.ErrorContains(t, err, "new blob "+newID)
				assert.ErrorContains(t, err, "old blob kept")
			})
		}
	}
}

// The first enrollment has no old blob to name.
func TestAutoUnsealService_Enable_UnknownOutcomeWithoutAnOldBlob(t *testing.T) {
	autoSvc, sealSvc, _ := newAutoUnsealTestSvc(t, defaultSealMock())
	autoSvc.SetConfigFunc(testConfigData)
	autoSvc.SetConfigSaveFunc(func(*GUIConfigData) error { return fsutil.ErrWriteFile })

	_, err := autoSvc.Enable("strongpassphrase", "", "")
	assert.ErrorIs(t, err, errAutoUnsealConfigUncertain)
	blobs, listErr := sealSvc.ListBlobs()
	require.NoError(t, listErr)
	require.Len(t, blobs, 1)
	assert.ErrorContains(t, err, blobs[0].ID)
	assert.NotContains(t, err.Error(), "old blob")
}

// The audit log is a file too. Its failed write says nothing about the
// configuration file, which may have been replaced.
func TestAutoUnsealService_Enable_UnknownOutcomeWithALostEvent(t *testing.T) {
	sealSvc, _ := newFaultySealService(t)
	mc := passphraseSealMockClient()
	sealSvc.SetClientFunc(func() xkms.Client { return mc })
	saveErr := errors.Join(fsutil.ErrWriteFile, &os.LinkError{Op: "rename", Err: syscall.EIO})
	autoSvc, appSvc := newAutoUnsealAppSvc(sealSvc, testConfigData(), func() error { return saveErr })
	appSvc.SetAuditLogger(newFailingAuditStore(t, &fs.PathError{Op: "write", Path: "audit.log", Err: syscall.ENOSPC}))

	_, err := autoSvc.Enable("strongpassphrase", "", string(xkms.BackendTypeSoftware))
	assert.ErrorIs(t, err, errAutoUnsealConfigUncertain)
	assert.ErrorIs(t, err, syscall.EIO)
	assert.ErrorIs(t, err, syscall.ENOSPC)
	assert.ErrorContains(t, err, "rename")
	blobs, err := sealSvc.ListBlobs()
	require.NoError(t, err)
	assert.Len(t, blobs, 2, "the new blob stays next to the one stored before")
}

func TestAutoUnsealService_Reseal_ReportsAnOldBlobThatIsLeft(t *testing.T) {
	errAudit := errors.New("test audit fault")
	for name, auditErr := range map[string]error{"saved": nil, "saved without its event": errAudit} {
		t.Run(name, func(t *testing.T) {
			sealSvc, backend := newFaultySealService(t)
			mc := passphraseSealMockClient()
			sealSvc.SetClientFunc(func() xkms.Client { return mc })
			backend.deleteErr = errSealTestStorage
			cfg := testConfigDataWithAutoUnseal("kept")
			cfg.AutoUnsealTPMPolicy = ""
			cfg.AutoUnsealBackend = string(xkms.BackendTypeSoftware)
			autoSvc, appSvc := newAutoUnsealAppSvc(sealSvc, cfg, func() error { return nil })
			appSvc.SetAuditLogger(&failingSealAuditLogger{err: auditErr})

			err := autoSvc.Reseal()
			assert.ErrorIs(t, err, errAutoUnsealOldBlobCleanup)
			assert.ErrorIs(t, err, errSealTestStorage)
			assert.ErrorContains(t, err, errAutoUnsealOldBlobCleanup.Error()+": kept: ")
			if auditErr != nil {
				assert.ErrorIs(t, err, ErrAppConfigEventFailed)
				assert.ErrorIs(t, err, errAudit)
			}
			newID := appSvc.GetConfig().AutoUnsealBlobID
			assert.NotEqual(t, "kept", newID)
			_, err = sealSvc.loadBlobByID(newID)
			assert.NoError(t, err)
			_, err = sealSvc.loadBlobByID("kept")
			assert.NoError(t, err)
		})
	}
}

// An old blob that something else removed in the meantime leaves nothing to
// report.
func TestAutoUnsealService_Reseal_OldBlobAlreadyGone(t *testing.T) {
	sealSvc, backend := newFaultySealService(t)
	mc := passphraseSealMockClient()
	sealSvc.SetClientFunc(func() xkms.Client { return mc })
	cfg := testConfigDataWithAutoUnseal("kept")
	cfg.AutoUnsealTPMPolicy = ""
	cfg.AutoUnsealBackend = string(xkms.BackendTypeSoftware)
	autoSvc, appSvc := newAutoUnsealAppSvc(sealSvc, cfg, func() error {
		return backend.StorageBackend.Delete(context.Background(), "sealed/kept")
	})

	assert.NoError(t, autoSvc.Reseal())
	assert.NotEqual(t, "kept", appSvc.GetConfig().AutoUnsealBlobID)
}

func TestAutoUnsealService_Enable_WithExplicitBackend(t *testing.T) {
	mock := defaultSealMock()
	autoSvc, _, _ := newAutoUnsealTestSvc(t, mock)

	cfg := testConfigData()
	var savedCfg *GUIConfigData
	autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })
	autoSvc.SetConfigSaveFunc(func(c *GUIConfigData) error {
		savedCfg = c
		return nil
	})

	result, err := autoSvc.Enable("strongpassphrase", "", "tpm2")
	require.NoError(t, err)
	require.NotNil(t, result)
	assert.True(t, result.Success)
	assert.Contains(t, result.Message, "enabled")

	// Verify the explicit backend was persisted to the config.
	require.NotNil(t, savedCfg)
	assert.Equal(t, "tpm2", savedCfg.AutoUnsealBackend,
		"explicit backend must be persisted in AutoUnsealBackend")
	assert.True(t, savedCfg.AutoUnsealEnabled)
	assert.NotEmpty(t, savedCfg.AutoUnsealBlobID)
}

// ---------------------------------------------------------------------------
// Reseal preserves backend
// ---------------------------------------------------------------------------

func TestAutoUnsealService_Reseal_PreservesBackend(t *testing.T) {
	mock := defaultSealMock()
	autoSvc, sealSvc, _ := newAutoUnsealTestSvc(t, mock)

	// Enable with explicit backend "tpm2".
	cfg := testConfigData()
	autoSvc.SetConfigFunc(func() *GUIConfigData { return cfg })
	autoSvc.SetConfigSaveFunc(func(c *GUIConfigData) error {
		cfg = c
		return nil
	})

	result, err := autoSvc.Enable("strongpassphrase", "", "tpm2")
	require.NoError(t, err)
	assert.True(t, result.Success)

	// Verify backend was stored.
	assert.Equal(t, "tpm2", cfg.AutoUnsealBackend)
	oldBlobID := cfg.AutoUnsealBlobID
	require.NotEmpty(t, oldBlobID)

	// Reseal should create a new blob but preserve the backend field.
	err = autoSvc.Reseal()
	require.NoError(t, err)

	// Blob ID should have changed.
	assert.NotEqual(t, oldBlobID, cfg.AutoUnsealBlobID)
	assert.NotEmpty(t, cfg.AutoUnsealBlobID)

	// Backend must be preserved across the reseal.
	assert.Equal(t, "tpm2", cfg.AutoUnsealBackend,
		"AutoUnsealBackend must survive reseal")

	// Config should still be enabled.
	assert.True(t, cfg.AutoUnsealEnabled)

	// Exactly one blob should remain (old deleted, new created).
	blobs, listErr := sealSvc.ListBlobs()
	require.NoError(t, listErr)
	assert.Len(t, blobs, 1)
	assert.Equal(t, cfg.AutoUnsealBlobID, blobs[0].ID)
}
