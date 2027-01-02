// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package gui

// These tests open the in-process TPM 2.0 simulator, which is linked in only
// by the tpm_simulator build tag.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/config"
	"github.com/automate-the-things/go-xkey/pkg/gui/events"
	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/evidence"
	"github.com/jeremyhahn/go-xkms/sdk/go/localtpm"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
	"github.com/jeremyhahn/go-xkms/sdk/go/xkmstest"
)

// provisionedSimulatorTPM opens the in-process TPM simulator through the
// constructor getTPM uses, then provisions it with the default key templates
// and enrolls the Platform SRK.
func provisionedSimulatorTPM(params *xkmssdk.TPMParams) (xkmssdk.TrustedPlatformModule, error) {
	cfg := xkmssdk.DefaultTPMConfig
	cfg.UseSimulator = true
	params.Config = &cfg
	tpm, err := xkmssdk.NewTPM2(params)
	if err != nil && !errors.Is(err, xkmssdk.ErrTPMNotInitialized) {
		return nil, err
	}
	if err := tpm.Provision(nil); err != nil {
		return nil, errors.Join(err, tpm.Close())
	}
	if err := xkmstest.EnrollPlatformSRK(tpm, &cfg); err != nil {
		return nil, errors.Join(err, tpm.Close())
	}
	return tpm, nil
}

func TestApp_EnsureLocalTPMPolicies_OpensServiceAndShutdownDetachesIt(t *testing.T) {
	app := fakeTPMApp(t, nil)
	app.newTPM = provisionedSimulatorTPM

	app.ensureLocalTPMPolicies()

	local := app.tpmPolicyService.Local()
	require.NotNil(t, local, "a TPM with a Platform SRK and an open data directory must hold TPM policies")
	status, err := app.barrierAutoUnsealService.GetAutoUnsealStatus()
	require.NoError(t, err)
	assert.True(t, status.Available, "barrier auto-unseal must reach the same local policy service")

	app.ensureLocalTPMPolicies()
	assert.Same(t, local, app.tpmPolicyService.Local(), "an open service must not be reopened")

	app.shutdown(app.ctx)

	assert.Nil(t, app.tpmPolicyService.Local(), "shutdown must detach the local policy service before closing its TPM")
	status, err = app.barrierAutoUnsealService.GetAutoUnsealStatus()
	require.NoError(t, err)
	assert.False(t, status.Available, "auto-unseal must not keep a closed policy service")
}

// TestApp_EnsureLocalTPMPolicies_TrustsTheReferenceSignerInTheDataDir proves
// the GUI's local policy service approves an expected platform change: a
// CoRIM signed by the trusted reference signer in the data directory
// updates a pcr branch, and one signed by another key is refused.
func TestApp_EnsureLocalTPMPolicies_TrustsTheReferenceSignerInTheDataDir(t *testing.T) {
	app := fakeTPMApp(t, nil)
	app.newTPM = provisionedSimulatorTPM
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(app.dataDir, localtpm.ReferenceSignerFile),
		pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), 0o600))
	t.Cleanup(func() { app.shutdown(app.ctx) })

	app.ensureLocalTPMPolicies()
	local := app.tpmPolicyService.Local()
	require.NotNil(t, local)
	ctx := t.Context()
	_, err = local.TPMPolicyCreate(ctx, &transport.TPMPolicyCreateRequest{
		Name:     "boot",
		Branches: []transport.TPMPolicyBranch{transport.TPMPolicyPCRBranch("sha256", []uint{23})},
	})
	require.NoError(t, err)

	next := sha256.Sum256([]byte("bootloader-v2"))
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	untrusted, err := appraisaltest.SignCoRIM(map[uint32][]byte{23: next[:]}, other, nil)
	require.NoError(t, err)
	_, err = local.TPMPolicyUpdate(ctx, &transport.TPMPolicyUpdateRequest{
		Name: "boot", Branch: "branch-1", ReferenceValues: untrusted,
	})
	require.ErrorIs(t, err, evidence.ErrCoRIMSignature, "a CoRIM from an untrusted signer must be refused")

	signed, err := appraisaltest.SignCoRIM(map[uint32][]byte{23: next[:]}, key, nil)
	require.NoError(t, err)
	updated, err := local.TPMPolicyUpdate(ctx, &transport.TPMPolicyUpdateRequest{
		Name: "boot", Branch: "branch-1", ReferenceValues: signed,
	})
	require.NoError(t, err)
	assert.True(t, updated.Approved)
}

// TestApp_EnsureLocalTPMPolicies_InvalidReferenceSignerStillOpens proves an
// unusable signer file is logged and leaves signed updates refused, without
// closing the local policy service.
func TestApp_EnsureLocalTPMPolicies_InvalidReferenceSignerStillOpens(t *testing.T) {
	app := fakeTPMApp(t, nil)
	app.newTPM = provisionedSimulatorTPM
	logs := captureLog(app)
	require.NoError(t, os.WriteFile(filepath.Join(app.dataDir, localtpm.ReferenceSignerFile), []byte("not a key"), 0o600))
	t.Cleanup(func() { app.shutdown(app.ctx) })

	app.ensureLocalTPMPolicies()

	local := app.tpmPolicyService.Local()
	require.NotNil(t, local)
	assert.True(t, logs.Contains("TPM policies: reference signer unavailable"))

	ctx := t.Context()
	_, err := local.TPMPolicyCreate(ctx, &transport.TPMPolicyCreateRequest{
		Name:     "boot",
		Branches: []transport.TPMPolicyBranch{transport.TPMPolicyPCRBranch("sha256", []uint{23})},
	})
	require.NoError(t, err)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	next := sha256.Sum256([]byte("bootloader-v2"))
	signed, err := appraisaltest.SignCoRIM(map[uint32][]byte{23: next[:]}, key, nil)
	require.NoError(t, err)
	_, err = local.TPMPolicyUpdate(ctx, &transport.TPMPolicyUpdateRequest{
		Name: "boot", Branch: "branch-1", ReferenceValues: signed,
	})
	require.ErrorIs(t, err, xkmssdk.ErrTPMPolicyNoReferenceSigner)
}

// A returning user's tpm2 barrier with auto-unseal enabled opens at startup
// without a password: no TPM auto-unseal policy blob exists, so startup falls
// back to unsealing the barrier with its TPM-sealed key, unlocks the app and
// tells the frontend the barrier is open.
func TestApp_StartupReturningUser_TPM2BarrierAutoUnseals(t *testing.T) {
	app := fakeTPMApp(t, nil)
	app.newTPM = provisionedSimulatorTPM
	window := &recordingWindow{}
	app.ui = window
	app.ctx = t.Context()
	app.config.StorageType = "barrier"
	app.config.BarrierInitialized = true
	app.config.BarrierStrategy = string(xkmssdk.StrategyTPM2)
	app.config.BarrierAutoUnsealEnabled = true
	require.NoError(t, app.barrierService.Initialize("", string(xkmssdk.StrategyTPM2)))
	require.NoError(t, app.barrierService.Seal())
	t.Cleanup(func() { app.shutdown(app.ctx) })

	app.startupReturningUser(app.ctx)

	assert.True(t, app.barrierService.IsUnsealed(), "a tpm2 barrier must auto-unseal with its TPM-sealed key")
	assert.Contains(t, window.Events(), string(events.EventBarrierUnlocked))
	assert.NotContains(t, window.Events(), string(events.EventBarrierLocked))
	assert.False(t, app.appLockService.IsLocked(), "an auto-unsealed barrier must unlock the app")
}

// When the barrier auto-unseals at startup but the audit store cannot start
// (another writer holds the data directory's audit lock), startup must not
// leave the app unlocked on an unsealed barrier with in-memory auditing only:
// the app stays locked, the barrier is sealed again, and a barrier operation
// is refused.
func TestApp_StartupReturningUser_AuditFailureAfterAutoUnsealStaysLocked(t *testing.T) {
	app := fakeTPMApp(t, nil)
	app.newTPM = provisionedSimulatorTPM
	window := &recordingWindow{}
	app.ui = window
	app.ctx = t.Context()
	app.config.StorageType = "barrier"
	app.config.BarrierInitialized = true
	app.config.BarrierStrategy = string(xkmssdk.StrategyTPM2)
	app.config.BarrierAutoUnsealEnabled = true
	require.NoError(t, app.barrierService.Initialize("", string(xkmssdk.StrategyTPM2)))
	require.NoError(t, app.barrierService.Seal())
	t.Cleanup(func() { app.shutdown(app.ctx) })

	mem, err := xkmssdk.NewMemoryBackend()
	require.NoError(t, err)
	t.Cleanup(func() { _ = mem.Close() })
	holder, err := audit.OpenBarrierSink(context.Background(), mem, auditRingCapacity,
		audit.WithWriterLock(filepath.Join(app.dataDir, auditWriterLockFile)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = holder.Close() })

	app.startupReturningUser(app.ctx)

	assert.True(t, app.appLockService.IsLocked(), "a failed audit start must leave the app locked")
	assert.False(t, app.barrierService.IsUnsealed(), "a failed audit start must seal the barrier again")
	assert.Error(t, app.barrierService.ChangePassword("", "new-password"), "a sealed barrier must refuse ChangePassword")
	assert.NotContains(t, window.Events(), string(events.EventBarrierUnlocked))

	// A manual unlock (the barrier unseal AppLockService.Unlock makes)
	// retries the data directory and audit start. While the audit lock is
	// still held, the unseal is refused as a post-unseal failure, which the
	// app lock maps to staying locked, and the barrier stays sealed.
	tpm2 := string(xkmssdk.StrategyTPM2)
	err = app.barrierService.Unseal("", tpm2)
	require.ErrorIs(t, err, services.ErrBarrierPostUnsealFailed, "a manual unlock must retry the audit start and fail while the lock is held")
	assert.True(t, app.appLockService.IsLocked(), "a failed retry must leave the app locked")
	assert.False(t, app.barrierService.IsUnsealed(), "a failed retry must leave the barrier sealed")
	assert.False(t, app.auditStore.SealedAtRest(), "auditing must not be durable while the lock is held")

	// Once the other writer releases the lock, the unseal succeeds and the
	// data directory starts with auditing durable behind the barrier.
	require.NoError(t, holder.Close())
	require.NoError(t, app.barrierService.Unseal("", tpm2))
	assert.True(t, app.barrierService.IsUnsealed(), "the retried unlock must unseal the barrier")
	assert.True(t, app.auditStore.SealedAtRest(), "the retried unlock must make auditing durable")
	assert.True(t, app.dataReady.Load(), "the retried unlock must finish the data directory startup")
}

// sharedTPM is one simulated TPM for every app of a test and for the xkms tpm2
// backend, which reaches it through a unix socket. Its state outlives an app,
// as that of a real TPM does.
type sharedTPM struct {
	mu   sync.Mutex
	base xkmssdk.TrustedPlatformModule
}

func (s *sharedTPM) Send(input []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.base.Transport().Send(input)
}

// open is App.newTPM: a connection of its own over the storage of the app.
func (s *sharedTPM) open(params *xkmssdk.TPMParams) (xkmssdk.TrustedPlatformModule, error) {
	cfg := xkmssdk.DefaultTPMConfig
	params.Config = &cfg
	params.Transport = s
	return xkmssdk.NewTPM2(params)
}

// serve answers the TPM commands of one connection.
func (s *sharedTPM) serve(conn net.Conn) {
	defer func() { _ = conn.Close() }()
	for {
		header := make([]byte, 10) // tag, size, command code
		if _, err := io.ReadFull(conn, header); err != nil {
			return
		}
		size := binary.BigEndian.Uint32(header[2:6])
		if size < 10 || size > 1<<16 {
			return
		}
		command := append(header, make([]byte, size-10)...)
		if _, err := io.ReadFull(conn, command[10:]); err != nil {
			return
		}
		response, err := s.Send(command)
		if err != nil {
			return
		}
		if _, err := conn.Write(response); err != nil {
			return
		}
	}
}

// newSharedTPM provisions the TPM and names its socket as the tpm2 backend of
// the unified config.
func newSharedTPM(t *testing.T) *sharedTPM {
	t.Helper()
	factory, err := xkmssdk.NewTPMStorageFactory(lifecycleTestLogger(), "")
	require.NoError(t, err)
	t.Cleanup(func() { _ = factory.Close() })
	base, err := provisionedSimulatorTPM(&xkmssdk.TPMParams{Logger: lifecycleTestLogger(), Backend: factory.KeyBackend()})
	require.NoError(t, err)
	t.Cleanup(func() { _ = base.Close() })
	shared := &sharedTPM{base: base}

	dir, err := os.MkdirTemp("", "tpm") // short: a socket path has at most 108 bytes
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "tpm.sock")
	listener, err := net.Listen("unix", socket)
	require.NoError(t, err)
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go shared.serve(conn)
		}
	}()

	ucfg, err := config.Load()
	require.NoError(t, err)
	ucfg.Backends.Local = append(ucfg.Backends.Local, config.LocalBackendConfig{
		ID: "tpm2-shared", Category: "tpm2", Name: "Shared TPM",
		TPM2: &config.TPM2BackendConfig{Device: socket},
	})
	require.NoError(t, config.Save(ucfg))
	return shared
}

// The passphrase that one run of the app sealed on the open volume unlocks the
// volume for the next run, which has nothing of the volume to read. What that
// run opened for the attempt is gone afterwards.
func TestApp_AutoUnsealVolume_NextStart(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root unlocks without the elevated command this test replaces")
	}
	for name, unlockErr := range map[string]error{"unlocks": nil, "unlock fails": errors.New("cannot mount")} {
		t.Run(name, func(t *testing.T) {
			resetPIVManager(t)
			var home string
			first, _ := windowedAppWith(t, func(cfg *GUIConfig) {
				home = os.Getenv("XKEY_HOME")
				cfg.SetupComplete = true
				cfg.StorageType = "luks"
				cfg.AppLockOnScreenLock = false
			})
			t.Cleanup(xkmssdk.Reset)
			shared := newSharedTPM(t)
			useShared := func(app *App) {
				app.newTPM = shared.open
				app.tpmConfigOnce = sync.Once{}
				app.tpmUnavailable = false
				presentTPMDevice(t, app)
			}
			useShared(first)
			first.startup(first.ctx)
			require.True(t, first.dataReady.Load())
			_, err := first.autoUnsealService.Enable("strongpassphrase", xkmssdk.TPMPolicyPlatform, "tpm2")
			require.NoError(t, err)
			enabled := first.config.AutoUnsealBlobID
			first.shutdown(first.ctx)

			// The volume is locked: only its container is there.
			require.NoError(t, os.RemoveAll(filepath.Join(home, "data")))
			require.NoError(t, os.MkdirAll(home, 0700))
			writeLUKSHeader(t, filepath.Join(home, "xkey.luks"))
			saved := persistedConfig(t)
			require.True(t, saved.AutoUnsealEnabled)
			require.NotEqual(t, enabled, saved.AutoUnsealBlobID, "the shutdown seals the passphrase again")
			second, window, _ := onRecordingWindow(t, NewApp(saved))
			useShared(second)
			var opened []*xkmssdk.TPMParams
			second.newTPM = func(params *xkmssdk.TPMParams) (xkmssdk.TrustedPlatformModule, error) {
				opened = append(opened, params)
				return shared.open(params)
			}
			elevator := &unlockingElevator{unlock: func() error {
				if unlockErr != nil {
					return unlockErr
				}
				return os.Remove(filepath.Join(home, "xkey.luks"))
			}}
			second.storageService.SetElevator(elevator)
			logs := captureLog(second)
			second.startup(second.ctx)
			t.Cleanup(func() { second.shutdown(context.Background()) })

			require.Equal(t, []string{"strongpassphrase\n"}, elevator.Passphrases())
			require.NotEmpty(t, opened)
			if unlockErr != nil {
				assert.Contains(t, window.Events(), string(events.EventStorageLUKSLocked))
				assert.False(t, second.dataReady.Load())
				assert.Nil(t, second.tpmInstance)
				assert.Nil(t, second.tpmStorageFactory)
				_, err = xkmssdk.Get()
				assert.Error(t, err, "the key store of the attempt is closed")
				canSeal, err := second.sealService.CanSeal()
				require.NoError(t, err)
				assert.False(t, canSeal, "the seal service has no client left")
				assert.Zero(t, logs.Count(sessionOnlyPasskeyNotice), "the key store of the attempt holds no passkeys")
				return
			}
			assert.Equal(t, 1, logs.Count(sessionOnlyPasskeyNotice))
			assert.Contains(t, window.Events(), "storage:auto_unseal_success")
			assert.NotContains(t, window.Events(), string(events.EventStorageLUKSLocked))
			assert.True(t, second.dataReady.Load())
			require.Len(t, opened, 2, "the TPM is opened again over the storage on the volume")
			assert.NotSame(t, opened[0], opened[1])
		})
	}
}

// The setup wizard's environment probe reports the TPM NewApp wires into it:
// a provisioned TPM is both present and available.
func TestApp_SetupWizardProbe_ReportsTheAppTPM(t *testing.T) {
	app := fakeTPMApp(t, nil)
	app.newTPM = provisionedSimulatorTPM
	t.Cleanup(func() { app.shutdown(t.Context()) })

	probe, err := app.setupWizardService.ProbeEnvironment()

	require.NoError(t, err)
	assert.True(t, probe.TPMDeviceExists, "the wizard must see the app's TPM device")
	assert.True(t, probe.TPMAvailable, "the wizard must see the app's TPM as usable")
	assert.Empty(t, probe.TPMInitError)
}

// TestApp_GetTPM_UnprovisionedTPMIsCached verifies that a TPM which answers
// but has no persistent EK yet is still surfaced (and cached with its
// storage factory) so the TPM view can show real device values before
// provisioning.
func TestApp_GetTPM_UnprovisionedTPMIsCached(t *testing.T) {
	cfg := xkmssdk.DefaultTPMConfig
	cfg.UseSimulator = true
	cfg.Device = t.TempDir() // present for the existence probe; the simulator serves the commands

	app := &App{log: lifecycleTestLogger(), newTPM: xkmssdk.NewTPM2, dataDir: t.TempDir()}
	presetTPMConfig(app, cfg)

	tpm := app.getTPM()
	require.NotNil(t, tpm, "a fresh simulator has no EK but must still be returned")
	t.Cleanup(func() {
		assert.NoError(t, tpm.Close())
		assert.NoError(t, app.tpmStorageFactory.Close())
	})

	assert.Same(t, tpm, app.tpmInstance)
	assert.NotNil(t, app.tpmStorageFactory, "the storage factory stays open with the cached TPM")
	assert.Same(t, tpm, app.getTPM(), "later calls return the cached TPM without re-opening")
}

// TestApp_InitializeAuthenticator_OffersTheTPM2BackendToFIDO2 verifies a
// registered xkms tpm2 backend becomes a FIDO2 key backend, so credentials
// can be created on the TPM.
func TestApp_InitializeAuthenticator_OffersTheTPM2BackendToFIDO2(t *testing.T) {
	app, _ := tpm2SimKeyStoreApp(t)
	app.fido2Storage = newMemoryFIDO2Storage(t, xkmssdk.NewStorageMemory())

	app.initializeAuthenticator()

	require.NotNil(t, app.authenticatorInstance)
	assert.Contains(t, app.fido2KeyBackend.Backends(), xkmssdk.BackendTypeTPM2)
}

// A cloud KMS backend that is configured (registered under its xkms name) is
// offered to FIDO2 under its own backend type; one that is not configured is
// skipped.
func TestApp_InitializeAuthenticator_OffersConfiguredCloudBackendsToFIDO2(t *testing.T) {
	app, _ := tpm2SimKeyStoreApp(t)
	app.fido2Storage = newMemoryFIDO2Storage(t, xkmssdk.NewStorageMemory())

	tpm2Backend, err := xkmssdk.GetBackend("tpm2")
	require.NoError(t, err)
	require.NoError(t, xkmssdk.RegisterServiceBackend("gcpkms", tpm2Backend))
	t.Cleanup(func() { xkmssdk.UnregisterBackend("gcpkms") })

	app.initializeAuthenticator()

	require.NotNil(t, app.authenticatorInstance)
	backends := app.fido2KeyBackend.Backends()
	assert.Contains(t, backends, xkmssdk.BackendTypeGCPKMS)
	assert.NotContains(t, backends, xkmssdk.BackendTypeAWSKMS, "an unconfigured cloud backend must not be offered")
	assert.NotContains(t, backends, xkmssdk.BackendTypeAzureKV, "an unconfigured cloud backend must not be offered")
}

// sharedSimulator is one in-process TPM simulator that several TPM objects
// use in turn, as several starts of the app use one TPM. It has no Close, so
// closing a TPM object opened over it leaves the simulator running.
type sharedSimulator struct {
	mu  sync.Mutex
	tpm xkmssdk.TrustedPlatformModule
}

func newSharedSimulator(t *testing.T) *sharedSimulator {
	t.Helper()
	cfg := xkmssdk.DefaultTPMConfig
	cfg.UseSimulator = true
	tpm, err := xkmssdk.NewTPM2(&xkmssdk.TPMParams{Logger: lifecycleTestLogger(), Config: &cfg})
	require.ErrorIs(t, err, xkmssdk.ErrTPMNotInitialized, "a new simulator has no EK")
	require.NotNil(t, tpm)
	t.Cleanup(func() { assert.NoError(t, tpm.Close()) })
	return &sharedSimulator{tpm: tpm}
}

// Send runs one TPM command on the simulator.
func (s *sharedSimulator) Send(command []byte) ([]byte, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tpm.Transport().Send(command)
}

// listen serves the simulator on a Unix socket, one command a connection as
// a TPM emulator does, and returns the socket's path.
func (s *sharedSimulator) listen(t *testing.T) string {
	t.Helper()
	// Not t.TempDir: its path can pass the length limit of a socket address.
	dir, err := os.MkdirTemp("", "xkey-tpm")
	require.NoError(t, err)
	path := filepath.Join(dir, "tpm.sock")
	listener, err := net.Listen("unix", path)
	require.NoError(t, err)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			command := make([]byte, 4096)
			if n, err := conn.Read(command); err == nil {
				if response, err := s.Send(command[:n]); err == nil {
					_, _ = conn.Write(response)
				}
			}
			_ = conn.Close()
		}
	}()
	t.Cleanup(func() {
		_ = listener.Close()
		<-done
		assert.NoError(t, os.RemoveAll(dir))
	})
	return path
}

// A TPM passkey registered while the barrier backs the key store still signs
// after the app starts again on the same TPM, with TPM objects of its own.
func TestApp_TPM2PasskeySurvivesRestartWithBarrier(t *testing.T) {
	resetPIVManager(t)
	sim := newSharedSimulator(t)
	socket := sim.listen(t)
	barrier, dataDir := xkmssdk.NewStorageMemory(), t.TempDir()
	t.Cleanup(xkmssdk.Reset)

	provisioned := false
	start := func() *App {
		app := fakeTPMApp(t, nil)
		app.ctx = t.Context()
		app.dataDir = dataDir
		app.newTPM = func(params *xkmssdk.TPMParams) (xkmssdk.TrustedPlatformModule, error) {
			cfg := xkmssdk.DefaultTPMConfig
			params.Config, params.Transport = &cfg, sim
			tpm, err := xkmssdk.NewTPM2(params)
			if provisioned {
				return tpm, err
			}
			if !errors.Is(err, xkmssdk.ErrTPMNotInitialized) {
				return nil, errors.Join(errors.New("the first start must find an unprovisioned TPM"), err)
			}
			provisioned = true
			if err := tpm.Provision(nil); err != nil {
				return nil, err
			}
			return tpm, xkmstest.EnrollPlatformSRK(tpm, &cfg)
		}
		guiTPM := app.getTPM()
		require.NotNil(t, guiTPM)

		ucfg, err := config.Load()
		require.NoError(t, err)
		ucfg.Backends.Local = append(ucfg.Backends.Local, config.LocalBackendConfig{
			ID:       "tpm2-sim",
			Category: "tpm2",
			Name:     "Simulated TPM",
			TPM2:     &config.TPM2BackendConfig{Device: socket},
		})
		require.NoError(t, config.Save(ucfg))

		app.initLocalKeyStore(barrier)
		app.fido2Storage = newMemoryFIDO2Storage(t, barrier)
		app.initializeAuthenticator()
		require.NotNil(t, app.authenticatorInstance)
		require.Contains(t, app.fido2KeyBackend.Backends(), xkmssdk.BackendTypeTPM2)
		return app
	}

	first := start()
	require.NoError(t, first.fido2Service.SetDefaultBackend(xkmssdk.BackendTypeTPM2))
	passkey := registerAppPasskey(t, first.authenticatorInstance)
	first.shutdown(first.ctx)
	blobs, err := barrier.List(t.Context(), "keys/tpm2/")
	require.NoError(t, err)
	require.NotEmpty(t, blobs, "the passkey's key is a TPM blob in the barrier")

	second := start()
	defer second.shutdown(second.ctx)
	requireAppPasskeySigns(t, second.authenticatorInstance, passkey)
}
