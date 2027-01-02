package gui

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/auth"
)

// auditReadPassword opens the barrier of the apps in this file.
const auditReadPassword = "test-password"

// auditReadRBAC is a test-only RBAC client that grants the audit read
// permission to the auditor and denies everything else.
type auditReadRBAC struct{}

func (auditReadRBAC) Authorize(ctx context.Context, identity *qrdbtransport.Identity, resource, action string) error {
	if identity == nil {
		return errAuditReadNotGranted
	}
	caller := &xkmssdk.QRDBIdentity{Subject: identity.Subject, TenantID: identity.TenantID}
	return (&auditReadGrantAuthorizer{subject: "auditor"}).Authorize(ctx, caller, resource, action)
}

func (auditReadRBAC) ListPermissions(context.Context, *qrdbtransport.Identity) ([]qrdbtransport.PermissionInfo, error) {
	return nil, errAuditReadNotGranted
}

func (auditReadRBAC) ListOwnPermissions(context.Context) ([]qrdbtransport.PermissionInfo, error) {
	return nil, errAuditReadNotGranted
}

// passthroughSealer stands in for a TPM: what it seals it hands back.
type passthroughSealer struct{}

func (passthroughSealer) Seal(_ context.Context, data []byte, _ *xkmssdk.SealOptions) (*xkmssdk.SealedData, error) {
	return &xkmssdk.SealedData{
		Backend:    xkmssdk.BackendTypeTPM2,
		Ciphertext: append([]byte(nil), data...),
		TPMPublic:  []byte("pub"),
		TPMPrivate: []byte("priv"),
	}, nil
}

func (passthroughSealer) Unseal(_ context.Context, sealed *xkmssdk.SealedData, _ *xkmssdk.UnsealOptions) ([]byte, error) {
	return append([]byte(nil), sealed.Ciphertext...), nil
}

func (passthroughSealer) CanSeal() bool { return true }

// newUnlockedAuditApp starts an app for a returning user, unlocks it with the
// barrier password, and sets an authorizer on the embedded service that lets
// the bound auditor read the audit log.
func newUnlockedAuditApp(t *testing.T) *App {
	t.Helper()
	previous := newReturningUserApp(t, func(cfg *GUIConfig) {
		cfg.LocalAppAccessEnabled = false
		cfg.StorageType = "barrier"
		cfg.BarrierInitialized = true
		cfg.BarrierStrategy = "passphrase"
	})
	sealBarrierOnDisk(t, previous)

	// A new app over the same directory starts as a new process does: its
	// first unlock opens the barrier and starts the data directory.
	app := offWails(t, NewApp(previous.config))
	withoutTPM(t, app)
	t.Cleanup(func() { app.shutdown(context.Background()) })

	app.startupReturningUser(t.Context())
	require.NoError(t, app.appLockService.Unlock(auditReadPassword))
	require.True(t, app.barrierService.IsUnsealed(), "precondition: the barrier must be open")

	svc, err := xkmssdk.Get()
	require.NoError(t, err)
	svc.SetAuthorizer(auth.NewAuthorizer(auditReadRBAC{}))
	wireAuditAuthorizer(app, svc.EnabledAuthorizer())
	BindAuditIdentity(app, context.Background(), xkmssdk.QRDBIdentity{Subject: "auditor", TenantID: "system"})
	return app
}

// lockAuditApp locks app. What matters to the audit reads is the state the
// lock leaves, so that is what it requires; an error is only logged.
func lockAuditApp(t *testing.T, app *App) {
	t.Helper()
	if err := app.appLockService.Lock(); err != nil {
		t.Logf("lock: %v", err)
	}
	require.True(t, app.appLockService.IsLocked(), "the app must be locked")
	require.True(t, app.barrierService.IsSealed(), "the lock must seal the barrier")
}

// requireAuditReadsAllowed checks that the four audit reads of app answer.
func requireAuditReadsAllowed(t *testing.T, app *App) {
	t.Helper()
	_, err := app.auditService.GetEntries(nil)
	require.NoError(t, err, "AuditService.GetEntries")
	_, err = app.auditService.ExportEntries("json", nil)
	require.NoError(t, err, "AuditService.ExportEntries")
	_, err = app.adminService.GetAuditLogs(nil)
	require.NoError(t, err, "AdminService.GetAuditLogs")
	_, err = app.adminService.ExportAuditLogs("json")
	require.NoError(t, err, "AdminService.ExportAuditLogs")
}

// TestApp_LockDropsAndRestoresAuditAuthorizer verifies that locking the app
// refuses the four audit reads and that unlocking allows them again.
func TestApp_LockDropsAndRestoresAuditAuthorizer(t *testing.T) {
	app := newUnlockedAuditApp(t)
	requireAuditReadsAllowed(t, app)

	lockAuditApp(t, app)
	requireStartupRefusesAuditReads(t, app)

	require.NoError(t, app.appLockService.Unlock(auditReadPassword))
	requireAuditReadsAllowed(t, app)
}

// TestApp_AuditAuthorizerFollowsSealState verifies that the four audit reads
// follow the barrier when it is sealed and unsealed on its own, with the app
// lock open throughout.
func TestApp_AuditAuthorizerFollowsSealState(t *testing.T) {
	app := newUnlockedAuditApp(t)
	requireAuditReadsAllowed(t, app)

	if err := app.barrierService.Seal(); err != nil {
		t.Logf("seal: %v", err)
	}
	require.True(t, app.barrierService.IsSealed(), "the barrier must be sealed")
	require.False(t, app.appLockService.IsLocked(), "the app lock must stay open")
	requireStartupRefusesAuditReads(t, app)

	require.NoError(t, app.barrierService.Unseal(auditReadPassword, "passphrase"))
	require.False(t, app.appLockService.IsLocked(), "the app lock must stay open")
	requireAuditReadsAllowed(t, app)
}

// TestApp_LockWhileAuditReadsRun locks and unlocks the app while the four
// audit reads run. Each read answers or refuses for want of an authorizer, and
// every transition has taken effect when it returns.
func TestApp_LockWhileAuditReadsRun(t *testing.T) {
	app := newUnlockedAuditApp(t)
	reads := map[string]func() error{
		"AuditService.GetEntries": func() error {
			_, err := app.auditService.GetEntries(nil)
			return err
		},
		"AuditService.ExportEntries": func() error {
			_, err := app.auditService.ExportEntries("json", nil)
			return err
		},
		"AdminService.GetAuditLogs": func() error {
			_, err := app.adminService.GetAuditLogs(nil)
			return err
		},
		"AdminService.ExportAuditLogs": func() error {
			_, err := app.adminService.ExportAuditLogs("json")
			return err
		},
	}

	stop := make(chan struct{})
	var readers sync.WaitGroup
	stopReaders := sync.OnceFunc(func() {
		close(stop)
		readers.Wait()
	})
	defer stopReaders()
	for name, read := range reads {
		readers.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				var denied *services.AuditReadDeniedError
				if err := read(); err != nil && (!errors.As(err, &denied) || denied.Reason != "no authorizer") {
					t.Errorf("%s: %v", name, err)
					return
				}
			}
		})
	}

	for range 4 {
		lockAuditApp(t, app)
		requireStartupRefusesAuditReads(t, app)
		require.NoError(t, app.appLockService.Unlock(auditReadPassword))
		requireAuditReadsAllowed(t, app)
	}
	stopReaders()
}

// TestApp_ShutdownDropsAuditAuthorizer verifies that the four audit reads
// refuse after the shutdown, and that the lock hook does not allow them again.
func TestApp_ShutdownDropsAuditAuthorizer(t *testing.T) {
	app := newUnlockedAuditApp(t)
	requireAuditReadsAllowed(t, app)

	app.shutdown(context.Background())
	requireStartupRefusesAuditReads(t, app)

	app.onLockStateChanged()
	requireStartupRefusesAuditReads(t, app)
}

// fixedAuditAuthorizerSource is an embedded service with RBAC.
type fixedAuditAuthorizerSource struct{}

func (fixedAuditAuthorizerSource) EnabledAuthorizer() xkmssdk.QRDBAuthorizer {
	return &auditReadGrantAuthorizer{subject: "auditor"}
}

// TestApp_SyncAuditAuthorizerFollowsBarrier verifies for each state of the
// barrier whether the audit services get the authorizer.
func TestApp_SyncAuditAuthorizerFollowsBarrier(t *testing.T) {
	create := func(t *testing.T, app *App) {
		t.Helper()
		require.NoError(t, app.barrierService.Initialize(auditReadPassword, "passphrase"))
	}
	tests := []struct {
		name          string
		behindBarrier bool
		prepare       func(t *testing.T, app *App)
		allowed       bool
	}{
		{name: "no barrier service", prepare: func(_ *testing.T, app *App) { app.barrierService = nil }, allowed: true},
		{name: "installation without a barrier", prepare: func(*testing.T, *App) {}, allowed: true},
		{name: "key store behind an unsealed barrier", behindBarrier: true, prepare: create, allowed: true},
		{name: "key store behind a sealed barrier", behindBarrier: true, prepare: sealBarrierOnDisk},
		{name: "plain key store beside a sealed barrier", prepare: sealBarrierOnDisk},
		{name: "key store behind a barrier that is gone", behindBarrier: true, prepare: func(*testing.T, *App) {}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			app := newWiredApp(t)
			require.NoError(t, app.auditStore.LogCryptoOperation(appInitAuditOp, "software", "key-a", "dev", "dev", true, nil, 1))
			BindAuditIdentity(app, context.Background(), xkmssdk.QRDBIdentity{Subject: "auditor", TenantID: "system"})
			tt.prepare(t, app)
			app.setAuditAuthorizerSource(fixedAuditAuthorizerSource{}, tt.behindBarrier)

			app.syncAuditAuthorizer()

			if tt.allowed {
				requireAuditReadsAllowed(t, app)
				return
			}
			requireStartupRefusesAuditReads(t, app)
		})
	}
}

// TestApp_FailedAutoUnsealDropsAuditAuthorizer verifies that the four audit
// reads refuse after an auto-unseal whose data directory start failed.
func TestApp_FailedAutoUnsealDropsAuditAuthorizer(t *testing.T) {
	tpm2 := string(xkmssdk.StrategyTPM2)
	app := newReturningUserApp(t, func(cfg *GUIConfig) {
		cfg.LocalAppAccessEnabled = false
		cfg.StorageType = "barrier"
		cfg.BarrierInitialized = true
		cfg.BarrierStrategy = tpm2
		cfg.BarrierAutoUnsealEnabled = true
	})
	withoutTPM(t, app)
	app.dataDir = t.TempDir()
	app.barrierService.SetTPMSealerFunc(func() xkmssdk.Sealer { return passthroughSealer{} })
	require.NoError(t, app.barrierService.Initialize("", tpm2))
	require.NoError(t, app.barrierService.Seal())
	t.Cleanup(func() { app.shutdown(context.Background()) })

	// Another writer holds the audit lock, so the audit store cannot start.
	mem, err := xkmssdk.NewMemoryBackend()
	require.NoError(t, err)
	t.Cleanup(func() { _ = mem.Close() })
	holder, err := audit.OpenBarrierSink(context.Background(), mem, auditRingCapacity,
		audit.WithWriterLock(filepath.Join(app.dataDir, auditWriterLockFile)))
	require.NoError(t, err)
	t.Cleanup(func() { _ = holder.Close() })

	wireAuditAuthorizer(app, &auditReadGrantAuthorizer{subject: "auditor"})
	BindAuditIdentity(app, context.Background(), xkmssdk.QRDBIdentity{Subject: "auditor", TenantID: "system"})
	logs := captureLog(app)

	app.startupReturningUser(context.Background())

	require.Equal(t, 1, logs.Count("data directory start after auto-unseal failed"),
		"the start must fail after the auto-unseal")
	require.False(t, app.barrierService.IsUnsealed(), "a failed start must close the barrier")
	assert.True(t, app.appLockService.IsLocked(), "a failed start must leave the app locked")
	requireStartupRefusesAuditReads(t, app)
}
