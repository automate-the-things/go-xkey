package gui

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// errAuditReadNotGranted is the denial the test authorizer renders.
var errAuditReadNotGranted = errors.New("permission denied")

// auditReadGrantAuthorizer is a test-only go-qrdb Authorizer: it grants the
// audit read permission to one subject and denies everything else.
type auditReadGrantAuthorizer struct {
	subject string
}

func (a *auditReadGrantAuthorizer) Authorize(_ context.Context, identity *xkms.QRDBIdentity, resource, action string) error {
	perm := xkms.QRDBPermissionAuditRead
	if identity != nil && identity.Subject == a.subject &&
		resource == xkms.QRDBPermissionResource(perm) && action == xkms.QRDBPermissionAction(perm) {
		return nil
	}
	return errAuditReadNotGranted
}

const appInitAuditOp = audit.OperationType("app-init-audit-read")

// newAppWithAuditEvents initializes an App over an unsealed barrier, as the
// desktop App does at startup, and logs three crypto operations to its
// barrier-backed audit store. The audit and admin services are wired to the
// App's audit store before init, as NewApp wires them.
func newAppWithAuditEvents(t *testing.T) *App {
	t.Helper()
	app := newMinimalApp(t)
	require.NotNil(t, app.auditStore)
	app.auditService = services.NewAuditService(app.auditStore)
	app.adminService = services.NewAdminService()
	app.adminService.SetAuditStore(app.auditStore)
	require.NoError(t, app.barrierService.Initialize("test-password", "passphrase"))
	require.NoError(t, app.initializeDataDir())
	for _, keyID := range []string{"key-a", "key-b", "key-c"} {
		require.NoError(t, app.auditStore.LogCryptoOperation(appInitAuditOp, "software", keyID, "dev", "dev", true, nil, 1))
	}
	return app
}

func requireAuditReadDenied(t *testing.T, err error, reason string) {
	t.Helper()
	require.Error(t, err)
	var denied *services.AuditReadDeniedError
	require.True(t, errors.As(err, &denied), "error %v is not an AuditReadDeniedError", err)
	assert.Equal(t, reason, denied.Reason)
	assert.ErrorIs(t, err, services.ErrAdminNotAuthorized)
}

func TestAppInit_AuditReadRefusedWithoutAuthorizer(t *testing.T) {
	app := newAppWithAuditEvents(t)

	entries, err := app.auditService.GetEntries(&services.AuditFilter{Operation: string(appInitAuditOp)})
	requireAuditReadDenied(t, err, "no authorizer")
	assert.Empty(t, entries)

	logs, err := app.adminService.GetAuditLogs(&services.AuditFilter{Operation: string(appInitAuditOp)})
	requireAuditReadDenied(t, err, "no authorizer")
	assert.Empty(t, logs)
}

func TestAppInit_AuthorizedAuditReadReturnsEvents(t *testing.T) {
	app := newAppWithAuditEvents(t)
	authorizer := &auditReadGrantAuthorizer{subject: "auditor"}
	ctx := xkms.QRDBWithIdentity(context.Background(), &xkms.QRDBIdentity{Subject: "auditor", TenantID: "system"})
	filter := &services.AuditFilter{Operation: string(appInitAuditOp)}

	app.auditService.SetAuthorizer(authorizer)
	app.auditService.SetContext(ctx)
	entries, err := app.auditService.GetEntries(filter)
	require.NoError(t, err)
	require.Len(t, entries, 3)
	keys := make([]string, 0, len(entries))
	for _, e := range entries {
		assert.Equal(t, string(appInitAuditOp), e.Operation)
		keys = append(keys, e.KeyID)
	}
	assert.ElementsMatch(t, []string{"key-a", "key-b", "key-c"}, keys)

	app.adminService.SetAuthorizer(authorizer)
	app.adminService.SetContext(ctx)
	logs, err := app.adminService.GetAuditLogs(filter)
	require.NoError(t, err)
	require.Len(t, logs, 3)
	logKeys := make([]string, 0, len(logs))
	for _, e := range logs {
		assert.Equal(t, string(appInitAuditOp), e.Operation)
		logKeys = append(logKeys, e.KeyID)
	}
	assert.ElementsMatch(t, keys, logKeys)
}

func TestAppInit_AuditReadDeniedForIdentityWithoutGrant(t *testing.T) {
	app := newAppWithAuditEvents(t)
	authorizer := &auditReadGrantAuthorizer{subject: "auditor"}
	filter := &services.AuditFilter{Operation: string(appInitAuditOp)}
	app.auditService.SetAuthorizer(authorizer)
	app.adminService.SetAuthorizer(authorizer)

	t.Run("identity without grant", func(t *testing.T) {
		ctx := xkms.QRDBWithIdentity(context.Background(), &xkms.QRDBIdentity{Subject: "operator", TenantID: "system"})
		app.auditService.SetContext(ctx)
		app.adminService.SetContext(ctx)

		entries, err := app.auditService.GetEntries(filter)
		requireAuditReadDenied(t, err, "denied")
		assert.ErrorIs(t, err, errAuditReadNotGranted)
		assert.Empty(t, entries)

		logs, err := app.adminService.GetAuditLogs(filter)
		requireAuditReadDenied(t, err, "denied")
		assert.ErrorIs(t, err, errAuditReadNotGranted)
		assert.Empty(t, logs)
	})

	t.Run("no identity", func(t *testing.T) {
		app.auditService.SetContext(context.Background())
		app.adminService.SetContext(context.Background())

		entries, err := app.auditService.GetEntries(filter)
		requireAuditReadDenied(t, err, "no identity")
		assert.Empty(t, entries)

		logs, err := app.adminService.GetAuditLogs(filter)
		requireAuditReadDenied(t, err, "no identity")
		assert.Empty(t, logs)
	})
}
