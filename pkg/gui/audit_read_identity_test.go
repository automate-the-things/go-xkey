package gui

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
)

// recordingAuditAuthorizer grants through auditReadGrantAuthorizer and records
// the identity carried by the context each audit read decides with.
type recordingAuditAuthorizer struct {
	grant auditReadGrantAuthorizer

	mu         sync.Mutex
	identities []*xkms.QRDBIdentity
}

func (r *recordingAuditAuthorizer) Authorize(ctx context.Context, identity *xkms.QRDBIdentity, resource, action string) error {
	r.mu.Lock()
	r.identities = append(r.identities, xkms.QRDBIdentityFromContext(ctx))
	r.mu.Unlock()
	return r.grant.Authorize(ctx, identity, resource, action)
}

func (r *recordingAuditAuthorizer) seen() []*xkms.QRDBIdentity {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]*xkms.QRDBIdentity(nil), r.identities...)
}

func wireAuditAuthorizer(app *App, authorizer xkms.QRDBAuthorizer) {
	app.auditService.SetAuthorizer(authorizer)
	app.adminService.SetAuthorizer(authorizer)
}

// requireBoundIdentityReads reads through both audit services and asserts
// that both return the logged entries and decide with the bound identity.
func requireBoundIdentityReads(t *testing.T, app *App, rec *recordingAuditAuthorizer, want xkms.QRDBIdentity) {
	t.Helper()
	filter := &services.AuditFilter{Operation: string(appInitAuditOp)}

	entries, err := app.auditService.GetEntries(filter)
	require.NoError(t, err)
	assert.Len(t, entries, 3)

	logs, err := app.adminService.GetAuditLogs(filter)
	require.NoError(t, err)
	assert.Len(t, logs, 3)

	seen := rec.seen()
	require.GreaterOrEqual(t, len(seen), 2, "each service decides at least once")
	for _, got := range seen {
		require.NotNil(t, got, "the decision context carries no identity")
		assert.Equal(t, want, *got)
	}
}

func TestApp_BoundAuditIdentityReachesAuditServices(t *testing.T) {
	app := newAppWithAuditEvents(t)
	rec := &recordingAuditAuthorizer{grant: auditReadGrantAuthorizer{subject: "auditor"}}
	wireAuditAuthorizer(app, rec)

	id := xkms.QRDBIdentity{Subject: "auditor", TenantID: "system"}
	BindAuditIdentity(app, context.Background(), id)

	requireBoundIdentityReads(t, app, rec, id)
}

func TestApp_StartupKeepsBoundAuditIdentity(t *testing.T) {
	app := newAppWithAuditEvents(t)
	rec := &recordingAuditAuthorizer{grant: auditReadGrantAuthorizer{subject: "auditor"}}
	wireAuditAuthorizer(app, rec)

	id := xkms.QRDBIdentity{Subject: "auditor", TenantID: "system"}
	BindAuditIdentity(app, context.Background(), id)

	// startup hands the audit and admin services the bare Wails context
	// through setAuditServicesContext; the bound identity must survive it.
	app.setAuditServicesContext(context.Background())

	requireBoundIdentityReads(t, app, rec, id)
}

func TestApp_AuditReadRefusedWithoutIdentity(t *testing.T) {
	app := newAppWithAuditEvents(t)
	wireAuditAuthorizer(app, &auditReadGrantAuthorizer{subject: "auditor"})
	app.setAuditServicesContext(context.Background())
	filter := &services.AuditFilter{Operation: string(appInitAuditOp)}

	entries, err := app.auditService.GetEntries(filter)
	requireAuditReadDenied(t, err, "no identity")
	assert.Empty(t, entries)

	logs, err := app.adminService.GetAuditLogs(filter)
	requireAuditReadDenied(t, err, "no identity")
	assert.Empty(t, logs)
}
