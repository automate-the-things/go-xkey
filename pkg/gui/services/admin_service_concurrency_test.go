package services

import (
	"context"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
)

// allowAuditReadAuthorizer grants every decision.
type allowAuditReadAuthorizer struct{}

func (allowAuditReadAuthorizer) Authorize(context.Context, *xkmssdk.QRDBIdentity, string, string) error {
	return nil
}

// TestAdminService_SetAuthorizerAndContextConcurrentWithRead runs SetAuthorizer
// and SetContext while audit reads are in flight; under -race it fails if the
// admin or audit service keeps ctx or authorizer in a plain field.
func TestAdminService_SetAuthorizerAndContextConcurrentWithRead(t *testing.T) {
	store, err := audit.NewQRDBStartupStore(100)
	require.NoError(t, err)
	admin := NewAdminService()
	admin.SetAuditStore(store)
	auditSvc := NewAuditService(store)

	ctx := xkmssdk.QRDBWithIdentity(context.Background(), &xkmssdk.QRDBIdentity{Subject: "auditor", TenantID: "system"})
	var authorizer xkmssdk.QRDBAuthorizer = allowAuditReadAuthorizer{}

	const rounds = 200
	var wg sync.WaitGroup
	wg.Add(4)
	go func() {
		defer wg.Done()
		for i := 0; i < rounds; i++ {
			admin.SetAuthorizer(authorizer)
			auditSvc.SetAuthorizer(authorizer)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < rounds; i++ {
			admin.SetContext(ctx)
			auditSvc.SetContext(ctx)
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < rounds; i++ {
			_, _ = admin.GetAuditLogs(&AuditFilter{})
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < rounds; i++ {
			_, _ = auditSvc.GetEntries(&AuditFilter{})
		}
	}()
	wg.Wait()

	_, err = admin.GetAuditLogs(&AuditFilter{})
	require.NoError(t, err)
	_, err = auditSvc.GetEntries(&AuditFilter{})
	require.NoError(t, err)
}
