package services

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"testing"
	"time"

	sdkacme "github.com/jeremyhahn/go-xkms/sdk/go/acme"
	"github.com/stretchr/testify/require"
)

// pendingCA serves the http-01 token on req.HTTP01Addr, as the client does,
// and then, like a CA whose authorization stays pending, polls until the
// context ends.
type pendingCA struct {
	*fakeACMEClient
	hadDeadline bool
}

func (c *pendingCA) RenewCertificate(ctx context.Context, _ *x509.Certificate, req *sdkacme.ACMECertificateRequest) (*x509.Certificate, error) {
	if req.ChallengeSetup != nil || req.HTTP01Addr == "" {
		return nil, errors.New("want only a listen address; the client runs the http-01 lifecycle")
	}
	responder, err := sdkacme.NewHTTP01Responder(sdkacme.HTTP01ResponderConfig{Addr: req.HTTP01Addr, KeyAuth: "pending-token.thumbprint"})
	if err != nil {
		return nil, err
	}
	defer func() { _ = responder.Close() }()
	_, c.hadDeadline = ctx.Deadline()
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestACMEService_RenewCertificate_PendingAuthorizationTimesOut(t *testing.T) {
	fx := newACMEFixture(t)
	ca := &pendingCA{fakeACMEClient: fx.fake}
	fx.svc.newClient = func(ACMEClientOptions) (ACMEClient, error) { return ca, nil }
	addr := freeLoopbackAddr(t)
	csrPath, _ := writeACMETestCSR(t)

	done := make(chan error, 1)
	go func() {
		_, err := fx.svc.RenewCertificate(fx.conn, ACMERenewRequest{
			CertPath: fx.certPath, Domain: "example.test", AuthzType: "dns",
			Challenge: "http-01", CSRPath: csrPath, HTTPAddr: addr, TimeoutSeconds: 1,
		})
		done <- err
	}()
	select {
	case err := <-done:
		require.Error(t, err)
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(10 * time.Second):
		t.Fatal("renewal kept polling a pending authorization past its deadline")
	}
	require.True(t, ca.hadDeadline, "renewal context carried no deadline")
	l, err := net.Listen("tcp", addr)
	require.NoError(t, err, "http-01 responder still bound after the deadline")
	require.NoError(t, l.Close())
}

func TestACMERenewContext_DefaultDeadline(t *testing.T) {
	ctx, cancel := ACMERenewContext(context.Background(), 0)
	defer cancel()
	deadline, ok := ctx.Deadline()
	require.True(t, ok)
	require.WithinDuration(t, time.Now().Add(ACMEDefaultRenewTimeout), deadline, time.Second)
}
