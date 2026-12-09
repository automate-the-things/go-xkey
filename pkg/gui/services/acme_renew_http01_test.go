package services

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"testing"
	"time"

	sdkacme "github.com/jeremyhahn/go-xkms/sdk/go/acme"
	"github.com/stretchr/testify/require"
)

// http01CA stands in for the ACME client and CA behind a pending http-01
// authorization. The client owns the challenge lifecycle: the service
// passes only the challenge type and req.HTTP01Addr, and, like
// pkg/acme/client.RequestCertificate, the fake serves the key authorization
// there itself; then, as the CA, it fetches the token and issues only when
// the served key authorization matches.
type http01CA struct {
	*fakeACMEClient
	addr    string
	fetched string
	cleaned bool
}

func (c *http01CA) RenewCertificate(ctx context.Context, old *x509.Certificate, req *sdkacme.ACMECertificateRequest) (*x509.Certificate, error) {
	const token = "pending-http01-token"
	keyAuth := token + ".account-thumbprint"
	if req.ChallengeSetup != nil || req.ChallengeCleanup != nil {
		return nil, errors.New("the service wired its own challenge solver; the client runs the http-01 lifecycle")
	}
	if req.HTTP01Addr != c.addr {
		return nil, fmt.Errorf("http-01 listen address %q, want %q", req.HTTP01Addr, c.addr)
	}
	responder, err := sdkacme.NewHTTP01Responder(sdkacme.HTTP01ResponderConfig{Addr: req.HTTP01Addr, KeyAuth: keyAuth})
	if err != nil {
		return nil, err
	}
	body, err := fetchHTTP01Token(c.addr, token)
	_ = responder.Close()
	c.cleaned = true
	if err != nil {
		return nil, err
	}
	if body != keyAuth {
		return nil, fmt.Errorf("served key authorization %q, want %q", body, keyAuth)
	}
	c.fetched = body
	return c.fakeACMEClient.RenewCertificate(ctx, old, req)
}

func fetchHTTP01Token(addr, token string) (string, error) {
	cl := &http.Client{Timeout: 5 * time.Second}
	resp, err := cl.Get("http://" + addr + "/.well-known/acme-challenge/" + token)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		return "", err
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("token fetch: status %d", resp.StatusCode)
	}
	return string(b), nil
}

// freeLoopbackAddr returns a loopback address with a port nothing listens on.
func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := l.Addr().String()
	require.NoError(t, l.Close())
	return addr
}

func TestACMEService_RenewCertificate_AnswersPendingHTTP01(t *testing.T) {
	fx := newACMEFixture(t)
	ca := &http01CA{fakeACMEClient: fx.fake, addr: freeLoopbackAddr(t)}
	fx.svc.newClient = func(ACMEClientOptions) (ACMEClient, error) { return ca, nil }
	csrPath, _ := writeACMETestCSR(t)
	out, err := fx.svc.RenewCertificate(fx.conn, ACMERenewRequest{
		CertPath: fx.certPath, Domain: "example.test", AuthzType: "dns",
		Challenge: "http-01", CSRPath: csrPath, HTTPAddr: ca.addr,
	})
	require.NoError(t, err)
	require.NotEmpty(t, out)
	require.Equal(t, "pending-http01-token.account-thumbprint", ca.fetched)
	require.True(t, ca.cleaned, "challenge cleanup did not run")
	// Cleanup stopped the responder: the port is free again.
	l, err := net.Listen("tcp", ca.addr)
	require.NoError(t, err)
	require.NoError(t, l.Close())
}

func TestACMEService_RenewCertificate_DNS01NeedsAProvider(t *testing.T) {
	fx := newACMEFixture(t)
	csrPath, _ := writeACMETestCSR(t)
	_, err := fx.svc.RenewCertificate(fx.conn, ACMERenewRequest{
		CertPath: fx.certPath, Domain: "example.test", AuthzType: "dns",
		Challenge: "dns-01", CSRPath: csrPath,
	})
	require.ErrorContains(t, err, "DNS provider")
	require.Nil(t, fx.fake.renewReq, "renewal reached the CA without a dns-01 solver")
}

// TestSetACMERenewSolver_ListenAddressOnly: http-01 renewal hands the
// client only a listen address, DefaultACMEHTTP01Addr when none is given;
// the client runs the responder, so no solver callbacks are set.
func TestSetACMERenewSolver_ListenAddressOnly(t *testing.T) {
	for _, tc := range []struct{ given, want string }{{"", DefaultACMEHTTP01Addr}, {"127.0.0.1:8080", "127.0.0.1:8080"}} {
		req := &sdkacme.ACMECertificateRequest{ChallengeType: "http-01"}
		require.NoError(t, SetACMERenewSolver(req, tc.given))
		require.Equal(t, tc.want, req.HTTP01Addr)
		require.Nil(t, req.ChallengeSetup)
		require.Nil(t, req.ChallengeCleanup)
	}
}
