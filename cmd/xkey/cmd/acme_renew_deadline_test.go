package cmd

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"testing"
	"time"

	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	sdkacme "github.com/jeremyhahn/go-xkms/sdk/go/acme"
)

// cliPendingCA serves the http-01 token on req.HTTP01Addr, as the client
// does, and then polls a pending authorization until the context ends.
type cliPendingCA struct {
	*fakeACMEClient
}

func (c *cliPendingCA) RenewCertificate(ctx context.Context, _ *x509.Certificate, req *sdkacme.ACMECertificateRequest) (*x509.Certificate, error) {
	if req.ChallengeSetup != nil || req.HTTP01Addr == "" {
		return nil, errors.New("want only a listen address; the client runs the http-01 lifecycle")
	}
	responder, err := sdkacme.NewHTTP01Responder(sdkacme.HTTP01ResponderConfig{Addr: req.HTTP01Addr, KeyAuth: "pending-token.thumbprint"})
	if err != nil {
		return nil, err
	}
	defer func() { _ = responder.Close() }()
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestACMERenewPendingAuthorizationTimesOut(t *testing.T) {
	env := newACMETestEnv(t)
	certFile, _ := writeTestCert(t)
	csrFile, _ := writeACMETestCSR(t)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
	ca := &cliPendingCA{fakeACMEClient: env.fake}
	prev := newACMEClientFunc
	newACMEClientFunc = func(services.ACMEClientOptions) (services.ACMEClient, error) { return ca, nil }
	t.Cleanup(func() { newACMEClientFunc = prev })

	args := append([]string{"renew", "--cert", certFile, "--domain", "device.test",
		"--challenge", "http-01", "--csr", csrFile, "--http-addr", addr, "--timeout", "1s"}, env.common()...)
	done := make(chan error, 1)
	go func() {
		_, err := env.run(t, args...)
		done <- err
	}()
	select {
	case err := <-done:
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("renew error = %v, want a deadline error", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("renew kept polling a pending authorization past its deadline")
	}
	l, err = net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("responder still bound after the deadline: %v", err)
	}
	_ = l.Close()
}
