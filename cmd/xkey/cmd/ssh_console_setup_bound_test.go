package cmd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"

	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
	sshsdk "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// boundConsoleSetup shortens the console's remote bound for one test.
func boundConsoleSetup(t *testing.T) {
	t.Helper()
	saved := sshConsoleRemoteTimeout
	sshConsoleRemoteTimeout = 300 * time.Millisecond
	t.Cleanup(func() { sshConsoleRemoteTimeout = saved })
}

// The bounds stalledSetupReaches tries, and the time past the bound a setup
// may take to return. The ceiling plus the margin stays below the 30 s that
// the connect and the login probe allow themselves, so only the setup bound
// can end an attempt in time.
const (
	firstSetupBound   = 300 * time.Millisecond
	setupBoundCeiling = 10 * time.Second
	setupBoundMargin  = 10 * time.Second
)

// stalledSetupReaches proves that a console setup which stalls at a step ends
// at the setup bound. The bound also covers the work before that step, which a
// slow machine may not finish in time, so the bound doubles until an attempt
// reaches the step. Every attempt must fail within its limit, and the one that
// reaches the step must fail with the bound's deadline error. An earlier one
// may report the timeout of the dial or the handshake it was in instead. The
// text is compared here because the MCP client does not wrap its cause; an
// attempt whose error keeps the chain checks that itself.
//
// attempt builds fresh stalled state on the t it is given, opens the console
// with openConsoleWithin under limit, and reports whether the step was reached.
func stalledSetupReaches(t *testing.T, step string, attempt func(t *testing.T, limit time.Duration) (bool, error)) {
	t.Helper()
	for bound := firstSetupBound; ; bound = min(2*bound, setupBoundCeiling) {
		reached := false
		ok := t.Run(bound.String(), func(t *testing.T) {
			boundConsoleSetup(t)
			sshConsoleRemoteTimeout = bound
			var err error
			reached, err = attempt(t, bound+setupBoundMargin)
			require.Error(t, err)
			if !reached {
				t.Logf("the setup ended before it reached %s: %v", step, err)
				return
			}
			require.ErrorContains(t, err, context.DeadlineExceeded.Error())
		})
		if !ok || reached {
			return
		}
		if bound == setupBoundCeiling {
			t.Fatalf("console setup never reached %s within %v", step, bound)
		}
	}
}

// openConsoleWithin runs openSSHConsole and fails unless it returns an
// error within limit.
func openConsoleWithin(t *testing.T, cmd *cobra.Command, r sshConsoleResolved, limit time.Duration) error {
	t.Helper()
	done := make(chan error, 1)
	go func() {
		cons, err := openSSHConsole(cmd, r, sshsdk.ConsoleConfig{})
		if cons != nil {
			_ = cons.Close()
		}
		done <- err
	}()
	select {
	case err := <-done:
		require.Error(t, err, "a stalled setup must fail the console")
		t.Logf("console setup failed: %v", err)
		return err
	case <-time.After(limit):
		t.Fatal("console setup did not return within its bound")
		return nil
	}
}

// An xkmsd endpoint that accepts requests and never answers (MCP init,
// health) fails console startup within the setup bound.
func TestOpenSSHConsole_StalledServerEndpointEndsAtTheBound(t *testing.T) {
	stalledSetupReaches(t, "the endpoint", func(t *testing.T, limit time.Duration) (bool, error) {
		withCLIHome(t)
		stop := make(chan struct{})
		var requests atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			requests.Add(1)
			select {
			case <-stop:
			case <-r.Context().Done():
			}
		}))
		t.Cleanup(srv.Close)
		t.Cleanup(func() { close(stop) })
		isolateXKMSdEndpoint(t)
		t.Setenv(envXKMSdURL, "mcp://"+srv.Listener.Addr().String())

		err := openConsoleWithin(t, sshConsoleTestCmd(), sshConsoleResolved{
			host: "server.example.test", port: 22, user: "bob", keyScope: "user", keyName: "laptop",
		}, limit)
		return requests.Load() > 0, err
	})
}

// An SSH target that completes the handshake and then never answers the
// session, pty or shell requests fails console startup within the setup
// bound.
func TestOpenSSHConsole_StalledSSHTargetEndsAtTheBound(t *testing.T) {
	_, clientKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	signer, err := gossh.NewSignerFromKey(clientKey)
	require.NoError(t, err)
	saved := sshConnectClient
	sshConnectClient = func(*cobra.Command) (sshsdk.Client, sshsdk.HostKeyStore, sshConnectRelease, error) {
		hostKeys, closeHostKeys, err := xkeyHostKeyStore(nil)
		if err != nil {
			return nil, nil, sshConnectRelease{}, err
		}
		owners := []string{}
		return pinOwnerClient{keys: pinOwnerKeys{signer: signer, owners: &owners}}, hostKeys, sshConnectRelease{hostKeys: closeHostKeys}, nil
	}
	t.Cleanup(func() { sshConnectClient = saved })

	stalledSetupReaches(t, "the target's session request", func(t *testing.T, limit time.Duration) (bool, error) {
		withCLIHome(t)
		host, port, hostPub, sessionSeen := stalledSSHServer(t)
		hostKeys, closeHostKeys, err := xkeyHostKeyStore(nil)
		require.NoError(t, err)
		require.NoError(t, hostKeys.Add(context.Background(), xkmssdk.SSHPinFromPublicKey(host, xkmssdk.SSHScopeUser, "local", hostPub, "test")))
		closeHostKeys()
		err = openConsoleWithin(t, sshConsoleTestCmd(), sshConsoleResolved{
			host: host, port: port, user: "bob", keyScope: "user", keyName: "laptop",
		}, limit)
		select {
		case <-sessionSeen:
			require.ErrorIs(t, err, context.DeadlineExceeded)
			return true, err
		default:
			return false, err
		}
	})
}

// stalledSSHServer accepts SSH handshakes and then ignores every channel
// and request, so a client's NewSession blocks until it gives up.
func stalledSSHServer(t *testing.T) (string, int, gossh.PublicKey, <-chan struct{}) {
	t.Helper()
	_, hostKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	hostSigner, err := gossh.NewSignerFromKey(hostKey)
	require.NoError(t, err)
	cfg := &gossh.ServerConfig{
		// Approved algorithms only, so the handshake also completes when the
		// tests run with GODEBUG=fips140=only.
		Config: gossh.Config{
			KeyExchanges: []string{"ecdh-sha2-nistp256"},
			Ciphers:      []string{"aes128-ctr"},
			MACs:         []string{"hmac-sha2-256-etm@openssh.com"},
		},
		PublicKeyCallback: func(gossh.ConnMetadata, gossh.PublicKey) (*gossh.Permissions, error) { return nil, nil },
	}
	cfg.AddHostKey(hostSigner)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() { cancel(); _ = ln.Close() })
	sessionSeen := make(chan struct{})
	var sessionOnce sync.Once
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				sc, chans, reqs, err := gossh.NewServerConn(conn, cfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go gossh.DiscardRequests(reqs)
				// Signal the session channel request, then leave it
				// unanswered until the test ends.
				for {
					select {
					case nc, ok := <-chans:
						if !ok {
							return
						}
						if nc.ChannelType() == "session" {
							sessionOnce.Do(func() { close(sessionSeen) })
						}
					case <-ctx.Done():
						return
					}
				}
			}()
		}
	}()
	host, portStr, err := net.SplitHostPort(ln.Addr().String())
	require.NoError(t, err)
	port, err := strconv.Atoi(portStr)
	require.NoError(t, err)
	return host, port, hostSigner.PublicKey(), sessionSeen
}
