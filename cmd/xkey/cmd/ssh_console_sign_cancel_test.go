package cmd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"sync"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"

	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
	sshsdk "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// ctxBlockingSigner stands for a remote signer whose signing call never
// answers: a signature under a context ends only when that context does.
type ctxBlockingSigner struct {
	gossh.Signer
	once    sync.Once
	started chan struct{}
}

func (s *ctxBlockingSigner) Sign(rand io.Reader, data []byte) (*gossh.Signature, error) {
	return s.SignContext(context.Background(), rand, data)
}

func (s *ctxBlockingSigner) SignContext(ctx context.Context, _ io.Reader, _ []byte) (*gossh.Signature, error) {
	s.once.Do(func() { close(s.started) })
	<-ctx.Done()
	return nil, ctx.Err()
}

// A handshake signature runs under the console's setup context: when the
// command is cancelled after the signing call started, the console fails at
// once instead of waiting out a fresh per-signature allowance.
func TestOpenSSHConsole_CancelDuringSignatureEndsSetup(t *testing.T) {
	withCLIHome(t)
	saved := sshConsoleRemoteTimeout
	sshConsoleRemoteTimeout = 30 * time.Second
	t.Cleanup(func() { sshConsoleRemoteTimeout = saved })

	_, clientKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	local, err := gossh.NewSignerFromKey(clientKey)
	require.NoError(t, err)
	signer := &ctxBlockingSigner{Signer: local, started: make(chan struct{})}
	savedClient := sshConnectClient
	sshConnectClient = func(*cobra.Command) (sshsdk.Client, sshsdk.HostKeyStore, sshConnectRelease, error) {
		hostKeys, closeHostKeys, err := xkeyHostKeyStore(nil)
		if err != nil {
			return nil, nil, sshConnectRelease{}, err
		}
		owners := []string{}
		return pinOwnerClient{keys: pinOwnerKeys{signer: signer, owners: &owners}}, hostKeys, sshConnectRelease{hostKeys: closeHostKeys}, nil
	}
	t.Cleanup(func() { sshConnectClient = savedClient })

	host, port, hostPub, _ := stalledSSHServer(t)
	hostKeys, closeHostKeys, err := xkeyHostKeyStore(nil)
	require.NoError(t, err)
	require.NoError(t, hostKeys.Add(context.Background(), xkmssdk.SSHPinFromPublicKey(host, xkmssdk.SSHScopeUser, "local", hostPub, "test")))
	closeHostKeys()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := sshConsoleTestCmd()
	cmd.SetContext(ctx)
	go func() {
		select {
		case <-signer.started:
			cancel()
		case <-ctx.Done():
		}
	}()
	openConsoleWithin(t, cmd, sshConsoleResolved{
		host: host, port: port, user: "bob", keyScope: "user", keyName: "laptop",
	}, 5*time.Second)
	select {
	case <-signer.started:
	default:
		t.Fatal("console setup never reached the signing call")
	}
}
