package cmd

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"

	sshsdk "github.com/jeremyhahn/go-xkms/sdk/go/client/ssh"
)

// restRSAKeyServer stands in for xkmsd's REST SSH key API for one
// caller-owned RSA key: it serves the public key and signs a digest with
// the requested algorithm through sdkssh.SignWithAlgorithm, the call the
// server's sign handler makes. It records the algorithm of every request.
type restRSAKeyServer struct {
	url  string
	pub  gossh.PublicKey
	mu   sync.Mutex
	algs []string
}

func (s *restRSAKeyServer) algorithms() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.algs...)
}

func startRESTRSAKeyServer(t *testing.T, scope, name string) *restRSAKeyServer {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	inner, err := gossh.NewSignerFromKey(key)
	require.NoError(t, err)
	s := &restRSAKeyServer{pub: inner.PublicKey()}

	base := "/xkms/v1/ssh/caller/keys/" + scope + "/" + name
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+base+"/public", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(sshsdk.PublicKey{
			Algorithm: "rsa",
			Line:      string(gossh.MarshalAuthorizedKey(inner.PublicKey())),
		})
	})
	mux.HandleFunc("POST "+base+"/sign", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Digest    []byte `json:"digest"`
			Algorithm string `json:"algorithm"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		s.algs = append(s.algs, req.Algorithm)
		s.mu.Unlock()
		sig, err := sshsdk.SignWithAlgorithm(inner, rand.Reader, req.Digest, req.Algorithm)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(struct {
			Format string `json:"format"`
			Blob   []byte `json:"blob"`
			Rest   []byte `json:"rest,omitempty"`
		}{Format: sig.Format, Blob: sig.Blob, Rest: sig.Rest})
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	s.url = srv.URL
	return s
}

// startRSASHA2OnlySSHServer starts an SSH server that accepts clientKey
// only as rsa-sha2-256 or rsa-sha2-512: an ssh-rsa (SHA-1) signature is
// refused, as OpenSSH >= 8.8 and FIPS targets refuse it.
func startRSASHA2OnlySSHServer(t *testing.T, clientKey gossh.PublicKey) consoleTestServer {
	t.Helper()
	hostKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	hostSigner, err := gossh.NewSignerFromKey(hostKey)
	require.NoError(t, err)
	cfg := &gossh.ServerConfig{
		Config: gossh.Config{
			KeyExchanges: []string{"ecdh-sha2-nistp256"},
			Ciphers:      []string{"aes128-ctr"},
			MACs:         []string{"hmac-sha2-256-etm@openssh.com"},
		},
		PublicKeyAuthAlgorithms: []string{gossh.KeyAlgoRSASHA256, gossh.KeyAlgoRSASHA512},
		PublicKeyCallback: func(_ gossh.ConnMetadata, key gossh.PublicKey) (*gossh.Permissions, error) {
			if bytes.Equal(key.Marshal(), clientKey.Marshal()) {
				return &gossh.Permissions{}, nil
			}
			return nil, errors.New("unknown client key")
		},
	}
	cfg.AddHostKey(hostSigner)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			nc, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go serveConsoleTestConn(nc, cfg, nil, false)
		}
	}()
	return consoleTestServer{port: ln.Addr().(*net.TCPAddr).Port, hostKey: hostSigner.PublicKey()}
}

// TestOpenSSHConsole_RemoteRSAKeySignsRSASHA2 pins the answer to round-14
// F1 on #2360 with the real REST SDK signer: the server signs a server-held
// RSA key with the rsa-sha2-256/512 algorithm the client asks for, so the
// console opens it against a target that refuses ssh-rsa (SHA-1), and no
// handshake signature is requested as ssh-rsa.
func TestOpenSSHConsole_RemoteRSAKeySignsRSASHA2(t *testing.T) {
	withCLIHome(t)
	saved := sshConsoleRemoteTimeout
	sshConsoleRemoteTimeout = 10 * time.Second
	t.Cleanup(func() { sshConsoleRemoteTimeout = saved })

	api := startRESTRSAKeyServer(t, "user", "laptop")
	savedClient := sshConnectClient
	sshConnectClient = func(*cobra.Command) (sshsdk.Client, sshsdk.HostKeyStore, sshConnectRelease, error) {
		hostKeys, closeHostKeys, err := xkeyHostKeyStore(nil)
		if err != nil {
			return nil, nil, sshConnectRelease{}, err
		}
		client, err := sshsdk.NewREST(sshsdk.RESTOptions{BaseURL: api.url})
		if err != nil {
			closeHostKeys()
			return nil, nil, sshConnectRelease{}, err
		}
		return client, hostKeys, sshConnectRelease{hostKeys: closeHostKeys}, nil
	}
	t.Cleanup(func() { sshConnectClient = savedClient })

	target := startRSASHA2OnlySSHServer(t, api.pub)
	pinConsoleHost(t, "local", target.hostKey)

	cmd := sshConsoleTestCmd()
	cmd.SetContext(context.Background())
	cons, err := openSSHConsole(cmd, sshConsoleResolved{
		host: "127.0.0.1", port: target.port, user: "bob", keyScope: "user", keyName: "laptop",
	}, sshsdk.ConsoleConfig{Term: "xterm", Rows: 24, Cols: 80})
	require.NoError(t, err, "the console must open a server-held RSA key over rsa-sha2-*")
	require.NoError(t, cons.Close())

	algs := api.algorithms()
	require.NotEmpty(t, algs, "the handshake signed through the server")
	for _, alg := range algs {
		assert.Contains(t, []string{gossh.KeyAlgoRSASHA256, gossh.KeyAlgoRSASHA512}, alg,
			"the server was asked to sign with %q", alg)
	}
}
