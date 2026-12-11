package cmd

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"io"
	"testing"

	gossh "golang.org/x/crypto/ssh"
)

type ctxKey struct{}

// algorithmRemoteSigner stands for an SDK remote signer that signs under a
// context and with a chosen algorithm; it records what it was given.
type algorithmRemoteSigner struct {
	pub       gossh.PublicKey
	gotCtx    context.Context
	gotAlgo   string
	algoCalls int
}

func (s *algorithmRemoteSigner) PublicKey() gossh.PublicKey { return s.pub }

func (s *algorithmRemoteSigner) Sign(r io.Reader, data []byte) (*gossh.Signature, error) {
	return s.SignContextWithAlgorithm(context.Background(), r, data, "")
}

func (s *algorithmRemoteSigner) SignContext(ctx context.Context, r io.Reader, data []byte) (*gossh.Signature, error) {
	return s.SignContextWithAlgorithm(ctx, r, data, "")
}

func (s *algorithmRemoteSigner) SignWithAlgorithm(r io.Reader, data []byte, algorithm string) (*gossh.Signature, error) {
	return s.SignContextWithAlgorithm(context.Background(), r, data, algorithm)
}

func (s *algorithmRemoteSigner) SignContextWithAlgorithm(ctx context.Context, _ io.Reader, _ []byte, algorithm string) (*gossh.Signature, error) {
	s.gotCtx, s.gotAlgo = ctx, algorithm
	s.algoCalls++
	return &gossh.Signature{Format: algorithm}, nil
}

// TestSetupBoundSigner_KeepsAlgorithmUnderSetupContext: wrapping a remote
// signer for the console setup must not hide ssh.AlgorithmSigner, or an RSA
// key would sign ssh-rsa (SHA-1), which servers refuse; the chosen algorithm
// signs under the setup context.
func TestSetupBoundSigner_KeepsAlgorithmUnderSetupContext(t *testing.T) {
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := gossh.NewPublicKey(edPub)
	if err != nil {
		t.Fatal(err)
	}
	remote := &algorithmRemoteSigner{pub: pub}
	ctx := context.WithValue(context.Background(), ctxKey{}, "setup")

	bound := setupBoundSigner(ctx, remote)
	as, ok := bound.(gossh.AlgorithmSigner)
	if !ok {
		t.Fatalf("setupBoundSigner(%T) = %T, want an ssh.AlgorithmSigner", remote, bound)
	}
	if _, err := as.SignWithAlgorithm(rand.Reader, []byte("data"), gossh.KeyAlgoRSASHA256); err != nil {
		t.Fatalf("SignWithAlgorithm: %v", err)
	}
	if remote.algoCalls != 1 || remote.gotAlgo != gossh.KeyAlgoRSASHA256 {
		t.Fatalf("remote got %d calls with algorithm %q, want 1 with %q", remote.algoCalls, remote.gotAlgo, gossh.KeyAlgoRSASHA256)
	}
	if remote.gotCtx.Value(ctxKey{}) != "setup" {
		t.Fatal("SignWithAlgorithm did not run under the setup context")
	}
}
