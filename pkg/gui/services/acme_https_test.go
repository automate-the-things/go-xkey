package services

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
)

func TestNewACMEClient_RefusesPlainHTTPDirectory(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewACMEClient(ACMEClientOptions{DirectoryURL: "http://ca.test/acme/directory", Signer: key}); err == nil {
		t.Fatal("NewACMEClient accepted a plain-HTTP directory")
	}
}
