package services

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"
)

// newTestCSRDER returns a signed certificate request for cn.
func newTestCSRDER(t *testing.T, cn string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: cn},
		DNSNames: []string{cn},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}

func TestLoadACMECSR_RejectsFilesThatAreNotSignedRequests(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	tampered := newTestCSRDER(t, "device.test")
	tampered[len(tampered)-1] ^= 0xff

	dir := t.TempDir()
	cases := map[string][]byte{
		"der private key": keyDER,
		"text file":       []byte("not a certificate request\n"),
		"bad signature":   tampered,
		"pem invalid der": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: []byte{0x30, 0x03, 0x02, 0x01, 0x01}}),
	}
	for name, data := range cases {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(dir, filepath.Base(name)+".csr")
			if err := os.WriteFile(path, data, 0o600); err != nil {
				t.Fatal(err)
			}
			if got, err := LoadACMECSR(path); err == nil {
				t.Fatalf("LoadACMECSR accepted %s (%d bytes)", name, len(got))
			}
		})
	}
}

func TestLoadACMECSR_AcceptsSignedPEMAndDER(t *testing.T) {
	der := newTestCSRDER(t, "device.test")
	dir := t.TempDir()
	for name, data := range map[string][]byte{
		"req.der": der,
		"req.pem": pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}),
	} {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
		got, err := LoadACMECSR(path)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if string(got) != string(der) {
			t.Fatalf("%s: returned bytes differ from the request", name)
		}
	}
}
