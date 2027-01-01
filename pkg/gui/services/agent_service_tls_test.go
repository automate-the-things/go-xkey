// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

package services

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/automate-the-things/go-xkey/pkg/gui/events"
)

// writeAgentServerTLSFiles writes a CA and a loopback server certificate
// and key signed by it, and returns their paths.
func writeAgentServerTLSFiles(t *testing.T) AgentTLSFiles {
	t.Helper()
	dir := t.TempDir()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("CA key: %v", err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "agent test CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("CA certificate: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA certificate: %v", err)
	}

	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("server key: %v", err)
	}
	serverTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caCert, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("server certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(serverKey)
	if err != nil {
		t.Fatalf("marshal server key: %v", err)
	}

	files := AgentTLSFiles{
		CertFile: filepath.Join(dir, "server.pem"),
		KeyFile:  filepath.Join(dir, "server-key.pem"),
		CAFile:   filepath.Join(dir, "agents-ca.pem"),
	}
	writeAgentPEM(t, files.CertFile, "CERTIFICATE", serverDER)
	writeAgentPEM(t, files.KeyFile, "PRIVATE KEY", keyDER)
	writeAgentPEM(t, files.CAFile, "CERTIFICATE", caDER)
	return files
}

func writeAgentPEM(t *testing.T, path, blockType string, der []byte) {
	t.Helper()
	data := pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}

// withTestAgentTLSFiles returns the option that gives an AgentService the
// files of writeAgentServerTLSFiles.
func withTestAgentTLSFiles(t *testing.T) AgentServiceOption {
	t.Helper()
	files := writeAgentServerTLSFiles(t)
	return WithAgentTLSFiles(func() (AgentTLSFiles, error) { return files, nil })
}

func TestAgentService_StartServer_RefusesWithoutCertificateAndKey(t *testing.T) {
	full := writeAgentServerTLSFiles(t)
	tests := []struct {
		name string
		opts []AgentServiceOption
	}{
		{name: "no TLS files option"},
		{name: "no certificate", opts: []AgentServiceOption{WithAgentTLSFiles(func() (AgentTLSFiles, error) {
			return AgentTLSFiles{KeyFile: full.KeyFile, CAFile: full.CAFile}, nil
		})}},
		{name: "no key", opts: []AgentServiceOption{WithAgentTLSFiles(func() (AgentTLSFiles, error) {
			return AgentTLSFiles{CertFile: full.CertFile, CAFile: full.CAFile}, nil
		})}},
		{name: "configuration unreadable", opts: []AgentServiceOption{WithAgentTLSFiles(func() (AgentTLSFiles, error) {
			return full, errors.New("config: parse error")
		})}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, _, enrollment, _ := setupAgentServiceWithEnrollment(t)
			svc := NewAgentService(tt.opts...)
			svc.SetContext(context.Background())
			collector := &mockEventCollector{}
			svc.SetEventEmitter(collector.emit)
			svc.SetEnrollmentService(enrollment)

			err := svc.StartServer("127.0.0.1:0")
			if !errors.Is(err, ErrAgentServerCertificateRequired) {
				t.Fatalf("StartServer = %v, want ErrAgentServerCertificateRequired", err)
			}
			if svc.GetServerStatus().Running {
				t.Error("server is running after the refusal")
			}
			if collector.hasEventType(events.EventAgentServerStarted) {
				t.Error("a started event was emitted after the refusal")
			}
		})
	}
}

func TestErrAgentServerCertificateRequired_NamesTheKeys(t *testing.T) {
	for _, key := range []string{"agent.tls_cert_file", "agent.tls_key_file", "agent.tls_ca_file"} {
		if !strings.Contains(ErrAgentServerCertificateRequired.Error(), key) {
			t.Errorf("error text %q does not name %s", ErrAgentServerCertificateRequired, key)
		}
	}
}
