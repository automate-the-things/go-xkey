// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

package cmd

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"
)

// renewTestCSRFile writes a DER CSR in a directory of its own, so the
// output directory holds only the certificate.
func renewTestCSRFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "req.der")
	if err := os.WriteFile(path, newTestCSRDER(t, "10.0.0.1"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// TestACMERenewFailedWriteKeepsOriginal: renewing in place (--cert ==
// --out) and failing halfway through the write leaves the old certificate
// byte for byte, with no temporary file beside it.
func TestACMERenewFailedWriteKeepsOriginal(t *testing.T) {
	env := newACMETestEnv(t)
	certFile, _ := writeTestCert(t)
	_, renewed := writeTestCert(t)
	env.fake.renewed = renewed
	dir := t.TempDir()
	inPlace := filepath.Join(dir, "cert.pem")
	original, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inPlace, original, 0o644); err != nil {
		t.Fatal(err)
	}

	errDiskFull := errors.New("disk full")
	saved := writeCertificatesTo
	t.Cleanup(func() { writeCertificatesTo = saved })
	writeCertificatesTo = func(w io.Writer, _ ...[]byte) error {
		_, _ = w.Write([]byte("-----BEGIN CERT"))
		return errDiskFull
	}

	args := append([]string{"renew", "--cert", inPlace, "--domain", "10.0.0.1", "--authz-type", "ip",
		"--challenge", "http-01", "--csr", renewTestCSRFile(t), "--out", inPlace}, env.common()...)
	if _, err := env.run(t, args...); !errors.Is(err, errDiskFull) {
		t.Fatalf("renew err = %v, want the write failure", err)
	}
	got, err := os.ReadFile(inPlace)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, original) {
		t.Fatal("a failed write changed the certificate it was renewing")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("%d files in the output directory, want only the certificate", len(entries))
	}
}

// TestACMERenewInPlaceReplaces: a successful in-place renewal replaces the
// certificate and leaves no temporary file.
func TestACMERenewInPlaceReplaces(t *testing.T) {
	env := newACMETestEnv(t)
	certFile, _ := writeTestCert(t)
	_, renewed := writeTestCert(t)
	env.fake.renewed = renewed
	dir := t.TempDir()
	inPlace := filepath.Join(dir, "cert.pem")
	original, err := os.ReadFile(certFile)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(inPlace, original, 0o644); err != nil {
		t.Fatal(err)
	}
	args := append([]string{"renew", "--cert", inPlace, "--domain", "10.0.0.1", "--authz-type", "ip",
		"--challenge", "http-01", "--csr", renewTestCSRFile(t), "--out", inPlace}, env.common()...)
	if out, err := env.run(t, args...); err != nil {
		t.Fatalf("renew: %v (%s)", err, out)
	}
	var want bytes.Buffer
	if err := writeCertificatesPEM(&want, renewed.Raw); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(inPlace)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want.Bytes()) {
		t.Fatal("in-place renewal did not write the renewed certificate")
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Fatalf("%d files in the output directory, want only the certificate", len(entries))
	}
}
