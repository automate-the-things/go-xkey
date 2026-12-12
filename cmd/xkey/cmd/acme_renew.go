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
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/automate-the-things/go-xkey/pkg/gui/services"
	sdkacme "github.com/jeremyhahn/go-xkms/sdk/go/acme"
	"github.com/spf13/cobra"
)

// writeCertificatesPEM writes each certificate as a PEM CERTIFICATE block.
func writeCertificatesPEM(w io.Writer, ders ...[]byte) error {
	for _, der := range ders {
		if _, err := w.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
			return err
		}
	}
	return nil
}

// writeCertificatesTo encodes the certificates into an output file; tests
// replace it to fail a write halfway.
var writeCertificatesTo = writeCertificatesPEM

// writePEMOutput writes certificates to path, or to w when path is empty.
// A file is written to a temporary file in the same directory, synced, and
// renamed over path, so a failed write leaves the file at path as it was;
// that matters when renew writes over the certificate it renews.
func writePEMOutput(w io.Writer, path string, ders ...[]byte) error {
	if path == "" {
		return writeCertificatesPEM(w, ders...)
	}
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("acme: write %s: %w", path, err)
	}
	tmp := f.Name()
	fail := func(err error) error {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("acme: write %s: %w", path, err)
	}
	// Public certificates: readable as the O_TRUNC write left them.
	if err := f.Chmod(0o644); err != nil {
		return fail(err)
	}
	if err := writeCertificatesTo(f, ders...); err != nil {
		return fail(err)
	}
	if err := f.Sync(); err != nil {
		return fail(err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("acme: write %s: %w", path, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("acme: write %s: %w", path, err)
	}
	return nil
}

func newACMERenewCmd(flags *acmeFlags) *cobra.Command {
	var certFile, csrFile, domain, authzType, challenge, out, httpAddr string
	var timeout time.Duration
	c := &cobra.Command{
		Use:   "renew",
		Short: "Renew a certificate through the ACME account",
		Long: `Request a new certificate for the identifier of an existing one.

The renewed certificate is written as PEM to --out, or to stdout. No key
material is ever written.`,
		Args: cobra.NoArgs,
		RunE: func(c *cobra.Command, _ []string) error {
			if certFile == "" {
				return errors.New("acme: renew needs --cert")
			}
			if domain == "" {
				return errors.New("acme: renew needs --domain")
			}
			if err := services.ACMERenewInputsMissing(challenge, csrFile, "--challenge", "--csr"); err != nil {
				return err
			}
			oldCert, err := loadCertificatePEM(certFile)
			if err != nil {
				return err
			}
			req := &sdkacme.ACMECertificateRequest{
				AuthzType:     authzType,
				AuthzValue:    domain,
				ChallengeType: challenge,
			}
			if req.CSR, err = services.LoadACMECSR(csrFile); err != nil {
				return err
			}
			if err := req.Validate(); err != nil {
				return fmt.Errorf("acme: renew: %w", err)
			}
			if err := services.SetACMERenewSolver(req, httpAddr); err != nil {
				return err
			}
			return flags.withACMEClient(c, "", func(client acmeClient) error {
				ctx, cancel := services.ACMERenewContext(c.Context(), timeout)
				defer cancel()
				cert, err := client.RenewCertificate(ctx, oldCert, req)
				if err != nil {
					return fmt.Errorf("acme: renew certificate: %w", err)
				}
				if cert == nil {
					return errors.New("acme: renew certificate: server returned no certificate")
				}
				return writePEMOutput(c.OutOrStdout(), out, cert.Raw)
			})
		},
	}
	c.Flags().StringVar(&certFile, "cert", "", "PEM certificate to renew (required)")
	c.Flags().StringVar(&domain, "domain", "", "identifier value to authorize (required)")
	c.Flags().StringVar(&authzType, "authz-type", "dns", "identifier type: dns, ip or permanent-identifier")
	c.Flags().StringVar(&challenge, "challenge", "", "challenge type, e.g. http-01 or dns-01 (required)")
	c.Flags().StringVar(&csrFile, "csr", "", "PEM or DER certificate signing request (required)")
	c.Flags().StringVar(&out, "out", "", "file for the renewed PEM certificate (default stdout)")
	c.Flags().StringVar(&httpAddr, "http-addr", services.DefaultACMEHTTP01Addr, "address the http-01 token is served on")
	c.Flags().DurationVar(&timeout, "timeout", services.ACMEDefaultRenewTimeout, "deadline for the whole renewal")
	return c
}
