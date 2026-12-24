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

package cmd

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/spf13/cobra"
)

// PIV certificate import command errors.
var (
	// ErrPIVCertImportFailed indicates the certificate import operation failed.
	ErrPIVCertImportFailed = errors.New("piv: certificate import failed")

	// ErrPIVCertReadFailed indicates the certificate file could not be read.
	ErrPIVCertReadFailed = errors.New("piv: failed to read certificate file")

	// ErrPIVCertParseFailed indicates the certificate could not be parsed.
	ErrPIVCertParseFailed = errors.New("piv: failed to parse certificate")

	// ErrPIVCertKeyMismatch indicates the certificate does not match the slot's public key.
	ErrPIVCertKeyMismatch = errors.New("piv: certificate does not match slot's public key")

	// ErrPIVNoCertificateInFile indicates no certificate was found in the file.
	ErrPIVNoCertificateInFile = errors.New("piv: no certificate found in file")

	// ErrPIVSlotKeyNotFound indicates no key exists in the specified slot for verification.
	ErrPIVSlotKeyNotFound = errors.New("piv: no key found in slot for verification")

	// ErrPIVVerificationFailed indicates certificate verification against slot key failed.
	ErrPIVVerificationFailed = errors.New("piv: certificate verification failed")
)

// pivImportCmd imports a certificate into a PIV slot.
var pivImportCmd = &cobra.Command{
	Use:   "import <slot> <cert-file>",
	Short: "Import a certificate into a PIV slot",
	Long: `Import a PEM-encoded certificate into the specified PIV slot.

The certificate must match the key already in the slot. The software backend
keeps that key in xKey's encrypted key store, so the check needs the barrier
password.
This command is typically used after receiving a signed certificate
from a Certificate Authority.

Valid slots are:
  9a - PIV Authentication
  9c - Digital Signature
  9d - Key Management
  9e - Card Authentication

Example:
  xkey piv import 9a my-auth-cert.pem
  xkey piv import 9c signing-cert.crt --verify`,
	Args: cobra.ExactArgs(2),
	RunE: runPivImport,
}

func init() {
	// Add import command to PIV parent command
	PIVCmd.AddCommand(pivImportCmd)

	// Add flags
	pivImportCmd.Flags().Bool("verify", true, "Verify certificate matches slot's public key")
	pivImportCmd.Flags().BoolP("force", "f", false, "Import even if verification fails")
}

// runPivImport executes the piv import command.
func runPivImport(cmd *cobra.Command, args []string) (err error) {
	out := cmd.OutOrStdout()
	logger := slog.Default()
	cfg, err := buildPIVConfig(cmd)
	if err != nil {
		return err
	}

	// Parse slot argument
	slot, err := validatePIVSlot(args[0])
	if err != nil {
		return err
	}

	certFile := args[1]

	// Get flag values
	verify, _ := cmd.Flags().GetBool("verify")
	force, _ := cmd.Flags().GetBool("force")

	// Load certificate from file
	cert, err := loadCertificateFromFile(certFile)
	if err != nil {
		return err
	}

	logger.Info("importing certificate into PIV slot",
		slog.String("slot", string(slot)),
		slog.String("subject", cert.Subject.CommonName),
		slog.Bool("verify", verify),
	)

	// Create storage backend
	storage, err := createPIVStorage(cfg, logger)
	if err != nil {
		return errors.Join(ErrPIVStorageCreationFailed, err)
	}
	defer func() {
		if closeErr := storage.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	// Verify certificate matches slot's public key if requested
	if verify {
		if force {
			// --force imports whatever the outcome, so it never opens the
			// key store (or asks for its password) only to log a warning.
			if verifyErr := verifyCertMatchesSlotCert(storage, cert, slot); verifyErr != nil {
				logger.Warn("certificate verification failed, proceeding with --force",
					slog.String("error", verifyErr.Error()),
				)
			}
		} else if verifyErr := verifyCertMatchesSlotKey(cmd, cfg, storage, cert, slot, logger); verifyErr != nil {
			return verifyErr
		}
	}

	// Import certificate into the slot
	if err := storage.Store(slot, cert); err != nil {
		return errors.Join(ErrPIVCertImportFailed, err)
	}

	// Print success message with certificate info
	slotName := xkms.PIVSlotName(slot)
	_, _ = fmt.Fprintf(out, "Certificate imported into slot %s (%s)\n", slot, slotName)
	_, _ = fmt.Fprint(out, formatCertInfo(cert))

	return nil
}

// loadCertificateFromFile reads and parses a certificate from a file.
// Supports both PEM and DER encoded certificates.
func loadCertificateFromFile(path string) (*x509.Certificate, error) {
	// Read certificate file
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, errors.Join(ErrPIVCertReadFailed, err)
	}

	// Try PEM decoding first
	block, _ := pem.Decode(data)
	if block != nil {
		if block.Type != "CERTIFICATE" {
			return nil, &DetailError{Err: ErrPIVCertParseFailed, Detail: fmt.Sprintf(": invalid PEM block type: %s", block.Type)}
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, errors.Join(ErrPIVCertParseFailed, err)
		}
		return cert, nil
	}

	// Try DER encoding
	cert, err := x509.ParseCertificate(data)
	if err != nil {
		return nil, errors.Join(ErrPIVNoCertificateInFile, err)
	}

	return cert, nil
}

// verifyCertMatchesSlotKey verifies that the certificate's public key is the
// public key of the key in the PIV slot. When the slot is known to have no key
// xKey can reach (a certificate stored on its own, no key store at all, or the
// tpm2 backend, which stores certificates only), the certificate already in
// the slot stands in for it. A key that could not be looked up or read refuses
// the certificate: the one in the slot may be for an older key.
func verifyCertMatchesSlotKey(cmd *cobra.Command, cfg *PIVConfig, storage xkms.PIVCertificateStorage, cert *x509.Certificate, slot xkms.PIVSlot, logger *slog.Logger) error {
	signer, err := openPIVSlotSigner(cmd, cfg, storage, slot, logger)
	switch {
	case err == nil:
		if !publicKeysEqual(cert.PublicKey, signer.Public()) {
			return ErrPIVCertKeyMismatch
		}
		return nil
	case errors.Is(err, ErrPIVSlotKeyNotFound):
		if certErr := verifyCertMatchesSlotCert(storage, cert, slot); certErr != nil {
			return errors.Join(certErr, err)
		}
		return nil
	default:
		return errors.Join(ErrPIVVerificationFailed, err)
	}
}

// openPIVPKCS11Backend opens the token's key backend. It is a package-level
// variable so tests can run without a token.
var openPIVPKCS11Backend = ensurePKCS11Backend

// openPIVSlotSigner opens the configured backend's key store and returns the
// signer of the slot's key. ErrPIVSlotKeyNotFound means the slot is known to
// have no key, also because there is no key store; any other error means that
// is not known. The caller keeps ownership of storage.
func openPIVSlotSigner(cmd *cobra.Command, cfg *PIVConfig, storage xkms.PIVCertificateStorage, slot xkms.PIVSlot, logger *slog.Logger) (crypto.Signer, error) {
	// Opening a key store sets the PIV manager's key resolver, so the manager
	// must exist. Every command that uses its stores registers its own.
	if err := xkms.InitializePIV(&xkms.PIVManagerConfig{
		Stores: map[string]xkms.PIVCertificateStorage{string(cfg.Backend): storage},
	}); err != nil {
		return nil, err
	}
	switch cfg.Backend {
	case PIVBackendPKCS11:
		if err := openPIVPKCS11Backend(cfg, logger); err != nil {
			return nil, err
		}
	case PIVBackendSoftware:
		_, exists, err := probeSoftwarePIVKeyStore()
		if err != nil {
			return nil, err
		}
		if !exists {
			return nil, errors.Join(ErrPIVSlotKeyNotFound, ErrPIVSoftwareKeyStoreRequiresBarrier)
		}
		if err := ensureSoftwarePIVKeyStore(cmd, logger); err != nil {
			return nil, err
		}
	}
	return pivSlotSigner(cmd.Context(), cfg.Backend, slot)
}

// verifyCertMatchesSlotCert verifies that the certificate's public key matches
// that of the certificate already in the PIV slot.
func verifyCertMatchesSlotCert(storage xkms.PIVCertificateStorage, cert *x509.Certificate, slot xkms.PIVSlot) error {
	// Retrieve existing certificate from slot to get its public key
	existingCert, err := storage.Retrieve(slot)
	if err != nil {
		if errors.Is(err, xkms.ErrPIVCertificateNotFound) {
			return errors.Join(ErrPIVSlotKeyNotFound, err)
		}
		return errors.Join(ErrPIVVerificationFailed, err)
	}

	// Compare public keys
	if !publicKeysEqual(cert.PublicKey, existingCert.PublicKey) {
		return ErrPIVCertKeyMismatch
	}

	return nil
}

// publicKeysEqual compares two public keys for equality.
func publicKeysEqual(pub1, pub2 crypto.PublicKey) bool {
	switch key1 := pub1.(type) {
	case *rsa.PublicKey:
		key2, ok := pub2.(*rsa.PublicKey)
		if !ok {
			return false
		}
		return key1.N.Cmp(key2.N) == 0 && key1.E == key2.E

	case *ecdsa.PublicKey:
		key2, ok := pub2.(*ecdsa.PublicKey)
		if !ok {
			return false
		}
		return key1.Equal(key2)

	default:
		// For other key types, marshal and compare bytes
		bytes1, err1 := x509.MarshalPKIXPublicKey(pub1)
		bytes2, err2 := x509.MarshalPKIXPublicKey(pub2)
		if err1 != nil || err2 != nil {
			return false
		}
		if len(bytes1) != len(bytes2) {
			return false
		}
		for i := range bytes1 {
			if bytes1[i] != bytes2[i] {
				return false
			}
		}
		return true
	}
}

// formatCertInfo returns a formatted string with certificate details.
func formatCertInfo(cert *x509.Certificate) string {
	var result string

	// Subject
	subject := cert.Subject.String()
	if subject == "" {
		subject = cert.Subject.CommonName
	}
	result += fmt.Sprintf("Subject: %s\n", subject)

	// Issuer
	issuer := cert.Issuer.String()
	if issuer == "" {
		issuer = cert.Issuer.CommonName
	}
	result += fmt.Sprintf("Issuer: %s\n", issuer)

	// Validity period
	result += fmt.Sprintf("Valid: %s to %s\n",
		cert.NotBefore.Format(time.DateOnly),
		cert.NotAfter.Format(time.DateOnly),
	)

	// Serial number
	result += fmt.Sprintf("Serial: %s\n", cert.SerialNumber.String())

	return result
}
