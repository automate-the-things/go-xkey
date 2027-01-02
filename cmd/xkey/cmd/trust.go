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
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http/httptrace"
	"net/url"
	"os"
	"slices"
	"sort"
	"strings"
	"sync/atomic"
	"text/tabwriter"
	"time"

	xkeyconfig "github.com/automate-the-things/go-xkey/pkg/config"
	xkeytrust "github.com/automate-the-things/go-xkey/pkg/truststore"
	"github.com/jeremyhahn/go-truststrap/pkg/dane"
	noisebootstrap "github.com/jeremyhahn/go-truststrap/pkg/noiseproto/bootstrap"
	"github.com/jeremyhahn/go-truststrap/pkg/spkipin"
	"github.com/jeremyhahn/go-truststrap/pkg/truststrap"
	"github.com/jeremyhahn/go-xkms/sdk/go/bootstrap"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
	sdkembedded "github.com/jeremyhahn/go-xkms/sdk/go/transport/embedded"
	"github.com/jeremyhahn/go-xkms/sdk/go/truststore"
	"github.com/spf13/cobra"
)

// Trust command errors.
var (
	// ErrTrustStoreOpen indicates the trust store could not be opened.
	ErrTrustStoreOpen = errors.New("trust: failed to open trust store")

	// ErrTrustAddFailed indicates a certificate could not be added.
	ErrTrustAddFailed = errors.New("trust: failed to add certificate")

	// ErrTrustRemoveFailed indicates a certificate could not be removed.
	ErrTrustRemoveFailed = errors.New("trust: failed to remove certificate")

	// ErrTrustBootstrapFailed indicates the bootstrap operation failed.
	ErrTrustBootstrapFailed = errors.New("trust: bootstrap failed")

	// ErrTrustPEMFileRequired indicates a PEM file argument is required.
	ErrTrustPEMFileRequired = errors.New("trust: PEM file argument is required")

	// ErrTrustPEMReadFailed indicates the PEM file could not be read.
	ErrTrustPEMReadFailed = errors.New("trust: failed to read PEM file")

	// ErrTrustNoCertificates indicates PEM data yielded no certificates at
	// all. It separates a parse failure or an empty file from an import whose
	// certificates were simply already present.
	ErrTrustNoCertificates = errors.New("trust: no certificates found in the PEM data")

	// ErrTrustFingerprintRequired indicates a fingerprint argument is required.
	ErrTrustFingerprintRequired = errors.New("trust: fingerprint argument is required")

	// ErrTrustCertificateNotFound indicates the certificate was not found.
	ErrTrustCertificateNotFound = errors.New("trust: certificate not found")

	// ErrTrustListFailed indicates failure to list certificates.
	ErrTrustListFailed = errors.New("trust: failed to list certificates")

	// ErrTrustInvalidMethod indicates an invalid bootstrap method was specified.
	ErrTrustInvalidMethod = errors.New("trust: invalid bootstrap method")

	// ErrTrustInvalidPerMethodTimeout indicates that
	// trust.bootstrap.per_method_timeout is set to a value that is not a
	// duration.
	ErrTrustInvalidPerMethodTimeout = errors.New("trust: invalid bootstrap per-method timeout")

	// ErrTrustServerURLConflict indicates that a bootstrap method has a
	// server_url that differs from the shared trust.bootstrap.server_url, which
	// is the only one a bootstrap uses.
	ErrTrustServerURLConflict = errors.New("trust: bootstrap method server URL differs from trust.bootstrap.server_url")

	// ErrTrustServerURLNotHTTPS indicates that a server_url of the bootstrap
	// settings is not an https URL with a host name.
	ErrTrustServerURLNotHTTPS = errors.New("trust: bootstrap server URL must start with https:// and a host name")

	// ErrTrustServerIdentity indicates that a bootstrap server did not prove
	// the identity the settings pin: the SPKI pin, the TLSA record or the
	// Noise static key.
	ErrTrustServerIdentity = errors.New("trust: bootstrap server did not prove the configured identity, no further method was tried")

	// ErrTrustUnencryptedRedirect indicates that a bootstrap server redirected
	// to a URL that is not https.
	ErrTrustUnencryptedRedirect = errors.New("trust: bootstrap server redirected to an unencrypted connection")

	// ErrTrustInvalidBootstrapSettings indicates that a value of the
	// trust.bootstrap section has the wrong type.
	ErrTrustInvalidBootstrapSettings = errors.New("trust: invalid bootstrap settings")

	// ErrTrustClassifyFailed indicates a certificate reclassification failed.
	ErrTrustClassifyFailed = errors.New("trust: classify failed")

	// ErrTrustInstallFailed indicates a certificate could not be installed to the OS store.
	ErrTrustInstallFailed = errors.New("trust: failed to install certificate to OS store")

	// ErrTrustUninstallFailed indicates a certificate could not be removed from the OS store.
	ErrTrustUninstallFailed = errors.New("trust: failed to uninstall certificate from OS store")
)

// methodParser maps bootstrap method name strings to bootstrap.Mode values.
var methodParser = map[string]bootstrap.Mode{
	"dane":   bootstrap.ModeDANE,
	"noise":  bootstrap.ModeNoise,
	"spki":   bootstrap.ModeSPKI,
	"direct": bootstrap.ModeDirect,
}

// trustCmd is the parent command for trust store management.
var trustCmd = &cobra.Command{
	Use:   "trust",
	Short: "Trust store management",
	Long: `Manage the xKey trust store for CA certificates.

The trust store holds CA certificates used for verifying certificate chains
during TLS connections, IDevID verification, phone attestation, and other
trust-related operations.

Certificates are stored as PEM files indexed by their SHA-256 fingerprint.

Examples:
  # List all trusted certificates
  xkey trust list

  # Add certificates from a PEM file
  xkey trust add /path/to/ca-bundle.pem

  # Add a certificate with purpose classification
  xkey trust add /path/to/tpm-ca.pem --purpose tpm-manufacturer --source "file:tpm-ca.pem"

  # Show certificate details
  xkey trust show <fingerprint>

  # Reclassify a certificate's purpose
  xkey trust classify <fingerprint> --purpose android-hardware

  # Remove a certificate
  xkey trust remove <fingerprint>

  # Bootstrap trust store from server
  xkey trust bootstrap --method dane,noise`,
}

// trustListCmd lists all trusted certificates.
var trustListCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "List trusted certificates",
	Long: `List all certificates in the trust store.

Displays a table with fingerprint, subject, purpose, source, algorithm, and
validity dates for each trusted certificate.

Examples:
  # List all trusted certificates
  xkey trust list`,
	RunE: runTrustList,
}

// trustAddCmd adds certificates from a PEM file.
var trustAddCmd = &cobra.Command{
	Use:   "add <pem-file>",
	Short: "Add certificates from PEM file",
	Long: `Add one or more CA certificates from a PEM-encoded file to the trust store.

The file may contain multiple PEM-encoded certificates. Certificates that
already exist in the store are skipped and reported as a separate count, so a
zero added count is never confused with a parse failure or an empty file. A
file that yields no certificates at all is an error.

Use --purpose to assign a specific purpose classification to all certificates
in the file. Use --source to record where the certificates came from.

In server mode (an xkmsd endpoint is configured) the certificates are imported
into the server's trust-root store; the local store is not touched.

Arguments:
  pem-file  Path to a PEM-encoded certificate file

Available purposes:
  general           Default/uncategorized
  tpm-manufacturer  TPM vendor root CA certificates
  android-hardware  Android hardware attestation root CAs
  user-ca           User-created CA certificates
  bootstrap-ca      CA certificates from bootstrap enrollment
  idevid-issuer     CA certificates that issue IDevID certificates
  synced            Received from a paired device by sync; anchors nothing

Examples:
  # Add a CA certificate
  xkey trust add /path/to/ca.pem

  # Add a certificate bundle with purpose
  xkey trust add /path/to/ca-bundle.pem --purpose tpm-manufacturer

  # Add with purpose and source
  xkey trust add /path/to/ca.pem --purpose user-ca --source "file:custom-ca.pem"`,
	Args: cobra.ExactArgs(1),
	RunE: runTrustAdd,
}

// trustRemoveCmd removes a certificate by fingerprint.
var trustRemoveCmd = &cobra.Command{
	Use:     "remove <fingerprint>",
	Aliases: []string{"rm", "delete"},
	Short:   "Remove a trusted certificate",
	Long: `Remove a certificate from the trust store by its SHA-256 fingerprint.

The fingerprint is a 64-character lowercase hex-encoded SHA-256 hash of the
certificate's DER encoding. Use 'xkey trust list' to find fingerprints.

In server mode (an xkmsd endpoint is configured) the certificate is removed
from the server's trust-root store; the local store is not touched.

Arguments:
  fingerprint  SHA-256 fingerprint of the certificate to remove

Examples:
  # Remove a certificate by fingerprint
  xkey trust remove a1b2c3d4e5f6...`,
	Args: cobra.ExactArgs(1),
	RunE: runTrustRemove,
}

// trustShowCmd shows detailed certificate information.
var trustShowCmd = &cobra.Command{
	Use:   "show <fingerprint>",
	Short: "Show certificate details",
	Long: `Show detailed information about a trusted certificate.

Displays subject, issuer, serial number, algorithm, key size or curve,
validity period, fingerprint, purpose, source, key usage, and extensions.

Arguments:
  fingerprint  SHA-256 fingerprint of the certificate to show

Examples:
  # Show certificate details
  xkey trust show a1b2c3d4e5f6...`,
	Args: cobra.ExactArgs(1),
	RunE: runTrustShow,
}

// trustBootstrapCmd bootstraps the trust store from a remote server.
var trustBootstrapCmd = &cobra.Command{
	Use:   "bootstrap",
	Short: "Bootstrap trust store from server",
	Long: `Bootstrap the trust store by retrieving CA certificates from a remote server.

Uses go-truststrap to fetch CA certificates using one or more bootstrap methods.
Methods are tried in priority order until one succeeds.

Available methods:
  dane    - DANE/TLSA DNS verification (strongest)
  noise   - Noise_NK protocol with pre-shared server key
  spki    - SPKI-pinned TLS with pre-shared pin hash
  direct  - Plain HTTPS using system trust store (weakest)

Configuration is read from the config file under the 'trust.bootstrap' section.
Use --method to override the method order from the command line.

With an xkmsd endpoint configured, the fetched bundle is imported into the
server's trust-root store (purpose bootstrap-ca, source platform:<host>)
and no local trust store is written.

Examples:
  # Bootstrap using configured method order
  xkey trust bootstrap

  # Bootstrap using only DANE
  xkey trust bootstrap --method dane

  # Bootstrap using DANE then Noise
  xkey trust bootstrap --method dane,noise

  # Bootstrap with custom timeout
  xkey trust bootstrap --timeout 30s`,
	RunE: runTrustBootstrap,
}

// trustClassifyCmd reclassifies a certificate's purpose.
var trustClassifyCmd = &cobra.Command{
	Use:   "classify <fingerprint> --purpose <purpose>",
	Short: "Reclassify a certificate's purpose",
	Long: `Change the purpose classification of a certificate in the trust store.

Available purposes:
  general           Default/uncategorized
  tpm-manufacturer  TPM vendor root CA certificates
  android-hardware  Android hardware attestation root CAs
  user-ca           User-created CA certificates
  bootstrap-ca      CA certificates from bootstrap enrollment
  idevid-issuer     CA certificates that issue IDevID certificates
  synced            Received from a paired device by sync; anchors nothing

With an xkmsd endpoint configured, classify changes the server's trust-root
store, never the local one. The server reclassifies a root only to synced
(quarantine), so --purpose synced is the only purpose accepted there; to give
a server root another purpose, remove it and add it again with --purpose.

Examples:
  # Classify a certificate as a TPM manufacturer CA
  xkey trust classify a1b2c3d4e5f6... --purpose tpm-manufacturer

  # Reclassify to user CA
  xkey trust classify a1b2c3d4e5f6... --purpose user-ca`,
	Args: cobra.ExactArgs(1),
	RunE: runTrustClassify,
}

// trustInstallCmd installs a certificate to the OS trust store.
var trustInstallCmd = &cobra.Command{
	Use:   "install <fingerprint>",
	Short: "Install certificate to OS trust store",
	Long: `Install a certificate from the xKey trust store into the operating system's
trust store, making it trusted system-wide.

On Linux, this writes the certificate to the distribution-specific CA certificate
directory and runs the appropriate update command:
  - Debian/Ubuntu: /usr/local/share/ca-certificates/xkey/ + update-ca-certificates
  - RHEL/Fedora:   /etc/pki/ca-trust/source/anchors/ + update-ca-trust
  - Arch Linux:    /etc/ca-certificates/trust-source/anchors/ + update-ca-trust

With an xkmsd endpoint configured, the certificate is fetched from the
server's trust-root store (TrustRootGet), its fingerprint is checked against
the one given, and it is installed into the OS trust store; the local xKey
trust store is neither opened nor written.

This command typically requires root/sudo privileges.

Arguments:
  fingerprint  SHA-256 fingerprint of the certificate to install

Examples:
  # Install a certificate to the OS trust store
  sudo xkey trust install a1b2c3d4e5f6...`,
	Args: cobra.ExactArgs(1),
	RunE: runTrustInstall,
}

// trustUninstallCmd removes a certificate from the OS trust store.
var trustUninstallCmd = &cobra.Command{
	Use:   "uninstall <fingerprint>",
	Short: "Remove certificate from OS trust store",
	Long: `Remove a certificate from the operating system's trust store.

This removes the certificate file from the OS-specific CA directory and
refreshes the system trust store. The certificate remains in xKey's
trust store but is no longer trusted system-wide.

With an xkmsd endpoint configured, only the OS trust store entry is removed:
neither the server nor the local xKey trust store is read, so a root the
server no longer holds can still be removed from the host.

This command typically requires root/sudo privileges.

Arguments:
  fingerprint  SHA-256 fingerprint of the certificate to uninstall

Examples:
  # Remove a certificate from the OS trust store
  sudo xkey trust uninstall a1b2c3d4e5f6...`,
	Args: cobra.ExactArgs(1),
	RunE: runTrustUninstall,
}

func init() {
	trustCmd.AddCommand(trustListCmd, trustAddCmd, trustRemoveCmd, trustShowCmd,
		trustBootstrapCmd, trustClassifyCmd, trustInstallCmd, trustUninstallCmd)

	// Add command flags
	trustAddCmd.Flags().String("purpose", "",
		"certificate purpose (general, tpm-manufacturer, android-hardware, user-ca, bootstrap-ca, idevid-issuer, synced)")
	trustAddCmd.Flags().String("source", "",
		"source of the certificate (e.g., manual, url:..., file:...)")

	// Bootstrap flags
	trustBootstrapCmd.Flags().StringSlice("method", nil,
		"bootstrap methods to try (dane,noise,spki,direct)")
	trustBootstrapCmd.Flags().Duration("timeout", 60*time.Second,
		"overall timeout for bootstrap operation")

	// Classify flags
	trustClassifyCmd.Flags().String("purpose", "",
		"certificate purpose (required)")
	_ = trustClassifyCmd.MarkFlagRequired("purpose")

	RootCmd.AddCommand(trustCmd)
}

// trustDataSubdir is the trust store directory beneath the xKey data
// directory, the same <dataDir>/trust the GUI opens.
const trustDataSubdir = "trust"

// trustSettings returns the trust section of the loaded configuration, or an
// empty section when no configuration is loaded. Tests replace it.
var trustSettings = func() xkeyconfig.TrustConfig {
	if cfg := GetConfig(); cfg != nil {
		return cfg.Trust
	}
	return xkeyconfig.TrustConfig{}
}

// trustStoreDir resolves the trust store directory. An explicit
// trust.store_path config value wins, where a relative path in the
// configuration file starts from the directory of that file; otherwise the store lives at
// <dataDir>/trust with the data directory resolved through the CLI's
// single chain (featureDataDir), so XKEY_HOME, portable mode,
// XKEY_DATA_DIR and `data_dir` all apply. Every opener of the store —
// openTrustStore and the browser launcher — resolves through here so the
// path is spelled exactly once.
func trustStoreDir() (string, error) {
	storePath, err := trustSettings().ResolveStorePath()
	if err != nil {
		return "", err
	}
	if storePath != "" {
		return storePath, nil
	}
	return featureDataDir(trustDataSubdir)
}

// openTrustStore creates a FileStore at the directory trustStoreDir
// resolves. The store constructor creates the directory on open for every
// caller, so read and write commands share this one creating opener.
func openTrustStore() (*xkeytrust.Store, error) {
	storePath, err := trustStoreDir()
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrTrustStoreOpen, Cause: err}
	}
	store, err := xkeytrust.Open(storePath)
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrTrustStoreOpen, Cause: err}
	}
	return store, nil
}

// trustRootClient is a TrustRootService the caller closes: the xkmsd client
// in server mode, the embedded transport over the local store otherwise.
type trustRootClient interface {
	transport.TrustRootService
	Close() error
}

// openTrustRoots returns the trust-root service the trust commands use: the
// xkmsd server's when an endpoint is configured, else the local store's
// through the sdk/go embedded transport. Both modes share one code path.
func openTrustRoots(cmd *cobra.Command) (trustRootClient, error) {
	if resolveXKMSdURL() != "" {
		return connectXKMSdClient(cmd)
	}
	return openLocalTrustRoots(trustCommandContext(cmd))
}

// openLocalTrustRoots opens the local FileStore behind the sdk/go embedded
// transport. A variable so tests can observe which service a command opened.
var openLocalTrustRoots = func(ctx context.Context) (trustRootClient, error) {
	store, err := openTrustStore()
	if err != nil {
		return nil, err
	}
	embedded, err := sdkembedded.NewWithService(&fileTrustRootServicer{store: store})
	if err == nil {
		err = embedded.Connect(ctx)
	}
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrTrustStoreOpen, Cause: errors.Join(err, store.Close())}
	}
	return &localTrustRoots{Transport: embedded, store: store}, nil
}

// localTrustRoots is the embedded transport over the local store; Close
// closes both.
type localTrustRoots struct {
	*sdkembedded.Transport
	store *xkeytrust.Store
}

// Close closes the transport and the store under it.
func (l *localTrustRoots) Close() error {
	return errors.Join(l.Transport.Close(), l.store.Close())
}

// fileTrustRootServicer serves the trust-root methods of the embedded
// transport from the local FileStore. Only those methods are served: the
// embedded XKMSServicer is nil, and the trust commands call nothing else.
type fileTrustRootServicer struct {
	sdkembedded.XKMSServicer
	store *xkeytrust.Store
}

// TrustRootList lists the local roots, sorted by subject, optionally only
// those of req.Purpose. The PEM is left out.
func (s *fileTrustRootServicer) TrustRootList(_ context.Context, req *transport.TrustRootListRequest) (*transport.TrustRootListResponse, error) {
	var purpose truststore.CertPurpose
	if req != nil && req.Purpose != "" {
		var err error
		if purpose, err = truststore.ParsePurpose(req.Purpose); err != nil {
			return nil, err
		}
	}
	certs, err := s.store.Certificates()
	if err != nil {
		return nil, err
	}
	roots := make([]transport.TrustRoot, 0, len(certs))
	for _, cert := range certs {
		root := s.trustRoot(cert, false)
		if purpose != "" && root.Purpose != string(purpose) {
			continue
		}
		roots = append(roots, root)
	}
	sort.Slice(roots, func(i, j int) bool {
		if roots[i].Subject != roots[j].Subject {
			return roots[i].Subject < roots[j].Subject
		}
		return roots[i].Fingerprint < roots[j].Fingerprint
	})
	return &transport.TrustRootListResponse{Roots: roots}, nil
}

// TrustRootGet returns one local root, its PEM included.
func (s *fileTrustRootServicer) TrustRootGet(_ context.Context, req *transport.TrustRootRequest) (*transport.TrustRoot, error) {
	cert, err := s.certificate(req)
	if err != nil {
		return nil, err
	}
	root := s.trustRoot(cert, true)
	return &root, nil
}

// TrustRootImport adds the certificates of a PEM bundle to the local store.
func (s *fileTrustRootServicer) TrustRootImport(_ context.Context, req *transport.TrustRootImportRequest) (*transport.TrustRootImportResponse, error) {
	if req == nil {
		return nil, ErrTrustNoCertificates
	}
	var opts *truststore.AddCertificateOptions
	if req.Purpose != "" || req.Source != "" {
		opts = &truststore.AddCertificateOptions{Source: req.Source}
		if req.Purpose != "" {
			var err error
			if opts.Purpose, err = truststore.ParsePurpose(req.Purpose); err != nil {
				return nil, err
			}
		}
	}
	result, err := s.store.ImportPEM([]byte(req.PEM), opts)
	if err != nil {
		return nil, err
	}
	return &transport.TrustRootImportResponse{Added: result.Added, Skipped: result.Skipped}, nil
}

// TrustRootQuarantine reclassifies a local root as synced.
func (s *fileTrustRootServicer) TrustRootQuarantine(_ context.Context, req *transport.TrustRootRequest) (*transport.TrustRoot, error) {
	cert, err := s.certificate(req)
	if err != nil {
		return nil, err
	}
	if err := s.store.SetPurpose(req.Fingerprint, truststore.PurposeSynced); err != nil {
		return nil, err
	}
	root := s.trustRoot(cert, false)
	return &root, nil
}

// TrustRootRemove deletes a local root.
func (s *fileTrustRootServicer) TrustRootRemove(_ context.Context, req *transport.TrustRootRequest) error {
	if _, err := s.certificate(req); err != nil {
		return err
	}
	return s.store.RemoveCertificate(req.Fingerprint)
}

// certificate returns the local certificate whose full fingerprint is
// req.Fingerprint, or ErrCertificateNotFound.
func (s *fileTrustRootServicer) certificate(req *transport.TrustRootRequest) (*x509.Certificate, error) {
	if req == nil || req.Fingerprint == "" {
		return nil, ErrTrustFingerprintRequired
	}
	certs, err := s.store.Certificates()
	if err != nil {
		return nil, err
	}
	for _, cert := range certs {
		if truststore.Fingerprint(cert) == req.Fingerprint {
			return cert, nil
		}
	}
	return nil, truststore.ErrCertificateNotFound
}

// trustRoot converts a local certificate and its metadata to the transport
// form, with the PEM when withPEM is set.
func (s *fileTrustRootServicer) trustRoot(cert *x509.Certificate, withPEM bool) transport.TrustRoot {
	fp := truststore.Fingerprint(cert)
	root := transport.TrustRoot{
		Fingerprint: fp,
		Purpose:     string(truststore.PurposeGeneral),
		Subject:     cert.Subject.String(),
		Issuer:      cert.Issuer.String(),
		Algorithm:   cert.PublicKeyAlgorithm.String(),
		NotBefore:   cert.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:    cert.NotAfter.UTC().Format(time.RFC3339),
	}
	if meta, err := s.store.Metadata(fp); err == nil && meta != nil {
		root.Purpose = string(meta.Purpose)
		root.Source = meta.Source
		root.AddedAt = meta.AddedAt.UTC().Format(time.RFC3339)
	}
	if withPEM {
		root.PEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}))
	}
	return root
}

// runTrustList executes the trust list command.
func runTrustList(cmd *cobra.Command, args []string) error {
	return listTrustRoots(cmd)
}

// runTrustAdd executes the trust add command.
func runTrustAdd(cmd *cobra.Command, args []string) error {
	pemFile := args[0]

	pemData, err := os.ReadFile(pemFile)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrTrustPEMReadFailed, Cause: err}
	}

	purposeStr, _ := cmd.Flags().GetString("purpose")
	sourceStr, _ := cmd.Flags().GetString("source")

	if purposeStr != "" {
		if _, parseErr := truststore.ParsePurpose(purposeStr); parseErr != nil {
			return &SentinelCauseError{Sentinel: ErrTrustAddFailed, Cause: parseErr}
		}
	}

	return importTrustRoots(cmd, pemFile, pemData, purposeStr, sourceStr)
}

// runTrustRemove executes the trust remove command.
func runTrustRemove(cmd *cobra.Command, args []string) error {
	return removeTrustRoot(cmd, strings.ToLower(strings.TrimSpace(args[0])))
}

// runTrustShow executes the trust show command.
func runTrustShow(cmd *cobra.Command, args []string) error {
	return showTrustRoot(cmd, strings.ToLower(strings.TrimSpace(args[0])))
}

// trustCommandContext returns the command's context, or a background context
// when the command runs outside Execute.
func trustCommandContext(cmd *cobra.Command) context.Context {
	if ctx := cmd.Context(); ctx != nil {
		return ctx
	}
	return context.Background()
}

// trustRootDate formats an RFC 3339 timestamp from the server as a date,
// keeping the raw value when it does not parse.
func trustRootDate(value string) string {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return value
	}
	return parsed.Format(time.DateOnly)
}

// listTrustRoots lists the trust roots through TrustRootList, the server's
// or the local store's (openTrustRoots). A server error is returned; the
// local store is never read instead.
func listTrustRoots(cmd *cobra.Command) (err error) {
	client, err := openTrustRoots(cmd)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := client.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	resp, err := client.TrustRootList(trustCommandContext(cmd), &transport.TrustRootListRequest{})
	if err != nil {
		return fmt.Errorf("TrustRootList: %w", err)
	}

	out := cmd.OutOrStdout()
	if len(resp.Roots) == 0 {
		_, _ = fmt.Fprintln(out, "No trusted certificates found.")
		return nil
	}

	_, _ = fmt.Fprintf(out, "Trusted Certificates (%d):\n\n", len(resp.Roots))

	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintf(w, "FINGERPRINT\tSUBJECT\tPURPOSE\tSOURCE\tALGORITHM\tNOT BEFORE\tNOT AFTER\n")
	for _, root := range resp.Roots {
		// The full fingerprint, so it can be pasted into show, remove,
		// install or uninstall, which take nothing shorter.
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			root.Fingerprint,
			root.Subject,
			root.Purpose,
			root.Source,
			root.Algorithm,
			trustRootDate(root.NotBefore),
			trustRootDate(root.NotAfter),
		)
	}
	return w.Flush()
}

// showTrustRoot prints one trust root through TrustRootGet, the server's or
// the local store's (openTrustRoots). A server error is returned; the local store is never read
// instead.
func showTrustRoot(cmd *cobra.Command, fingerprint string) (err error) {
	client, err := openTrustRoots(cmd)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := client.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	root, err := client.TrustRootGet(trustCommandContext(cmd), &transport.TrustRootRequest{Fingerprint: fingerprint})
	if err != nil {
		if errors.Is(err, truststore.ErrCertificateNotFound) {
			return &DetailError{Err: ErrTrustCertificateNotFound, Detail: fmt.Sprintf(": %s", fingerprint)}
		}
		return fmt.Errorf("TrustRootGet: %w", err)
	}

	out := cmd.OutOrStdout()
	_, _ = fmt.Fprintf(out, "Trusted Certificate Details\n")
	_, _ = fmt.Fprintf(out, "===========================\n\n")
	_, _ = fmt.Fprintf(out, "Subject:        %s\n", root.Subject)
	_, _ = fmt.Fprintf(out, "Issuer:         %s\n", root.Issuer)
	_, _ = fmt.Fprintf(out, "Algorithm:      %s\n", root.Algorithm)
	_, _ = fmt.Fprintf(out, "Not Before:     %s\n", root.NotBefore)
	_, _ = fmt.Fprintf(out, "Not After:      %s\n", root.NotAfter)
	_, _ = fmt.Fprintf(out, "Fingerprint:    %s\n", root.Fingerprint)
	_, _ = fmt.Fprintf(out, "Purpose:        %s\n", root.Purpose)
	if root.Source != "" {
		_, _ = fmt.Fprintf(out, "Source:         %s\n", root.Source)
	}
	if root.AddedAt != "" {
		_, _ = fmt.Fprintf(out, "Added At:       %s\n", root.AddedAt)
	}
	if block, _ := pem.Decode([]byte(root.PEM)); block != nil {
		if cert, parseErr := x509.ParseCertificate(block.Bytes); parseErr == nil {
			printTrustCertDetails(out, cert)
		}
	}
	return nil
}

// printTrustCertDetails prints the certificate fields trust show adds to
// the stored metadata.
func printTrustCertDetails(out io.Writer, cert *x509.Certificate) {
	_, _ = fmt.Fprintf(out, "Serial Number:  %s\n", cert.SerialNumber.String())
	_, _ = fmt.Fprintf(out, "Key Info:       %s\n", formatPublicKeyInfo(cert))
	_, _ = fmt.Fprintf(out, "Signature:      %s\n", cert.SignatureAlgorithm.String())
	_, _ = fmt.Fprintf(out, "Is CA:          %t\n", cert.IsCA)
	if cert.KeyUsage != 0 {
		_, _ = fmt.Fprintf(out, "Key Usage:      %s\n", formatKeyUsage(cert.KeyUsage))
	}
	if len(cert.ExtKeyUsage) > 0 {
		_, _ = fmt.Fprintf(out, "Ext Key Usage:  %s\n", formatExtKeyUsage(cert.ExtKeyUsage))
	}
	if len(cert.DNSNames) > 0 {
		_, _ = fmt.Fprintf(out, "DNS Names:      %s\n", strings.Join(cert.DNSNames, ", "))
	}
	if len(cert.EmailAddresses) > 0 {
		_, _ = fmt.Fprintf(out, "Email:          %s\n", strings.Join(cert.EmailAddresses, ", "))
	}
	if len(cert.IPAddresses) > 0 {
		ips := make([]string, len(cert.IPAddresses))
		for i, ip := range cert.IPAddresses {
			ips[i] = ip.String()
		}
		_, _ = fmt.Fprintf(out, "IP Addresses:   %s\n", strings.Join(ips, ", "))
	}
	if len(cert.URIs) > 0 {
		uris := make([]string, len(cert.URIs))
		for i, u := range cert.URIs {
			uris[i] = u.String()
		}
		_, _ = fmt.Fprintf(out, "URIs:           %s\n", strings.Join(uris, ", "))
	}
}

// importTrustRoots imports the PEM roots through TrustRootImport, into the
// server's or the local store (openTrustRoots). An empty purpose lets the
// store classify each certificate. A server error never falls back to the
// local store.
func importTrustRoots(cmd *cobra.Command, pemFile string, pemData []byte, purpose, source string) (err error) {
	client, err := openTrustRoots(cmd)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := client.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	resp, err := client.TrustRootImport(trustCommandContext(cmd), &transport.TrustRootImportRequest{
		PEM:     string(pemData),
		Purpose: purpose,
		Source:  source,
	})
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrTrustAddFailed, Cause: fmt.Errorf("TrustRootImport: %w", err)}
	}
	if resp.Added == 0 && resp.Skipped == 0 {
		return &SentinelCauseError{Sentinel: ErrTrustAddFailed, Cause: ErrTrustNoCertificates}
	}

	out := cmd.OutOrStdout()
	fmt.Fprintf(os.Stderr, "Importing certificates from %s\n", pemFile)
	_, _ = fmt.Fprintf(out, "Certificates added: %d\n", resp.Added)
	if resp.Skipped > 0 {
		_, _ = fmt.Fprintf(out, "Certificates skipped (already present): %d\n", resp.Skipped)
	}
	return nil
}

// importTrustCertsXKMSd imports fetched certificates into the xkmsd
// trust-root store (docs/SPEC.md trust-roots: against a server xkey uses
// the server's store) and returns the server's added/skipped counts. It
// never opens the local FileStore.
func importTrustCertsXKMSd(cmd *cobra.Command, certs []*x509.Certificate, purpose, source string) (added, skipped int, err error) {
	var pemData []byte
	for _, cert := range certs {
		pemData = append(pemData, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
	}

	client, err := connectXKMSdClient(cmd)
	if err != nil {
		return 0, 0, err
	}
	defer func() {
		if closeErr := client.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	resp, err := client.TrustRootImport(trustCommandContext(cmd), &transport.TrustRootImportRequest{
		PEM:     string(pemData),
		Purpose: purpose,
		Source:  source,
	})
	if err != nil {
		return 0, 0, fmt.Errorf("TrustRootImport: %w", err)
	}
	return int(resp.Added), int(resp.Skipped), nil
}

// removeTrustRoot deletes a root through TrustRootRemove, from the server's
// or the local store (openTrustRoots). A server error never falls back to
// the local store.
func removeTrustRoot(cmd *cobra.Command, fingerprint string) (err error) {
	client, err := openTrustRoots(cmd)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := client.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	if err := client.TrustRootRemove(trustCommandContext(cmd), &transport.TrustRootRequest{Fingerprint: fingerprint}); err != nil {
		if errors.Is(err, truststore.ErrCertificateNotFound) {
			return &DetailError{Err: ErrTrustCertificateNotFound, Detail: fmt.Sprintf(": %s", fingerprint)}
		}
		return &SentinelCauseError{Sentinel: ErrTrustRemoveFailed, Cause: fmt.Errorf("TrustRootRemove: %w", err)}
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Certificate removed: %s\n", fingerprint)
	return nil
}

// runTrustClassifyXKMSd reclassifies a root in the xkmsd trust-root store.
// The server offers one reclassification, quarantine to synced; any other
// purpose is refused without a call and without touching the local store.
func runTrustClassifyXKMSd(cmd *cobra.Command, fingerprint string, purpose truststore.CertPurpose) (err error) {
	if purpose != truststore.PurposeSynced {
		return &DetailError{
			Err: ErrTrustClassifyFailed,
			Detail: fmt.Sprintf(": xkmsd reclassifies a root only to %s, by quarantine; to make it %s, remove it and add it again with --purpose %s",
				truststore.PurposeSynced, purpose, purpose),
		}
	}

	client, err := connectXKMSdClient(cmd)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := client.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	root, err := client.TrustRootQuarantine(trustCommandContext(cmd), &transport.TrustRootRequest{Fingerprint: fingerprint})
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrTrustClassifyFailed, Cause: fmt.Errorf("TrustRootQuarantine: %w", err)}
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Certificate %s classified as %s\n", fingerprint, root.Purpose)
	return nil
}

// osTrustLabel is the OS trust store label of a root: "xkey-" and the first
// 16 hex digits of its fingerprint.
func osTrustLabel(fingerprint string) string {
	if len(fingerprint) > 16 {
		fingerprint = fingerprint[:16]
	}
	return "xkey-" + fingerprint
}

// isFullFingerprint reports whether fingerprint is a full SHA-256
// fingerprint: 64 lowercase hex digits.
func isFullFingerprint(fingerprint string) bool {
	if len(fingerprint) != 64 {
		return false
	}
	for _, c := range fingerprint {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// runTrustInstallXKMSd installs a root of the xkmsd trust-root store into
// the OS trust store. The certificate comes from TrustRootGet and must carry
// the requested fingerprint; the local store is neither opened nor written.
func runTrustInstallXKMSd(cmd *cobra.Command, fingerprint string) (err error) {
	client, err := connectXKMSdClient(cmd)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := client.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	root, err := client.TrustRootGet(trustCommandContext(cmd), &transport.TrustRootRequest{Fingerprint: fingerprint})
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrTrustInstallFailed, Cause: fmt.Errorf("TrustRootGet: %w", err)}
	}
	// Only a TLS anchor belongs in the OS store; a quarantined or
	// attestation-only root anchors no TLS chain there.
	switch truststore.CertPurpose(root.Purpose) {
	case truststore.PurposeGeneral, truststore.PurposeUserCA, truststore.PurposeBootstrapCA:
	default:
		return &DetailError{Err: ErrTrustInstallFailed, Detail: fmt.Sprintf(": server root %s has purpose %q, which anchors no TLS chain", fingerprint, root.Purpose)}
	}

	block, _ := pem.Decode([]byte(root.PEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return &DetailError{Err: ErrTrustInstallFailed, Detail: fmt.Sprintf(": server root %s has no CERTIFICATE PEM block", fingerprint)}
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return &DetailError{Err: ErrTrustInstallFailed, Detail: fmt.Sprintf(": server root %s: %v", fingerprint, err)}
	}
	if got := truststore.Fingerprint(cert); got != fingerprint {
		return &DetailError{Err: ErrTrustInstallFailed, Detail: fmt.Sprintf(": server returned certificate %s for %s", got, fingerprint)}
	}

	osCertStore, err := newOSCertStore()
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrTrustInstallFailed, Cause: err}
	}
	label := osTrustLabel(fingerprint)
	if err := osCertStore.Install(cert, label); err != nil {
		return &SentinelCauseError{Sentinel: ErrTrustInstallFailed, Cause: err}
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Certificate %s installed to OS trust store as %s\n", fingerprint, label)
	return nil
}

// runTrustUninstallXKMSd removes a root's OS trust store entry in server
// mode. It reads neither the server nor the local store, so a root the
// server no longer holds can still be removed from the host; the caller has
// checked the fingerprint is a full one, and the entry must be installed.
func runTrustUninstallXKMSd(cmd *cobra.Command, fingerprint string) error {
	osCertStore, err := newOSCertStore()
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrTrustUninstallFailed, Cause: err}
	}
	if err := removeInstalledRoot(osCertStore, fingerprint); err != nil {
		return err
	}

	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "Certificate %s removed from OS trust store\n", fingerprint)
	return nil
}

// removeInstalledRoot removes the OS store entry of fingerprint. The entry's
// label carries only the first 16 hex digits, so the installed certificate
// is read and all 64 digits compared first: a fingerprint that shares the
// label but names another certificate is refused and the entry stays.
func removeInstalledRoot(osCertStore truststore.OSCertStore, fingerprint string) error {
	label := osTrustLabel(fingerprint)
	cert, err := osCertStore.InstalledCertificate(label)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrTrustUninstallFailed, Cause: err}
	}
	if cert == nil {
		return &DetailError{Err: ErrTrustCertificateNotFound, Detail: fmt.Sprintf(": %s is not installed in the OS trust store", fingerprint)}
	}
	if got := truststore.Fingerprint(cert); got != fingerprint {
		return &DetailError{Err: ErrTrustUninstallFailed, Detail: fmt.Sprintf(": OS trust store entry %s holds certificate %s, not %s", label, got, fingerprint)}
	}
	if err := osCertStore.Remove(label); err != nil {
		return &SentinelCauseError{Sentinel: ErrTrustUninstallFailed, Cause: err}
	}
	return nil
}

// runTrustClassify executes the trust classify command to reclassify a
// certificate's purpose in the trust store.
func runTrustClassify(cmd *cobra.Command, args []string) (err error) {
	out := cmd.OutOrStdout()
	fingerprint := strings.ToLower(strings.TrimSpace(args[0]))
	purposeStr, _ := cmd.Flags().GetString("purpose")
	if purposeStr == "" {
		return &DetailError{Err: ErrTrustClassifyFailed, Detail: ": --purpose flag is required"}
	}

	purpose, err := truststore.ParsePurpose(purposeStr)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrTrustClassifyFailed, Cause: err}
	}

	if resolveXKMSdURL() != "" {
		return runTrustClassifyXKMSd(cmd, fingerprint, purpose)
	}

	store, err := openTrustStore()
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	if err := store.SetPurpose(fingerprint, purpose); err != nil {
		return &SentinelCauseError{Sentinel: ErrTrustClassifyFailed, Cause: err}
	}

	_, _ = fmt.Fprintf(out, "Certificate %s classified as %s\n", fingerprint, purpose)
	return nil
}

// newOSCertStore opens the operating system's certificate trust store for
// trust install, uninstall and fetch --install-system. Tests replace it so
// the flows run without root or a system store refresh.
var newOSCertStore = truststore.NewOSCertStore

// runTrustInstall installs a certificate from the trust store to the OS trust store.
func runTrustInstall(cmd *cobra.Command, args []string) (err error) {
	out := cmd.OutOrStdout()
	fingerprint := strings.ToLower(strings.TrimSpace(args[0]))
	if resolveXKMSdURL() != "" {
		return runTrustInstallXKMSd(cmd, fingerprint)
	}

	store, err := openTrustStore()
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	label := osTrustLabel(fingerprint)
	if err := updateOSTrust(store, ErrTrustInstallFailed, func(store truststore.TrustStore) error {
		cert, err := storedCertificate(store, fingerprint)
		if errors.Is(err, ErrTrustCertificateNotFound) {
			return err
		}
		if err != nil {
			return &SentinelCauseError{Sentinel: ErrTrustInstallFailed, Cause: err}
		}
		osCertStore, err := newOSCertStore()
		if err != nil {
			return &SentinelCauseError{Sentinel: ErrTrustInstallFailed, Cause: err}
		}
		if err := osCertStore.Install(cert, label); err != nil {
			return &SentinelCauseError{Sentinel: ErrTrustInstallFailed, Cause: err}
		}
		// Track the installation status in the trust store metadata.
		if err := store.SetSystemInstalled(fingerprint, true); err != nil {
			return &DetailError{Err: ErrTrustInstallFailed, Detail: fmt.Sprintf(": failed to update metadata: %v", err)}
		}
		return nil
	}); err != nil {
		return err
	}

	_, _ = fmt.Fprintf(out, "Certificate %s installed to OS trust store as %s\n", fingerprint, label)
	return nil
}

// updateOSTrust runs change, which changes the OS trust store and then its
// record in store, under the store lock: no other writer can come between the
// two, and without the lock the OS trust store stays as it is. failed is the
// sentinel for a lock or a store that is not available.
func updateOSTrust(store *xkeytrust.Store, failed error, change func(store truststore.TrustStore) error) error {
	ran := false
	err := store.Update(func(store truststore.TrustStore) error {
		ran = true
		return change(store)
	})
	if err != nil && !ran {
		return &SentinelCauseError{Sentinel: failed, Cause: err}
	}
	return err
}

// storedCertificate returns the certificate of store with the full
// fingerprint, or ErrTrustCertificateNotFound.
func storedCertificate(store truststore.TrustStore, fingerprint string) (*x509.Certificate, error) {
	certs, err := store.Certificates()
	if err != nil {
		return nil, err
	}
	for _, cert := range certs {
		if truststore.Fingerprint(cert) == fingerprint {
			return cert, nil
		}
	}
	return nil, &DetailError{Err: ErrTrustCertificateNotFound, Detail: fmt.Sprintf(": %s", fingerprint)}
}

// runTrustUninstall removes a certificate from the OS trust store.
func runTrustUninstall(cmd *cobra.Command, args []string) (err error) {
	out := cmd.OutOrStdout()
	fingerprint := strings.ToLower(strings.TrimSpace(args[0]))
	// The OS store label carries only the first 16 hex digits, so a prefix
	// would match it: only the full fingerprint is accepted.
	if !isFullFingerprint(fingerprint) {
		return &DetailError{Err: ErrTrustUninstallFailed, Detail: fmt.Sprintf(": %q is not a full 64-hex SHA-256 fingerprint", fingerprint)}
	}
	if resolveXKMSdURL() != "" {
		return runTrustUninstallXKMSd(cmd, fingerprint)
	}

	store, err := openTrustStore()
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	if err := updateOSTrust(store, ErrTrustUninstallFailed, func(store truststore.TrustStore) error {
		// Verify the certificate exists in the trust store.
		exists, err := store.Contains(fingerprint)
		if err != nil {
			return &SentinelCauseError{Sentinel: ErrTrustUninstallFailed, Cause: err}
		}
		if !exists {
			return &DetailError{Err: ErrTrustCertificateNotFound, Detail: fmt.Sprintf(": %s", fingerprint)}
		}
		osCertStore, err := newOSCertStore()
		if err != nil {
			return &SentinelCauseError{Sentinel: ErrTrustUninstallFailed, Cause: err}
		}
		if err := removeInstalledRoot(osCertStore, fingerprint); err != nil {
			return err
		}
		// Update the installation status in the trust store metadata.
		if err := store.SetSystemInstalled(fingerprint, false); err != nil {
			return &DetailError{Err: ErrTrustUninstallFailed, Detail: fmt.Sprintf(": failed to update metadata: %v", err)}
		}
		return nil
	}); err != nil {
		return err
	}

	_, _ = fmt.Fprintf(out, "Certificate %s removed from OS trust store\n", fingerprint)
	return nil
}

// runTrustBootstrap executes the trust bootstrap command.
func runTrustBootstrap(cmd *cobra.Command, args []string) (err error) {
	out := cmd.OutOrStdout()
	timeout, err := cmd.Flags().GetDuration("timeout")
	if err != nil {
		timeout = 60 * time.Second
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	autoCfg, err := buildBootstrapConfig(cmd)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrTrustBootstrapFailed, Cause: err}
	}

	fmt.Fprintf(os.Stderr, "Bootstrapping trust store...\n")

	resp, server, err := fetchBootstrapBundle(ctx, autoCfg)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrTrustBootstrapFailed, Cause: err}
	}

	// Checked before the store is opened or the server is contacted. A
	// certificate that does not parse is left to the import, which names it.
	certs, err := allPEMBlocks(resp.PEM, "CERTIFICATE")
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrTrustBootstrapFailed, Cause: err}
	}
	if len(certs) == 0 {
		return &SentinelCauseError{Sentinel: ErrTrustBootstrapFailed, Cause: ErrTrustNoCertificates}
	}

	if resolveXKMSdURL() != "" {
		return runTrustBootstrapXKMSd(ctx, cmd, resp.PEM, server)
	}

	store, err := openTrustStore()
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	// The bundle is filed under bootstrap-ca, never auto-classified: the
	// server chose it, and auto-classification would let it pick an
	// attestation purpose (#1312).
	//
	// Report skips for the same reason `trust add` does: re-running a
	// bootstrap against an already-trusted CA is the common case, and
	// "imported: 0" on its own reads as a failure.
	result, err := store.ImportPEM(resp.PEM, truststore.BootstrapImportOptions(server))
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrTrustAddFailed, Cause: err}
	}

	_, _ = fmt.Fprintf(out, "Certificates imported: %d\n", result.Added)
	if result.Skipped > 0 {
		_, _ = fmt.Fprintf(out, "Certificates skipped (already present): %d\n", result.Skipped)
	}
	return nil
}

// runTrustBootstrapXKMSd files a fetched bootstrap bundle in the server's
// trust-root store with the same purpose and source the local path uses. ctx
// is the bootstrap --timeout context; the connect and the import run under
// its deadline.
func runTrustBootstrapXKMSd(ctx context.Context, cmd *cobra.Command, pemData []byte, server string) (err error) {
	client, err := connectXKMSdClientContext(ctx, cmd)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := client.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	opts := truststore.BootstrapImportOptions(server)
	resp, err := client.TrustRootImport(ctx, &transport.TrustRootImportRequest{
		PEM:     string(pemData),
		Purpose: string(opts.Purpose),
		Source:  opts.Source,
	})
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrTrustBootstrapFailed, Cause: fmt.Errorf("TrustRootImport: %w", err)}
	}

	out := cmd.OutOrStdout()
	_, _ = fmt.Fprintf(out, "Certificates imported: %d\n", resp.Added)
	if resp.Skipped > 0 {
		_, _ = fmt.Fprintf(out, "Certificates skipped (already present): %d\n", resp.Skipped)
	}
	return nil
}

// defaultBootstrapOrder is the order of the methods when none is set, the one
// bootstrap.ModeAuto takes from go-truststrap.
var defaultBootstrapOrder = func() []bootstrap.Mode {
	order := make([]bootstrap.Mode, len(truststrap.DefaultMethodOrder))
	for i, method := range truststrap.DefaultMethodOrder {
		order[i] = bootstrap.Mode(method)
	}
	return order
}()

// fetchBootstrapBundle tries the configured methods in order and returns the
// first bundle and the server it came from.
//
// The loop over the methods is here and not in the SDK because one call of
// bootstrap.ModeAuto does neither of two things the command needs: it does not
// report which method succeeded, and it goes on to the next method after a
// server that contradicts the configured identity. So ModeAuto runs once for
// each method. The errors are those of one run over all methods.
//
// Two results end the bootstrap at once: a server that does not prove the
// identity the settings pin, and a redirect to an unencrypted connection.
func fetchBootstrapBundle(ctx context.Context, cfg *bootstrap.Config) (*bootstrap.CABundle, string, error) {
	order := cfg.MethodOrder
	if len(order) == 0 {
		order = defaultBootstrapOrder
	}
	ctx, unencrypted := refuseUnencryptedHTTP(ctx)
	var attempts []truststrap.AttemptError
	for _, mode := range order {
		single := *cfg
		single.MethodOrder = []bootstrap.Mode{mode}
		bundle, err := bootstrap.Fetch(ctx, single)
		if unencrypted.Load() {
			return nil, "", &DetailError{Err: ErrTrustUnencryptedRedirect, Detail: ": " + string(mode)}
		}
		if err == nil {
			return bundle, bootstrapServer(cfg, mode), nil
		}
		if errors.Is(err, bootstrap.ErrModeNotConfigured) {
			continue
		}
		var failed *truststrap.AggregateError
		if !errors.As(err, &failed) {
			return nil, "", err // ctx has ended
		}
		attempts = append(attempts, failed.Attempts...)
		if slices.ContainsFunc(failed.Attempts, identityNotProven) {
			return nil, "", &SentinelCauseError{Sentinel: ErrTrustServerIdentity, Cause: bootstrapAttemptsError(attempts)}
		}
	}
	if len(attempts) == 0 {
		return nil, "", bootstrap.ErrModeNotConfigured
	}
	return nil, "", bootstrapAttemptsError(attempts)
}

// bootstrapAttemptsError is the error bootstrap.ModeAuto returns when each of
// attempts failed.
func bootstrapAttemptsError(attempts []truststrap.AttemptError) error {
	return &bootstrap.FetchError{
		Mode:  bootstrap.ModeAuto,
		Cause: &truststrap.AggregateError{Attempts: attempts},
	}
}

// identityNotProven reports whether a method reached a server that does not
// have the identity the settings pin, or cannot check it because the pin or
// the key is malformed. No other method may then vouch for that server. A
// server that cannot be reached is not such a case.
//
// Noise has no message for a wrong static key: the server cannot read the
// first message and closes the connection. Every handshake that fails after
// the connection was made therefore counts, unless it ran out of time.
func identityNotProven(attempt truststrap.AttemptError) bool {
	for _, identity := range []error{
		spkipin.ErrSPKIPinMismatch, spkipin.ErrInvalidPinFormat,
		dane.ErrTLSAVerificationFailed,
		bootstrap.ErrSuiteKeyInvalid,
	} {
		if errors.Is(attempt.Err, identity) {
			return true
		}
	}
	if !errors.Is(attempt.Err, noisebootstrap.ErrHandshakeFailed) {
		return false
	}
	var netErr net.Error
	return !errors.As(attempt.Err, &netErr) || !netErr.Timeout()
}

// refuseUnencryptedHTTP returns a context whose HTTP requests send nothing
// over an unencrypted connection, and a flag that is set when one was opened.
// Every bootstrap URL is https, so only a redirect leads to one. The SDK
// follows redirects and takes no HTTP client or redirect rule, and the
// transport shows the connection only once it is open: the connection is made,
// and closed before the request is written.
func refuseUnencryptedHTTP(ctx context.Context) (context.Context, *atomic.Bool) {
	unencrypted := new(atomic.Bool)
	return httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) {
			if _, encrypted := info.Conn.(*tls.Conn); !encrypted {
				unencrypted.Store(true)
				_ = info.Conn.Close()
			}
		},
	}), unencrypted
}

// bootstrapServer names the server mode connects to, for the source recorded
// on the imported certificates. Noise dials its own address; every other mode
// uses the shared server URL.
func bootstrapServer(cfg *bootstrap.Config, mode bootstrap.Mode) string {
	if mode == bootstrap.ModeNoise && cfg.Noise != nil {
		return cfg.Noise.ServerAddr
	}
	return cfg.ServerURL
}

// trimmedBootstrapSettings returns settings without the white space around
// the values a method connects with. The bootstrap reads only this copy, so
// one value enables a method, is checked, and is connected to.
func trimmedBootstrapSettings(settings xkeyconfig.TrustBootstrapConfig) xkeyconfig.TrustBootstrapConfig {
	for _, value := range []*string{
		&settings.ServerURL,
		&settings.DANE.ServerURL, &settings.DANE.Hostname, &settings.DANE.DNSServer,
		&settings.Noise.ServerAddr, &settings.Noise.ServerKey,
		&settings.SPKI.ServerURL, &settings.SPKI.PinSHA256,
		&settings.Direct.ServerURL,
	} {
		*value = strings.TrimSpace(*value)
	}
	return settings
}

// buildBootstrapConfig constructs a bootstrap.Config from the trust.bootstrap
// section of the loaded configuration and command-line flags.
func buildBootstrapConfig(cmd *cobra.Command) (*bootstrap.Config, error) {
	settings := trimmedBootstrapSettings(trustSettings().Bootstrap)
	if err := settings.DecodeError(); err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrTrustInvalidBootstrapSettings, Cause: err}
	}
	cfg := &bootstrap.Config{Mode: bootstrap.ModeAuto}

	// Determine method order from flag or config.
	methods, err := cmd.Flags().GetStringSlice("method")
	if err == nil && len(methods) > 0 {
		order, parseErr := parseMethodOrder(methods)
		if parseErr != nil {
			return nil, parseErr
		}
		cfg.MethodOrder = order
	} else if len(settings.MethodOrder) > 0 {
		order, parseErr := parseMethodOrder(settings.MethodOrder)
		if parseErr != nil {
			return nil, parseErr
		}
		cfg.MethodOrder = order
	}

	// Per-method timeout.
	if settings.PerMethodTimeout != "" {
		d, parseErr := time.ParseDuration(settings.PerMethodTimeout)
		if parseErr != nil {
			return nil, &SentinelCauseError{
				Sentinel: ErrTrustInvalidPerMethodTimeout,
				Cause:    &WrappedError{Msg: "trust.bootstrap.per_method_timeout", Err: parseErr},
			}
		}
		cfg.PerMethodTimeout = d
	}

	// DANE configuration.
	if settings.DANE.ServerURL != "" {
		cfg.DANE = &bootstrap.DANEConfig{
			Hostname:  settings.DANE.Hostname,
			DNSServer: settings.DANE.DNSServer,
		}
	}

	// Noise configuration.
	if settings.Noise.ServerAddr != "" {
		cfg.Noise = &bootstrap.NoiseConfig{
			ServerAddr:      settings.Noise.ServerAddr,
			ServerStaticKey: settings.Noise.ServerKey,
		}
	}

	// SPKI configuration.
	if settings.SPKI.ServerURL != "" {
		cfg.SPKI = &bootstrap.SPKIConfig{
			Pin: settings.SPKI.PinSHA256,
		}
	}

	// Direct configuration.
	if settings.Direct.ServerURL != "" {
		cfg.Direct = &bootstrap.DirectConfig{}
	}

	// bootstrap.Config carries one ServerURL shared by every mode (every mode
	// bootstraps the same xkms server). It must be set explicitly at
	// trust.bootstrap.server_url; bootstrap.Fetch returns
	// bootstrap.ErrServerURLRequired if it is empty.
	cfg.ServerURL = settings.ServerURL
	if err := checkServerURLs(&settings); err != nil {
		return nil, err
	}
	if err := checkMethodServerURLs(&settings); err != nil {
		return nil, err
	}

	return cfg, nil
}

// checkServerURLs refuses every server_url that is set and is not an https URL
// with a host name. url.Parse accepts https:/host and https:host, which name
// no host, so the scheme alone does not show that the URL is one. The direct method relies on the web PKI to authenticate the
// server, so the bundle must not travel over anything else. The error names
// the setting and leaves out the URL, which can hold credentials.
func checkServerURLs(settings *xkeyconfig.TrustBootstrapConfig) error {
	for _, setting := range []struct{ key, url string }{
		{"trust.bootstrap.server_url", settings.ServerURL},
		{"trust.bootstrap.dane.server_url", settings.DANE.ServerURL},
		{"trust.bootstrap.spki.server_url", settings.SPKI.ServerURL},
		{"trust.bootstrap.direct.server_url", settings.Direct.ServerURL},
	} {
		if setting.url == "" {
			continue
		}
		parsed, err := url.Parse(setting.url)
		if err != nil || !strings.EqualFold(parsed.Scheme, "https") || parsed.Hostname() == "" {
			return &DetailError{Err: ErrTrustServerURLNotHTTPS, Detail: ": " + setting.key}
		}
	}
	return nil
}

// checkMethodServerURLs refuses a method's server_url that differs from the
// shared one, because the bootstrap would ignore it. The URLs are compared as
// strings. When shared is empty there is nothing to compare with, and bootstrap.Fetch reports the missing URL. The
// error names the setting and leaves out the URLs, which can hold credentials.
func checkMethodServerURLs(settings *xkeyconfig.TrustBootstrapConfig) error {
	if settings.ServerURL == "" {
		return nil
	}
	for _, method := range []struct{ key, url string }{
		{"trust.bootstrap.dane.server_url", settings.DANE.ServerURL},
		{"trust.bootstrap.spki.server_url", settings.SPKI.ServerURL},
		{"trust.bootstrap.direct.server_url", settings.Direct.ServerURL},
	} {
		if method.url != "" && method.url != settings.ServerURL {
			return &DetailError{Err: ErrTrustServerURLConflict, Detail: ": " + method.key}
		}
	}
	return nil
}

// parseMethodOrder converts a slice of method name strings to bootstrap.Mode
// values using map-based dispatch for O(1) lookup per method.
func parseMethodOrder(names []string) ([]bootstrap.Mode, error) {
	methods := make([]bootstrap.Mode, 0, len(names))
	for _, name := range names {
		m, ok := methodParser[strings.ToLower(strings.TrimSpace(name))]
		if !ok {
			return nil, &DetailError{Err: ErrTrustInvalidMethod, Detail: fmt.Sprintf(": %q", name)}
		}
		methods = append(methods, m)
	}
	return methods, nil
}

// formatPublicKeyInfo returns a human-readable description of the certificate's
// public key, including key size for RSA or curve name for ECDSA/Ed25519.
func formatPublicKeyInfo(cert *x509.Certificate) string {
	switch pub := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d-bit", pub.N.BitLen())
	case *ecdsa.PublicKey:
		return fmt.Sprintf("ECDSA %s", curveName(pub.Curve))
	case ed25519.PublicKey:
		return "Ed25519 256-bit"
	default:
		return cert.PublicKeyAlgorithm.String()
	}
}

// curveNames maps elliptic curves to human-readable names.
var curveNames = map[elliptic.Curve]string{
	elliptic.P224(): "P-224",
	elliptic.P256(): "P-256",
	elliptic.P384(): "P-384",
	elliptic.P521(): "P-521",
}

// curveName returns a human-readable name for the given elliptic curve.
func curveName(curve elliptic.Curve) string {
	if name, ok := curveNames[curve]; ok {
		return name
	}
	return "Unknown"
}
