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
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/mail"
	"net/url"
	"strings"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/fsutil"
	"github.com/spf13/cobra"
)

// PIV CSR command errors.
var (
	// ErrPIVCSRCommonNameRequired indicates the common name flag is required.
	ErrPIVCSRCommonNameRequired = errors.New("piv: common name (--cn) is required")

	// ErrPIVCSROutputFailed indicates the CSR could not be written to output.
	ErrPIVCSROutputFailed = errors.New("piv: failed to write CSR to output")

	// ErrPIVCSRInvalidSAN indicates a Subject Alternative Name flag holds a
	// value that cannot be put in the CSR.
	ErrPIVCSRInvalidSAN = errors.New("piv: invalid subject alternative name")

	// errPIVSlotKeyAmbiguous indicates the lookup of a slot does not single
	// out its key: several keys have the same label or state the same slot, or
	// the token answered with the key of another slot.
	errPIVSlotKeyAmbiguous = errors.New("piv: the token does not single out the key of the slot")
)

// pivCSRCmd generates a CSR for a PIV slot's key.
var pivCSRCmd = &cobra.Command{
	Use:   "csr <slot>",
	Short: "Generate a CSR for a PIV slot's key",
	Long: `Generate a Certificate Signing Request (CSR) for the key in the specified PIV slot.

The CSR can be submitted to a Certificate Authority for signing.
The private key never leaves the PIV device - only the CSR is exported.

Valid slots are:
  9a - PIV Authentication
  9c - Digital Signature
  9d - Key Management
  9e - Card Authentication

Examples:
  # Generate CSR with common name
  xkey piv csr 9a --cn "user@example.com"

  # Generate CSR with full subject information
  xkey piv csr 9c --cn "John Doe" --organization "ACME Corp" --country US

  # Generate CSR with Subject Alternative Names
  xkey piv csr 9a --cn "user@example.com" --san "user@example.com" --san-dns "user.example.com"

  # Generate CSR with IP and URI SANs
  xkey piv csr 9d --cn "server.example.com" --san-dns "server.example.com" --san-ip "192.168.1.100"

  # Export CSR to file
  xkey piv csr 9a --cn "user@example.com" --output /tmp/request.csr

  # Use PKCS#11 backend for key operations
  xkey piv --backend pkcs11 --pkcs11-library /usr/lib/libykcs11.so csr 9a --cn "user@example.com"`,
	Args: cobra.ExactArgs(1),
	RunE: runPivCSR,
}

func init() {
	// Add CSR command to PIV parent command
	PIVCmd.AddCommand(pivCSRCmd)

	// Subject distinguished name flags
	pivCSRCmd.Flags().String("cn", "", "Common Name (required)")
	pivCSRCmd.Flags().String("organization", "", "Organization name")
	pivCSRCmd.Flags().String("organizational-unit", "", "Organizational unit")
	pivCSRCmd.Flags().String("country", "", "Country code (2 letters)")
	pivCSRCmd.Flags().String("province", "", "State or province")
	pivCSRCmd.Flags().String("locality", "", "City or locality")

	// Subject Alternative Names flags
	pivCSRCmd.Flags().StringSlice("san", nil, "Email SAN (can be repeated)")
	pivCSRCmd.Flags().StringSlice("san-dns", nil, "DNS SAN (can be repeated)")
	pivCSRCmd.Flags().StringSlice("san-ip", nil, "IP SAN (can be repeated)")
	pivCSRCmd.Flags().StringSlice("san-uri", nil, "URI SAN (can be repeated)")

	// Output flags
	pivCSRCmd.Flags().StringP("output", "o", "", "Output file (default: stdout)")

	// Mark common name as required
	_ = pivCSRCmd.MarkFlagRequired("cn")
}

// runPivCSR executes the piv csr command.
func runPivCSR(cmd *cobra.Command, args []string) error {
	out := cmd.OutOrStdout()
	logger := slog.Default()

	// Validate slot argument
	slot, err := validatePIVSlot(args[0])
	if err != nil {
		return err
	}

	// Get common name (required)
	cn, _ := cmd.Flags().GetString("cn")
	if cn == "" {
		return ErrPIVCSRCommonNameRequired
	}

	// Get optional Distinguished Name fields.
	org, _ := cmd.Flags().GetString("organization")
	ou, _ := cmd.Flags().GetString("organizational-unit")
	country, _ := cmd.Flags().GetString("country")
	province, _ := cmd.Flags().GetString("province")
	locality, _ := cmd.Flags().GetString("locality")

	// Check the Subject Alternative Names before any key is reached.
	sans, err := pivCSRSANs(cmd)
	if err != nil {
		return err
	}

	// Get configuration
	cfg, err := buildPIVConfig(cmd)
	if err != nil {
		return err
	}

	// Ensure PIV manager is initialized with file storage.
	if err := ensurePIVInitialized(cmd, cfg, logger); err != nil {
		return err
	}

	csrPEM, err := generatePIVSlotCSR(cmd.Context(), cfg.Backend, slot, xkms.TrustedCASubject{
		CommonName:         cn,
		Organization:       org,
		OrganizationalUnit: ou,
		Country:            country,
		Province:           province,
		Locality:           locality,
	}, sans)
	if err != nil {
		return err
	}

	// Output CSR
	outputPath, _ := cmd.Flags().GetString("output")
	if outputPath != "" {
		if err := fsutil.WriteFileAtomic(outputPath, csrPEM, 0600); err != nil {
			return errors.Join(ErrPIVCSROutputFailed, err)
		}
		slotName := xkms.PIVSlotName(slot)
		_, _ = fmt.Fprintf(out, "CSR generated for slot %s (%s) and written to %s\n", slot, slotName, outputPath)
	} else {
		// Write to the command's output (stdout unless redirected).
		if _, err := out.Write(csrPEM); err != nil {
			return errors.Join(ErrPIVCSROutputFailed, err)
		}
	}

	return nil
}

// generatePIVSlotCSR returns a PEM CSR signed by the slot's key, which
// pivSlotSigner finds with and without Subject Alternative Names. The SDK's
// slot request (GeneratePIVCSR) looks the key up by its name first, so it is
// not used; a CSR without SANs has the content that request gives it.
func generatePIVSlotCSR(ctx context.Context, backend PIVBackendType, slot xkms.PIVSlot, subject xkms.TrustedCASubject, sans *xkms.TrustedCASubjectAlternativeNames) ([]byte, error) {
	signer, err := pivSlotSigner(ctx, backend, slot)
	if err != nil {
		return nil, err
	}
	if sans != nil {
		return xkms.CreateCSRWithKey(&xkms.TrustedCACertificateRequest{Subject: subject, SANS: sans}, signer)
	}

	name := pkix.Name{CommonName: subject.CommonName}
	for _, field := range []struct {
		value string
		dst   *[]string
	}{
		{subject.Organization, &name.Organization},
		{subject.OrganizationalUnit, &name.OrganizationalUnit},
		{subject.Country, &name.Country},
		{subject.Province, &name.Province},
		{subject.Locality, &name.Locality},
	} {
		if field.value != "" {
			*field.dst = []string{field.value}
		}
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: name}, signer)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// pivCSRSANs reads the Subject Alternative Name flags. It returns nil when
// none is given. A value the SDK would leave out of the CSR or fail to encode
// is refused with an error that names its flag.
func pivCSRSANs(cmd *cobra.Command) (*xkms.TrustedCASubjectAlternativeNames, error) {
	sans := &xkms.TrustedCASubjectAlternativeNames{}
	given := false
	for _, f := range []struct {
		name  string
		kind  string
		valid func(string) bool
		dst   *[]string
	}{
		{"san", "an email address", isEmailSAN, &sans.Email},
		{"san-dns", "a DNS name", isDNSSAN, &sans.DNS},
		{"san-ip", "an IP address", func(v string) bool { return net.ParseIP(v) != nil }, &sans.IPs},
		{"san-uri", "an absolute URI", isURISAN, &sans.URIs},
	} {
		if !cmd.Flags().Changed(f.name) {
			continue
		}
		values, err := cmd.Flags().GetStringSlice(f.name)
		if err != nil {
			return nil, err
		}
		if len(values) == 0 {
			return nil, &DetailError{Err: ErrPIVCSRInvalidSAN, Detail: fmt.Sprintf(": --%s has no value", f.name)}
		}
		for _, v := range values {
			if !f.valid(v) {
				return nil, &DetailError{Err: ErrPIVCSRInvalidSAN, Detail: fmt.Sprintf(": --%s %q is not %s", f.name, v, f.kind)}
			}
		}
		*f.dst = values
		given = true
	}
	if !given {
		return nil, nil
	}
	return sans, nil
}

// Length limits of a DNS name in text form (RFC 1035, section 2.3.4).
const (
	maxDNSNameLen  = 253
	maxDNSLabelLen = 63
)

// isDNSSAN reports whether v is a DNS name for a certificate: labels of
// letters, digits and inner hyphens, after at most one leading "*." label. An
// IP address is not a DNS name, though the labels of an IPv4 one are valid.
func isDNSSAN(v string) bool {
	if len(v) > maxDNSNameLen || net.ParseIP(v) != nil {
		return false
	}
	for _, label := range strings.Split(strings.TrimPrefix(v, "*."), ".") {
		if !isDNSLabel(label) {
			return false
		}
	}
	return true
}

// isDNSLabel reports whether label is 1 to 63 ASCII letters, digits and
// hyphens that neither starts nor ends with a hyphen.
func isDNSLabel(label string) bool {
	if label == "" || len(label) > maxDNSLabelLen || label[0] == '-' || label[len(label)-1] == '-' {
		return false
	}
	for _, r := range label {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-':
		default:
			return false
		}
	}
	return true
}

// isSANText reports whether v is non-empty printable ASCII without spaces:
// X.509 encodes email and URI names as IA5String.
func isSANText(v string) bool {
	for _, r := range v {
		if r <= ' ' || r > '~' {
			return false
		}
	}
	return v != ""
}

// isEmailSAN reports whether v is a bare email address.
func isEmailSAN(v string) bool {
	addr, err := mail.ParseAddress(v)
	return err == nil && addr.Address == v && isSANText(v)
}

// isURISAN reports whether v is a URI with a scheme.
func isURISAN(v string) bool {
	u, err := url.Parse(v)
	return err == nil && u.Scheme != "" && isSANText(v)
}

// pivSlotSigner returns the signer of the key in a PIV slot. The slot a listed
// key states decides, then a PKCS#11 token's own answer for the slot; a key
// that states no slot and only has the slot's key name comes last. A key is
// used only when its label is the only one of its kind, because a token may
// find it by that label. The backend must be open (ensurePIVInitialized or
// openPIVSlotSigner). ErrPIVSlotKeyNotFound means the slot has no key this
// process can reach.
func pivSlotSigner(ctx context.Context, backendType PIVBackendType, slot xkms.PIVSlot) (crypto.Signer, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	// The TPM backend stores certificates only: no key backend is opened for it.
	if backendType != PIVBackendSoftware && backendType != PIVBackendPKCS11 {
		return nil, ErrPIVSlotKeyNotFound
	}
	backend, err := xkms.GetBackend(string(backendType))
	if err != nil {
		return nil, err
	}
	listed, err := backend.ListKeys(ctx)
	if err != nil {
		return nil, err
	}

	name := "piv-" + string(slot)
	keys := sortPIVSlotKeys(listed, backendType, slot, name)
	switch {
	case len(keys.inSlot) > 1:
		return nil, errPIVSlotKeyAmbiguous
	case len(keys.inSlot) == 1:
		if keys.labels[keys.inSlot[0].CN] > 1 {
			return nil, errPIVSlotKeyAmbiguous
		}
		return backend.Signer(ctx, keys.inSlot[0])
	case keys.labels[name] > 1:
		return nil, errPIVSlotKeyAmbiguous
	}
	if backendType != PIVBackendPKCS11 {
		if keys.named == nil {
			return nil, ErrPIVSlotKeyNotFound
		}
		return backend.Signer(ctx, keys.named)
	}

	// A hardware token may not list the key of a slot.
	signer, err := backend.Signer(ctx, &xkms.KeyAttributes{
		CN:        name,
		PIVSlot:   string(slot),
		StoreType: backend.Type(),
		KeyType:   xkms.KeyTypeSigning,
	})
	if err != nil {
		if keys.named != nil && errors.Is(err, xkms.ErrBackendKeyNotFound) {
			return backend.Signer(ctx, keys.named)
		}
		// Not ErrPIVSlotKeyNotFound, also when the token says "key not found":
		// the SDK reports other failures to reach a key that way too.
		return nil, err
	}
	// A token without PIV slots answers by the name alone.
	if keys.misnamed != nil {
		other, err := backend.Signer(ctx, keys.misnamed)
		if err != nil {
			return nil, errors.Join(errPIVSlotKeyAmbiguous, err)
		}
		if publicKeysEqual(signer.Public(), other.Public()) {
			return nil, errPIVSlotKeyAmbiguous
		}
	}
	return signer, nil
}

// pivSlotKeys are the listed keys that matter to the lookup of one slot.
type pivSlotKeys struct {
	inSlot   []*xkms.KeyAttributes // state the slot
	named    *xkms.KeyAttributes   // has the slot's key name and states no slot
	misnamed *xkms.KeyAttributes   // has the slot's key name and is not the slot's key
	labels   map[string]int        // number of keys per label
}

// sortPIVSlotKeys sorts the listed keys for the lookup of slot, whose key is
// named name. Only the platform's own keys can be the slot's key. The labels
// on a token are shared, so there another tenant's key counts as well.
func sortPIVSlotKeys(listed []*xkms.KeyAttributes, backendType PIVBackendType, slot xkms.PIVSlot, name string) pivSlotKeys {
	keys := pivSlotKeys{labels: map[string]int{}}
	for _, attrs := range listed {
		if attrs == nil {
			continue
		}
		own := xkms.ScopeIsSystem(attrs.TenantID)
		if !own && backendType != PIVBackendPKCS11 {
			continue
		}
		keys.labels[attrs.CN]++
		switch {
		case own && attrs.PIVSlot == string(slot):
			keys.inSlot = append(keys.inSlot, attrs)
		case attrs.CN != name:
		case own && attrs.PIVSlot == "":
			keys.named = attrs
		default:
			keys.misnamed = attrs
		}
	}
	return keys
}
