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
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/mail"
	"net/url"
	"strings"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/fsutil"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
	"github.com/spf13/cobra"
)

// PIV CSR command errors.
var (
	// ErrPIVCSRCommonNameRequired indicates the common name flag is required.
	ErrPIVCSRCommonNameRequired = errors.New("piv: common name (--cn) is required")

	// ErrPIVCSROutputFailed indicates the CSR could not be written to output.
	ErrPIVCSROutputFailed = errors.New("piv: failed to write CSR to output")

	// errPIVCSRInvalidSAN indicates a Subject Alternative Name flag holds a
	// value that cannot be put in the CSR.
	errPIVCSRInvalidSAN = errors.New("piv: invalid subject alternative name")

	// errPIVSlotKeyAmbiguous indicates a token answered the lookup of a slot
	// with a key that belongs to another slot, or may belong to one.
	errPIVSlotKeyAmbiguous = errors.New("piv: the token returned the key of another slot")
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

// generatePIVSlotCSR returns a PEM CSR signed by the slot's key. The SDK's
// slot request (GeneratePIVCSR) has no field for Subject Alternative Names,
// so a CSR with SANs goes through the SDK's CreateCSRWithKey, which takes
// them together with the slot key's signer.
func generatePIVSlotCSR(ctx context.Context, backend PIVBackendType, slot xkms.PIVSlot, subject xkms.TrustedCASubject, sans *xkms.TrustedCASubjectAlternativeNames) ([]byte, error) {
	if sans != nil {
		signer, err := pivSlotSigner(ctx, backend, slot)
		if err != nil {
			return nil, err
		}
		return xkms.CreateCSRWithKey(&xkms.TrustedCACertificateRequest{Subject: subject, SANS: sans}, signer)
	}

	resp, err := xkms.GeneratePIVCSR(ctx, &transport.GeneratePIVCSRRequest{
		Backend:            string(backend),
		Slot:               string(slot),
		Subject:            subject.CommonName,
		Organization:       subject.Organization,
		OrganizationalUnit: subject.OrganizationalUnit,
		Country:            subject.Country,
		State:              subject.Province,
		Locality:           subject.Locality,
	})
	if err != nil {
		return nil, err
	}
	return resp.CSR, nil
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
			return nil, &DetailError{Err: errPIVCSRInvalidSAN, Detail: fmt.Sprintf(": --%s has no value", f.name)}
		}
		for _, v := range values {
			if !f.valid(v) {
				return nil, &DetailError{Err: errPIVCSRInvalidSAN, Detail: fmt.Sprintf(": --%s %q is not %s", f.name, v, f.kind)}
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
// letters, digits and inner hyphens, after at most one leading "*." label.
func isDNSSAN(v string) bool {
	if len(v) > maxDNSNameLen {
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

// pivSlotSigner returns the signer of the key in a PIV slot. Among the
// platform's own keys the slot a key is in decides; the slot's key name counts
// only for a key that states no slot. A PKCS#11 token is then asked for the
// slot itself. The backend must be open (ensurePIVInitialized or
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
	keys, err := backend.ListKeys(ctx)
	if err != nil {
		return nil, err
	}

	name := "piv-" + string(slot)
	var named *xkms.KeyAttributes
	var misnamed []*xkms.KeyAttributes // the slot's key name, in another slot
	for _, attrs := range keys {
		switch {
		case attrs == nil || !xkms.ScopeIsSystem(attrs.TenantID):
		case attrs.PIVSlot == string(slot):
			return backend.Signer(ctx, attrs)
		case attrs.CN != name:
		case attrs.PIVSlot != "":
			misnamed = append(misnamed, attrs)
		case named == nil:
			named = attrs
		}
	}
	if named != nil {
		return backend.Signer(ctx, named)
	}
	if backendType != PIVBackendPKCS11 {
		return nil, ErrPIVSlotKeyNotFound
	}

	// A hardware token may not list the key of a slot.
	signer, err := backend.Signer(ctx, &xkms.KeyAttributes{
		CN:        name,
		PIVSlot:   string(slot),
		StoreType: backend.Type(),
		KeyType:   xkms.KeyTypeSigning,
	})
	if err != nil {
		return nil, err
	}
	// A token without PIV slots answers by the name alone.
	for _, attrs := range misnamed {
		other, err := backend.Signer(ctx, attrs)
		if err != nil {
			return nil, errors.Join(errPIVSlotKeyAmbiguous, err)
		}
		if publicKeysEqual(signer.Public(), other.Public()) {
			return nil, errPIVSlotKeyAmbiguous
		}
	}
	return signer, nil
}
