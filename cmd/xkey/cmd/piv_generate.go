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
	"bufio"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"time"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/fsutil"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
	pkgxkms "github.com/jeremyhahn/go-xkms/sdk/go/xkms"
	"github.com/spf13/cobra"
)

// PIV key generation errors.
var (
	// ErrPIVInvalidAlgorithm indicates an invalid key algorithm was specified.
	ErrPIVInvalidAlgorithm = errors.New("piv: invalid algorithm (must be ECCP256, ECCP384, Ed25519, RSA2048, or RSA4096)")

	// ErrPIVInvalidPINPolicy indicates an invalid PIN policy was specified.
	ErrPIVInvalidPINPolicy = errors.New("piv: invalid PIN policy (must be never, once, or always)")

	// ErrPIVInvalidTouchPolicy indicates an invalid touch policy was specified.
	ErrPIVInvalidTouchPolicy = errors.New("piv: invalid touch policy (must be never, cached, or always)")

	// ErrPIVPublicKeyEncodeFailed indicates public key encoding failed.
	ErrPIVPublicKeyEncodeFailed = errors.New("piv: failed to encode public key")

	// ErrPIVReplaceNotConfirmed indicates an occupied slot and no answer to
	// the question whether to replace what it holds.
	ErrPIVReplaceNotConfirmed = errors.New("piv: the slot is not empty and no answer could be read; use --force to replace what it holds")

	// errPIVSlotStateUnknown indicates a token that found no key for the slot
	// but does not say that the slot is empty.
	errPIVSlotStateUnknown = errors.New("piv: the token does not say whether the slot is empty, so nothing is changed")

	// ErrPIVCASignedUnsupported indicates the ca-signed output format, for
	// which xkey has no certificate authority.
	ErrPIVCASignedUnsupported = errors.New("piv: output format ca-signed is not supported; use csr and import the signed certificate")

	// ErrPIVTPM2KeyGeneration indicates key generation for the tpm2 backend,
	// which stores certificates only: the key would not be made in the TPM.
	ErrPIVTPM2KeyGeneration = errors.New("piv: the tpm2 backend stores certificates only and cannot generate a key; use the software or pkcs11 backend")
)

// PIVAlgorithm represents a key algorithm for PIV key generation.
type PIVAlgorithm string

const (
	// PIVAlgorithmECCP256 generates a P-256 ECDSA key pair.
	PIVAlgorithmECCP256 PIVAlgorithm = "ECCP256"

	// PIVAlgorithmECCP384 generates a P-384 ECDSA key pair.
	PIVAlgorithmECCP384 PIVAlgorithm = "ECCP384"

	// PIVAlgorithmRSA2048 generates a 2048-bit RSA key pair.
	PIVAlgorithmRSA2048 PIVAlgorithm = "RSA2048"

	// PIVAlgorithmRSA4096 generates a 4096-bit RSA key pair.
	PIVAlgorithmRSA4096 PIVAlgorithm = "RSA4096"

	// PIVAlgorithmEd25519 generates an Ed25519 key pair.
	PIVAlgorithmEd25519 PIVAlgorithm = "ED25519"
)

// String returns the string representation of the algorithm.
func (a PIVAlgorithm) String() string {
	return string(a)
}

// IsValid returns true if the algorithm is valid.
func (a PIVAlgorithm) IsValid() bool {
	switch a {
	case PIVAlgorithmECCP256, PIVAlgorithmECCP384, PIVAlgorithmEd25519, PIVAlgorithmRSA2048, PIVAlgorithmRSA4096:
		return true
	default:
		return false
	}
}

// PIVPINPolicy represents the PIN policy for a PIV slot.
type PIVPINPolicy string

const (
	// PIVPINPolicyNever means PIN is never required.
	PIVPINPolicyNever PIVPINPolicy = "never"

	// PIVPINPolicyOnce means PIN is required once per session.
	PIVPINPolicyOnce PIVPINPolicy = "once"

	// PIVPINPolicyAlways means PIN is required for every operation.
	PIVPINPolicyAlways PIVPINPolicy = "always"
)

// String returns the string representation of the PIN policy.
func (p PIVPINPolicy) String() string {
	return string(p)
}

// IsValid returns true if the PIN policy is valid.
func (p PIVPINPolicy) IsValid() bool {
	switch p {
	case PIVPINPolicyNever, PIVPINPolicyOnce, PIVPINPolicyAlways:
		return true
	default:
		return false
	}
}

// PIVTouchPolicy represents the touch policy for a PIV slot.
type PIVTouchPolicy string

const (
	// PIVTouchPolicyNever means touch is never required.
	PIVTouchPolicyNever PIVTouchPolicy = "never"

	// PIVTouchPolicyCached means touch is cached for a period.
	PIVTouchPolicyCached PIVTouchPolicy = "cached"

	// PIVTouchPolicyAlways means touch is required for every operation.
	PIVTouchPolicyAlways PIVTouchPolicy = "always"
)

// String returns the string representation of the touch policy.
func (t PIVTouchPolicy) String() string {
	return string(t)
}

// IsValid returns true if the touch policy is valid.
func (t PIVTouchPolicy) IsValid() bool {
	switch t {
	case PIVTouchPolicyNever, PIVTouchPolicyCached, PIVTouchPolicyAlways:
		return true
	default:
		return false
	}
}

// PIVKeyGenerateConfig holds configuration for PIV key generation.
type PIVKeyGenerateConfig struct {
	// Slot is the PIV slot to generate the key in.
	Slot xkms.PIVSlot

	// Algorithm is the key algorithm to use.
	Algorithm PIVAlgorithm

	// PINPolicy is the PIN policy for the slot.
	PINPolicy PIVPINPolicy

	// TouchPolicy is the touch policy for the slot.
	TouchPolicy PIVTouchPolicy

	// Force overwrites existing key without confirmation.
	Force bool
}

// Validate checks if the key generation configuration is valid.
func (c *PIVKeyGenerateConfig) Validate() error {
	if err := xkms.ValidatePIVSlot(c.Slot); err != nil {
		return ErrPIVInvalidSlot
	}
	if !c.Algorithm.IsValid() {
		return ErrPIVInvalidAlgorithm
	}
	if !c.PINPolicy.IsValid() {
		return ErrPIVInvalidPINPolicy
	}
	if !c.TouchPolicy.IsValid() {
		return ErrPIVInvalidTouchPolicy
	}
	return nil
}

// pivAlgorithmToXKMS maps CLI algorithm names to xkms algorithm identifiers.
// Provides O(1) constant-time lookup.
var pivAlgorithmToXKMS = map[PIVAlgorithm]string{
	PIVAlgorithmECCP256: "ecdsap256",
	PIVAlgorithmECCP384: "ecdsap384",
	PIVAlgorithmEd25519: "ed25519",
	PIVAlgorithmRSA2048: "rsa2048",
	PIVAlgorithmRSA4096: "rsa4096",
}

// pivGenerateCmd generates a key pair in a PIV slot.
var pivGenerateCmd = &cobra.Command{
	Use:   "generate <slot>",
	Short: "Generate a key pair in a PIV slot",
	Long: `Generate a new key pair in the specified PIV slot.

Valid slots are:
  9a - PIV Authentication
  9c - Digital Signature
  9d - Key Management
  9e - Card Authentication

Supported algorithms:
  ECCP256  - ECDSA with P-256 curve (default, recommended)
  ECCP384  - ECDSA with P-384 curve
  Ed25519  - Ed25519 signature key
  RSA2048  - RSA with 2048-bit key
  RSA4096  - RSA with 4096-bit key

PIN policies:
  never  - PIN is never required
  once   - PIN is required once per session (default)
  always - PIN is required for every operation

Touch policies:
  never  - Touch is never required (default)
  cached - Touch is cached for 15 seconds
  always - Touch is required for every operation

If the slot already holds a key or a certificate, the command says what it
holds and asks before it replaces it: a replaced key cannot be recovered. A
script that has no answer to give needs --force.

The tpm2 backend stores certificates only, so it cannot generate a key.

Example:
  xkey piv generate 9a --algorithm ECCP256
  xkey piv generate 9c --algorithm RSA2048
  xkey piv generate 9d --algorithm ECCP384 --pin-policy always
  xkey piv generate 9e --touch-policy cached --force`,
	Args: cobra.ExactArgs(1),
	RunE: runPivGenerate,
}

func init() {
	// Add command to PIV parent command
	PIVCmd.AddCommand(pivGenerateCmd)

	// Add flags
	pivGenerateCmd.Flags().StringP("algorithm", "a", "ECCP256", "Key algorithm (ECCP256, ECCP384, Ed25519, RSA2048, RSA4096)")
	pivGenerateCmd.Flags().String("pin-policy", "once", "PIN policy (never, once, always)")
	pivGenerateCmd.Flags().String("touch-policy", "never", "Touch policy (never, cached, always)")
	pivGenerateCmd.Flags().BoolP("force", "f", false, "Replace the key and certificate in the slot without confirmation")
	pivGenerateCmd.Flags().String("output-format", "self-signed", "Output format: self-signed, public-key, csr")
	pivGenerateCmd.Flags().String("subject", "", "Certificate subject CN (default: slot name)")
	pivGenerateCmd.Flags().String("organization", "", "X.509 Organization for certificate subject")
	pivGenerateCmd.Flags().String("country", "", "X.509 Country (2-letter ISO code) for certificate subject")
	pivGenerateCmd.Flags().Int("validity-days", 0, "Certificate validity in days (0 = default)")
	pivGenerateCmd.Flags().StringP("output", "o", "", "Output file for CSR or public key (default: stdout)")
}

// runPivGenerate executes the piv generate command.
func runPivGenerate(cmd *cobra.Command, args []string) (err error) {
	out := cmd.OutOrStdout()
	logger := slog.Default()
	pivCfg, err := buildPIVConfig(cmd)
	if err != nil {
		return err
	}

	// Parse slot argument
	slot, err := parsePIVSlot(args[0])
	if err != nil {
		return err
	}

	// Get flag values
	algorithmStr, _ := cmd.Flags().GetString("algorithm")
	pinPolicyStr, _ := cmd.Flags().GetString("pin-policy")
	touchPolicyStr, _ := cmd.Flags().GetString("touch-policy")
	force, _ := cmd.Flags().GetBool("force")
	outputFormat, _ := cmd.Flags().GetString("output-format")
	subjectCN, _ := cmd.Flags().GetString("subject")
	organization, _ := cmd.Flags().GetString("organization")
	country, _ := cmd.Flags().GetString("country")
	validityDays, _ := cmd.Flags().GetInt("validity-days")
	outputFile, _ := cmd.Flags().GetString("output")

	// Parse algorithm
	algorithm, err := parseAlgorithm(algorithmStr)
	if err != nil {
		return err
	}

	// Parse PIN policy
	pinPolicy, err := parsePINPolicy(pinPolicyStr)
	if err != nil {
		return err
	}

	// Parse touch policy
	touchPolicy, err := parseTouchPolicy(touchPolicyStr)
	if err != nil {
		return err
	}

	// Build generation config
	genCfg := &PIVKeyGenerateConfig{
		Slot:        slot,
		Algorithm:   algorithm,
		PINPolicy:   pinPolicy,
		TouchPolicy: touchPolicy,
		Force:       force,
	}

	// Validate configuration
	if err := genCfg.Validate(); err != nil {
		return err
	}

	// Map CLI algorithm to xkms algorithm
	xkmsAlgorithm, ok := pivAlgorithmToXKMS[algorithm]
	if !ok {
		return ErrPIVInvalidAlgorithm
	}

	// The SDK refuses this format only after it has replaced the slot's key.
	if outputFormat == "ca-signed" {
		return ErrPIVCASignedUnsupported
	}
	if err := checkPIVKeyGeneration(pivCfg.Backend); err != nil {
		return err
	}

	// Default subject to slot name.
	if subjectCN == "" {
		subjectCN = xkms.PIVSlotName(slot)
	}

	// Ensure PIV manager is initialized with file storage.
	storage, err := initializePIV(cmd, pivCfg, logger)
	if err != nil {
		return err
	}
	defer func() { err = closeWithError(storage, err) }()

	// A command run without Execute (a direct RunE call) has no context;
	// the PIV manager reads the caller's tenant from it, so default it as
	// cobra's Execute does.
	ctx := cmd.Context()
	if ctx == nil {
		ctx = context.Background()
	}

	// The lookup runs with --force too: a slot that cannot be read is left
	// as it is.
	held, err := lookUpPIVSlot(ctx, pivCfg.Backend, storage, slot)
	if err != nil {
		return err
	}
	if !held.empty() && !genCfg.Force {
		replace, err := confirmPIVReplace(cmd, slot, held)
		if err != nil {
			return err
		}
		if !replace {
			_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "Key generation cancelled.")
			return nil
		}
	}

	logger.Info("generating PIV key",
		slog.String("slot", string(slot)),
		slog.String("algorithm", string(algorithm)),
		slog.String("xkms_algorithm", xkmsAlgorithm),
		slog.String("output_format", outputFormat),
		slog.String("pin_policy", string(pinPolicy)),
		slog.String("touch_policy", string(touchPolicy)),
		slog.String("backend", string(pivCfg.Backend)),
	)

	// Generate key via xkms package-level function.
	if err := recordPIVGenerate(ctx, pivCfg.Backend, slot, outputFormat); err != nil {
		return err
	}
	resp, err := xkms.GeneratePIVKey(ctx, &transport.GeneratePIVKeyRequest{
		Backend:      string(pivCfg.Backend),
		Slot:         string(slot),
		Algorithm:    xkmsAlgorithm,
		Subject:      subjectCN,
		Organization: organization,
		Country:      country,
		OutputFormat: outputFormat,
		ValidityDays: validityDays,
	})
	if err != nil {
		return err
	}

	// Handle output based on format.
	slotName := xkms.PIVSlotName(slot)

	switch outputFormat {
	case "public-key":
		return writePIVOutput(out, outputFile, resp.PublicKey, "Public key",
			fmt.Sprintf("Public key generated for slot %s (%s)", slot, slotName))

	case "csr":
		return writePIVOutput(out, outputFile, resp.CSR, "CSR",
			fmt.Sprintf("CSR generated for slot %s (%s)", slot, slotName))

	default: // self-signed
		_, _ = fmt.Fprintf(out, "Key generated in slot %s (%s)\n", slot, slotName)
		_, _ = fmt.Fprintf(out, "Algorithm: %s\n", algorithm)
		_, _ = fmt.Fprintf(out, "PIN Policy: %s\n", pinPolicy)
		_, _ = fmt.Fprintf(out, "Touch Policy: %s\n", touchPolicy)
		_, _ = fmt.Fprintf(out, "Public Key:\n%s", string(resp.PublicKey))
	}

	return nil
}

// writePIVOutput writes PEM data to a file or stdout.
func writePIVOutput(out io.Writer, outputFile string, data []byte, label, successMsg string) error {
	if outputFile != "" {
		if err := fsutil.WriteFileAtomic(outputFile, data, 0600); err != nil {
			return &WrappedError{Msg: fmt.Sprintf("piv: failed to write %s to %s", label, outputFile), Err: err}
		}
		_, _ = fmt.Fprintf(out, "%s written to %s\n", successMsg, outputFile)
		return nil
	}
	_, err := out.Write(data)
	return err
}

// checkPIVKeyGeneration refuses a backend for which no key backend is opened.
// The PIV manager would make the key in the memory of this process, where it
// is lost when the command ends, and store a certificate for it.
func checkPIVKeyGeneration(backend PIVBackendType) error {
	if backend == PIVBackendTPM2 {
		return ErrPIVTPM2KeyGeneration
	}
	return nil
}

// pivSlotContents is what a PIV slot holds: a key, a certificate, or both.
type pivSlotContents struct {
	key  crypto.PublicKey
	cert *x509.Certificate
}

func (c pivSlotContents) empty() bool {
	return c.key == nil && c.cert == nil
}

// lookUpPIVSlot returns what the slot holds. It fails when the key backend or
// the certificate storage does not say whether the slot is empty.
func lookUpPIVSlot(ctx context.Context, backend PIVBackendType, storage xkms.PIVCertificateStorage, slot xkms.PIVSlot) (pivSlotContents, error) {
	var held pivSlotContents
	signer, err := pivSlotSigner(ctx, backend, slot)
	switch {
	case err == nil:
		held.key = signer.Public()
	case errors.Is(err, ErrPIVSlotKeyNotFound):
	case errors.Is(err, xkms.ErrBackendKeyNotFound):
		if emptyErr := checkPIVTokenSlotEmpty(ctx, backend, slot); emptyErr != nil {
			return pivSlotContents{}, &SentinelCauseError{Sentinel: errPIVSlotStateUnknown, Cause: errors.Join(err, emptyErr)}
		}
	default:
		return pivSlotContents{}, err
	}
	if err := checkPIVSlotKeyName(ctx, backend, slot, held.key); err != nil {
		return pivSlotContents{}, err
	}

	held.cert, err = storage.Retrieve(slot)
	if err != nil && !errors.Is(err, xkms.ErrPIVCertificateNotFound) {
		return pivSlotContents{}, err
	}
	return held, nil
}

// Reasons why a token does not say that a slot is empty.
var (
	errPIVTokenNoSlotInfo   = errors.New("piv: the key backend has no slot information")
	errPIVTokenSlotOccupied = errors.New("piv: the token has a key for the slot")
)

// checkPIVTokenSlotEmpty fails unless a token says that the slot holds no key.
// Its "key not found" alone does not say so: the SDK reports other failures to
// reach a key that way too. A missing slot model does not either: the SDK has
// one only after a login through the YubiKey library. The list of the token's
// keys decides then.
func checkPIVTokenSlotEmpty(ctx context.Context, backendType PIVBackendType, slot xkms.PIVSlot) error {
	backend, err := xkms.GetBackend(string(backendType))
	if err != nil {
		return err
	}
	provider, ok := backend.KeyProvider().(interface{ SlotModel() xkms.PIVSlotModel })
	if !ok {
		return errPIVTokenNoSlotInfo
	}
	model := provider.SlotModel()
	if model == nil {
		keys, err := backend.ListKeys(ctx)
		if err != nil {
			return err
		}
		for _, key := range keys {
			if key != nil && strings.EqualFold(key.PIVSlot, string(slot)) {
				return errPIVTokenSlotOccupied
			}
		}
		return nil
	}
	if err := model.Refresh(); err != nil {
		return err
	}
	info, err := model.SlotOccupancy(slot)
	switch {
	case err != nil:
		return err
	case info == nil:
		return errPIVTokenNoSlotInfo
	case info.Occupied:
		return errPIVTokenSlotOccupied
	}
	return nil
}

// checkPIVSlotKeyName refuses a slot when a key other than held, the key in the
// slot, has the slot's key name: generation deletes every key with that name.
// Two keys with the name are refused too, also when both state the slot.
// held is nil for a slot without a key.
func checkPIVSlotKeyName(ctx context.Context, backendType PIVBackendType, slot xkms.PIVSlot, held crypto.PublicKey) error {
	backend, err := xkms.GetBackend(string(backendType))
	if err != nil {
		return err
	}
	keys, err := backend.ListKeys(ctx)
	if err != nil {
		return err
	}
	var named *xkms.KeyAttributes
	for _, key := range keys {
		if key == nil || !xkms.ScopeIsSystem(key.TenantID) || key.CN != pkgxkms.PivSlotCN(slot) {
			continue
		}
		if named != nil {
			return errPIVSlotKeyAmbiguous
		}
		named = key
	}
	if named == nil {
		return nil
	}
	if held == nil || named.PIVSlot != "" && !strings.EqualFold(named.PIVSlot, string(slot)) {
		return errPIVSlotKeyAmbiguous
	}
	signer, err := backend.Signer(ctx, named)
	if err != nil {
		return errors.Join(errPIVSlotKeyAmbiguous, err)
	}
	if !publicKeysEqual(held, signer.Public()) {
		return errPIVSlotKeyAmbiguous
	}
	return nil
}

// confirmPIVReplace says on standard error what the slot holds and asks whether
// to replace it. Standard output can carry the CSR or the public key. The answer
// is read only after the whole question is written.
func confirmPIVReplace(cmd *cobra.Command, slot xkms.PIVSlot, held pivSlotContents) (bool, error) {
	var question strings.Builder
	fmt.Fprintf(&question, "Slot %s (%s) already holds:\n", slot, xkms.PIVSlotName(slot))
	if held.key != nil {
		fmt.Fprintf(&question, "  Key: %s\n", formatPublicKeyInfo(&x509.Certificate{PublicKey: held.key}))
	}
	if held.cert != nil {
		fmt.Fprintf(&question, "  Certificate: %s\n", held.cert.Subject)
		fmt.Fprintf(&question, "  Expires: %s\n", held.cert.NotAfter.Format(time.RFC3339))
	}
	question.WriteString("A replaced key cannot be recovered.\nReplace what the slot holds [y/N]: ")
	errOut := cmd.ErrOrStderr()
	if _, err := io.WriteString(errOut, question.String()); err != nil {
		return false, &SentinelCauseError{Sentinel: ErrPIVReplaceNotConfirmed, Cause: err}
	}

	line, err := bufio.NewReader(cmd.InOrStdin()).ReadString('\n')
	if err != nil && (line == "" || !errors.Is(err, io.EOF)) {
		_, _ = fmt.Fprintln(errOut)
		return false, &SentinelCauseError{Sentinel: ErrPIVReplaceNotConfirmed, Cause: err}
	}
	answer := strings.ToLower(strings.TrimSpace(line))
	return answer == "y" || answer == "yes", nil
}

// ensurePIVInitialized initializes the xkms PIV manager and registers the
// certificate store for the configured backend.
func ensurePIVInitialized(cmd *cobra.Command, pivCfg *PIVConfig, logger *slog.Logger) error {
	_, err := initializePIV(cmd, pivCfg, logger)
	return err
}

// initializePIV is ensurePIVInitialized for a caller that reads the certificate
// store, which it returns open. The caller closes it. After a failure it is
// closed already.
func initializePIV(cmd *cobra.Command, pivCfg *PIVConfig, logger *slog.Logger) (xkms.PIVCertificateStorage, error) {
	// Create storage backend.
	storage, err := createPIVStorage(pivCfg, logger)
	if err != nil {
		return nil, errors.Join(ErrPIVStorageCreationFailed, err)
	}
	if err := registerPIVStorage(cmd, pivCfg, storage, logger); err != nil {
		return nil, closeWithError(storage, err)
	}
	return storage, nil
}

// closeWithError closes c and returns err, joined with the error of the close
// when that fails too.
func closeWithError(c io.Closer, err error) error {
	if closeErr := c.Close(); closeErr != nil {
		return errors.Join(err, closeErr)
	}
	return err
}

// registerPIVStorage gives the certificate store to the PIV manager and opens
// the key backend that belongs to it.
func registerPIVStorage(cmd *cobra.Command, pivCfg *PIVConfig, storage xkms.PIVCertificateStorage, logger *slog.Logger) error {

	// Initialize PIV manager (idempotent via sync.Once internally).
	if initErr := xkms.InitializePIV(&xkms.PIVManagerConfig{
		Stores: map[string]xkms.PIVCertificateStorage{
			string(pivCfg.Backend): storage,
		},
	}); initErr != nil {
		return initErr
	}

	// Register the store for the backend (handles the case where PIV was
	// already initialized but this backend was not yet registered).
	if err := xkms.RegisterPIVStore(string(pivCfg.Backend), storage); err != nil {
		return err
	}

	// PKCS#11 and software keys persist in a key backend the PIV manager
	// resolves to: the token, or xKey's encrypted key store.
	switch pivCfg.Backend {
	case PIVBackendPKCS11:
		if err := ensurePKCS11Backend(pivCfg, logger); err != nil {
			return err
		}
	case PIVBackendSoftware:
		if err := ensureSoftwarePIVKeyStore(cmd, logger); err != nil {
			return err
		}
	}

	return nil
}

// parsePIVSlot parses a slot string into a PIVSlot.
func parsePIVSlot(slot string) (xkms.PIVSlot, error) {
	s := xkms.PIVSlot(strings.ToLower(slot))
	if err := xkms.ValidatePIVSlot(s); err != nil {
		return "", ErrPIVInvalidSlot
	}
	return s, nil
}

// parseAlgorithm parses an algorithm string into a PIVAlgorithm.
func parseAlgorithm(alg string) (PIVAlgorithm, error) {
	a := PIVAlgorithm(strings.ToUpper(alg))
	if !a.IsValid() {
		return "", ErrPIVInvalidAlgorithm
	}
	return a, nil
}

// parsePINPolicy parses a PIN policy string into a PIVPINPolicy.
func parsePINPolicy(policy string) (PIVPINPolicy, error) {
	p := PIVPINPolicy(strings.ToLower(policy))
	if !p.IsValid() {
		return "", ErrPIVInvalidPINPolicy
	}
	return p, nil
}

// parseTouchPolicy parses a touch policy string into a PIVTouchPolicy.
func parseTouchPolicy(policy string) (PIVTouchPolicy, error) {
	t := PIVTouchPolicy(strings.ToLower(policy))
	if !t.IsValid() {
		return "", ErrPIVInvalidTouchPolicy
	}
	return t, nil
}

// encodePublicKeyToPEM encodes a public key to PEM format.
func encodePublicKeyToPEM(publicKey crypto.PublicKey) (string, error) {
	var derBytes []byte
	var err error

	switch key := publicKey.(type) {
	case *ecdsa.PublicKey:
		derBytes, err = x509.MarshalPKIXPublicKey(key)
	case *rsa.PublicKey:
		derBytes, err = x509.MarshalPKIXPublicKey(key)
	case ed25519.PublicKey:
		derBytes, err = x509.MarshalPKIXPublicKey(key)
	default:
		return "", errors.Join(ErrPIVPublicKeyEncodeFailed, errors.New("unsupported public key type"))
	}

	if err != nil {
		return "", errors.Join(ErrPIVPublicKeyEncodeFailed, err)
	}

	pemBlock := &pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: derBytes,
	}

	return string(pem.EncodeToMemory(pemBlock)), nil
}
