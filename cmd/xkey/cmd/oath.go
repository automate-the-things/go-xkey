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
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/automate-the-things/go-xkey/pkg/backendregistry"
	"github.com/automate-the-things/go-xkey/pkg/oath"
	"github.com/automate-the-things/go-xkey/pkg/qrscan"
	"github.com/jeremyhahn/go-enclave"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/spf13/cobra"
)

// oathStoreFilename is the credential-store file name inside the resolved
// xkey data directory (resolveDataDir, datadir.go) when --store is not set:
// <xkey data dir>/oath.json, rather than a cwd-relative default
// (go-xkms#929).
const oathStoreFilename = "oath.json"

// OATH command errors.
var (
	ErrOATHMissingName        = errors.New("oath: --name is required")
	ErrOATHMissingSecret      = errors.New("oath: a secret (--secret-stdin or XKEY_OATH_SECRET) or --uri is required")
	ErrOATHMissingCredential  = errors.New("oath: specify credential name or use --all")
	ErrOATHMissingRemoveArg   = errors.New("oath: specify credential name to remove")
	ErrOATHStoreOpenFailed    = errors.New("oath: failed to open store")
	ErrOATHInvalidURI         = errors.New("oath: invalid URI")
	ErrOATHInvalidCredential  = errors.New("oath: invalid credential")
	ErrOATHAddFailed          = errors.New("oath: failed to add credential")
	ErrOATHListFailed         = errors.New("oath: failed to list credentials")
	ErrOATHGenerateFailed     = errors.New("oath: failed to generate code")
	errOATHCounterNotSaved    = errors.New("oath: failed to save the HOTP counter, no code is shown")
	ErrOATHDeleteFailed       = errors.New("oath: failed to delete credential")
	ErrOATHCredentialNotFound = errors.New("oath: credential not found")
	ErrOATHScanFailed         = errors.New("oath: failed to scan screen for QR code")
	ErrOATHNoQRFound          = errors.New("oath: no QR code found on screen")
	ErrOATHMultipleQRFound    = errors.New("oath: multiple QR codes found, use --index to select one")
	errOATHIndexOutOfRange    = errors.New("oath: --index is out of range")

	// ErrOATHSecretStdinEmpty indicates --secret-stdin was given but standard
	// input carried no secret.
	ErrOATHSecretStdinEmpty = errors.New("oath: --secret-stdin was given but standard input carried no secret")

	// ErrOATHSecretStdinRead indicates standard input could not be read for
	// --secret-stdin.
	ErrOATHSecretStdinRead = errors.New("oath: failed to read the secret from standard input")
)

// oathSecretSource is the one way an OATH credential's base32 shared secret
// enters the CLI for "oath add". It follows the PIN convention
// (pin_input.go): standard input or the environment, never a "--secret"
// value flag -- a value on the command line is visible to every other
// process on the host via 'ps' (go-xkms#1209).
var oathSecretSource = pinSource{
	label:      "OATH secret",
	stdinFlag:  "secret-stdin",
	envVar:     "XKEY_OATH_SECRET",
	stdinEmpty: ErrOATHSecretStdinEmpty,
	stdinRead:  ErrOATHSecretStdinRead,
}

// OATHCmd represents the oath parent command.
var OATHCmd = &cobra.Command{
	Use:   "oath",
	Short: "OATH TOTP/HOTP one-time password management",
	Long: `OATH TOTP/HOTP one-time password management.

Manage TOTP (Time-based One-Time Password) and HOTP (HMAC-based One-Time Password)
credentials for two-factor authentication.

Examples:
  # Scan screen for QR code and add credential
  xkey oath scan

  # Add credential from secret
  echo JBSWY3DPEHPK3PXP | xkey oath add --name "GitHub" --secret-stdin --issuer "GitHub"

  # Add credential from QR code URI
  xkey oath add --uri "otpauth://totp/GitHub:user@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"

  # List all credentials
  xkey oath list

  # Generate code for a credential
  xkey oath generate "GitHub"

  # Generate codes for all credentials
  xkey oath generate --all

  # Remove a credential
  xkey oath remove "GitHub"`,
}

// oathAddCmd adds a new OATH credential.
var oathAddCmd = &cobra.Command{
	Use:   "add",
	Short: "Add a new OATH credential",
	Long: `Add a new OATH TOTP or HOTP credential.

You can add a credential either by providing individual parameters or by
providing an otpauth:// URI (typically from a QR code). The base32 secret is
supplied through --secret-stdin or XKEY_OATH_SECRET; there is no "--secret"
value flag, since a value on the command line is visible to every other
process on the host via 'ps'.

Examples:
  # Add TOTP credential with secret
  echo JBSWY3DPEHPK3PXP | xkey oath add --name "GitHub" --secret-stdin --issuer "GitHub"

  # Add TOTP credential with SHA256 and 8 digits
  XKEY_OATH_SECRET=JBSWY3DPEHPK3PXP xkey oath add --name "AWS" --algorithm SHA256 --digits 8

  # Add HOTP credential
  echo JBSWY3DPEHPK3PXP | xkey oath add --name "MyService" --secret-stdin --type hotp

  # Add from otpauth:// URI
  xkey oath add --uri "otpauth://totp/GitHub:user@example.com?secret=JBSWY3DPEHPK3PXP&issuer=GitHub"

  # Override name when using URI
  xkey oath add --uri "otpauth://totp/..." --name "My GitHub"

  # Store the credential in a configured backend other than the default
  echo JBSWY3DPEHPK3PXP | xkey oath add --name "VPN" --secret-stdin --backend token1`,
	RunE: runOATHAdd,
}

// oathListCmd lists all OATH credentials.
var oathListCmd = &cobra.Command{
	Use:     "list",
	Aliases: []string{"ls"},
	Short:   "List all credentials",
	Long: `List all OATH TOTP/HOTP credentials in the store.

By default, secrets are hidden. Use --secrets to display them.
Use --uri to display the otpauth:// URI for each credential.

Examples:
  # List all credentials
  xkey oath list

  # Show secret keys
  xkey oath list --secrets

  # Show otpauth:// URIs
  xkey oath list --uri

  # Use custom store path
  xkey oath list --store /path/to/oath.json`,
	RunE: runOATHList,
}

// oathGenerateCmd generates OTP codes.
var oathGenerateCmd = &cobra.Command{
	Use:     "generate [name]",
	Aliases: []string{"gen", "code"},
	Short:   "Generate OTP code(s)",
	Long: `Generate one-time password codes for OATH credentials.

Specify a credential name to generate a code for a single credential,
or use --all to generate codes for all credentials.

For TOTP credentials, the remaining validity time is displayed.
For HOTP credentials, the counter is automatically incremented.

Examples:
  # Generate code for a specific credential
  xkey oath generate "GitHub"

  # Generate codes for all credentials
  xkey oath generate --all

  # Generate codes for multiple credentials
  xkey oath generate "GitHub" "AWS" "Slack"`,
	RunE: runOATHGenerate,
}

// oathRemoveCmd removes OATH credentials.
var oathRemoveCmd = &cobra.Command{
	Use:     "remove [name...]",
	Aliases: []string{"rm", "delete"},
	Short:   "Remove a credential",
	Long: `Remove one or more OATH credentials from the store.

By default, you will be prompted to confirm each removal.
Use --force to skip confirmation prompts.

Examples:
  # Remove a credential (with confirmation)
  xkey oath remove "GitHub"

  # Remove without confirmation
  xkey oath remove --force "GitHub"

  # Remove multiple credentials
  xkey oath remove "GitHub" "AWS" "Slack"`,
	RunE: runOATHRemove,
}

// oathScanCmd scans the screen for QR codes.
var oathScanCmd = &cobra.Command{
	Use:   "scan",
	Short: "Scan screen for OTP QR code and add credential",
	Long: `Scan the screen for a QR code containing an otpauth:// URI and add it as a credential.

This command captures your screen(s), looks for QR codes, and if one contains
a valid otpauth:// URI (the format used by authenticator apps), it adds the
credential to your store.

By default, all displays are scanned. Use --display to scan a specific display.

Examples:
  # Scan all screens for QR code
  xkey oath scan

  # Scan specific display (0-indexed)
  xkey oath scan --display 0

  # Scan and override the credential name
  xkey oath scan --name "My GitHub"

  # Store the credential in a specific backend
  xkey oath scan --backend token1

  # Scan without confirmation prompt
  xkey oath scan --yes

  # List available displays
  xkey oath scan --list-displays`,
	RunE: runOATHScan,
}

// openOATHStore opens the OATH credential store an "xkey oath" verb should
// use: barrier-backed (oath.NewBackendStore) when --store is left at its
// default and a barrier is initialized, the historical 0600 JSON file
// (oath.NewFileStore) otherwise. resolveSecretStoreBackend (barrier_store.go)
// makes the barrier decision and logs the one unencrypted-storage warning
// when no barrier exists; a barrier that exists but cannot be opened is a
// typed refusal here, never a silent write of plaintext.
//
// An explicit --store value always selects the plain file at that path: the
// operator asked for a specific file, so the barrier auto-detection does not
// apply, matching how `xkey backup`'s --oath-store override behaves.
//
// Either way the result is an oath.CompositeStore with one store per
// OATH-capable backend in the unified config (backendregistry.ConfiguredFor); the default
// backend's store is the location described above, so credentials written
// before multi-backend routing keep working.
func openOATHStore(cmd *cobra.Command, storePath string) (oath.Store, error) {
	if cmd.Flags().Changed("store") {
		store, err := openOATHStores(nil, storePath)
		if err != nil {
			return nil, &SentinelCauseError{Sentinel: ErrOATHStoreOpenFailed, Cause: err}
		}
		return store, nil
	}

	dataDir, err := resolveDataDir("")
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrOATHStoreOpenFailed, Cause: err}
	}

	backend, _, err := resolveSecretStoreBackend(cmd, dataDir, "OATH", slog.Default())
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrOATHStoreOpenFailed, Cause: err}
	}

	store, err := openOATHStores(backend, filepath.Join(dataDir, oathStoreFilename))
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrOATHStoreOpenFailed, Cause: err}
	}
	return store, nil
}

// openOATHStores opens the OATH store set, one partition per OATH-capable
// backend in the unified config (backendregistry.ConfiguredFor): over
// storage (the unsealed barrier) when it is non-nil, else as files beside
// path. Every xkey command that reads or writes OATH credentials, backups
// and the extension server included, opens them here.
func openOATHStores(storage xkms.StorageBackend, path string) (*oath.CompositeStore, error) {
	ids, defaultID := backendregistry.ConfiguredFor(loadedConfig, backendregistry.CapOATH)
	return oath.OpenStores(storage, path, ids, defaultID)
}

// runOATHAdd executes the oath add command.
func runOATHAdd(cmd *cobra.Command, args []string) (err error) {
	out := cmd.OutOrStdout()
	name, _ := cmd.Flags().GetString("name")
	issuer, _ := cmd.Flags().GetString("issuer")
	secretBytes, err := oathSecretSource.resolveBytes(cmd)
	if err != nil {
		return err
	}
	defer enclave.Wipe(secretBytes)
	uri, _ := cmd.Flags().GetString("uri")
	otpType, _ := cmd.Flags().GetString("type")
	algorithm, _ := cmd.Flags().GetString("algorithm")
	digits, _ := cmd.Flags().GetInt("digits")
	period, _ := cmd.Flags().GetInt("period")
	storePath, _ := cmd.Flags().GetString("store")
	backendID, _ := cmd.Flags().GetString("backend")

	store, err := openOATHStore(cmd, storePath)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	var cred *oath.Credential
	defer func() { cred.Destroy() }()

	if uri != "" {
		// Parse from URI
		cred, err = oath.ParseURI(uri)
		if err != nil {
			return &SentinelCauseError{Sentinel: ErrOATHInvalidURI, Cause: err}
		}
		// Allow name override
		if name != "" {
			cred.Name = name
		}
	} else {
		// Create from individual parameters
		if name == "" {
			return ErrOATHMissingName
		}
		if len(secretBytes) == 0 {
			return ErrOATHMissingSecret
		}

		cred = &oath.Credential{
			ID:        strings.ToLower(name),
			Name:      name,
			Issuer:    issuer,
			Type:      otpType,
			Algorithm: strings.ToUpper(algorithm),
			Digits:    digits,
			Period:    period,
			CreatedAt: time.Now(),
		}
		// The upper-cased copy handed to the credential is wiped once it has
		// been stored.
		upperSecret := bytes.ToUpper(secretBytes)
		setErr := cred.SetSecret(upperSecret)
		enclave.Wipe(upperSecret)
		if setErr != nil {
			return &SentinelCauseError{Sentinel: ErrOATHInvalidCredential, Cause: setErr}
		}

		if err := cred.Validate(); err != nil {
			return &SentinelCauseError{Sentinel: ErrOATHInvalidCredential, Cause: err}
		}
	}

	// An empty --backend leaves BackendID empty, so the store's default
	// backend receives the credential.
	cred.BackendID = backendID
	if err := store.Add(cred); err != nil {
		return &SentinelCauseError{Sentinel: ErrOATHAddFailed, Cause: err}
	}

	_, _ = fmt.Fprintf(out, "Added OATH credential: %s (backend %s)\n", cred.Name, cred.BackendID)
	return nil
}

// runOATHList executes the oath list command.
func runOATHList(cmd *cobra.Command, args []string) (err error) {
	out := cmd.OutOrStdout()
	storePath, _ := cmd.Flags().GetString("store")
	showSecrets, _ := cmd.Flags().GetBool("secrets")
	showURI, _ := cmd.Flags().GetBool("uri")

	store, err := openOATHStore(cmd, storePath)
	if err != nil {
		// If file doesn't exist, just show empty list
		if os.IsNotExist(err) {
			_, _ = fmt.Fprintln(out, "No OATH credentials found.")
			return nil
		}
		return err
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	creds, err := store.List()
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrOATHListFailed, Cause: err}
	}
	defer destroyOATHCredentials(creds)

	if len(creds) == 0 {
		_, _ = fmt.Fprintln(out, "No OATH credentials found.")
		return nil
	}

	_, _ = fmt.Fprintf(out, "OATH Credentials (%d):\n\n", len(creds))

	for _, cred := range creds {
		_, _ = fmt.Fprintf(out, "  Name:      %s\n", cred.Name)
		if cred.Issuer != "" {
			_, _ = fmt.Fprintf(out, "  Issuer:    %s\n", cred.Issuer)
		}
		_, _ = fmt.Fprintf(out, "  Backend:   %s\n", cred.BackendID)
		_, _ = fmt.Fprintf(out, "  Type:      %s\n", strings.ToUpper(cred.Type))
		_, _ = fmt.Fprintf(out, "  Algorithm: %s\n", cred.Algorithm)
		_, _ = fmt.Fprintf(out, "  Digits:    %d\n", cred.Digits)
		if cred.Type == oath.TypeTOTP {
			_, _ = fmt.Fprintf(out, "  Period:    %ds\n", cred.Period)
		} else {
			_, _ = fmt.Fprintf(out, "  Counter:   %d\n", cred.Counter)
		}
		if showSecrets {
			secret, secretErr := cred.Secret()
			if secretErr != nil {
				return &SentinelCauseError{Sentinel: ErrOATHInvalidCredential, Cause: secretErr}
			}
			_, _ = fmt.Fprintf(out, "  Secret:    %s\n", secret)
			enclave.Wipe(secret)
		}
		if showURI {
			uri, uriErr := cred.ToURI()
			if uriErr != nil {
				return &SentinelCauseError{Sentinel: ErrOATHInvalidCredential, Cause: uriErr}
			}
			_, _ = fmt.Fprintf(out, "  URI:       %s\n", uri)
		}
		_, _ = fmt.Fprintln(out)
	}

	return nil
}

// runOATHGenerate executes the oath generate command.
func runOATHGenerate(cmd *cobra.Command, args []string) (err error) {
	out := cmd.OutOrStdout()
	storePath, _ := cmd.Flags().GetString("store")
	all, _ := cmd.Flags().GetBool("all")

	store, err := openOATHStore(cmd, storePath)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	// An account that fails does not stop the others. The cause of each failure
	// is printed here, once; the returned error names the accounts, so the exit
	// status shows that a code is missing.
	var failed oathGenerateError

	if all {
		// Generate for all credentials
		creds, err := store.List()
		if err != nil {
			return &SentinelCauseError{Sentinel: ErrOATHListFailed, Cause: err}
		}
		defer destroyOATHCredentials(creds)

		if len(creds) == 0 {
			_, _ = fmt.Fprintln(out, "No OATH credentials found.")
			return nil
		}

		// Find max name length for alignment
		maxLen := 0
		for _, cred := range creds {
			if len(cred.Name) > maxLen {
				maxLen = len(cred.Name)
			}
		}

		for _, cred := range creds {
			gen, err := oath.NewGenerator(cred)
			if err != nil {
				fmt.Fprintf(os.Stderr, "  %-*s  ERROR: %v\n", maxLen, cred.Name, err)
				failed.add(cred.Name, err)
				continue
			}

			code, err := nextOATHCode(store, cred, gen)
			if err != nil {
				fmt.Fprintf(os.Stderr, "  %-*s  ERROR: %v\n", maxLen, cred.Name, err)
				failed.add(cred.Name, err)
				continue
			}

			if cred.Type == oath.TypeTOTP {
				remaining := gen.TimeRemaining()
				_, _ = fmt.Fprintf(out, "  %-*s  %s  (expires in %ds)\n", maxLen, cred.Name, code, remaining)
			} else {
				_, _ = fmt.Fprintf(out, "  %-*s  %s\n", maxLen, cred.Name, code)
			}
		}

		return failed.orNil()
	}

	// Generate for specific credential(s)
	if len(args) == 0 {
		return ErrOATHMissingCredential
	}

	for _, name := range args {
		cred, err := store.Get(name)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  %s: %v\n", name, err)
			failed.add(name, err)
			continue
		}

		gen, err := oath.NewGenerator(cred)
		if err != nil {
			cred.Destroy()
			fmt.Fprintf(os.Stderr, "  %s: %v\n", name, err)
			failed.add(name, err)
			continue
		}

		code, err := nextOATHCode(store, cred, gen)
		cred.Destroy()
		if err != nil {
			fmt.Fprintf(os.Stderr, "  %s: %v\n", name, err)
			failed.add(name, err)
			continue
		}

		if cred.Type == oath.TypeTOTP {
			remaining := gen.TimeRemaining()
			_, _ = fmt.Fprintf(out, "%s  (expires in %ds)\n", code, remaining)
		} else {
			_, _ = fmt.Fprintf(out, "%s\n", code)
		}
	}

	return failed.orNil()
}

// oathGenerateError reports the accounts that gave no code. Like
// passwordRemoveError, it leaves out the causes, because the command prints
// each one as it happens; errors.Is and errors.As still reach
// ErrOATHGenerateFailed and every cause.
type oathGenerateError struct {
	names  []string
	causes []error
}

// add records that the account name gave no code because of cause.
func (e *oathGenerateError) add(name string, cause error) {
	e.names = append(e.names, escapeControl(name))
	e.causes = append(e.causes, cause)
}

// orNil returns e, or nil when every account gave a code.
func (e *oathGenerateError) orNil() error {
	if len(e.causes) == 0 {
		return nil
	}
	return e
}

// Error names the accounts that gave no code.
func (e *oathGenerateError) Error() string {
	return ErrOATHGenerateFailed.Error() + ": no code for: " + strings.Join(e.names, ", ")
}

// Unwrap returns ErrOATHGenerateFailed and the cause of each failure.
func (e *oathGenerateError) Unwrap() []error {
	return append([]error{ErrOATHGenerateFailed}, e.causes...)
}

// nextOATHCode returns the next code of cred. An HOTP code is returned only
// after the store has saved that its counter is used: a code that was shown but
// not counted, or made from a counter already used, would be given out twice.
func nextOATHCode(store oath.Store, cred *oath.Credential, gen *oath.Generator) (string, error) {
	code, err := gen.Generate()
	if err != nil || cred.Type != oath.TypeHOTP {
		return code, err
	}
	if err := store.UseCounter(cred); err != nil {
		return "", &SentinelCauseError{Sentinel: errOATHCounterNotSaved, Cause: err}
	}
	return code, nil
}

// destroyOATHCredentials releases the secrets of the credentials a store
// listed.
func destroyOATHCredentials(creds []*oath.Credential) {
	for _, cred := range creds {
		cred.Destroy()
	}
}

// runOATHRemove executes the oath remove command.
func runOATHRemove(cmd *cobra.Command, args []string) (err error) {
	out := cmd.OutOrStdout()
	storePath, _ := cmd.Flags().GetString("store")
	force, _ := cmd.Flags().GetBool("force")

	if len(args) == 0 {
		return ErrOATHMissingRemoveArg
	}

	store, err := openOATHStore(cmd, storePath)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	reader := bufio.NewReader(os.Stdin)

	for _, name := range args {
		cred, err := store.Get(name)
		if err != nil {
			fmt.Fprintf(os.Stderr, "  %s: %v\n", name, err)
			continue
		}
		// Only the name and the ID are used from here on.
		cred.Destroy()

		if !force {
			_, _ = fmt.Fprintf(out, "Remove credential '%s'? [y/N]: ", cred.Name)
			confirm, err := reader.ReadString('\n')
			if err != nil {
				fmt.Fprintf(os.Stderr, "  %s: failed to read input\n", name)
				continue
			}
			confirm = strings.TrimSpace(strings.ToLower(confirm))
			if confirm != "y" && confirm != "yes" {
				_, _ = fmt.Fprintf(out, "Skipped %s\n", cred.Name)
				continue
			}
		}

		if err := store.Delete(cred.ID); err != nil {
			fmt.Fprintf(os.Stderr, "  %s: %v\n", name, err)
			continue
		}

		_, _ = fmt.Fprintf(out, "Removed: %s\n", cred.Name)
	}

	return nil
}

// oathNumDisplays and oathScanScreen reach the host's displays. Tests
// replace them, since a test host has no screen to capture.
var (
	oathNumDisplays = qrscan.NumDisplays
	oathScanScreen  = func(displayIndex int) ([]*qrscan.ScanResult, error) {
		scanner := qrscan.NewScanner()
		scanner.AllowMultiple = true // runOATHScan handles multiple results itself
		return scanner.ScanScreen(displayIndex)
	}
)

// oathIndexError reports an --index that selects none of the QR codes found.
type oathIndexError struct {
	Index int
	Found int
}

// Error implements the error interface.
func (e *oathIndexError) Error() string {
	return fmt.Sprintf("%v: index %d, but the scan found %d QR code(s), numbered from 0",
		errOATHIndexOutOfRange, e.Index, e.Found)
}

// Unwrap returns the sentinel for errors.Is.
func (e *oathIndexError) Unwrap() error {
	return errOATHIndexOutOfRange
}

// runOATHScan executes the oath scan command.
func runOATHScan(cmd *cobra.Command, args []string) (err error) {
	out := cmd.OutOrStdout()
	storePath, _ := cmd.Flags().GetString("store")
	nameOverride, _ := cmd.Flags().GetString("name")
	displayIndex, _ := cmd.Flags().GetInt("display")
	listDisplays, _ := cmd.Flags().GetBool("list-displays")
	autoConfirm, _ := cmd.Flags().GetBool("yes")
	scanIndex, _ := cmd.Flags().GetInt("index")
	backendID, _ := cmd.Flags().GetString("backend")

	// List displays mode
	if listDisplays {
		n := oathNumDisplays()
		if n == 0 {
			_, _ = fmt.Fprintln(out, "No displays found.")
			return nil
		}
		_, _ = fmt.Fprintf(out, "Found %d display(s):\n", n)
		for i := 0; i < n; i++ {
			_, _ = fmt.Fprintf(out, "  Display %d\n", i)
		}
		return nil
	}

	// Check display availability
	n := oathNumDisplays()
	if n == 0 {
		return ErrOATHScanFailed
	}

	_, _ = fmt.Fprintf(out, "Scanning %d display(s) for QR codes...\n", n)

	results, err := oathScanScreen(displayIndex)
	if err != nil {
		if errors.Is(err, qrscan.ErrNoQRCodeFound) {
			return ErrOATHNoQRFound
		}
		if errors.Is(err, qrscan.ErrInvalidQRContent) {
			_, _ = fmt.Fprintln(out, "Found QR code(s) but none contain valid otpauth:// URIs.")
			return ErrOATHNoQRFound
		}
		return &SentinelCauseError{Sentinel: ErrOATHScanFailed, Cause: err}
	}

	// Handle multiple results
	var selectedResult *qrscan.ScanResult
	switch {
	case cmd.Flags().Changed("index"):
		// Checked with a single result too: the code the user meant may no
		// longer be on the screen.
		if scanIndex < 0 || scanIndex >= len(results) {
			return &oathIndexError{Index: scanIndex, Found: len(results)}
		}
		selectedResult = results[scanIndex]
	case len(results) > 1:
		_, _ = fmt.Fprintf(out, "\nFound %d QR codes with otpauth:// URIs:\n\n", len(results))
		for i, r := range results {
			// Parse to show friendly info
			cred, parseErr := oath.ParseURI(r.URI)
			if parseErr != nil {
				_, _ = fmt.Fprintf(out, "  [%d] (parse error: %v)\n", i, parseErr)
				continue
			}
			cred.Destroy()
			_, _ = fmt.Fprintf(out, "  [%d] %s", i, cred.Name)
			if cred.Issuer != "" {
				_, _ = fmt.Fprintf(out, " (%s)", cred.Issuer)
			}
			_, _ = fmt.Fprintf(out, " - %s %d-digit\n", strings.ToUpper(cred.Type), cred.Digits)
		}
		_, _ = fmt.Fprintln(out)
		_, _ = fmt.Fprintln(out, "Use --index <N> to select which one to add.")
		return ErrOATHMultipleQRFound
	default:
		selectedResult = results[0]
	}

	// Parse the URI
	cred, err := oath.ParseURI(selectedResult.URI)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrOATHInvalidURI, Cause: err}
	}
	defer cred.Destroy()

	// Apply name override if specified
	if nameOverride != "" {
		cred.Name = nameOverride
	}

	// Show what we found
	_, _ = fmt.Fprintf(out, "\nFound credential:\n")
	_, _ = fmt.Fprintf(out, "  Name:      %s\n", cred.Name)
	if cred.Issuer != "" {
		_, _ = fmt.Fprintf(out, "  Issuer:    %s\n", cred.Issuer)
	}
	_, _ = fmt.Fprintf(out, "  Type:      %s\n", strings.ToUpper(cred.Type))
	_, _ = fmt.Fprintf(out, "  Algorithm: %s\n", cred.Algorithm)
	_, _ = fmt.Fprintf(out, "  Digits:    %d\n", cred.Digits)
	if cred.Type == oath.TypeTOTP {
		_, _ = fmt.Fprintf(out, "  Period:    %ds\n", cred.Period)
	}
	_, _ = fmt.Fprintln(out)

	// Confirm unless --yes was specified
	if !autoConfirm {
		reader := bufio.NewReader(os.Stdin)
		_, _ = fmt.Fprint(out, "Add this credential? [Y/n]: ")
		confirm, err := reader.ReadString('\n')
		if err != nil {
			return &WrappedError{Msg: "failed to read input", Err: err}
		}
		confirm = strings.TrimSpace(strings.ToLower(confirm))
		if confirm != "" && confirm != "y" && confirm != "yes" {
			_, _ = fmt.Fprintln(out, "Cancelled.")
			return nil
		}
	}

	// Open store and add credential
	store, err := openOATHStore(cmd, storePath)
	if err != nil {
		return err
	}
	defer func() {
		if closeErr := store.Close(); closeErr != nil {
			err = errors.Join(err, closeErr)
		}
	}()

	// An empty --backend leaves BackendID empty, so the store's default
	// backend receives the credential.
	cred.BackendID = backendID
	if err := store.Add(cred); err != nil {
		return &SentinelCauseError{Sentinel: ErrOATHAddFailed, Cause: err}
	}

	_, _ = fmt.Fprintf(out, "Added OATH credential: %s (backend %s)\n", cred.Name, cred.BackendID)
	return nil
}

func init() {
	// Register oath command with root
	RootCmd.AddCommand(OATHCmd)

	// Add subcommands to oath command
	OATHCmd.AddCommand(oathAddCmd)
	OATHCmd.AddCommand(oathListCmd)
	OATHCmd.AddCommand(oathGenerateCmd)
	OATHCmd.AddCommand(oathRemoveCmd)
	OATHCmd.AddCommand(oathScanCmd)

	// oath add flags
	oathAddCmd.Flags().String("name", "", "Credential name (e.g., GitHub)")
	oathAddCmd.Flags().String("issuer", "", "Service issuer name")
	oathSecretSource.addFlags(oathAddCmd)
	oathAddCmd.Flags().String("uri", "", "otpauth:// URI (from QR code)")
	oathAddCmd.Flags().String("type", "totp", "OTP type: totp or hotp")
	oathAddCmd.Flags().String("algorithm", "SHA1", "Hash algorithm: SHA1, SHA256, SHA512")
	oathAddCmd.Flags().Int("digits", 6, "Number of digits (6, 7, or 8)")
	oathAddCmd.Flags().Int("period", 30, "Time period in seconds (TOTP only)")
	oathAddCmd.Flags().String("store", "", "Path to credential store (default: ~/.xkey/data/oath.json)")
	oathAddCmd.Flags().String("backend", "", "Backend to store the credential in (default: backends.defaults.oath, else software)")
	addBarrierPasswordFlags(oathAddCmd)

	// oath list flags
	oathListCmd.Flags().String("store", "", "Path to credential store (default: ~/.xkey/data/oath.json)")
	oathListCmd.Flags().Bool("secrets", false, "Show secret keys")
	oathListCmd.Flags().Bool("uri", false, "Show otpauth:// URIs")
	addBarrierPasswordFlags(oathListCmd)

	// oath generate flags
	oathGenerateCmd.Flags().String("store", "", "Path to credential store (default: ~/.xkey/data/oath.json)")
	oathGenerateCmd.Flags().Bool("all", false, "Generate codes for all credentials")
	addBarrierPasswordFlags(oathGenerateCmd)

	// oath remove flags
	oathRemoveCmd.Flags().String("store", "", "Path to credential store (default: ~/.xkey/data/oath.json)")
	oathRemoveCmd.Flags().Bool("force", false, "Don't prompt for confirmation")
	addBarrierPasswordFlags(oathRemoveCmd)

	// oath scan flags
	oathScanCmd.Flags().String("store", "", "Path to credential store (default: ~/.xkey/data/oath.json)")
	oathScanCmd.Flags().String("name", "", "Override the credential name")
	oathScanCmd.Flags().Int("display", -1, "Display index to scan (-1 for all displays)")
	oathScanCmd.Flags().Bool("list-displays", false, "List available displays and exit")
	oathScanCmd.Flags().BoolP("yes", "y", false, "Don't prompt for confirmation")
	oathScanCmd.Flags().Int("index", -1, "QR code to add, from 0 to the number of codes minus 1 (without the flag, a single code is taken and several codes are an error)")
	oathScanCmd.Flags().String("backend", "", "Backend to store the credential in (default: backends.defaults.oath, else software)")
	addBarrierPasswordFlags(oathScanCmd)
}
