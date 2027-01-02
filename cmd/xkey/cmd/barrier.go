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
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
	"sync"

	"github.com/spf13/cobra"
	"golang.org/x/term"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"

	"github.com/automate-the-things/go-xkey/pkg/xhome"
)

const (
	// defaultBarrierRootKeyPath is the storage key for the sealed root key blob.
	// This matches the GUI and extension serve paths for unified barrier access.
	defaultBarrierRootKeyPath = "barrier/root_key"
)

var (
	// barrierDataDir is the --data-dir flag for barrier commands.
	barrierDataDir string

	// barrierStrategy is the --strategy flag for barrier init.
	barrierStrategy string

	// barrierTPMDevice is the --tpm-device flag for barrier commands. It
	// mirrors the `tpm` command group's --device flag so the tpm2 barrier
	// strategy can target a specific device, or a swtpm by its socket.
	barrierTPMDevice string
)

// barrierCmd is the parent command for barrier seal/unseal operations.
var barrierCmd = &cobra.Command{
	Use:   "barrier",
	Short: "Barrier seal/unseal management",
	Long: `Manage the barrier that protects xKey secrets at rest.

The barrier uses AES-256-GCM to transparently encrypt all stored values.
A root key is generated during initialization and sealed using the best
available strategy (TPM2, PKCS#11, or software-based Argon2id).

Lifecycle:
  1. Initialize  - Generate a new root key and seal it
  2. Unseal       - Load and decrypt the root key, derive DEK
  3. Seal         - Zero the DEK and lock all operations

Commands:
  init      First-time barrier setup
  unseal    Unseal the barrier (requires password)
  seal      Seal the barrier (lock it)
  status    Show current barrier status

Examples:
  # Initialize the barrier
  xkey barrier init

  # Initialize with a specific strategy
  xkey barrier init --strategy software

  # Initialize with the tpm2 strategy against a specific device
  xkey barrier init --strategy tpm2 --tpm-device /dev/tpm0

  # Initialize with the tpm2 strategy against a software TPM (swtpm)
  xkey barrier init --strategy tpm2 --tpm-device /run/swtpm/swtpm.sock

  # Unseal the barrier
  xkey barrier unseal

  # Seal the barrier
  xkey barrier seal

  # Show barrier status
  xkey barrier status

The tpm2 strategy's device selection follows this priority: the
--tpm-device flag, then the TPM_DEVICE_PATH environment
variable, then /dev/tpmrm0.`,
}

func init() {
	RootCmd.AddCommand(barrierCmd)

	// Add persistent flags available to all barrier subcommands.
	barrierCmd.PersistentFlags().StringVar(&barrierDataDir, "data-dir", "",
		"data directory for barrier storage (default: ~/.xkey/data)")
	barrierCmd.PersistentFlags().StringVar(&barrierTPMDevice, "tpm-device", "",
		"TPM device path, swtpm socket path (*.sock) or tcp://host:port address for the tpm2 strategy (default: $TPM_DEVICE_PATH or /dev/tpmrm0)")
}

// resolveBarrierDataDir resolves the data directory for barrier storage.
// Priority: --data-dir flag > XKEY_DATA_DIR env > viper config > ~/.xkey/data
// The default matches the GUI and extension serve paths for unified barrier access.
func resolveBarrierDataDir() (string, error) {
	dataDir, err := resolveDataDir(barrierDataDir)
	if err != nil {
		return "", &BarrierError{
			Operation: "resolve_data_dir",
			Err:       err,
		}
	}
	return dataDir, nil
}

// strategyFlagToID maps the user-facing CLI strategy names to the canonical
// seal StrategyIDs. The CLI exposes "software" for the passphrase-protected
// Argon2id strategy to match the documented user experience.
var strategyFlagToID = map[string]xkms.StrategyID{
	"software": xkms.StrategyPassphrase,
	"tpm2":     xkms.StrategyTPM2,
	"pkcs11":   xkms.StrategyPKCS11,
	"aws_kms":  xkms.StrategyAWSKMS,
	"gcp_kms":  xkms.StrategyGCPKMS,
	"azure_kv": xkms.StrategyAzureKV,
	"vault":    xkms.StrategyVault,
}

// validStrategyNames is strategyFlagToID's CLI-facing names, for error
// messages -- one list, so it and the map can never drift out of sync.
var validStrategyNames = []string{"software", "tpm2", "pkcs11", "aws_kms", "gcp_kms", "azure_kv", "vault"}

// strategyIDToDisplay maps canonical seal StrategyIDs back to the
// user-facing CLI names. IDs without an entry display as themselves.
var strategyIDToDisplay = map[xkms.StrategyID]string{
	xkms.StrategyPassphrase: "software",
}

// strategyDisplayName returns the user-facing name for a strategy ID.
func strategyDisplayName(id xkms.StrategyID) string {
	if name, ok := strategyIDToDisplay[id]; ok {
		return name
	}
	return string(id)
}

// resolveBarrierStrategyID resolves the canonical strategy ID to use for the
// barrier. Priority:
//  1. The --strategy flag, mapped through strategyFlagToID.
//  2. The strategy recorded in an existing sealed root key blob.
//  3. Auto-detect: TPM 2.0 hardware when available, otherwise software.
//
// When it is not known whether there is a root key blob, no strategy is chosen
// and the error of checkBarrierInitialized is returned.
//
// The hardware-first auto-detect matches the GUI's bestStrategy selection
// and the documented preference order (tpm2, pkcs11, software).
func resolveBarrierStrategyID(dataDir string) (xkms.StrategyID, error) {
	if barrierStrategy != "" {
		id, ok := strategyFlagToID[barrierStrategy]
		if !ok {
			return "", &BarrierError{
				Operation: "validate_strategy",
				Message:   fmt.Sprintf("unknown strategy %q, valid values: %s", barrierStrategy, strings.Join(validStrategyNames, ", ")),
			}
		}
		return id, nil
	}

	initialized, err := checkBarrierInitialized(dataDir)
	if err != nil {
		return "", err
	}
	if initialized {
		id, err := readBarrierStrategy(dataDir)
		if err != nil {
			return "", &BarrierError{
				Operation: "read_strategy",
				Err:       err,
			}
		}
		return id, nil
	}

	// Auto-detect: prefer hardware-backed sealing when a TPM is present.
	if sealer, closer := probeTPMSealer(slog.Default(), dataDir, barrierTPMDevice); sealer != nil {
		if err := closer.Close(); err != nil {
			slog.Default().Debug("barrier: failed to close TPM probe connection", "error", err)
		}
		return xkms.StrategyTPM2, nil
	}
	return xkms.StrategyPassphrase, nil
}

// assembleBarrierStrategy constructs the sealing strategy for the given
// canonical ID. When the strategy holds hardware resources (TPM), the
// returned io.Closer releases them; it is nil for software strategies.
func assembleBarrierStrategy(id xkms.StrategyID, dataDir string) (xkms.SealingStrategy, io.Closer, error) {
	switch id {
	case xkms.StrategyPassphrase:
		return xkms.NewSoftwareSealStrategy(), nil, nil
	case xkms.StrategyTPM2:
		sealer, closer := probeTPMSealer(slog.Default(), dataDir, barrierTPMDevice)
		if sealer == nil {
			return nil, nil, &BarrierError{
				Operation: "assemble_strategy",
				Message:   "tpm2 strategy unavailable: no usable TPM 2.0 device",
			}
		}
		return xkms.NewTPM2Strategy(sealer, nil), closer, nil
	case xkms.StrategyPKCS11:
		return buildPKCS11BarrierStrategy(context.Background(), dataDir, barrierTPMDevice)
	case xkms.StrategyAWSKMS, xkms.StrategyGCPKMS, xkms.StrategyAzureKV, xkms.StrategyVault:
		return buildCloudKMSBarrierStrategy(context.Background(), id, dataDir)
	default:
		return nil, nil, &BarrierError{
			Operation: "assemble_strategy",
			Message:   fmt.Sprintf("unsupported strategy %q", id),
		}
	}
}

// assembleCloudKMSStrategy builds the sealing strategy of a cloud KMS backend.
// The backend does not close the metadata storage it was given, so the
// returned io.Closer closes the backend and then the storage. Both are closed
// here when the strategy cannot be built.
func assembleCloudKMSStrategy(ctx context.Context, id xkms.StrategyID, store xkms.StoreType, backend xkms.KeyProvider, metaStorage io.Closer) (xkms.SealingStrategy, io.Closer, error) {
	closer := barrierClosers{backend, metaStorage}
	strategy, err := xkms.BuildCloudKMSStrategy(ctx, id, store, backend)
	if err != nil {
		return nil, nil, &BarrierError{Operation: "build_strategy", Err: errors.Join(err, closer.Close())}
	}
	return strategy, closer, nil
}

// barrierClosers closes all its members in order and joins their errors.
type barrierClosers []io.Closer

// Close closes every member, also after one of them failed.
func (c barrierClosers) Close() error {
	var err error
	for _, closer := range c {
		err = errors.Join(err, closer.Close())
	}
	return err
}

// makeBarrierStorage makes the barrier's storage in dataDir, also when the
// login store of `xkey auth login` is there already, and refuses a directory
// that holds anything else. It does nothing when dataDir does not exist.
func makeBarrierStorage(dataDir string) error {
	err := xhome.MakeStorage(dataDir, func() error {
		backend, err := xkms.NewFileStorageBackend(dataDir)
		if err != nil {
			return err
		}
		return backend.Close()
	})
	if err != nil {
		return &BarrierError{
			Operation: "create_storage",
			Err:       err,
		}
	}
	return nil
}

// openBarrierStorage opens the file storage of a barrier. Tests replace it.
var openBarrierStorage = xkms.NewFileStorageBackend

// newBarrier builds a barrier over its storage. Tests replace it.
var newBarrier = xkms.NewBarrier

// createBarrier creates a Barrier instance from the resolved data directory
// and strategy preference. The dataDir is used directly as the storage root,
// matching the GUI and extension serve barrier layout.
//
// The returned io.Closer releases hardware resources held by the assembled
// strategy (e.g. the TPM transport) and may be nil for software strategies.
// Callers must close it after closing the barrier.
func createBarrier(dataDir string) (_ *xkms.Barrier, _ io.Closer, err error) {
	backend, err := openBarrierStorage(dataDir)
	if err != nil {
		return nil, nil, &BarrierError{
			Operation: "create_storage",
			Err:       err,
		}
	}
	// The barrier owns the backend once it is built; until then a failure
	// closes it here.
	defer func() {
		if err != nil {
			err = errors.Join(err, backend.Close())
		}
	}()

	stratID, err := resolveBarrierStrategyID(dataDir)
	if err != nil {
		return nil, nil, err
	}

	strategy, closer, err := assembleBarrierStrategy(stratID, dataDir)
	if err != nil {
		return nil, nil, err
	}

	config := xkms.BarrierConfig{
		RootKeyPath:     defaultBarrierRootKeyPath,
		PreferenceOrder: []xkms.StrategyID{stratID},
	}

	barrier, err := newBarrier(
		slog.Default(),
		backend,
		config,
		strategy,
	)
	if err != nil {
		if closer != nil {
			if cerr := closer.Close(); cerr != nil {
				err = errors.Join(err, cerr)
			}
		}
		return nil, nil, &BarrierError{
			Operation: "create_barrier",
			Err:       err,
		}
	}

	return barrier, closer, nil
}

// barrierStdinMu guards barrierStdin and barrierStdinReader.
var barrierStdinMu sync.Mutex

// barrierStdin is the source of piped barrier password input. It is a
// variable so tests can substitute a deterministic reader; production
// always reads os.Stdin.
var barrierStdin io.Reader = os.Stdin

// barrierStdinReader is a shared buffered reader over barrierStdin. A
// single reader is used for the whole process because bufio reads ahead:
// constructing a fresh reader per prompt would discard input the previous
// reader had already buffered, silently losing the confirmation line.
var barrierStdinReader *bufio.Reader

// barrierInputIsTerminal reports whether the barrier password can be
// prompted for interactively. It is a variable so tests can exercise both
// the terminal and the piped-stdin branches.
var barrierInputIsTerminal = func() bool {
	return term.IsTerminal(int(os.Stdin.Fd()))
}

// getBarrierStdinReader returns the shared buffered reader for piped stdin.
func getBarrierStdinReader() *bufio.Reader {
	barrierStdinMu.Lock()
	defer barrierStdinMu.Unlock()
	if barrierStdinReader == nil {
		barrierStdinReader = bufio.NewReader(barrierStdin)
	}
	return barrierStdinReader
}

// setBarrierStdin points piped barrier input at r, discarding any data
// buffered from the previous source, and returns a function that restores
// the previous source. Only tests call it.
func setBarrierStdin(r io.Reader) func() {
	barrierStdinMu.Lock()
	previous := barrierStdin
	barrierStdin = r
	barrierStdinReader = nil
	barrierStdinMu.Unlock()

	return func() {
		barrierStdinMu.Lock()
		barrierStdin = previous
		barrierStdinReader = nil
		barrierStdinMu.Unlock()
	}
}

// readBarrierLineFromPipedStdin reads a single line from the shared piped
// stdin reader.
//
// Both \n and a preceding \r are trimmed: CRLF input (a Windows console, or
// a CRLF file/here-doc piped in) would otherwise seal the barrier with a
// password carrying a trailing carriage return that can never be re-entered
// from a terminal, permanently locking the barrier.
func readBarrierLineFromPipedStdin() (string, error) {
	reader := getBarrierStdinReader()
	line, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", &BarrierError{Operation: "read_password", Err: err}
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// readBarrierPassword reads a password from terminal or piped stdin.
func readBarrierPassword(out io.Writer, prompt string) (string, error) {
	if barrierInputIsTerminal() {
		_, _ = fmt.Fprint(out, prompt)
		password, err := term.ReadPassword(int(os.Stdin.Fd()))
		_, _ = fmt.Fprintln(out)
		if err != nil {
			return "", &BarrierError{Operation: "read_password", Err: err}
		}
		if len(password) == 0 {
			return "", ErrBarrierPasswordEmpty
		}
		return string(password), nil
	}

	// Read from piped stdin for automation.
	password, err := readBarrierLineFromPipedStdin()
	if err != nil {
		return "", err
	}
	if password == "" {
		return "", ErrBarrierPasswordEmpty
	}
	return password, nil
}

// readAndConfirmBarrierPassword reads and confirms a password.
func readAndConfirmBarrierPassword(out io.Writer) (string, error) {
	if barrierInputIsTerminal() {
		return readBarrierPasswordFromTerminal(out)
	}
	return readBarrierPasswordFromStdin(out)
}

// readBarrierPasswordFromTerminal reads password securely from terminal with
// confirmation.
func readBarrierPasswordFromTerminal(out io.Writer) (string, error) {
	_, _ = fmt.Fprint(out, "Enter password: ")
	password1, err := term.ReadPassword(int(os.Stdin.Fd()))
	_, _ = fmt.Fprintln(out)
	if err != nil {
		return "", &BarrierError{Operation: "read_password", Err: err}
	}

	_, _ = fmt.Fprint(out, "Confirm password: ")
	password2, err := term.ReadPassword(int(os.Stdin.Fd()))
	_, _ = fmt.Fprintln(out)
	if err != nil {
		return "", &BarrierError{Operation: "read_password", Err: err}
	}

	if !bytes.Equal(password1, password2) {
		return "", ErrBarrierPasswordConfirm
	}

	if len(password1) == 0 {
		return "", ErrBarrierPasswordEmpty
	}

	return string(password1), nil
}

// readBarrierPasswordFromStdin reads password from piped stdin for automation.
func readBarrierPasswordFromStdin(_ io.Writer) (string, error) {
	password1, err := readBarrierLineFromPipedStdin()
	if err != nil {
		return "", err
	}

	password2, err := readBarrierLineFromPipedStdin()
	if err != nil {
		return "", err
	}

	if password1 != password2 {
		return "", ErrBarrierPasswordConfirm
	}

	if password1 == "" {
		return "", ErrBarrierPasswordEmpty
	}

	return password1, nil
}

// barrierRootKeyExists reports whether the sealed root key blob is present in
// the barrier's storage under dataDir. The go-qrdb file engine stores each key
// under a hashed path, so the storage backend is asked rather than the
// filesystem. A data directory that does not exist holds no barrier and is not
// created by the probe.
func barrierRootKeyExists(dataDir string) bool {
	exists, err := probeBarrierRootKey(dataDir)
	if err != nil {
		slog.Default().Debug("barrier: root key probe failed", "dir", dataDir, "error", err)
		return false
	}
	return exists
}

// probeBarrierRootKey is barrierRootKeyExists for a caller that must tell an
// absent barrier (false, nil) from one that could not be looked up (an error).
func probeBarrierRootKey(dataDir string) (bool, error) {
	if _, err := os.Stat(dataDir); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	backend, err := openBarrierStorage(dataDir)
	if err != nil {
		return false, err
	}
	defer closeBarrierProbeBackend(backend, dataDir)

	return backend.Exists(context.Background(), defaultBarrierRootKeyPath)
}

// checkBarrierInitialized is probeBarrierRootKey for the barrier commands: a
// failed lookup is a BarrierError that keeps its cause, so that it is not taken
// for a barrier that was never initialized. A directory that the storage engine
// refuses although it holds only the login store has no barrier yet.
func checkBarrierInitialized(dataDir string) (bool, error) {
	exists, err := probeBarrierRootKey(dataDir)
	if xhome.IsForeignDirError(err) {
		// CheckStorage gets the refusal at hand, so nothing is opened again.
		refusal := err
		err = xhome.CheckStorage(dataDir, func() error { return refusal })
	}
	if err != nil {
		return false, &BarrierError{
			Operation: "check_initialized",
			Message:   "cannot tell whether the barrier is initialized",
			Err:       err,
		}
	}
	return exists, nil
}

// loadBarrierRootKey reads the sealed root key blob from the barrier's storage
// under dataDir.
func loadBarrierRootKey(dataDir string) ([]byte, error) {
	backend, err := openBarrierStorage(dataDir)
	if err != nil {
		return nil, err
	}
	defer closeBarrierProbeBackend(backend, dataDir)
	return backend.Get(context.Background(), defaultBarrierRootKeyPath)
}

// closeBarrierProbeBackend closes a storage backend opened only to inspect the
// root key, logging rather than failing the read it served.
func closeBarrierProbeBackend(backend xkms.StorageBackend, dataDir string) {
	if err := backend.Close(); err != nil {
		slog.Default().Warn("barrier: failed to close storage after root key probe", "dir", dataDir, "error", err)
	}
}
