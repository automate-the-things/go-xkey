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
	"context"
	"crypto"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"slices"
	"strings"

	"github.com/spf13/cobra"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/pivslot"
	"github.com/automate-the-things/go-xkey/pkg/sharecustody"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/localtpm"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// Errors of share request and of the devices that hold certificate keys.
var (
	// ErrShareRequestMake indicates failure to make the keys or the files.
	ErrShareRequestMake = errors.New("share: failed to make the request")

	// ErrShareTPMUnavailable stops a request on a machine whose TPM has a fault,
	// and one that names a TPM where there is none.
	ErrShareTPMUnavailable = errors.New("share: the TPM can make or seal no key; repair it: a request with --key-backend software needs a TPM that works, or a machine without one")

	// ErrSharePIVSlotTaken refuses a PIV slot that holds a key.
	ErrSharePIVSlotTaken = errors.New("share: the PIV slot holds a key, which is not replaced; name a free one with --piv-slot")

	// ErrShareKeysRemain reports keys of a holding that could not be removed.
	ErrShareKeysRemain = errors.New("share: the keys of the share could not be removed")

	// errShareNoTPM is the state of a machine without a TPM.
	errShareNoTPM = fmt.Errorf("%w: this machine has no TPM", sharecustody.ErrKeyBackendUnavailable)

	// errSharePIVNoKeys refuses the PIV backend that keeps certificates only.
	errSharePIVNoKeys = errors.New("share: the configured PIV backend holds no keys; set piv.backend to software or pkcs11")

	// errShareTokenHasSlots refuses a token on which a key takes a PIV slot.
	errShareTokenHasSlots = errors.New("share: the token keeps its keys in PIV slots; use --key-backend piv")
)

// shareRequestCmd makes the keys of a holder and the two files for the server.
var shareRequestCmd = &cobra.Command{
	Use:   "request <name>",
	Short: "Make the keys and the files that register you as a holder",
	Long: `Make the two keys of a holder under the given name, and the two files that the
administrator of the server registers the holder with:

  - a certificate request, for "barrier officer register --csr-file"
  - the public envelope key, for "barrier officer register --encryption-key-file"

The command prints the suite for --encryption-kem. No private key is in a file or
in the output, and an existing file is never replaced.

The certificate key is made where --key-backend says:

  tpm       in the TPM of this machine
  piv       in a free PIV slot of the backend that the piv settings name
  pkcs11    on the PKCS#11 token that the piv settings name
  software  under the barrier

Without the flag it is the TPM, and software only on a machine that has none. A
token takes its PIN from XKEY_PIV_PKCS11_PIN. The private envelope key is sealed by
the TPM where there is one, and is kept under the barrier.

Examples:
  # Make the keys and the files for the share that will be named ops
  xkey share request ops --csr-file ops.csr --encryption-key-file ops.pub

  # Make the certificate key in PIV slot 9c
  xkey share request ops --key-backend piv --piv-slot 9c \
    --csr-file ops.csr --encryption-key-file ops.pub`,
	Args: cobra.ExactArgs(1),
	RunE: runShareRequest,
}

func init() {
	shareCmd.AddCommand(shareRequestCmd)

	flags := shareRequestCmd.Flags()
	flags.String("csr-file", "", "File to write the certificate request to (required)")
	flags.String("encryption-key-file", "", "File to write the public envelope key to (required)")
	flags.String("key-backend", "", "Where the certificate key is made: tpm, piv, pkcs11 or software (default: the TPM, or software without one)")
	flags.String("piv-slot", string(xkms.PIVSlotAuthentication), "PIV slot for --key-backend piv")
	flags.String("kem", "", "Suite of the envelope key: "+strings.Join(sharecustody.EnvelopeSuites(), ", ")+" (default: the hybrid one)")
	addBarrierPasswordFlags(shareRequestCmd)
	_ = shareRequestCmd.MarkFlagRequired("csr-file")
	_ = shareRequestCmd.MarkFlagRequired("encryption-key-file")
}

// runShareRequest makes the keys and the files. When a step fails, nothing of
// them stays.
func runShareRequest(cmd *cobra.Command, args []string) (err error) {
	name := args[0]
	storage, dataDir, err := openShareBarrier(cmd)
	if err != nil {
		return err
	}
	// A failed close is part of the error until the keys and the files are kept.
	// From there the request is done, and it is a warning.
	kept := false
	closeDevice := func(name string, device io.Closer) {
		closeErr := device.Close()
		switch {
		case closeErr == nil:
		case kept:
			_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "Warning: the keys and the files are kept, but closing %s failed: %v\n", name, closeErr)
		default:
			err = errors.Join(err, closeErr)
		}
	}
	defer closeDevice("the storage", storage)

	tpm := findShareTPM(dataDir)
	defer closeDevice("the TPM", tpm)
	backend, err := chooseShareKeyBackend(commandFlagString(cmd, "key-backend"), tpm)
	if err != nil {
		return err
	}
	slot, err := parsePIVSlot(commandFlagString(cmd, "piv-slot"))
	if err != nil {
		return err
	}

	devices := shareKeyDevices{cmd: cmd, storage: storage, dataDir: dataDir, tpm: tpm, slot: slot}
	cfg, err := devices.config(backend)
	if err != nil {
		return err
	}
	if tpm.fault == nil {
		cfg.Sealer = tpm.keys
	}
	store, err := sharecustody.NewKeyStore(cfg)
	if err != nil {
		return err
	}

	ctx := commandContext(cmd)
	csrPath, keyPath := commandFlagString(cmd, "csr-file"), commandFlagString(cmd, "encryption-key-file")
	files, err := createShareFiles(csrPath, keyPath)
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrShareRequestMake, Cause: err}
	}
	keys, err := store.Make(ctx, name, backend, commandFlagString(cmd, "kem"))
	if err == nil {
		err = writeShareRequest(ctx, store, keys, devices.keyUse(), files)
	}
	auditErr := newShareAuditLogger(storage, dataDir).LogKeyOperation(audit.OpKeyCreated, shareAuditBackend, name, err == nil, err, 0)
	if err = errors.Join(err, auditErr); err != nil {
		err = errors.Join(err, removeShareFiles(files))
		if keys != nil {
			if undoErr := store.Delete(context.WithoutCancel(ctx), name); undoErr != nil {
				err = errors.Join(err, &SentinelCauseError{Sentinel: ErrShareKeysRemain, Cause: undoErr})
			}
		}
		return &SentinelCauseError{Sentinel: ErrShareRequestMake, Cause: err}
	}

	kept = true
	printShareRequest(cmd.OutOrStdout(), keys, csrPath, keyPath)
	return nil
}

// printShareRequest says where the keys are and what the server needs.
func printShareRequest(out io.Writer, keys *sharecustody.HolderKeys, csrPath, keyPath string) {
	class := "classical"
	if sharecustody.IsHybridSuite(keys.Suite) {
		class = "hybrid"
	}
	place := "under the barrier"
	if keys.EnvelopeSealed {
		place = "sealed by the TPM, under the barrier"
	}
	_, _ = fmt.Fprintf(out, "Made the keys of share %q.\n", keys.Name)
	_, _ = fmt.Fprintf(out, "  Certificate key:      %s\n", shareKeyPlace(keys))
	_, _ = fmt.Fprintf(out, "  Envelope key:         %s\n", place)
	_, _ = fmt.Fprintf(out, "  Envelope suite:       %s (%s)\n", keys.Suite, class)
	_, _ = fmt.Fprintf(out, "  Certificate request:  %s\n", csrPath)
	_, _ = fmt.Fprintf(out, "  Public envelope key:  %s\n", keyPath)
	_, _ = fmt.Fprintf(out, "\nGive both files to the administrator of the server, who registers them with:\n"+
		"  barrier officer register --csr-file %s --encryption-key-file %s --encryption-kem %s\n",
		shellQuote(csrPath), shellQuote(keyPath), keys.Suite)
}

// writeShareRequest writes the certificate request and the raw public envelope
// key to files, in this order, and closes them.
func writeShareRequest(ctx context.Context, store *sharecustody.KeyStore, keys *sharecustody.HolderKeys,
	keyUse xkms.QRDBNodeAuditLogger, files []*os.File) error {
	signer, err := store.CertificateSigner(ctx, keys.Name)
	if err != nil {
		return err
	}
	recorder := keyUseRecorder{sink: keyUse, backend: string(keys.KeyBackend)}
	signer = recorder.signer(ctx, signer, sharecustody.KeysPrefix+keys.Name)
	csr, err := pivslot.CreateCSR(signer, xkms.TrustedCASubject{CommonName: keys.Name}, nil)
	if err != nil {
		return err
	}
	for i, data := range [][]byte{csr, keys.EnvelopeKey} {
		if _, err := files[i].Write(data); err != nil {
			return err
		}
		if err := files[i].Close(); err != nil {
			return err
		}
	}
	return nil
}

// createShareFiles creates each file for its owner alone. A file that is there
// is never replaced: it is an error, and the files made before are removed.
func createShareFiles(paths ...string) ([]*os.File, error) {
	var files []*os.File
	for _, path := range paths {
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return nil, errors.Join(err, removeShareFiles(files))
		}
		files = append(files, file)
	}
	return files, nil
}

// removeShareFiles closes and removes the files of createShareFiles.
func removeShareFiles(files []*os.File) error {
	var errs []error
	for _, file := range files {
		if err := file.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
			errs = append(errs, err)
		}
		errs = append(errs, os.Remove(file.Name()))
	}
	return errors.Join(errs...)
}

// shareTPMKeys makes and seals keys in an open TPM.
type shareTPMKeys interface {
	sharecustody.CertificateKeys
	sharecustody.Sealer
	Ready() error
}

// openShareTPM opens the TPM of this machine. It is a variable so that tests
// can say what the machine has.
var openShareTPM = func(dataDir string) (shareTPMKeys, io.Closer, error) {
	device, err := openTPMWithKeyStore(slog.Default(), dataDir, "")
	if err != nil {
		return nil, nil, err
	}
	return sharecustody.NewTPMKeys(device, slog.Default()), device, nil
}

// shareTPM is the TPM of this machine and its state.
type shareTPM struct {
	device io.Closer
	// keys is nil when the TPM is not open.
	keys shareTPMKeys
	// fault is why the TPM can make no key: errShareNoTPM on a machine that
	// has none, nil when it can.
	fault error
}

// findShareTPM opens the TPM. Only the default device that does not exist means
// that the machine has none: a configured one that is missing is a fault.
func findShareTPM(dataDir string) shareTPM {
	keys, device, err := openShareTPM(dataDir)
	if err == nil {
		return shareTPM{device: device, keys: keys, fault: keys.Ready()}
	}
	var missing *localtpm.DeviceError
	if errors.As(err, &missing) && errors.Is(missing, fs.ErrNotExist) && os.Getenv("TPM_DEVICE_PATH") == "" {
		return shareTPM{fault: errShareNoTPM}
	}
	return shareTPM{fault: err}
}

// Close closes the TPM if it is open.
func (t shareTPM) Close() error {
	if t.device == nil {
		return nil
	}
	return t.device.Close()
}

// chooseShareKeyBackend returns the named backend. Without a name it is the
// TPM, and software only on a machine that has none. No backend goes around a
// TPM that has a fault.
func chooseShareKeyBackend(named string, tpm shareTPM) (sharecustody.KeyBackend, error) {
	backend := sharecustody.KeyBackendTPM
	if named != "" {
		var err error
		if backend, err = sharecustody.ParseKeyBackend(named); err != nil {
			return "", err
		}
	} else if errors.Is(tpm.fault, errShareNoTPM) {
		backend = sharecustody.KeyBackendSoftware
	}
	// A TPM with a fault refuses every backend: it has to seal the envelope key.
	if tpm.fault != nil && (backend == sharecustody.KeyBackendTPM || !errors.Is(tpm.fault, errShareNoTPM)) {
		return "", &SentinelCauseError{Sentinel: ErrShareTPMUnavailable, Cause: tpm.fault}
	}
	return backend, nil
}

// shareKeyDevices opens the places that hold certificate keys.
type shareKeyDevices struct {
	cmd     *cobra.Command
	storage xkms.StorageBackend
	dataDir string
	tpm     shareTPM
	slot    xkms.PIVSlot // for a new key
}

// keyUse is where the uses of the keys are recorded.
func (d shareKeyDevices) keyUse() xkms.QRDBNodeAuditLogger {
	return audit.NewSharedKeyUseSink(d.storage, d.dataDir, nil)
}

// config opens the one place that backend names. A place that is not there is
// refused with sharecustody.ErrKeyBackendUnavailable.
func (d shareKeyDevices) config(backend sharecustody.KeyBackend) (sharecustody.KeyStoreConfig, error) {
	cfg := sharecustody.KeyStoreConfig{Storage: d.storage}
	var device sharecustody.CertificateKeys
	var err error
	switch backend {
	case sharecustody.KeyBackendTPM:
		if d.tpm.keys == nil {
			err = d.tpm.fault
		} else {
			device = d.tpm.keys
		}
	case sharecustody.KeyBackendPIV:
		device, err = d.openPIV()
	case sharecustody.KeyBackendPKCS11:
		device, err = d.openToken()
	default:
		return cfg, nil
	}
	if err != nil {
		return cfg, &SentinelCauseError{
			Sentinel: fmt.Errorf("%w: %s", sharecustody.ErrKeyBackendUnavailable, backend),
			Cause:    err,
		}
	}
	cfg.Devices = map[sharecustody.KeyBackend]sharecustody.CertificateKeys{backend: device}
	return cfg, nil
}

// openPIV opens the backend that the PIV settings name. The software one keeps
// its keys in the key store under the barrier that is open here.
func (d shareKeyDevices) openPIV() (sharecustody.CertificateKeys, error) {
	cfg, err := buildPIVConfig(d.cmd)
	if err != nil {
		return nil, err
	}
	switch cfg.Backend {
	case PIVBackendPKCS11:
		if _, err := openShareToken(cfg); err != nil {
			return nil, err
		}
		return sharePIVKeys{backend: string(cfg.Backend), token: cfg.PKCS11Token, slot: d.slot}, nil
	case PIVBackendSoftware:
		datastore, err := xkms.NewStoragePrefixBackend(d.storage, "keys/")
		if err != nil {
			return nil, err
		}
		if err := initSharePIV(cfg.Backend); err != nil {
			return nil, err
		}
		if err := startSoftwareKeyBackend(datastore, d.keyUse()); err != nil {
			return nil, err
		}
		service, err := xkms.Get()
		if err != nil {
			return nil, err
		}
		if err := service.InitPIVBackendResolver(); err != nil {
			return nil, err
		}
		return sharePIVKeys{backend: string(cfg.Backend), slot: d.slot}, nil
	default:
		return nil, errSharePIVNoKeys
	}
}

// openToken opens the PKCS#11 token that the PIV settings name.
func (d shareKeyDevices) openToken() (sharecustody.CertificateKeys, error) {
	cfg, err := buildPIVConfig(d.cmd)
	if err != nil {
		return nil, err
	}
	backend, err := openShareToken(cfg)
	if err != nil {
		return nil, err
	}
	// A new key on such a token would take the slot of another one.
	slots, ok := backend.KeyProvider().(interface{ SlotModel() xkms.PIVSlotModel })
	if ok && slots.SlotModel() != nil {
		return nil, errShareTokenHasSlots
	}
	return shareTokenKeys{backend: backend, token: cfg.PKCS11Token}, nil
}

// initSharePIV starts the PIV manager, which the key backends are resolved
// through. The share commands keep no PIV certificate, so its store is empty.
func initSharePIV(backend PIVBackendType) error {
	daos, err := xkms.NewBackendDAOFactory(xkms.NewStorageMemory())
	if err != nil {
		return err
	}
	store, err := xkms.NewPIVFileBackend(&xkms.PIVFileStorageConfig{DAOs: daos})
	if err != nil {
		return err
	}
	return xkms.InitializePIV(&xkms.PIVManagerConfig{
		Stores: map[string]xkms.PIVCertificateStorage{string(backend): store},
	})
}

// openShareToken opens the PKCS#11 token of cfg. It is a variable so that tests
// can run without a token.
var openShareToken = func(cfg *PIVConfig) (xkms.ServiceBackend, error) {
	switch {
	case cfg.PKCS11Library == "":
		return nil, ErrPIVPKCS11LibraryRequired
	case cfg.PKCS11Token == "":
		return nil, ErrPIVPKCS11TokenRequired
	}
	if err := initSharePIV(PIVBackendPKCS11); err != nil {
		return nil, err
	}
	if err := ensurePKCS11Backend(cfg, slog.Default()); err != nil {
		return nil, err
	}
	return xkms.GetBackend(string(PIVBackendPKCS11))
}

// shareKeyRef is the reference of a certificate key on a token: the label of the
// token, which is empty for the software PIV slots, and the slot or the name of
// the key.
type shareKeyRef struct {
	token, key string
}

// String is the form that is stored.
func (r shareKeyRef) String() string { return url.PathEscape(r.token) + "/" + r.key }

// parseShareKeyRef reads the form of String.
func parseShareKeyRef(ref string) (shareKeyRef, error) {
	escaped, key, ok := strings.Cut(ref, "/")
	token, err := url.PathUnescape(escaped)
	if err != nil || !ok || key == "" {
		return shareKeyRef{}, sharecustody.ErrKeysUnreadable
	}
	return shareKeyRef{token: token, key: key}, nil
}

// shareKeyOn returns the slot or the name in ref, which must be a key on token.
// The key of another token is not there, which does not mean that it is gone.
func shareKeyOn(token, ref string) (string, error) {
	parsed, err := parseShareKeyRef(ref)
	if err != nil {
		return "", err
	}
	if parsed.token != token {
		return "", fmt.Errorf("%w: the key is %s, and the piv settings name another place",
			sharecustody.ErrKeyBackendUnavailable, parsed.place())
	}
	return parsed.key, nil
}

func (r shareKeyRef) place() string {
	if r.token == "" {
		return "in software"
	}
	return fmt.Sprintf("on the token %q", r.token)
}

// shareKeyPlace says where the certificate key of keys is.
func shareKeyPlace(keys *sharecustody.HolderKeys) string {
	ref, err := parseShareKeyRef(keys.KeyRef)
	switch keys.KeyBackend {
	case sharecustody.KeyBackendTPM:
		return "in the TPM"
	case sharecustody.KeyBackendSoftware:
		return "software, under the barrier"
	case sharecustody.KeyBackendPIV:
		if err == nil {
			return fmt.Sprintf("PIV slot %s %s", ref.key, ref.place())
		}
	case sharecustody.KeyBackendPKCS11:
		if err == nil {
			return fmt.Sprintf("%s, named %s", ref.place(), ref.key)
		}
	}
	return string(keys.KeyBackend)
}

// removeShareKeys deletes keys, in the one place that their record names. The
// TPM may delete a key in a state in which it can make none.
func removeShareKeys(cmd *cobra.Command, storage xkms.StorageBackend, dataDir string, keys *sharecustody.HolderKeys) (err error) {
	devices := shareKeyDevices{cmd: cmd, storage: storage, dataDir: dataDir}
	if keys.KeyBackend == sharecustody.KeyBackendTPM {
		devices.tpm = findShareTPM(dataDir)
		defer func() { err = errors.Join(err, devices.tpm.Close()) }()
	}
	cfg, err := devices.config(keys.KeyBackend)
	if err != nil {
		return err
	}
	store, err := sharecustody.NewKeyStore(cfg)
	if err != nil {
		return err
	}
	return store.Delete(commandContext(cmd), keys.Name)
}

// sharePIVKeys makes certificate keys in the PIV slots of an open key backend.
type sharePIVKeys struct {
	backend string
	token   string
	slot    xkms.PIVSlot
}

// signer opens the key in slot. It returns nil for a slot that is positively
// known to hold none.
func (k sharePIVKeys) signer(ctx context.Context, slot xkms.PIVSlot) (crypto.Signer, error) {
	signer, err := pivslot.Signer(ctx, k.backend, slot)
	if errors.Is(err, pivslot.ErrKeyNotFound) {
		return nil, nil
	}
	if errors.Is(err, xkms.ErrBackendKeyNotFound) {
		backend, backendErr := xkms.GetBackend(k.backend)
		if backendErr == nil && pivslot.StatesNoKey(backend, slot) {
			return nil, nil
		}
	}
	return signer, err
}

// MakeKey implements sharecustody.CertificateKeys.
func (k sharePIVKeys) MakeKey(ctx context.Context) (string, crypto.Signer, error) {
	present, err := k.signer(ctx, k.slot)
	if err != nil {
		return "", nil, err
	}
	if present != nil {
		return "", nil, fmt.Errorf("%w: slot %s", ErrSharePIVSlotTaken, k.slot)
	}
	made, err := xkms.GeneratePIVKey(ctx, &transport.GeneratePIVKeyRequest{
		Backend:      k.backend,
		Slot:         string(k.slot),
		Algorithm:    pivAlgorithmToXKMS[PIVAlgorithmECCP256],
		OutputFormat: "public-key",
	})
	if err != nil {
		return "", nil, err
	}
	ref := shareKeyRef{token: k.token, key: string(k.slot)}.String()
	signer, err := k.Signer(ctx, ref)
	if err == nil {
		return ref, signer, nil
	}
	block, _ := pem.Decode(made.PublicKey)
	if block == nil {
		return "", nil, err
	}
	public, parseErr := x509.ParsePKIXPublicKey(block.Bytes)
	if parseErr != nil {
		return "", nil, errors.Join(err, parseErr)
	}
	return "", nil, errors.Join(err, k.DeleteKey(context.WithoutCancel(ctx), ref, public))
}

// Signer implements sharecustody.CertificateKeys.
func (k sharePIVKeys) Signer(ctx context.Context, ref string) (crypto.Signer, error) {
	slot, err := shareKeyOn(k.token, ref)
	if err != nil {
		return nil, err
	}
	return pivslot.Signer(ctx, k.backend, xkms.PIVSlot(slot))
}

// notFound is the answer for a slot that does not hold the key of the share.
// Another token can have the same label, so only the software keys are sure.
func (k sharePIVKeys) notFound() error {
	if k.token == "" {
		return nil
	}
	return fmt.Errorf("%w: %s", sharecustody.ErrTokenUnconfirmed, shareKeyRef{token: k.token}.place())
}

// DeleteKey implements sharecustody.CertificateKeys. The key that is deleted is
// compared itself, because the slot can have another one since the first look.
func (k sharePIVKeys) DeleteKey(ctx context.Context, ref string, public crypto.PublicKey) error {
	key, err := shareKeyOn(k.token, ref)
	if err != nil {
		return err
	}
	slot := xkms.PIVSlot(key)
	signer, err := k.signer(ctx, slot)
	if err != nil {
		return err
	}
	if signer == nil || !publicKeysEqual(signer.Public(), public) {
		return k.notFound()
	}
	attrs, err := pivslot.KeyToDelete(ctx, k.backend, slot)
	if err != nil {
		return err
	}
	backend, err := xkms.GetBackend(k.backend)
	if err != nil {
		return err
	}
	chosen, err := backend.Signer(ctx, attrs)
	if err != nil {
		return err
	}
	if !publicKeysEqual(chosen.Public(), public) {
		return k.notFound()
	}
	return xkms.DeleteKey(ctx, attrs)
}

// shareTokenKeys makes certificate keys on a PKCS#11 token without PIV slots.
type shareTokenKeys struct {
	backend xkms.ServiceBackend
	token   string
}

// shareTokenKeyAttrs describes the certificate key of that name on a token.
func shareTokenKeyAttrs(name string) *xkms.KeyAttributes {
	return &xkms.KeyAttributes{
		CN:                 name,
		Hash:               crypto.SHA256,
		KeyAlgorithm:       x509.ECDSA,
		KeyType:            xkms.KeyTypeSigning,
		StoreType:          xkms.StorePKCS11,
		SignatureAlgorithm: x509.ECDSAWithSHA256,
		ECCAttributes:      &xkms.ECCAttributes{Curve: elliptic.P256()},
	}
}

// MakeKey implements sharecustody.CertificateKeys. The random part of the name
// keeps it apart from every other key on the token.
func (k shareTokenKeys) MakeKey(ctx context.Context) (string, crypto.Signer, error) {
	attrs := shareTokenKeyAttrs("xkey-share-" + rand.Text())
	if _, err := k.backend.GenerateECDSA(ctx, attrs); err != nil {
		return "", nil, err
	}
	signer, err := k.backend.Signer(ctx, attrs)
	if err != nil {
		return "", nil, errors.Join(err, k.backend.DeleteKey(context.WithoutCancel(ctx), attrs))
	}
	return shareKeyRef{token: k.token, key: attrs.CN}.String(), signer, nil
}

// Signer implements sharecustody.CertificateKeys.
func (k shareTokenKeys) Signer(ctx context.Context, ref string) (crypto.Signer, error) {
	name, err := shareKeyOn(k.token, ref)
	if err != nil {
		return nil, err
	}
	return k.backend.Signer(ctx, shareTokenKeyAttrs(name))
}

// DeleteKey implements sharecustody.CertificateKeys. The SDK reports other
// failures as "key not found" too, so the list of the token must agree. Another
// token can have the same label, so a key that is not there is never success.
func (k shareTokenKeys) DeleteKey(ctx context.Context, ref string, public crypto.PublicKey) error {
	name, err := shareKeyOn(k.token, ref)
	if err != nil {
		return err
	}
	unconfirmed := fmt.Errorf("%w: %s", sharecustody.ErrTokenUnconfirmed, shareKeyRef{token: k.token}.place())
	attrs := shareTokenKeyAttrs(name)
	signer, err := k.backend.Signer(ctx, attrs)
	if errors.Is(err, xkms.ErrBackendKeyNotFound) {
		listed, listErr := k.backend.ListKeys(ctx)
		if listErr != nil {
			return errors.Join(err, listErr)
		}
		if !slices.ContainsFunc(listed, func(key *xkms.KeyAttributes) bool { return key.CN == name }) {
			return unconfirmed
		}
	}
	if err != nil {
		return err
	}
	if !publicKeysEqual(signer.Public(), public) {
		return unconfirmed
	}
	return k.backend.DeleteKey(ctx, attrs)
}
