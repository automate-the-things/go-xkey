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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/automate-the-things/go-xkey/pkg/oidc/aws"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/fsutil"
)

var (
	// ErrAWSTPMNoPlatformSRK indicates a TPM without the key that DPoP keys
	// are made under.
	ErrAWSTPMNoPlatformSRK = errors.New("aws: the TPM has no Platform SRK; run 'xkey tpm install' and then 'xkey tpm srk enroll'")

	// ErrAWSTPMBootStateChanged indicates that the machine no longer boots as
	// it did when the Platform SRK was enrolled. The TPM then uses no key under
	// that SRK, and makes none.
	ErrAWSTPMBootStateChanged = errors.New("aws: the firmware, the Secure Boot state or the kernel changed since the Platform SRK was enrolled, so the TPM refuses its keys; " +
		"enroll the Platform SRK again and then log in again. An enrolled Platform SRK is replaced only by 'xkey tpm clear', 'xkey tpm install' and 'xkey tpm srk enroll', " +
		"and 'xkey tpm clear' destroys every key in the TPM; to keep them, log in again with --dpop-key software")

	// ErrAWSTPMKeyRefused indicates that the TPM works but did not use the key
	// of the session, as after the Platform SRK was replaced.
	ErrAWSTPMKeyRefused = errors.New("aws: the TPM did not use the DPoP key of this session; if this happens again, log in again")

	// ErrAWSTPMTimeout indicates that the TPM did not answer in time.
	ErrAWSTPMTimeout = errors.New("aws: the TPM did not answer in time")

	// ErrAWSTPMUnsupportedHash indicates a request to sign with another hash
	// than SHA-256.
	ErrAWSTPMUnsupportedHash = errors.New("aws: a DPoP key in the TPM signs with SHA-256 only")
)

// awsTPMTimeout bounds one use of the TPM, from opening it to closing it.
const awsTPMTimeout = time.Minute

// awsTPMLoginsDir is the directory, in the data directory, that holds one file
// for each TPM key of a login that no stored session holds: not yet, or no
// longer. The file has the name of the key. It contains the process ID of the
// login that made the key, or awsTPMRetiredNote.
const awsTPMLoginsDir = "oidc-aws-dpop-logins"

// awsTPMRetiredNote is the content of the note of a key that no session holds
// and no login needs any more. It is not a process ID, so the next login
// deletes the key even while the process that wrote the note still runs.
const awsTPMRetiredNote = "retired"

// awsTPMNoteWriteLimit is the age from which the temporary file of a note was
// left by a process that was stopped. Writing a note takes far less time.
const awsTPMNoteWriteLimit = time.Hour

// linuxPIDLimit is the number from which Linux gives no process ID, the
// PID_MAX_LIMIT of a 64-bit kernel. The system says of such a number that there
// is no process, which is no proof that a login ended. The setting
// kernel.pid_max is not used: it can be lowered while a process with a higher
// number runs.
const linuxPIDLimit = 1 << 22

// awsTPMDevice is an open TPM with its key store.
type awsTPMDevice interface {
	TPM() xkms.TrustedPlatformModule
	Keys() xkms.TPMKeyBackend
	Close() error
}

// openAWSTPMDevice opens this host's TPM. Tests replace it to keep one
// simulator over several uses, because each new simulator is another TPM.
var openAWSTPMDevice = func(logger *slog.Logger, dataDir string) (awsTPMDevice, error) {
	return openTPMWithKeyStore(logger, dataDir, "")
}

// awsTPMKeys makes, opens and deletes DPoP keys in this host's TPM. It opens
// the TPM for each use and closes it after, so that a refresh loop does not
// keep the TPM from others between two refreshes.
type awsTPMKeys struct {
	dataDir string
	logger  *slog.Logger

	// mu lets one use at a time reach the TPM.
	mu sync.Mutex

	// unsaved is the name of the login key that no stored session holds.
	unsaved string
}

// newAWSTPMKeys returns the DPoP keys in the TPM that every other xkey command
// uses.
func newAWSTPMKeys() (*awsTPMKeys, error) {
	dataDir, err := resolveDataDir("")
	if err != nil {
		return nil, &aws.KeyUnavailableError{Kind: aws.KeyKindTPM, Cause: err}
	}
	return awsTPMKeysIn(dataDir), nil
}

// awsTPMKeysIn returns the DPoP keys whose key store is in dataDir.
func awsTPMKeysIn(dataDir string) *awsTPMKeys {
	return &awsTPMKeys{dataDir: dataDir, logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
}

// awsTPMKeyAttrs describes the key under name: P-256, for signatures only.
func awsTPMKeyAttrs(name string) *xkms.KeyAttributes {
	return &xkms.KeyAttributes{
		CN:                 name,
		Hash:               crypto.SHA256,
		KeyAlgorithm:       x509.ECDSA,
		KeyType:            xkms.KeyTypeSigning,
		StoreType:          xkms.StoreTPM2,
		SignatureAlgorithm: x509.ECDSAWithSHA256,
		ECCAttributes:      &xkms.ECCAttributes{Curve: elliptic.P256()},
	}
}

// awsTPMUse runs use with the open TPM and returns its result. It gives up
// when ctx ends or after awsTPMTimeout; the TPM may then still finish use, but
// its result is dropped.
func awsTPMUse[T any](ctx context.Context, k *awsTPMKeys, use func(device awsTPMDevice) (T, error)) (T, error) {
	ctx, cancel := context.WithTimeoutCause(ctx, awsTPMTimeout, ErrAWSTPMTimeout)
	defer cancel()

	type outcome struct {
		value T
		err   error
	}
	done := make(chan outcome, 1)
	go func() {
		k.mu.Lock()
		defer k.mu.Unlock()
		var o outcome
		if o.err = ctx.Err(); o.err == nil {
			var device awsTPMDevice
			if device, o.err = openAWSTPMDevice(k.logger, k.dataDir); o.err == nil {
				o.value, o.err = use(device)
				o.err = errors.Join(o.err, device.Close())
			}
		}
		done <- o
	}()
	select {
	case o := <-done:
		return o.value, o.err
	case <-ctx.Done():
		var none T
		return none, context.Cause(ctx)
	}
}

// awsTPMBackend returns the TPM backend, which makes and loads keys under the
// Platform SRK and binds them to the platform policy.
func (k *awsTPMKeys) awsTPMBackend(device awsTPMDevice) (*xkms.TPM2Backend, error) {
	return xkms.NewTPM2BackendWithTPM(&xkms.TPM2BackendExternalConfig{
		TPM:        device.TPM(),
		KeyBackend: device.Keys(),
		Logger:     k.logger,
	})
}

// explainAWSTPMError adds to err the state of the TPM that explains it, or
// otherwise when the TPM is in order.
func explainAWSTPMError(device awsTPMDevice, err, otherwise error) error {
	state, stateErr := device.TPM().State()
	switch {
	case stateErr != nil:
		return errors.Join(err, stateErr)
	case !state.PlatformSRKPresent:
		return &SentinelCauseError{Sentinel: ErrAWSTPMNoPlatformSRK, Cause: err}
	case !state.PlatformSRKPolicyCurrent:
		return &SentinelCauseError{Sentinel: ErrAWSTPMBootStateChanged, Cause: err}
	case otherwise != nil:
		return &SentinelCauseError{Sentinel: otherwise, Cause: err}
	default:
		return err
	}
}

// awsTPMPublicKey returns the public key of signer, which must be on P-256.
func awsTPMPublicKey(signer crypto.Signer) (*ecdsa.PublicKey, error) {
	public, ok := signer.Public().(*ecdsa.PublicKey)
	if !ok || public.Curve != elliptic.P256() {
		return nil, aws.ErrInvalidDPoPPublicKey
	}
	return public, nil
}

// MakeKey implements aws.TPMKeys.
func (k *awsTPMKeys) MakeKey(ctx context.Context, name string) (crypto.MessageSigner, error) {
	if err := k.recordLogin(name); err != nil {
		return nil, err
	}
	public, err := awsTPMUse(ctx, k, func(device awsTPMDevice) (*ecdsa.PublicKey, error) {
		backend, err := k.awsTPMBackend(device)
		if err != nil {
			return nil, explainAWSTPMError(device, err, nil)
		}
		if _, err := backend.GenerateKey(ctx, awsTPMKeyAttrs(name)); err != nil {
			return nil, explainAWSTPMError(device, err, nil)
		}
		signer, err := backend.Signer(ctx, awsTPMKeyAttrs(name))
		if err == nil {
			var public *ecdsa.PublicKey
			if public, err = awsTPMPublicKey(signer); err == nil {
				return public, nil
			}
		}
		return nil, errors.Join(err, device.Keys().Delete(awsTPMKeyAttrs(name)))
	})
	if err != nil {
		// The TPM may still be busy with the key of a use that timed out. Its
		// record stays, so that a later login deletes the key.
		if !errors.Is(err, ErrAWSTPMTimeout) && ctx.Err() == nil {
			err = errors.Join(err, k.forgetLogin(name))
		}
		return nil, err
	}
	k.unsaved = name
	return &awsTPMSigner{keys: k, name: name, public: public}, nil
}

// OpenKey implements aws.TPMKeys.
func (k *awsTPMKeys) OpenKey(ctx context.Context, name string) (crypto.MessageSigner, error) {
	public, err := awsTPMUse(ctx, k, func(device awsTPMDevice) (*ecdsa.PublicKey, error) {
		backend, err := k.awsTPMBackend(device)
		if err != nil {
			return nil, explainAWSTPMError(device, err, nil)
		}
		signer, err := backend.Signer(ctx, awsTPMKeyAttrs(name))
		if err != nil {
			return nil, explainAWSTPMError(device, err, ErrAWSTPMKeyRefused)
		}
		return awsTPMPublicKey(signer)
	})
	if err != nil {
		return nil, err
	}
	return &awsTPMSigner{keys: k, name: name, public: public}, nil
}

// DeleteKey implements aws.TPMKeys. The TPM keeps no part of the key: only the
// two wrapped halves in the key store exist, and they are deleted there. That
// also works for a key that the TPM no longer loads.
func (k *awsTPMKeys) DeleteKey(ctx context.Context, name string) error {
	if !aws.IsTPMKeyName(name) {
		return aws.ErrNotTPMKeyName
	}
	_, err := awsTPMUse(ctx, k, func(device awsTPMDevice) (struct{}, error) {
		return struct{}{}, device.Keys().Delete(awsTPMKeyAttrs(name))
	})
	return err
}

// awsTPMSigner signs with one key in the TPM.
type awsTPMSigner struct {
	keys   *awsTPMKeys
	name   string
	public *ecdsa.PublicKey
}

// Public implements crypto.Signer.
func (s *awsTPMSigner) Public() crypto.PublicKey { return s.public }

// SignMessage implements crypto.MessageSigner.
func (s *awsTPMSigner) SignMessage(random io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	digest := sha256.Sum256(msg)
	return s.Sign(random, digest[:], opts)
}

// Sign implements crypto.Signer.
func (s *awsTPMSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if opts == nil || opts.HashFunc() != crypto.SHA256 {
		return nil, ErrAWSTPMUnsupportedHash
	}
	ctx := context.Background()
	return awsTPMUse(ctx, s.keys, func(device awsTPMDevice) ([]byte, error) {
		backend, err := s.keys.awsTPMBackend(device)
		if err != nil {
			return nil, explainAWSTPMError(device, err, nil)
		}
		signer, err := backend.Signer(ctx, awsTPMKeyAttrs(s.name))
		if err != nil {
			return nil, explainAWSTPMError(device, err, ErrAWSTPMKeyRefused)
		}
		signature, err := signer.Sign(rand.Reader, digest, crypto.SHA256)
		if err != nil {
			return nil, explainAWSTPMError(device, err, ErrAWSTPMKeyRefused)
		}
		return signature, nil
	})
}

// recordLogin notes that no stored session holds the key under name yet, which
// this process made for a login. Other logins leave the key alone while this
// process runs.
func (k *awsTPMKeys) recordLogin(name string) error {
	return k.writeNote(name, strconv.Itoa(os.Getpid()))
}

// writeNote writes the note of the key under name in one step: an empty note
// does not show whether the key is needed.
func (k *awsTPMKeys) writeNote(name, content string) error {
	dir := filepath.Join(k.dataDir, awsTPMLoginsDir)
	write := func() error {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		return fsutil.WriteFileAtomic(filepath.Join(dir, name), []byte(content), 0o600)
	}
	// Another login can remove the empty directory before the file is in it, or
	// the temporary file of a write that was suspended for long.
	err := write()
	for tries := 1; tries < 3 && errors.Is(err, os.ErrNotExist); tries++ {
		err = write()
	}
	return err
}

// forgetLogin removes the note of the key under name, and the directory with
// the last note: 'xkey barrier init' takes no data directory that has other
// files.
func (k *awsTPMKeys) forgetLogin(name string) error {
	dir := filepath.Join(k.dataDir, awsTPMLoginsDir)
	if err := os.Remove(filepath.Join(dir, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	// This fails while the directory has notes of other logins.
	_ = os.Remove(dir)
	return nil
}

// deleteAbandoned deletes the keys whose note is due: the process of the login
// that made the key ended before a session held it, or the key is retired and
// its deletion failed. The key of a login that still runs is left alone, and so
// is every key that a stored session holds, wherever that is stored. A key whose
// note does not show whether it is due is kept, with a warning.
func (k *awsTPMKeys) deleteAbandoned(ctx context.Context, warnings io.Writer) {
	dir := filepath.Join(k.dataDir, awsTPMLoginsDir)
	entries, err := os.ReadDir(dir)
	if err != nil {
		// A file in the place of the directory holds no notes either.
		if !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR) {
			_, _ = fmt.Fprintf(warnings, "Warning: failed to look for DPoP keys of unfinished logins: %v\n", err)
		}
		return
	}
	for _, entry := range entries {
		name := entry.Name()
		if !aws.IsTPMKeyName(name) {
			k.removeOldNoteWrite(entry)
			continue
		}
		note := filepath.Join(dir, name)
		due, err := isAWSTPMNoteDue(note)
		// A note that is gone since the directory was read is not due: its login
		// may have stored the session that holds the key. That login can also
		// have ended since its note was read, so this comes after the check.
		if _, statErr := os.Lstat(note); errors.Is(statErr, os.ErrNotExist) {
			continue
		}
		switch {
		case err != nil:
			_, _ = fmt.Fprintf(warnings, "Warning: kept the DPoP key %s, because its note does not show whether a login needs it: %v\n", name, err)
		case due:
			k.deleteLoginKey(ctx, name, warnings)
		}
	}
}

// isAWSTPMNoteDue reports whether no login needs the key of the note in file any
// more. The error names the file and says why the note does not show that.
func isAWSTPMNoteDue(file string) (bool, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return false, err
	}
	content := strings.TrimSpace(string(data))
	if content == awsTPMRetiredNote {
		return true, nil
	}
	// A process ID has 32 bits. The system would cut a longer number, and so
	// answer for another process.
	pid, err := strconv.ParseInt(content, 10, 32)
	if err != nil || pid <= 0 || (runtime.GOOS == "linux" && pid >= linuxPIDLimit) {
		return false, fmt.Errorf("%s has no valid process ID and does not say %q", file, awsTPMRetiredNote)
	}
	process, err := os.FindProcess(int(pid))
	if err == nil {
		err = process.Signal(syscall.Signal(0))
	}
	ended, err := awsTPMLoginEnded(err)
	if err != nil {
		return false, fmt.Errorf("%s: failed to look for process %d: %w", file, pid, err)
	}
	return ended, nil
}

// awsTPMLoginEnded reports whether the process of a login has ended. probe is
// the result of sending it the signal 0. A process that this user may not
// signal runs. Any other failure is returned, because it does not answer the
// question.
func awsTPMLoginEnded(probe error) (bool, error) {
	switch {
	case probe == nil, errors.Is(probe, os.ErrPermission):
		return false, nil
	case errors.Is(probe, os.ErrProcessDone), errors.Is(probe, syscall.ESRCH):
		return true, nil
	default:
		return false, probe
	}
}

// removeOldNoteWrite removes entry if it is the temporary file of a note that a
// stopped process left, and the directory of the notes if it is then empty. The
// name of the file is the one that fsutil.WriteFileAtomic gives it. A failure
// does no harm: the next login tries again.
func (k *awsTPMKeys) removeOldNoteWrite(entry os.DirEntry) {
	name, hidden := strings.CutPrefix(entry.Name(), ".")
	key, random, _ := strings.Cut(name, ".")
	if !hidden || !aws.IsTPMKeyName(key) || !strings.HasSuffix(random, ".tmp") {
		return
	}
	if info, err := entry.Info(); err != nil || time.Since(info.ModTime()) < awsTPMNoteWriteLimit {
		return
	}
	_ = k.forgetLogin(entry.Name())
}

// deleteLoginKey deletes the key under name and the note of its login. A key
// that cannot be deleted is named in a warning and keeps its note, so that the
// next login tries again. The key store reports no error for a key it does not
// have, so the note of a key that is already gone is removed too.
func (k *awsTPMKeys) deleteLoginKey(ctx context.Context, name string, warnings io.Writer) {
	err := k.DeleteKey(ctx, name)
	if err == nil {
		err = k.forgetLogin(name)
	}
	if err != nil {
		_, _ = fmt.Fprintf(warnings, "Warning: failed to delete the DPoP key %s from the TPM: %v\n", name, err)
	}
}

// deleteRetiredKey deletes the key under name, which no session holds and no
// login needs any more. It notes that first, so that the next login tries again
// if this deletion fails. A note that cannot be written does not stop the
// deletion.
func (k *awsTPMKeys) deleteRetiredKey(ctx context.Context, name string, warnings io.Writer) {
	noteErr := k.writeNote(name, awsTPMRetiredNote)
	if noteErr == nil {
		k.deleteLoginKey(ctx, name, warnings)
		return
	}
	if err := k.DeleteKey(ctx, name); err != nil {
		_, _ = fmt.Fprintf(warnings, "Warning: failed to delete the DPoP key %s from the TPM: %v\n", name, errors.Join(err, noteErr))
		return
	}
	// The write can have failed after the note was in its place.
	_ = k.forgetLogin(name)
}

// discardUnsaved deletes the login key unless a stored session holds it.
func (k *awsTPMKeys) discardUnsaved(ctx context.Context, warnings io.Writer) {
	if k.unsaved == "" {
		return
	}
	k.deleteRetiredKey(ctx, k.unsaved, warnings)
	k.unsaved = ""
}
