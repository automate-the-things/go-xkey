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

package pairing

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/automate-the-things/go-xkey/internal/tpmparams"
	"github.com/automate-the-things/go-xkey/pkg/truststore"
	xkms "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/jeremyhahn/go-xkms/sdk/go/fsutil"
	"github.com/jeremyhahn/go-xkms/sdk/go/pairingproto"
)

// TPM enrollment defaults.
const (
	// DefaultTPMEnrollerDevice is the Linux TPM resource manager node the
	// enrollment TPM is opened from when no device path is configured.
	DefaultTPMEnrollerDevice = "/dev/tpmrm0"

	// DefaultTPMEnrollerHash is the hash algorithm the enrollment TPM is
	// opened with. TCG-CSR-IDEVID binds the IDevID to the IAK and the IAK to
	// the EK over SHA-256.
	DefaultTPMEnrollerHash = "SHA-256"
)

// defaultTPMEnrollerDevice is DefaultTPMEnrollerDevice by default. It is a
// variable, rather than a direct reference to the constant, so tests can
// exercise the zero-value Device path deterministically instead of depending
// on whether the test host happens to have a real TPM node at that path.
var defaultTPMEnrollerDevice = DefaultTPMEnrollerDevice

// TPMEnrollerCloser is a TPMEnroller that owns an open TPM device handle.
// OpenTPMEnroller returns one; close it when the bridge it was opened for
// shuts down.
type TPMEnrollerCloser interface {
	TPMEnroller
	io.Closer
}

// TPMEnrollerConfig describes how the host TPM is opened for TCG/IDevID
// device enrollment.
type TPMEnrollerConfig struct {
	// Device is the TPM device path, either a character device such as
	// /dev/tpmrm0 or a Unix socket path ending in ".sock" for a software
	// TPM. Empty means DefaultTPMEnrollerDevice.
	Device string

	// Hash is the TPM hash algorithm name. Empty means
	// DefaultTPMEnrollerHash.
	Hash string

	// PlatformPCRBank names the PCR bank the platform policy digest is
	// computed over. Empty means the pkg/tpm2 default, which is correct on
	// every TPM that has its SHA-256 bank allocated — the common case.
	//
	// It is exposed because it is not derived from Hash: a fleet that has
	// disabled the SHA-256 bank fails every EK read while computing the
	// policy digest, and without this there is no way to correct it.
	PlatformPCRBank string

	// StoreDir is the host's persistent TPM store, <dataDir>/tpm. The IAK
	// and IDevID certificates enrollment issues name no NV handle in the
	// pkg/tpm2 defaults, so they are kept there: with it empty the TPM opens
	// with no store and remote.storeEnrollmentCerts cannot store them.
	StoreDir string

	// Logger receives the single startup line that says whether device
	// enrollment is available on this host and, when it is not, why. If nil,
	// slog.Default() is used.
	Logger *slog.Logger
}

// OpenTPMEnroller opens this host's TPM so a Bridge can answer the TCG/IDevID
// enrollment methods, and reports the outcome to the logger exactly once.
//
// Enrollment is optional, so the two ways it can be unavailable are reported
// as errors the caller is expected to tolerate rather than propagate. A
// laptop without a usable TPM must still pair, sync and serve every other
// remote.* method:
//
//   - ErrTPMNotConfigured: this host has no TPM. The device node does not
//     exist, so the fact is logged at INFO — it is a capability this machine
//     does not have, not a fault.
//   - ErrTPMUnavailable: a TPM is present but could not be opened. On Linux
//     this is usually a permissions problem on the device node, so the cause
//     and the path are logged at WARN and the cause travels with the returned
//     error for callers that want to relay it.
//
// In both cases the returned enroller is nil, which is what BridgeConfig.TPM
// expects when enrollment is not available.
func OpenTPMEnroller(config *TPMEnrollerConfig) (TPMEnrollerCloser, error) {
	if config == nil {
		config = &TPMEnrollerConfig{}
	}
	logger := config.Logger
	if logger == nil {
		logger = slog.Default()
	}
	device := config.Device
	if device == "" {
		device = defaultTPMEnrollerDevice
	}
	hash := config.Hash
	if hash == "" {
		hash = DefaultTPMEnrollerHash
	}

	if _, err := os.Stat(device); err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			logger.Info("no TPM on this host; TCG device enrollment is unavailable",
				slog.String("device", device))
			return nil, pairingproto.ErrTPMNotConfigured
		}
		return nil, unreachableTPM(logger, device, err)
	}

	tpm, err := tpmparams.OpenStored(tpmEnrollerParams(device, hash, config.PlatformPCRBank, logger), config.StoreDir, newEnrollerTPM)
	if err != nil {
		// NewTPM2 can hand back a partially initialized TPM alongside its
		// error; leaving it open would hold the device handle for the life of
		// the process.
		if tpm != nil {
			if closeErr := tpm.Close(); closeErr != nil {
				logger.Warn("failed to close partially initialized TPM handle",
					slog.String("device", device),
					slog.String("error", closeErr.Error()))
			}
		}
		return nil, unreachableTPM(logger, device, deviceOpenCause(logger, device, err))
	}

	logger.Info("TPM opened for TCG device enrollment", slog.String("device", device))
	return WithEnrollmentJournal(tpm, config.StoreDir, logger), nil
}

// tpmEnrollerParams are the parameters OpenTPMEnroller opens the TPM at
// device with: the pkg/tpm2 defaults with this device, hash and, when set,
// platform PCR bank. OpenTPMEnroller adds the persistent store of
// TPMEnrollerConfig.StoreDir through internal/tpmparams.OpenStored. "xkey
// device listen" and "xkey device relay" open their attestation TPM, which
// the bridge shares for enrollment, through the same internal/tpmparams.
func tpmEnrollerParams(device, hash, pcrBank string, logger *slog.Logger) *xkms.TPMParams {
	return tpmparams.Host(device, hash, pcrBank, logger)
}

// newEnrollerTPM opens the enrollment TPM. It is xkms.NewTPM2.
var newEnrollerTPM = xkms.NewTPM2

// unreachableTPM logs why a TPM that is present could not be used and returns
// the sentinel with the cause attached.
func unreachableTPM(logger *slog.Logger, device string, cause error) error {
	logger.Warn("this host has a TPM but xkey cannot reach it; TCG device enrollment is unavailable",
		slog.String("device", device),
		slog.String("error", cause.Error()))
	return &pairingproto.SentinelCauseError{Sentinel: pairingproto.ErrTPMUnavailable, Cause: cause}
}

// deviceOpenCause recovers the real reason a device node would not open.
// pkg/tpm2 collapses every open failure into ErrOpeningDevice, which does not
// tell an operator whether the problem is permissions, a busy device or a
// missing driver. Re-stat'ing the node is not enough — the node exists — so
// the open is repeated purely to read the errno, and the handle is closed
// immediately. Every other error is already specific and passes through.
func deviceOpenCause(logger *slog.Logger, device string, err error) error {
	if !errors.Is(err, xkms.ErrTPMOpeningDevice) {
		return err
	}
	probe, probeErr := xkms.OpenTPMDevice(device)
	if probeErr != nil {
		return probeErr
	}
	if closeErr := probe.Close(); closeErr != nil {
		logger.Warn("failed to close TPM device probe handle",
			slog.String("device", device),
			slog.String("error", closeErr.Error()))
	}
	return err
}

// enrollmentJournalFile is the record of a pair write in progress.
const enrollmentJournalFile = "pending.json"

// WithEnrollmentJournal returns tpm with a journal for the enrollment pairs
// that are kept in the TPM store under storeDir. Two certificates cannot be
// written at once, so a process that ends between the two writes leaves the
// new IAK certificate beside the old IDevID one, and nothing in the store
// tells that from a pair. The journal names both pairs until the write is
// done, and the next enrollment puts the old pair back. It also makes
// enrollments of several processes over the same store take turns.
//
// The journal is in a directory of its own beside storeDir, because the
// store reads every file in its own. With an empty storeDir there is no
// store to keep a journal for, and tpm is returned as it is.
func WithEnrollmentJournal(tpm xkms.TrustedPlatformModule, storeDir string, logger *slog.Logger) xkms.TrustedPlatformModule {
	if storeDir == "" {
		return tpm
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &journaledTPM{
		TrustedPlatformModule: tpm,
		dir:                   filepath.Clean(storeDir) + "-enrollment",
		logger:                logger,
	}
}

// journaledTPM is a TPM whose enrollment pair writes are journaled.
type journaledTPM struct {
	xkms.TrustedPlatformModule
	dir    string
	logger *slog.Logger
}

// pairRecord is the journal entry of one pair write: the DER of the pair
// that was stored before and of the pair being stored. An empty member is an
// empty slot.
type pairRecord struct {
	PrevIAK    []byte `json:"prev_iak,omitempty"`
	PrevIDevID []byte `json:"prev_idevid,omitempty"`
	NewIAK     []byte `json:"new_iak"`
	NewIDevID  []byte `json:"new_idevid"`
}

// lockPairWrites takes the turn of this enrollment among the processes that
// share the store.
func (j *journaledTPM) lockPairWrites() (unlock func(), err error) {
	if err := os.MkdirAll(j.dir, 0o700); err != nil {
		return nil, fmt.Errorf("create the enrollment journal directory: %w", err)
	}
	release, err := truststore.LockDir(j.dir)
	if err != nil {
		return nil, fmt.Errorf("lock the enrollment journal: %w", err)
	}
	return func() {
		if err := release(); err != nil {
			j.logger.Warn("failed to unlock the enrollment journal", slog.String("error", err.Error()))
		}
	}, nil
}

// beginPairWrite records both pairs before the first certificate is written.
func (j *journaledTPM) beginPairWrite(prevIAK, prevIDevID, iakCert, idevidCert *x509.Certificate) error {
	record, err := json.Marshal(pairRecord{
		PrevIAK:    certDER(prevIAK),
		PrevIDevID: certDER(prevIDevID),
		NewIAK:     certDER(iakCert),
		NewIDevID:  certDER(idevidCert),
	})
	if err != nil {
		return fmt.Errorf("encode the enrollment journal: %w", err)
	}
	if err := fsutil.WriteFileAtomic(filepath.Join(j.dir, enrollmentJournalFile), record, 0o600); err != nil {
		return fmt.Errorf("write the enrollment journal: %w", err)
	}
	return nil
}

// endPairWrite removes the record once the slots hold one of its two pairs.
// A record that stays is harmless then: the next enrollment finds a whole
// pair in the slots and removes it.
func (j *journaledTPM) endPairWrite() {
	err := os.Remove(filepath.Join(j.dir, enrollmentJournalFile))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		j.logger.Warn("failed to remove the enrollment journal", slog.String("error", err.Error()))
	}
}

// repairPairWrite finds a pair write that was cut off and puts back the pair
// that was stored before it. Slots that hold a whole pair of the record, or
// a certificate somebody else has stored since, are left alone.
func (j *journaledTPM) repairPairWrite() error {
	iakCert, err := storedCert(j.IAKCertificate)
	if err != nil {
		return fmt.Errorf("read the stored IAK certificate: %w", err)
	}
	idevidCert, err := storedCert(j.IDevIDCertificate)
	if err != nil {
		return fmt.Errorf("read the stored IDevID certificate: %w", err)
	}
	iak, idevid := certDER(iakCert), certDER(idevidCert)

	path := filepath.Join(j.dir, enrollmentJournalFile)
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		if (iakCert == nil) != (idevidCert == nil) {
			j.logger.Warn("only one of the two enrollment certificates is stored; an earlier enrollment may have been cut off",
				slog.Bool("iak", iakCert != nil), slog.Bool("idevid", idevidCert != nil))
		}
		return nil
	}
	if err != nil {
		return fmt.Errorf("read the enrollment journal: %w", err)
	}
	var record pairRecord
	if err := json.Unmarshal(data, &record); err != nil {
		j.logger.Warn("the enrollment journal is unreadable; the stored enrollment certificates may not be a pair",
			slog.String("path", path), slog.String("error", err.Error()))
		j.endPairWrite()
		return nil
	}

	whole := (bytes.Equal(iak, record.PrevIAK) && bytes.Equal(idevid, record.PrevIDevID)) ||
		(bytes.Equal(iak, record.NewIAK) && bytes.Equal(idevid, record.NewIDevID))
	ours := (bytes.Equal(iak, record.PrevIAK) || bytes.Equal(iak, record.NewIAK)) &&
		(bytes.Equal(idevid, record.PrevIDevID) || bytes.Equal(idevid, record.NewIDevID))
	if ours && !whole {
		j.logger.Warn("an earlier enrollment was cut off between its two certificates; restoring the previous pair")
		if err := putBackCert(iak, record.PrevIAK, j.ProvisionIAKCert, j.DeleteIAKCertificate); err != nil {
			return fmt.Errorf("repair a cut-off enrollment: restore the previous IAK certificate: %w", err)
		}
		if err := putBackCert(idevid, record.PrevIDevID, j.ProvisionIDevIDCert, j.DeleteIDevIDCertificate); err != nil {
			return fmt.Errorf("repair a cut-off enrollment: restore the previous IDevID certificate: %w", err)
		}
	}
	j.endPairWrite()
	return nil
}

// putBackCert makes a slot that holds current hold prev again.
func putBackCert(
	current, prev []byte,
	store func(hierarchyAuth []byte, cert *x509.Certificate) error,
	remove func(hierarchyAuth []byte) error,
) error {
	if bytes.Equal(current, prev) {
		return nil
	}
	if len(prev) == 0 {
		return remove(nil)
	}
	cert, err := x509.ParseCertificate(prev)
	if err != nil {
		return err
	}
	return store(nil, cert)
}

// certDER returns the DER of cert, and nothing for an empty slot.
func certDER(cert *x509.Certificate) []byte {
	if cert == nil {
		return nil
	}
	return cert.Raw
}
