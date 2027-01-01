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

package services

import (
	"context"
	"encoding/base64"
	"errors"
	"io/fs"
	"log/slog"
	"sync"

	"github.com/jeremyhahn/go-xkms/sdk/go/fsutil"
)

// Auto-unseal service errors.
var (
	// ErrAutoUnsealTPMNotAvailable indicates the TPM is not present or cannot seal.
	ErrAutoUnsealTPMNotAvailable = errors.New("auto_unseal: TPM not available")

	// ErrAutoUnsealNotConfigured indicates auto-unseal has not been configured.
	ErrAutoUnsealNotConfigured = errors.New("auto_unseal: not configured")

	// ErrAutoUnsealSealFailed indicates the seal operation failed.
	ErrAutoUnsealSealFailed = errors.New("auto_unseal: failed to seal passphrase")

	// ErrAutoUnsealUnsealFailed indicates the unseal operation failed.
	ErrAutoUnsealUnsealFailed = errors.New("auto_unseal: failed to unseal passphrase")

	// ErrAutoUnsealInvalidPassphrase indicates the passphrase does not meet requirements.
	ErrAutoUnsealInvalidPassphrase = errors.New("auto_unseal: invalid passphrase")

	// ErrAutoUnsealMountFailed indicates the volume mount operation failed.
	ErrAutoUnsealMountFailed = errors.New("auto_unseal: failed to mount volume")

	// ErrAutoUnsealAlreadyMounted indicates the volume is already mounted.
	ErrAutoUnsealAlreadyMounted = errors.New("auto_unseal: volume already mounted")

	// ErrAutoUnsealConfigFuncNil indicates the config function has not been set.
	ErrAutoUnsealConfigFuncNil = errors.New("auto_unseal: config function not set")

	// ErrAutoUnsealConfigSaveFuncNil indicates the config save function has not been set.
	ErrAutoUnsealConfigSaveFuncNil = errors.New("auto_unseal: config save function not set")

	// ErrAutoUnsealResealFailed indicates the re-seal operation failed.
	ErrAutoUnsealResealFailed = errors.New("auto_unseal: failed to re-seal passphrase")

	// errAutoUnsealConfigUncertain indicates that saving the configuration
	// failed in a way that does not say which configuration a restart reads,
	// so the old and the new blob are both kept. The error names them.
	errAutoUnsealConfigUncertain = errors.New("auto_unseal: the configuration may or may not be saved")

	// errAutoUnsealOldBlobCleanup indicates that a re-seal is in use, but that
	// the old blob was not deleted cleanly. The error names the old blob.
	errAutoUnsealOldBlobCleanup = errors.New("auto_unseal: the old sealed blob was not deleted cleanly")

	// errAutoUnsealBusy indicates that Enable, Disable or Reseal was refused
	// because another one of them is still running.
	errAutoUnsealBusy = errors.New("auto_unseal: another change of auto-unseal is still running")
)

// autoUnsealMinPassphraseLength is the minimum passphrase length for auto-unseal.
const autoUnsealMinPassphraseLength = 8

// AutoUnsealStatus describes the current state of auto-unseal capability.
type AutoUnsealStatus struct {
	Available  bool   `json:"available"`
	Configured bool   `json:"configured"`
	BlobID     string `json:"blob_id"`
}

// AutoUnsealResult describes the outcome of an auto-unseal operation.
type AutoUnsealResult struct {
	Success bool   `json:"success"`
	Message string `json:"message"`
}

// AutoUnsealService orchestrates sealed auto-unseal for encrypted storage.
// It coordinates between the SealService (seal/unseal via backend registry)
// and StorageService (LUKS volume operations) to provide transparent startup
// unlocking. It alone uses the sealed blobs before the data directory is open,
// and only the one that holds the passphrase.
type AutoUnsealService struct {
	ctx        context.Context
	log        *slog.Logger
	sealSvc    *SealService
	storageSvc *StorageService
	configFunc func() *GUIConfigData
	configSave func(*GUIConfigData) error

	// changing is held by Enable, Disable and Reseal. Each of them replaces
	// the blob the configuration names, so two at once could leave a blob that
	// nothing names, or delete the one in use.
	changing sync.Mutex
}

// NewAutoUnsealService creates a new AutoUnsealService.
func NewAutoUnsealService(sealSvc *SealService, storageSvc *StorageService) *AutoUnsealService {
	return &AutoUnsealService{
		log:        slog.Default().With("component", "auto_unseal"),
		sealSvc:    sealSvc,
		storageSvc: storageSvc,
	}
}

// SetContext is called by the Wails startup lifecycle hook.
func (s *AutoUnsealService) SetContext(ctx context.Context) {
	s.ctx = ctx
}

// SetConfigFunc sets the function used to retrieve the current GUI configuration.
func (s *AutoUnsealService) SetConfigFunc(fn func() *GUIConfigData) {
	s.configFunc = fn
}

// SetConfigSaveFunc sets the function used to persist GUI configuration changes.
func (s *AutoUnsealService) SetConfigSaveFunc(fn func(*GUIConfigData) error) {
	s.configSave = fn
}

// storeOf returns the service that holds the passphrase blob id: the store that
// is readable before the mount or, for a blob an earlier version sealed after
// the data directory was open, the store in that directory. A deletion that did
// not finish goes on in the store it began in.
func (s *AutoUnsealService) storeOf(id string) *SealService {
	store := s.sealSvc.passphraseStore()
	if validateBlobID(id) != nil {
		return store // refused by every use of the store
	}
	_, err := store.loadBlobByID(id)
	if errors.Is(err, ErrSealBlobNotFound) && s.sealSvc.requireReady() == nil && s.sealSvc.holds(id) {
		return s.sealSvc
	}
	return store
}

// GetStatus returns the current auto-unseal status.
func (s *AutoUnsealService) GetStatus() *AutoUnsealStatus {
	status := &AutoUnsealStatus{}

	// Check if the default sealer can seal.
	available, err := s.sealSvc.CanSeal()
	if err != nil {
		s.log.Warn("failed to check whether the default sealer can seal", "error", err)
	}
	status.Available = available

	// Check if auto-unseal is configured via the config.
	if s.configFunc != nil {
		cfg := s.configFunc()
		if cfg != nil && cfg.AutoUnsealEnabled && cfg.AutoUnsealBlobID != "" {
			status.Configured = true
			status.BlobID = cfg.AutoUnsealBlobID
		}
	}

	return status
}

// Enable seals the passphrase with the specified backend, bound to
// tpmPolicy on the tpm2 backend ("platform" or a named policy; the sealed
// passphrase carries no password, so the tpm2 backend refuses an empty
// policy), and stores the configuration for automatic unseal on startup. An
// error that matches ErrAppConfigEventFailed means that auto-unseal is enabled
// and that only the audit event of the configuration was not written. Enable
// is refused while another change of auto-unseal is running.
func (s *AutoUnsealService) Enable(passphrase, tpmPolicy, backend string) (*AutoUnsealResult, error) {
	if !s.changing.TryLock() {
		return nil, errAutoUnsealBusy
	}
	defer s.changing.Unlock()

	// Validate passphrase.
	if len(passphrase) < autoUnsealMinPassphraseLength {
		return nil, ErrAutoUnsealInvalidPassphrase
	}

	// Verify sealer can seal.
	canSeal, err := s.sealSvc.CanSeal()
	if !canSeal {
		if err != nil {
			// Keep the underlying reason (e.g. TPM communication failure)
			// reachable alongside the sentinel, rather than discarding it.
			return nil, &SentinelCauseError{Sentinel: ErrAutoUnsealTPMNotAvailable, Cause: err}
		}
		return nil, ErrAutoUnsealTPMNotAvailable
	}

	// Verify config functions are set.
	if s.configFunc == nil {
		return nil, ErrAutoUnsealConfigFuncNil
	}
	if s.configSave == nil {
		return nil, ErrAutoUnsealConfigSaveFuncNil
	}

	// Base64-encode the passphrase and seal it via the SealService.
	b64Passphrase := base64.StdEncoding.EncodeToString([]byte(passphrase))

	req := &SealRequest{
		Label:     "auto-unseal-passphrase",
		Data:      b64Passphrase,
		TPMPolicy: tpmPolicy,
		Backend:   backend,
	}

	store := s.sealSvc.passphraseStore()
	entry, err := store.sealData(req)
	if err != nil {
		s.log.Error("failed to seal passphrase for auto-unseal", "error", err)
		return nil, errors.Join(ErrAutoUnsealSealFailed, err)
	}

	// Update and save configuration.
	cfg := s.configFunc()
	updated := *cfg
	updated.AutoUnsealEnabled = true
	updated.AutoUnsealBlobID = entry.ID
	updated.AutoUnsealTPMPolicy = tpmPolicy
	updated.AutoUnsealBackend = backend

	if err := s.configSave(&updated); err != nil {
		if errors.Is(err, ErrAppConfigEventFailed) {
			// The saved configuration names the blob, so it stays.
			return nil, err
		}
		return nil, s.rollBackUnsaved(store, cfg.AutoUnsealBlobID, entry, err)
	}

	s.log.Info("auto-unseal enabled", "blob_id", entry.ID)

	return &AutoUnsealResult{
		Success: true,
		Message: "auto-unseal enabled",
	}, nil
}

// Disable deletes the sealed blob and removes the auto-unseal configuration.
// If the blob cannot be deleted, the configuration keeps its ID, so Disable
// can be tried again. A blob that does not exist, or an ID that no blob can
// have, leaves only the configuration to remove. Once the blob is gone the
// configuration is removed even if Disable returns an error, for example that
// the audit event was not written or that the blob's TPM object is left.
func (s *AutoUnsealService) Disable() error {
	if !s.changing.TryLock() {
		return errAutoUnsealBusy
	}
	defer s.changing.Unlock()

	if s.configFunc == nil {
		return ErrAutoUnsealConfigFuncNil
	}
	if s.configSave == nil {
		return ErrAutoUnsealConfigSaveFuncNil
	}

	cfg := s.configFunc()
	if cfg == nil || cfg.AutoUnsealBlobID == "" {
		return ErrAutoUnsealNotConfigured
	}

	blobID := cfg.AutoUnsealBlobID

	// Delete the sealed blob.
	gone, err, auditErr := s.storeOf(blobID).deleteBlob(blobID)
	switch {
	case !gone:
		s.log.Error("failed to delete auto-unseal blob, keeping config",
			"blob_id", blobID, "error", err)
		return errors.Join(err, auditErr)
	case errors.Is(err, ErrSealBlobNotFound), errors.Is(err, ErrSealInvalidBlobID):
		s.log.Warn("auto-unseal blob does not exist, clearing config",
			"blob_id", blobID, "error", err)
		err = nil
	case err != nil:
		s.log.Error("auto-unseal blob not deleted cleanly, clearing config",
			"blob_id", blobID, "error", err)
	}
	// The blob is gone, so what else failed must not keep the configuration.
	deleteErr := errors.Join(err, auditErr)

	// Clear config fields.
	updated := *cfg
	updated.AutoUnsealEnabled = false
	updated.AutoUnsealBlobID = ""
	updated.AutoUnsealTPMPolicy = ""
	updated.AutoUnsealBackend = ""

	if err := s.configSave(&updated); err != nil {
		if deleteErr != nil {
			return errors.Join(deleteErr, err)
		}
		return err
	}

	s.log.Info("auto-unseal disabled", "blob_id", blobID)
	return deleteErr
}

// TryAutoUnseal attempts to unseal the passphrase and unlock the volume.
// It returns a result indicating success or the reason for failure.
// This method does not return an error for expected conditions (not configured,
// already mounted) so the caller can use the result directly.
func (s *AutoUnsealService) TryAutoUnseal() *AutoUnsealResult {
	// Check if auto-unseal is configured.
	if s.configFunc == nil {
		return &AutoUnsealResult{
			Success: false,
			Message: ErrAutoUnsealNotConfigured.Error(),
		}
	}

	cfg := s.configFunc()
	if cfg == nil || !cfg.AutoUnsealEnabled || cfg.AutoUnsealBlobID == "" {
		return &AutoUnsealResult{
			Success: false,
			Message: ErrAutoUnsealNotConfigured.Error(),
		}
	}

	// Check if volume is already mounted.
	status, err := s.storageSvc.GetStatus()
	if err == nil && status != nil && status.IsMounted {
		return &AutoUnsealResult{
			Success: true,
			Message: ErrAutoUnsealAlreadyMounted.Error(),
		}
	}

	// Unseal the passphrase (auto-unseal blobs do not use password policy).
	b64Passphrase, err := s.storeOf(cfg.AutoUnsealBlobID).unsealData(cfg.AutoUnsealBlobID, "")
	if err != nil {
		s.log.Error("auto-unseal: failed to unseal passphrase",
			"blob_id", cfg.AutoUnsealBlobID, "error", err)
		return &AutoUnsealResult{
			Success: false,
			Message: ErrAutoUnsealUnsealFailed.Error(),
		}
	}

	// Decode the base64-encoded passphrase.
	passphraseBytes, err := base64.StdEncoding.DecodeString(b64Passphrase)
	if err != nil {
		s.log.Error("auto-unseal: failed to decode passphrase", "error", err)
		return &AutoUnsealResult{
			Success: false,
			Message: ErrAutoUnsealUnsealFailed.Error(),
		}
	}

	// Unlock the volume.
	if err := s.storageSvc.UnlockVolume(string(passphraseBytes)); err != nil {
		s.log.Error("auto-unseal: failed to unlock volume", "error", err)
		return &AutoUnsealResult{
			Success: false,
			Message: ErrAutoUnsealMountFailed.Error(),
		}
	}

	s.log.Info("auto-unseal: volume unlocked successfully")
	return &AutoUnsealResult{
		Success: true,
		Message: "volume unlocked via auto-unseal",
	}
}

// Reseal re-seals the auto-unseal passphrase under its TPM policy. For
// the built-in platform policy this re-binds it to the current platform
// PCR, so it is called during shutdown to keep the seal valid for the next
// boot; an object under a named policy follows that policy's updates and is
// unaffected.
//
// The method creates the new sealed blob first and only deletes the
// old one after the config update succeeds, so a failure at any earlier
// step leaves the previous seal intact. An error that matches
// errAutoUnsealOldBlobCleanup means that the new seal is in use and that
// the old blob, or something of it, is left.
func (s *AutoUnsealService) Reseal() error {
	if !s.changing.TryLock() {
		return errAutoUnsealBusy
	}
	defer s.changing.Unlock()

	if s.configFunc == nil {
		return ErrAutoUnsealConfigFuncNil
	}
	if s.configSave == nil {
		return ErrAutoUnsealConfigSaveFuncNil
	}

	cfg := s.configFunc()
	if cfg == nil || !cfg.AutoUnsealEnabled || cfg.AutoUnsealBlobID == "" {
		return ErrAutoUnsealNotConfigured
	}

	oldBlobID := cfg.AutoUnsealBlobID

	// Unseal the current passphrase.
	oldStore := s.storeOf(oldBlobID)
	b64Passphrase, err := oldStore.unsealData(oldBlobID, "")
	if err != nil {
		s.log.Error("reseal: failed to unseal current passphrase",
			"blob_id", oldBlobID, "error", err)
		return errors.Join(ErrAutoUnsealResealFailed, err)
	}

	// Re-seal under the same policy (creates a new blob).
	req := &SealRequest{
		Label:     "auto-unseal-passphrase",
		Data:      b64Passphrase,
		TPMPolicy: cfg.AutoUnsealTPMPolicy,
		Backend:   cfg.AutoUnsealBackend,
	}
	store := s.sealSvc.passphraseStore()
	entry, err := store.sealData(req)
	if err != nil {
		s.log.Error("reseal: failed to create new sealed blob", "error", err)
		return errors.Join(ErrAutoUnsealResealFailed, err)
	}

	// Update config to point to the new blob.
	updated := *cfg
	updated.AutoUnsealBlobID = entry.ID
	saveErr := s.configSave(&updated)
	if saveErr != nil && !errors.Is(saveErr, ErrAppConfigEventFailed) {
		return s.rollBackUnsaved(store, oldBlobID, entry, saveErr)
	}

	// The saved configuration names the new blob, also if only its audit
	// event failed; now it is safe to delete the old one.
	_, err, auditErr := oldStore.deleteBlob(oldBlobID)
	if errors.Is(err, ErrSealBlobNotFound) {
		err = nil
	}
	if cleanErr := errors.Join(err, auditErr); cleanErr != nil {
		s.log.Warn("reseal: old blob not deleted cleanly",
			"blob_id", oldBlobID, "error", cleanErr)
		return errors.Join(saveErr, &SentinelCauseError{
			Sentinel: errAutoUnsealOldBlobCleanup,
			Cause:    &WrappedError{Msg: oldBlobID, Err: cleanErr},
		})
	}

	s.log.Info("reseal: auto-unseal blob refreshed",
		"old_id", oldBlobID, "new_id", entry.ID)
	return saveErr
}

// rollBackUnsaved deletes the new blob entry from store after the configuration
// that names it was not saved because of saveErr. It returns saveErr, joined with
// the error of the deletion if that fails. If the configuration may be saved
// all the same, it keeps the new blob, and the error names it and the old one.
func (s *AutoUnsealService) rollBackUnsaved(store *SealService, oldBlobID string, entry *SealedBlobEntry, saveErr error) error {
	if s.configMayBeSaved(entry.ID, saveErr) {
		s.log.Error("configuration may or may not be saved, keeping both blobs",
			"old_id", oldBlobID, "new_id", entry.ID, "error", saveErr)
		kept := "kept the new blob " + entry.ID
		if oldBlobID != "" {
			kept += " and the old blob " + oldBlobID
		}
		return &SentinelCauseError{
			Sentinel: errAutoUnsealConfigUncertain,
			Cause:    &WrappedError{Msg: kept, Err: saveErr},
		}
	}
	if err := store.rollBackBlob(entry); err != nil {
		s.log.Error("failed to clean up sealed blob after config save error",
			"blob_id", entry.ID, "error", err)
		return errors.Join(saveErr, err)
	}
	return saveErr
}

// configMayBeSaved reports whether the configuration that names blobID can be
// the visible one although saving it returned saveErr. That is so when it is
// in use, and when the file writer failed and may have renamed the new file
// over the old one before: its error does not tell a failed flush of the
// directory, which comes after the rename, from most earlier failures. Only a
// failed write to the temporary file, such as on a full disk, or a failed
// change of its mode certainly came before.
func (s *AutoUnsealService) configMayBeSaved(blobID string, saveErr error) bool {
	if cfg := s.configFunc(); cfg != nil && cfg.AutoUnsealBlobID == blobID {
		return true
	}
	var notSaved *configNotSavedError
	if errors.As(saveErr, &notSaved) {
		// The audit error says nothing about the configuration file.
		saveErr = notSaved.saveErr
	}
	if !errors.Is(saveErr, fsutil.ErrWriteFile) {
		return false
	}
	var pathErr *fs.PathError
	return !errors.As(saveErr, &pathErr) || (pathErr.Op != "write" && pathErr.Op != "chmod")
}
