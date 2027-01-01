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
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"math"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jeremyhahn/go-xkms/sdk/go/fsutil"
	"github.com/jeremyhahn/go-xkms/sdk/go/vaulttoken"

	wailsruntime "github.com/automate-the-things/go-xkey/pkg/gui/wailsrt"
	"github.com/jeremyhahn/go-enclave"

	"github.com/automate-the-things/go-xkey/internal/datadir"
	"github.com/automate-the-things/go-xkey/internal/oathcause"
	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/oath"
	"github.com/automate-the-things/go-xkey/pkg/pwimport"
	"github.com/automate-the-things/go-xkey/pkg/staticpw"
	"github.com/jeremyhahn/go-xkms/sdk/go/transport"
)

// Static password service errors.
var (
	// ErrStaticPWStoreNotSet indicates the store has not been configured.
	ErrStaticPWStoreNotSet = errors.New("staticpw_service: store not configured")

	// ErrStaticPWInvalidID indicates an empty or invalid ID or name was provided.
	ErrStaticPWInvalidID = errors.New("staticpw_service: invalid ID or name")

	// ErrStaticPWInvalidName indicates the name field is required but was empty.
	ErrStaticPWInvalidName = errors.New("staticpw_service: name is required")

	// ErrStaticPWInvalidFolderPath indicates an invalid folder path was provided.
	ErrStaticPWInvalidFolderPath = errors.New("staticpw_service: invalid folder path")

	// ErrStaticPWInvalidExpiresAt indicates the expires_at field could not be parsed.
	ErrStaticPWInvalidExpiresAt = errors.New("staticpw_service: invalid expires_at format")

	// ErrStaticPWReadOnly indicates the entry is read-only and cannot be modified or deleted.
	ErrStaticPWReadOnly = errors.New("staticpw_service: entry is read-only")

	// errStaticPWEntryChanged is returned when no entry has the ID a caller
	// loaded before: the ID depends on the name and the folder, so the entry
	// was renamed, moved or deleted since.
	errStaticPWEntryChanged = fmt.Errorf("staticpw_service: the entry was renamed, moved or deleted; "+
		"load it again and repeat the change: %w", staticpw.ErrPasswordNotFound)

	// errStaticPWEntryEdited is returned when the entry with the ID a caller
	// loaded is not the version it loaded: the entry was edited since, or
	// deleted and created again.
	errStaticPWEntryEdited = errors.New("staticpw_service: the entry was changed or replaced after it was loaded; " +
		"load it again and repeat the change")

	// errStaticPWRenameInterrupted is returned when a folder rename could move
	// or replace entries that an interrupted rename has moved already.
	errStaticPWRenameInterrupted = errors.New("staticpw_service: an earlier folder rename was interrupted")

	// ErrStaticPWNoClient indicates no transport client has been configured.
	ErrStaticPWNoClient = errors.New("staticpw_service: no connected client")

	// ErrStaticPWInvalidAccessMode indicates an invalid access mode string.
	ErrStaticPWInvalidAccessMode = errors.New("staticpw_service: invalid access mode")

	// ErrStaticPWInvalidGenerateLength indicates a non-positive generate length.
	ErrStaticPWInvalidGenerateLength = errors.New("staticpw_service: generate length must be positive")

	// ErrStaticPWImportsShutDown indicates that the app is closing and takes no
	// more password imports.
	ErrStaticPWImportsShutDown = errors.New("staticpw_service: import refused, the app is closing")

	// ErrStaticPWImportsLocked indicates that the data directory is not the one
	// the stores were opened on: the encrypted volume is locked or is being
	// locked, or it was created, replaced or wiped since the app started.
	ErrStaticPWImportsLocked = errors.New("staticpw_service: import refused, the encrypted volume is locked or was replaced; unlock it or restart xKey")

	// ErrStaticPWDataDirLocked indicates that a change was refused before its
	// first write: the data directory is being moved or removed, or it is not
	// the one the store was opened on.
	ErrStaticPWDataDirLocked = errors.New("staticpw_service: nothing was changed: the data directory is being moved or removed, " +
		"or the encrypted volume is locked or was replaced; try again, unlock it or restart xKey")

	// ErrStaticPWClosing indicates that a change was refused before its first
	// write because the app is closing.
	ErrStaticPWClosing = errors.New("staticpw_service: nothing was changed: the app is closing")

	// ErrStaticPWBarrierSealed indicates the barrier is sealed and passwords cannot be accessed.
	ErrStaticPWBarrierSealed = errors.New("staticpw_service: barrier is sealed, unlock required")
)

// algorithmKeySize maps supported encryption algorithm names to their AES key
// sizes in bytes.
var algorithmKeySize = map[string]int{
	"aes-128": 16,
	"aes-192": 24,
	"aes-256": 32,
}

// PasswordStoreStatus is the frontend-facing representation of the password
// store lock/access state.
type PasswordStoreStatus struct {
	AccessMode    string `json:"access_mode"`
	IsLocked      bool   `json:"is_locked"`
	AutoUnsealed  bool   `json:"auto_unsealed"`
	PasswordCount int    `json:"password_count"`
}

// StaticPasswordEntry is the frontend-facing representation of a static password.
type StaticPasswordEntry struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Title           string   `json:"title"`
	Username        string   `json:"username"`
	Password        string   `json:"password"`
	URL             string   `json:"url"`
	MatchPatterns   []string `json:"match_patterns,omitempty"`
	Notes           string   `json:"notes"`
	FolderPath      string   `json:"folder_path"`
	ExpiresAt       string   `json:"expires_at,omitempty"`
	CreatedAt       string   `json:"created_at"`
	UpdatedAt       string   `json:"updated_at"`
	IsExpired       bool     `json:"is_expired"`
	DaysUntilExpiry int      `json:"days_until_expiry"`
	ReadOnly        bool     `json:"read_only"`
}

// AddPasswordParams holds parameters for AddPassword.
type AddPasswordParams struct {
	Name          string   `json:"name"`
	Title         string   `json:"title"`
	Username      string   `json:"username"`
	Password      string   `json:"password"`
	URL           string   `json:"url"`
	MatchPatterns []string `json:"match_patterns,omitempty"`
	Notes         string   `json:"notes"`
	FolderPath    string   `json:"folder_path"`
	ExpiresAt     string   `json:"expires_at"`
	ReadOnly      bool     `json:"read_only"`
}

// UpdatePasswordParams holds parameters for UpdatePassword.
type UpdatePasswordParams struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Title         string   `json:"title"`
	Username      string   `json:"username"`
	Password      string   `json:"password"`
	URL           string   `json:"url"`
	MatchPatterns []string `json:"match_patterns,omitempty"`
	Notes         string   `json:"notes"`
	FolderPath    string   `json:"folder_path"`
	ExpiresAt     string   `json:"expires_at"`
}

// StaticPasswordService exposes static password operations to the frontend.
// It combines local store operations with server-side transport client operations
// for access mode management, locking/unlocking, and password generation.
type StaticPasswordService struct {
	ctx      context.Context
	store    staticpw.Store
	client   atomic.Pointer[transport.Client]
	auditLog atomic.Pointer[audit.Logger]

	// importAccounts receives the OATH accounts of a password import. Nil
	// means there is no OATH store (see SetImportAccountStore).
	importAccounts atomic.Pointer[pwimport.AccountStore]

	// imports ends the password imports before the volume is locked, by hand
	// (see EndImportsOnLock) or at shutdown (see ShutdownPasswordImports).
	imports importGate

	// vaultAuthenticatorOpener opens the FIDO2 authenticator a vault
	// passkey runs on. Nil opens the attached security key over HID (see
	// openVaultAuthenticator); tests set a simulated authenticator.
	vaultAuthenticatorOpener func() (vaultAuthenticator, error)

	// keyLookup resolves the key backends a vault key factor's token is in.
	// Nil uses xKey's running xkms backends; tests set their own.
	keyLookup vaulttoken.Lookup

	// browser holds the browser-extension vault requests awaiting the
	// user's approval (staticpw_vault_bridge.go).
	browser browserVaultBridge

	// changeMu serialises the changes of entries and folders, so that none
	// overlaps with RenameFolder, and guards renameUndo. Every exported method
	// that changes the store holds it; such a method never calls another one.
	// Except for an import, each change also holds the lock of the data directory
	// (see beginChange and holdStore).
	changeMu sync.Mutex

	// renameUndo holds the steps that take back the current rename, or a
	// failed one that could not be taken back yet (see RenameFolder).
	renameUndo []renameStep

	// movedEntries holds the entries that such a rename has moved and that are
	// not back at their old place, and ownCopies the pairs of entries that a
	// failed move has left. Only what is recorded here is known to come from a
	// rename: equal contents do not prove it. Both are guarded by changeMu.
	movedEntries []*movedEntry
	ownCopies    map[[2]entryVersion]bool

	// lastRename is the last rename that succeeded, guarded by changeMu. A
	// caller that has lost its answer repeats it.
	lastRename finishedRename
}

// finishedRename is a rename that succeeded. When newPath lies inside oldPath,
// or the other way round, a repeat finds entries and markers in oldPath that
// have arrived already. All that is in newPath has when newPath lies inside
// oldPath. For the other direction movedEntries keeps the records of the
// entries, and markers holds the new paths of the folder markers.
type finishedRename struct {
	oldPath, newPath string
	markers          []string
}

// movedEntry identifies an entry that a rename of oldPath to newPath has moved
// to folder. id follows later changes of the entry.
type movedEntry struct {
	id        string
	createdAt time.Time // tells the entry from one that has replaced it

	folder, oldPath, newPath string
}

// entryVersion identifies an entry as it was at one moment: every change sets
// another time.
type entryVersion struct {
	id        string
	updatedAt int64
}

func versionOf(pw *staticpw.StaticPassword) entryVersion {
	return entryVersion{id: pw.ID, updatedAt: pw.UpdatedAt.UnixNano()}
}

// renameStep takes back one finished step of a rename.
type renameStep struct {
	// undo works on the given service and record, because checkRepeat tries the
	// step on copies of both first. moved is the record of the step, if it has one.
	undo  func(s *StaticPasswordService, moved *movedEntry) error
	moved *movedEntry

	// marker holds the old and the new path of the folder marker the step is
	// about. It is empty for the step of an entry.
	marker []string
}

// NewStaticPasswordService creates a new StaticPasswordService. If store is nil,
// the service will return ErrStaticPWStoreNotSet for all operations that require
// persistence.
func NewStaticPasswordService(store staticpw.Store) *StaticPasswordService {
	return &StaticPasswordService{
		store: store,
	}
}

// SetContext is called by the Wails startup lifecycle hook.
func (s *StaticPasswordService) SetContext(ctx context.Context) {
	s.ctx = ctx
}

// SetAuditLogger sets the audit logger for security event logging. Nil removes
// it.
func (s *StaticPasswordService) SetAuditLogger(l audit.Logger) {
	if l == nil {
		s.auditLog.Store(nil)
		return
	}
	s.auditLog.Store(&l)
}

// logPasswordEvent logs a password store audit event. Callers must
// propagate a non-nil return: op.Severity() (audit package) decides
// whether that failure is required to fail the caller. Every op this
// method is called with (create/update/delete/access/unlock/lock) is
// SeveritySecurity.
func (s *StaticPasswordService) logPasswordEvent(op audit.OperationType, idOrName string, success bool, err error, details map[string]any) error {
	p := s.auditLog.Load()
	if p == nil {
		return nil
	}
	if details == nil {
		details = make(map[string]any)
	}
	if idOrName != "" {
		details["entry"] = idOrName
	}
	return (*p).LogPasswordStoreOperation(op, "gui", success, err, details)
}

// SetStore replaces the static password store. This is used for deferred
// initialization when the data directory is created after construction.
func (s *StaticPasswordService) SetStore(store staticpw.Store) {
	s.changeMu.Lock()
	defer s.changeMu.Unlock()
	s.store = store
	// These are about the old store.
	s.renameUndo, s.movedEntries, s.ownCopies = nil, nil, nil
	s.lastRename = finishedRename{}
}

// SetClient sets the transport client used for server-side password store
// operations (lock, unlock, status, access mode, generate, and the personal
// vault). A nil client detaches the service from the server, so those
// operations report ErrStaticPWNoClient rather than dereferencing nil.
func (s *StaticPasswordService) SetClient(c transport.Client) {
	if c == nil {
		s.client.Store(nil)
		return
	}
	s.client.Store(&c)
}

// getClient returns the current transport client or ErrStaticPWNoClient.
func (s *StaticPasswordService) getClient() (transport.Client, error) {
	ptr := s.client.Load()
	if ptr == nil {
		return nil, ErrStaticPWNoClient
	}
	return *ptr, nil
}

// getContext returns the service context, falling back to context.Background
// if no context has been set.
func (s *StaticPasswordService) getContext() context.Context {
	if s.ctx != nil {
		return s.ctx
	}
	return context.Background()
}

// ListPasswords returns all stored static passwords as frontend entries.
func (s *StaticPasswordService) ListPasswords() ([]StaticPasswordEntry, error) {
	if s.store == nil {
		return nil, ErrStaticPWStoreNotSet
	}

	passwords, err := s.store.List()
	if err != nil {
		// Detect barrier sealed state and return a user-friendly error.
		if err.Error() == "seal: barrier is sealed" || errors.Is(err, ErrStaticPWBarrierSealed) {
			return nil, ErrStaticPWBarrierSealed
		}
		return nil, err
	}

	entries := make([]StaticPasswordEntry, 0, len(passwords))
	for _, pw := range passwords {
		entries = append(entries, staticPWToEntry(pw))
	}
	return entries, nil
}

// GetPassword retrieves a static password by ID or name and returns it as a
// frontend entry.
func (s *StaticPasswordService) GetPassword(idOrName string) (*StaticPasswordEntry, error) {
	if s.store == nil {
		return nil, ErrStaticPWStoreNotSet
	}
	if idOrName == "" {
		return nil, ErrStaticPWInvalidID
	}

	pw, err := s.store.Get(idOrName)
	if err != nil {
		return nil, err
	}

	if auditErr := s.logPasswordEvent(audit.OpPasswordAccessed, idOrName, true, nil, nil); auditErr != nil {
		return nil, auditErr
	}

	entry := staticPWToEntry(pw)
	return &entry, nil
}

// AddPassword creates a new static password entry with all supported fields.
func (s *StaticPasswordService) AddPassword(params AddPasswordParams) (*StaticPasswordEntry, error) {
	end, err := s.beginChange()
	if err != nil {
		return nil, err
	}
	defer end()
	if params.Name == "" {
		return nil, ErrStaticPWInvalidName
	}

	pw := &staticpw.StaticPassword{
		Name:          params.Name,
		Title:         params.Title,
		Username:      params.Username,
		Password:      params.Password,
		URL:           params.URL,
		MatchPatterns: params.MatchPatterns,
		Notes:         params.Notes,
		FolderPath:    params.FolderPath,
		ReadOnly:      params.ReadOnly,
	}

	if params.ExpiresAt != "" {
		expiresAt, err := time.Parse(time.RFC3339, params.ExpiresAt)
		if err != nil {
			return nil, ErrStaticPWInvalidExpiresAt
		}
		pw.ExpiresAt = expiresAt
	}

	if err := s.store.Add(pw); err != nil {
		return nil, err
	}

	if auditErr := s.logPasswordEvent(audit.OpPasswordCreated, params.Name, true, nil, nil); auditErr != nil {
		return nil, auditErr
	}

	entry := staticPWToEntry(pw)
	return &entry, nil
}

// beginChange begins a change of the store. It takes changeMu and the shared lock
// of the data directory and holds both until end is called, so that a change of
// several writes happens as a whole or not at all. It changes nothing when it
// returns an error (ErrStaticPWDataDirLocked, ErrStaticPWClosing or
// ErrStaticPWStoreNotSet).
func (s *StaticPasswordService) beginChange() (end func(), err error) {
	s.changeMu.Lock()
	release, err := s.holdStore()
	if err != nil {
		s.changeMu.Unlock()
		return nil, err
	}
	return func() {
		release()
		s.changeMu.Unlock()
	}, nil
}

// holdStore holds the shared lock of the data directory for a change of the
// store until release is called. The caller holds changeMu.
func (s *StaticPasswordService) holdStore() (release func(), err error) {
	if s.store == nil {
		return nil, ErrStaticPWStoreNotSet
	}
	return s.imports.holdChange()
}

// addEntry stores pw for another service of this package. Such a service must
// not write to the store itself: only a write under changeMu cannot overlap with
// RenameFolder.
func (s *StaticPasswordService) addEntry(pw *staticpw.StaticPassword) error {
	end, err := s.beginChange()
	if err != nil {
		return err
	}
	defer end()
	return s.store.Add(pw)
}

// UpdatePassword modifies an existing static password entry with all
// supported fields. loadedAt is the UpdatedAt of the entry as the caller loaded
// it: an entry that has changed since is left as it is (see loadedEntry).
func (s *StaticPasswordService) UpdatePassword(params UpdatePasswordParams, loadedAt string) error {
	end, err := s.beginChange()
	if err != nil {
		return err
	}
	defer end()
	if params.ID == "" {
		return ErrStaticPWInvalidID
	}

	existing, err := s.loadedEntry(params.ID, loadedAt)
	if err != nil {
		return err
	}

	if existing.ReadOnly {
		return ErrStaticPWReadOnly
	}

	existing.Name = params.Name
	existing.Title = params.Title
	existing.Username = params.Username
	existing.Password = params.Password
	existing.URL = params.URL
	existing.MatchPatterns = params.MatchPatterns
	existing.Notes = params.Notes
	existing.FolderPath = params.FolderPath

	if params.ExpiresAt != "" {
		expiresAt, err := time.Parse(time.RFC3339, params.ExpiresAt)
		if err != nil {
			return ErrStaticPWInvalidExpiresAt
		}
		existing.ExpiresAt = expiresAt
	} else {
		existing.ExpiresAt = time.Time{}
	}

	if err := s.store.Update(existing); err != nil {
		return err
	}
	s.entryChangedID(params.ID, staticpw.GenerateID(params.Name, params.FolderPath))

	return s.logPasswordEvent(audit.OpPasswordUpdated, params.ID, true, nil, nil)
}

// DeletePassword removes a static password by ID or name. A caller that has
// loaded the entry passes its ID and, as loadedAt, its UpdatedAt; an entry that
// has changed since is not deleted (see loadedEntry). loadedAt is empty for a
// name only: an argument with the form of an ID is never taken for a name.
// Returns ErrStaticPWReadOnly if the entry is read-only.
func (s *StaticPasswordService) DeletePassword(idOrName string, loadedAt string) error {
	end, err := s.beginChange()
	if err != nil {
		return err
	}
	defer end()
	if idOrName == "" {
		return ErrStaticPWInvalidID
	}

	if err := s.refuseChanged(idOrName, loadedAt); err != nil {
		return err
	}

	existing, err := s.store.Get(idOrName)
	if err != nil {
		return err
	}
	if existing.ReadOnly {
		return ErrStaticPWReadOnly
	}

	if err := s.store.Delete(idOrName); err != nil {
		return err
	}
	s.entryDeleted(existing.ID)

	return s.logPasswordEvent(audit.OpPasswordDeleted, idOrName, true, nil, nil)
}

// DeletePasswordForce removes a static password by ID or name, bypassing
// the read-only check. This is used internally for cascade operations
// (e.g. policy deletion cleaning up auto-generated password entries). See
// DeletePassword for the arguments.
func (s *StaticPasswordService) DeletePasswordForce(idOrName string, loadedAt string) error {
	end, err := s.beginChange()
	if err != nil {
		return err
	}
	defer end()
	if idOrName == "" {
		return ErrStaticPWInvalidID
	}
	if err := s.refuseChanged(idOrName, loadedAt); err != nil {
		return err
	}
	if err := s.store.ForceDelete(idOrName); err != nil {
		return err
	}
	s.entryDeleted(idOrName)
	return s.logPasswordEvent(audit.OpPasswordDeleted, idOrName, true, nil, map[string]any{"forced": true})
}

// GeneratePassword produces a cryptographically random password of the requested
// length drawn from the specified charset. It delegates to staticpw.GeneratePassword.
// This is a pure cryptographic operation and does not require a configured store.
func (s *StaticPasswordService) GeneratePassword(length int, charset string) (string, error) {
	return staticpw.GeneratePassword(length, charset)
}

// ListFolders returns all unique folder paths from the store.
func (s *StaticPasswordService) ListFolders() ([]string, error) {
	if s.store == nil {
		return nil, ErrStaticPWStoreNotSet
	}
	return s.store.ListFolders()
}

// CreateFolder persists an empty folder so it survives across app restarts.
func (s *StaticPasswordService) CreateFolder(path string) error {
	end, err := s.beginChange()
	if err != nil {
		return err
	}
	defer end()
	if path == "" {
		return ErrStaticPWInvalidFolderPath
	}
	if err := s.store.CreateFolder(path); err != nil {
		return err
	}
	s.keepMarkers(func(marker string) bool { return marker == path })
	return nil
}

// ListPasswordsByFolder returns all entries in the given folder.
func (s *StaticPasswordService) ListPasswordsByFolder(folderPath string) ([]StaticPasswordEntry, error) {
	if s.store == nil {
		return nil, ErrStaticPWStoreNotSet
	}

	passwords, err := s.store.ListByFolder(folderPath)
	if err != nil {
		return nil, err
	}

	entries := make([]StaticPasswordEntry, 0, len(passwords))
	for _, pw := range passwords {
		entries = append(entries, staticPWToEntry(pw))
	}
	return entries, nil
}

// MovePassword moves a password entry to a new folder. loadedAt is the UpdatedAt
// of the entry as the caller loaded it (see loadedEntry).
func (s *StaticPasswordService) MovePassword(id string, folderPath string, loadedAt string) error {
	end, err := s.beginChange()
	if err != nil {
		return err
	}
	defer end()
	if id == "" {
		return ErrStaticPWInvalidID
	}
	pw, err := s.loadedEntry(id, loadedAt)
	if err != nil {
		return err
	}
	if err := s.store.MoveToFolder(pw.ID, folderPath); err != nil {
		return err
	}
	s.entryChangedID(pw.ID, staticpw.GenerateID(pw.Name, folderPath))
	return nil
}

// inFolder reports whether path is folder or lies beneath it.
func inFolder(path, folder string) bool {
	return path == folder || strings.HasPrefix(path, folder+"/")
}

// entriesInFolder returns the entries of all that are in folder or one of its
// subfolders. It returns ErrStaticPWReadOnly when any of them is read-only, so
// a caller that changes the whole folder can refuse before its first write.
func entriesInFolder(all []*staticpw.StaticPassword, folder string) ([]*staticpw.StaticPassword, error) {
	var found []*staticpw.StaticPassword
	for _, pw := range all {
		if !inFolder(pw.FolderPath, folder) {
			continue
		}
		if pw.ReadOnly {
			return nil, ErrStaticPWReadOnly
		}
		found = append(found, pw)
	}
	return found, nil
}

// RenameFolder renames a folder, moving every entry and subfolder beneath it
// to the new path. It changes nothing when the folder holds a read-only entry
// (ErrStaticPWReadOnly), when an entry already has the name and folder one of
// the moved entries would get (staticpw.ErrPasswordExists), when that entry or
// another one may come from an interrupted rename that this process cannot
// account for (errStaticPWRenameInterrupted), or when either path is empty
// (ErrStaticPWInvalidFolderPath).
//
// Entries move one at a time. When a step fails, the finished steps are taken
// back, so that the folder is not left split between the two paths. Steps that
// cannot be taken back yet are retried before the next rename, but not when that
// one is refused.
//
// A repeat of the rename that succeeded last moves only what is not in newPath
// yet, so that a caller that has lost the answer can repeat the call.
func (s *StaticPasswordService) RenameFolder(oldPath string, newPath string) error {
	end, err := s.beginChange()
	if err != nil {
		return err
	}
	defer end()
	if oldPath == "" || newPath == "" {
		return ErrStaticPWInvalidFolderPath
	}
	if oldPath == newPath {
		return nil
	}

	if len(s.renameUndo) > 0 {
		if err := s.checkRepeat(oldPath, newPath); err != nil {
			return err
		}
		if err := s.undoRename(); err != nil {
			return err
		}
	}

	markers, err := s.renameFolder(oldPath, newPath)
	if err != nil {
		return errors.Join(err, s.undoRename())
	}
	s.renameUndo = nil
	s.renameFinished(oldPath, newPath, markers)
	return nil
}

// renameFinished makes the rename of oldPath to newPath the last one that
// succeeded. markers are the new paths of the folder markers it has moved.
func (s *StaticPasswordService) renameFinished(oldPath, newPath string, markers []string) {
	if s.isRepeat(oldPath, newPath) {
		markers = append(markers, s.lastRename.markers...)
	} else {
		s.forgetLastRename()
	}
	s.lastRename = finishedRename{oldPath: oldPath, newPath: newPath, markers: markers}
	if !inFolder(oldPath, newPath) {
		s.forgetMoves(oldPath, newPath) // a repeat does not need them
	}
}

// isRepeat reports whether the last rename that succeeded had the same paths.
func (s *StaticPasswordService) isRepeat(oldPath, newPath string) bool {
	return s.lastRename.oldPath == oldPath && s.lastRename.newPath == newPath
}

// forgetLastRename lets the next rename with the paths of the last one move
// everything again.
func (s *StaticPasswordService) forgetLastRename() {
	s.forgetMoves(s.lastRename.oldPath, s.lastRename.newPath)
	s.lastRename = finishedRename{}
}

// forgetMoves drops the records of the entries that renames of oldPath to
// newPath have moved.
func (s *StaticPasswordService) forgetMoves(oldPath, newPath string) {
	s.movedEntries = slices.DeleteFunc(s.movedEntries, func(m *movedEntry) bool {
		return m.oldPath == oldPath && m.newPath == newPath
	})
}

// checkRepeat returns the error with which a rename of oldPath to newPath would
// be refused once the steps in renameUndo are taken back. It takes them back in
// memory only, so that a refused rename changes nothing.
func (s *StaticPasswordService) checkRepeat(oldPath, newPath string) error {
	all, err := s.store.List()
	if err != nil {
		return err
	}
	trial := &StaticPasswordService{
		store: &trialStore{entries: all}, ownCopies: s.ownCopies, lastRename: s.lastRename,
	}
	copies := map[*movedEntry]*movedEntry{nil: nil}
	copyOf := func(m *movedEntry) *movedEntry {
		if _, ok := copies[m]; !ok {
			moved := *m
			copies[m] = &moved
		}
		return copies[m]
	}
	for _, m := range s.movedEntries {
		trial.movedEntries = append(trial.movedEntries, copyOf(m))
	}
	for _, step := range s.renameUndo {
		step.moved = copyOf(step.moved)
		trial.renameUndo = append(trial.renameUndo, step)
	}

	undoErr := trial.undoRename()
	_, _, err = trial.entriesToMove(oldPath, newPath)
	return errors.Join(undoErr, err)
}

// trialStore holds the entries that List of a store has returned, which are
// copies, and changes nothing but them. It has only the
// methods that an undo and entriesToMove use, and finds entries only by ID. It
// keeps no folder markers: they do not decide whether a rename is refused.
type trialStore struct {
	staticpw.Store
	entries []*staticpw.StaticPassword
}

func (t *trialStore) List() ([]*staticpw.StaticPassword, error) { return t.entries, nil }

func (t *trialStore) Get(id string) (*staticpw.StaticPassword, error) {
	for _, pw := range t.entries {
		if pw.ID == id {
			return pw, nil
		}
	}
	return nil, staticpw.ErrPasswordNotFound
}

// Update has nothing to store: the caller has changed the entry of Get.
func (t *trialStore) Update(*staticpw.StaticPassword) error { return nil }

// MoveToFolder is called only when no entry has the new ID.
func (t *trialStore) MoveToFolder(id, folder string) error {
	pw, err := t.Get(id)
	if err != nil || pw.ReadOnly {
		return cmp.Or(err, staticpw.ErrPasswordReadOnly)
	}
	pw.ID, pw.FolderPath = staticpw.GenerateID(pw.Name, folder), folder
	return nil
}

func (t *trialStore) Delete(id string) error {
	t.entries = slices.DeleteFunc(t.entries, func(pw *staticpw.StaticPassword) bool { return pw.ID == id })
	return nil
}

func (t *trialStore) CreateFolder(string) error { return nil }
func (t *trialStore) RemoveFolder(string) error { return nil }

// undoRename takes back the steps in renameUndo, the last one first. It stops
// at a step that fails and keeps that step and the ones before it.
func (s *StaticPasswordService) undoRename() error {
	for len(s.renameUndo) > 0 {
		last := len(s.renameUndo) - 1
		if err := s.renameUndo[last].undo(s, s.renameUndo[last].moved); err != nil {
			return err
		}
		s.renameUndo = s.renameUndo[:last]
	}
	return nil
}

// keepMarkers drops the pending undo steps of every folder marker whose old or
// new path matches changed. The user has created or deleted that folder since
// the rename, and an undo must not reverse that. Both steps of a marker go
// together, so that dropping one never loses an empty folder. Such a marker does
// not come from the last rename any more either.
func (s *StaticPasswordService) keepMarkers(changed func(path string) bool) {
	s.renameUndo = slices.DeleteFunc(s.renameUndo, func(step renameStep) bool {
		return slices.ContainsFunc(step.marker, changed)
	})
	s.lastRename.markers = slices.DeleteFunc(s.lastRename.markers, changed)
}

// entriesToMove returns the entries that a rename of oldPath to newPath has to
// move, and all entries. It returns the error with which RenameFolder refuses the
// rename when one of them cannot move.
func (s *StaticPasswordService) entriesToMove(oldPath, newPath string) (moving, all []*staticpw.StaticPassword, err error) {
	all, err = s.store.List()
	if err != nil {
		return nil, nil, err
	}
	moving, err = entriesInFolder(all, oldPath)
	if err != nil {
		return nil, nil, err
	}

	// An entry that an earlier try has moved stays where it is now.
	moving, err = s.withoutMoved(moving, all, oldPath, newPath)
	if err != nil {
		return nil, nil, err
	}

	// Entry IDs ignore case, so an entry keeps its own ID when only the case
	// of the folder changes; any other holder of the new ID is a conflict.
	taken := make(map[string]*staticpw.StaticPassword, len(all))
	for _, pw := range all {
		taken[staticpw.GenerateID(pw.Name, pw.FolderPath)] = pw
	}
	for _, pw := range moving {
		holder, exists := taken[staticpw.GenerateID(pw.Name, newPath+pw.FolderPath[len(oldPath):])]
		if !exists || holder == pw {
			continue
		}
		// A move keeps the creation time, so this can be an interrupted one.
		if holder.CreatedAt.Equal(pw.CreatedAt) {
			return nil, nil, &renameInterruptedError{
				entry: pw.Name, folder: pw.FolderPath, otherFolder: holder.FolderPath,
				oldPath: oldPath, newPath: newPath,
			}
		}
		return nil, nil, staticpw.ErrPasswordExists
	}
	return moving, all, nil
}

// renameFolder does the work of RenameFolder and records in renameUndo how to
// take back each finished step. It returns the new paths of the folder markers
// that it has moved.
func (s *StaticPasswordService) renameFolder(oldPath, newPath string) ([]string, error) {
	moving, all, err := s.entriesToMove(oldPath, newPath)
	if err != nil {
		return nil, err
	}
	folders, err := s.store.ListFolders()
	if err != nil {
		return nil, err
	}
	markers := emptyFolders(folders, all, oldPath)

	for _, pw := range moving {
		if err := s.moveEntry(pw, oldPath, newPath); err != nil {
			return nil, err
		}
	}

	return s.moveFolderMarkers(markers, folders, oldPath, newPath)
}

// withoutMoved returns the entries of moving, which are all in oldPath, that a
// rename of oldPath to newPath still has to move. An entry in newPath that an
// earlier try has moved is left out. all is the full listing: a record belongs to
// the entry that has its ID, wherever that entry is now, and says nothing about
// another one. Only a record without an entry can belong to one that was changed
// outside this service; when an entry in newPath may be that one, withoutMoved
// returns an error, because the rename could move it a second time.
func (s *StaticPasswordService) withoutMoved(moving, all []*staticpw.StaticPassword, oldPath, newPath string) ([]*staticpw.StaticPassword, error) {
	byID := make(map[string]*staticpw.StaticPassword, len(all))
	for _, pw := range all {
		byID[pw.ID] = pw
	}
	moved := make(map[*staticpw.StaticPassword]*movedEntry)
	var lost []*movedEntry
	for _, m := range s.movedEntries {
		if m.oldPath != oldPath || m.newPath != newPath {
			continue
		}
		if pw := byID[m.id]; pw != nil && pw.CreatedAt.Equal(m.createdAt) {
			moved[pw] = m
		} else {
			lost = append(lost, m)
		}
	}

	var left []*staticpw.StaticPassword
	for _, pw := range moving {
		m := moved[pw]
		switch {
		case !inFolder(pw.FolderPath, newPath):
			left = append(left, pw)
		case s.isRepeat(oldPath, newPath) && inFolder(newPath, oldPath):
			// Everything there has arrived; see finishedRename.
		case m != nil:
			// Everything in newPath has moved when newPath is inside oldPath.
			// Otherwise the user can have put the entry back into oldPath.
			if pw.FolderPath != m.folder && !inFolder(newPath, oldPath) {
				left = append(left, pw)
			}
		case slices.ContainsFunc(lost, func(m *movedEntry) bool { return m.createdAt.Equal(pw.CreatedAt) }):
			return nil, &renameInterruptedError{
				entry: pw.Name, folder: pw.FolderPath, oldPath: oldPath, newPath: newPath,
			}
		default:
			left = append(left, pw)
		}
	}
	return left, nil
}

// entryDeleted drops the records of the entry with the ID, which the user has
// deleted, so that they cannot make another entry doubtful.
func (s *StaticPasswordService) entryDeleted(id string) {
	s.movedEntries = slices.DeleteFunc(s.movedEntries, func(m *movedEntry) bool { return m.id == id })
}

// entryChangedID lets the records of moved entries follow an entry whose name or
// folder has changed.
func (s *StaticPasswordService) entryChangedID(oldID, newID string) {
	for _, m := range s.movedEntries {
		if m.id == oldID {
			m.id = newID
		}
	}
}

// isOwnCopy reports whether a and b are the two entries that a failed move of
// this process has left, and neither has changed since.
func (s *StaticPasswordService) isOwnCopy(a, b *staticpw.StaticPassword) bool {
	x, y := versionOf(a), versionOf(b)
	return s.ownCopies[[2]entryVersion{x, y}] || s.ownCopies[[2]entryVersion{y, x}]
}

// noteOwnCopy records the copy that a failed move of pw has left at newID, if
// there is one. The caller knows that nothing was at newID before the move.
func (s *StaticPasswordService) noteOwnCopy(pw *staticpw.StaticPassword, newID string) {
	left, err := s.entryByID(newID)
	if err != nil || !left.CreatedAt.Equal(pw.CreatedAt) {
		return
	}
	if s.ownCopies == nil {
		s.ownCopies = make(map[[2]entryVersion]bool)
	}
	s.ownCopies[[2]entryVersion{versionOf(pw), versionOf(left)}] = true
}

// entryIDPattern matches the IDs that staticpw.GenerateID returns.
var entryIDPattern = regexp.MustCompile(`^[0-9a-f]{16}$`)

// entryByID returns the entry with the given ID. The store's Get also finds an
// entry by its name; entryByID does not.
func (s *StaticPasswordService) entryByID(id string) (*staticpw.StaticPassword, error) {
	pw, err := s.store.Get(id)
	if err != nil {
		return nil, err
	}
	if pw == nil || pw.ID != id {
		return nil, staticpw.ErrPasswordNotFound
	}
	return pw, nil
}

// loadedEntry returns the entry that a caller loaded before, when it had the
// given ID and loadedAt as its UpdatedAt. It returns errStaticPWEntryChanged when
// no entry has exactly this ID any more, and errStaticPWEntryEdited when that
// entry is another version. The ID alone does not tell: it ignores case, and an
// entry that is created again gets the ID of the deleted one.
func (s *StaticPasswordService) loadedEntry(id, loadedAt string) (*staticpw.StaticPassword, error) {
	pw, err := s.entryByID(id)
	if errors.Is(err, staticpw.ErrPasswordNotFound) {
		return nil, errStaticPWEntryChanged
	}
	if err != nil {
		return nil, err
	}
	loaded, err := time.Parse(time.RFC3339Nano, loadedAt)
	if err != nil || !loaded.Equal(pw.UpdatedAt) {
		return nil, errStaticPWEntryEdited
	}
	return pw, nil
}

// refuseChanged returns the error of loadedEntry for an entry to delete. It lets
// a name pass, which comes without loadedAt. Without this check the store would
// take an ID that is out of date for a name.
func (s *StaticPasswordService) refuseChanged(idOrName, loadedAt string) error {
	if loadedAt == "" && !entryIDPattern.MatchString(idOrName) {
		return nil
	}
	_, err := s.loadedEntry(idOrName, loadedAt)
	return err
}

// moveToFolder moves pw to folder. holder is the entry that has the name of pw
// there, or nil. When it is the copy that a failed move of this process has
// left, moveToFolder finishes that move: it deletes pw and keeps the copy.
func (s *StaticPasswordService) moveToFolder(pw, holder *staticpw.StaticPassword, folder string) error {
	newID := staticpw.GenerateID(pw.Name, folder)
	var err error
	switch {
	case holder == nil:
		err = s.store.MoveToFolder(pw.ID, folder)
		// The store creates the entry at the new path and then deletes the old
		// one, and leaves both when its deletes fail.
		if err != nil && !errors.Is(err, staticpw.ErrPasswordExists) {
			s.noteOwnCopy(pw, newID)
		}
	case s.isOwnCopy(pw, holder):
		err = s.store.Delete(pw.ID)
	default:
		err = staticpw.ErrPasswordExists
	}
	if err != nil {
		return err
	}
	s.entryChangedID(pw.ID, newID)
	return nil
}

// moveEntry moves pw from oldPath to newPath, where no other entry has its new
// ID. The store's MoveToFolder reports a conflict when the entry's ID stays the
// same, which happens when only the case of the folder changes; Update replaces
// the entry in place then, from a fresh copy because pw may be out of date.
func (s *StaticPasswordService) moveEntry(pw *staticpw.StaticPassword, oldPath, newPath string) error {
	folder := newPath + pw.FolderPath[len(oldPath):]
	newID := staticpw.GenerateID(pw.Name, folder)
	if newID == staticpw.GenerateID(pw.Name, pw.FolderPath) {
		fresh, err := s.entryByID(pw.ID)
		if err != nil {
			return err
		}
		id, createdAt, oldFolder := fresh.ID, fresh.CreatedAt, fresh.FolderPath
		s.renameUndo = append(s.renameUndo, renameStep{undo: func(s *StaticPasswordService, _ *movedEntry) error {
			return s.undoSpelling(id, createdAt, folder, oldFolder)
		}})
		fresh.FolderPath = folder
		// A change another process makes between Get and Update is still
		// overwritten: closing that gap needs a go-xkms MoveToFolder that accepts
		// a case-only change, or an update guarded by the version read.
		return s.store.Update(fresh)
	}

	// Recorded before the move, because a failed move can leave a copy. The
	// record can wait long, so it does not keep pw, which holds the secret.
	m := &movedEntry{id: newID, createdAt: pw.CreatedAt, folder: folder, oldPath: oldPath, newPath: newPath}
	oldID, oldFolder := pw.ID, pw.FolderPath
	s.movedEntries = append(s.movedEntries, m)
	s.renameUndo = append(s.renameUndo, renameStep{
		undo: func(s *StaticPasswordService, moved *movedEntry) error {
			return s.undoMove(moved, oldID, oldFolder)
		},
		moved: m,
	})
	return s.moveToFolder(pw, nil, folder)
}

// undoSpelling gives the folder of the entry with the ID its old spelling back.
// It leaves an entry that the user has changed to another folder, replaced or
// deleted since.
func (s *StaticPasswordService) undoSpelling(id string, createdAt time.Time, folder, oldFolder string) error {
	pw, err := s.entryByID(id)
	if errors.Is(err, staticpw.ErrPasswordNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if !pw.CreatedAt.Equal(createdAt) || pw.FolderPath != folder || pw.ReadOnly {
		return nil
	}
	pw.FolderPath = oldFolder
	return s.store.Update(pw)
}

// undoMove moves the entry of m, which had oldID, back to oldFolder. It leaves an
// entry that the user has moved, replaced or deleted since, and one whose old
// place is taken.
func (s *StaticPasswordService) undoMove(m *movedEntry, oldID, oldFolder string) error {
	pw, err := s.entryByID(m.id)
	if err != nil && !errors.Is(err, staticpw.ErrPasswordNotFound) {
		return err
	}
	if err != nil || !pw.CreatedAt.Equal(m.createdAt) {
		return s.forgetUnmoved(m, oldID)
	}
	if pw.FolderPath != m.folder {
		return nil
	}
	holder, err := s.entryByID(staticpw.GenerateID(pw.Name, oldFolder))
	if err != nil && !errors.Is(err, staticpw.ErrPasswordNotFound) {
		return err // what holds the old place is not known
	}
	err = s.moveToFolder(pw, holder, oldFolder)
	if errors.Is(err, staticpw.ErrPasswordExists) || errors.Is(err, staticpw.ErrPasswordReadOnly) {
		return nil
	}
	if err != nil {
		return err
	}
	s.forgetMove(m)
	return nil
}

// forgetUnmoved drops the record m when the entry is still at oldID: its move
// has failed without a trace. Without the entry there m stays, because the entry
// may be in the new folder under another name.
func (s *StaticPasswordService) forgetUnmoved(m *movedEntry, oldID string) error {
	pw, err := s.entryByID(oldID)
	if errors.Is(err, staticpw.ErrPasswordNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if pw.CreatedAt.Equal(m.createdAt) {
		s.forgetMove(m)
	}
	return nil
}

func (s *StaticPasswordService) forgetMove(m *movedEntry) {
	s.movedEntries = slices.DeleteFunc(s.movedEntries, func(other *movedEntry) bool { return other == m })
}

// emptyFolders returns those of folders that are in root and have no entry in
// or beneath them. The store lists such a folder only because of its marker.
func emptyFolders(folders []string, entries []*staticpw.StaticPassword, root string) []string {
	var empty []string
	for _, folder := range folders {
		if inFolder(folder, root) && !slices.ContainsFunc(entries, func(pw *staticpw.StaticPassword) bool {
			return inFolder(pw.FolderPath, folder)
		}) {
			empty = append(empty, folder)
		}
	}
	return empty
}

// moveFolderMarkers moves the persisted folder markers in oldPath to newPath,
// once the entries have moved. markers are the ones known from before the
// move, and listedBefore are all folders listed then; the folders that are
// still listed in oldPath without an entry are the other markers. The old
// markers are removed only once every new one is stored, so a failure never
// loses an empty folder.
//
// The store cannot say whether a folder with entries has a marker. That
// matters only when one path is inside the other: the marker of a folder that
// holds entries both before and after the move stays where it is, and a marker
// created at the path of such a folder is not removed when the rename is taken
// back, because it may have been there before.
//
// It returns the new paths of the markers.
func (s *StaticPasswordService) moveFolderMarkers(markers, listedBefore []string, oldPath, newPath string) ([]string, error) {
	entries, err := s.store.List()
	if err != nil {
		return nil, err
	}
	folders, err := s.store.ListFolders()
	if err != nil {
		return nil, err
	}
	markers = append(markers, emptyFolders(folders, entries, oldPath)...)
	if s.isRepeat(oldPath, newPath) {
		// The markers that have arrived stay; see finishedRename.
		markers = slices.DeleteFunc(markers, func(folder string) bool {
			return slices.Contains(s.lastRename.markers, folder) ||
				inFolder(newPath, oldPath) && inFolder(folder, newPath)
		})
	}
	slices.Sort(markers)
	markers = slices.Compact(markers)

	created := make(map[string]struct{}, len(markers))
	for _, folder := range markers {
		renamed := newPath + folder[len(oldPath):]
		if err := s.store.CreateFolder(renamed); err != nil {
			return nil, err
		}
		created[renamed] = struct{}{}
		// A folder that was not listed at one of the two moments had no marker.
		if !slices.Contains(listedBefore, renamed) || !slices.Contains(folders, renamed) {
			s.renameUndo = append(s.renameUndo, renameStep{
				undo:   func(s *StaticPasswordService, _ *movedEntry) error { return s.store.RemoveFolder(renamed) },
				marker: []string{folder, renamed},
			})
		}
	}

	var errs []error
	for _, folder := range markers {
		// A rename into the folder's own subfolder can reuse an old path.
		if _, inUse := created[folder]; inUse {
			continue
		}
		if err := s.store.RemoveFolder(folder); err != nil {
			errs = append(errs, err)
			continue
		}
		s.renameUndo = append(s.renameUndo, renameStep{
			undo:   func(s *StaticPasswordService, _ *movedEntry) error { return s.store.CreateFolder(folder) },
			marker: []string{folder, newPath + folder[len(oldPath):]},
		})
	}
	return slices.Collect(maps.Keys(created)), errors.Join(errs...)
}

// DeleteFolder deletes all entries in the given folder and its subfolders, and
// then the folders themselves, empty ones included. It returns
// ErrStaticPWReadOnly, and deletes nothing, when any entry is read-only. It
// also deletes nothing when the entries or folders cannot be listed. A folder
// that cannot be removed does not keep the others from being removed.
func (s *StaticPasswordService) DeleteFolder(folderPath string) error {
	end, err := s.beginChange()
	if err != nil {
		return err
	}
	defer end()
	if folderPath == "" {
		return ErrStaticPWInvalidFolderPath
	}

	all, err := s.store.List()
	if err != nil {
		return err
	}
	deleting, err := entriesInFolder(all, folderPath)
	if err != nil {
		return err
	}
	// Listed before the first delete, so that a failed listing deletes nothing.
	folders, err := s.store.ListFolders()
	if err != nil {
		return err
	}

	for _, pw := range deleting {
		if err := s.store.Delete(pw.ID); err != nil {
			return err
		}
		s.entryDeleted(pw.ID)
	}
	if inFolder(s.lastRename.newPath, folderPath) {
		s.forgetLastRename() // nothing that it has moved is left there
	}

	// Some folders were listed only because of an entry and are gone already;
	// removing a folder without a marker is not an error.
	var errs []error
	for _, folder := range folders {
		if !inFolder(folder, folderPath) {
			continue
		}
		if err := s.store.RemoveFolder(folder); err != nil {
			errs = append(errs, err)
			continue
		}
		s.keepMarkers(func(marker string) bool { return marker == folder })
	}
	if len(errs) == 0 {
		// Also the markers that a failed rename has removed already: an undo
		// must not bring back a folder below the deleted one.
		s.keepMarkers(func(marker string) bool { return inFolder(marker, folderPath) })
	}
	return errors.Join(errs...)
}

// SearchPasswords searches across title, username, URL, notes, and name
// (case-insensitive) and returns matching entries.
func (s *StaticPasswordService) SearchPasswords(query string) ([]StaticPasswordEntry, error) {
	if s.store == nil {
		return nil, ErrStaticPWStoreNotSet
	}

	all, err := s.store.List()
	if err != nil {
		return nil, err
	}

	lower := strings.ToLower(query)
	entries := make([]StaticPasswordEntry, 0)

	for _, pw := range all {
		if strings.Contains(strings.ToLower(pw.DisplayTitle()), lower) ||
			strings.Contains(strings.ToLower(pw.Username), lower) ||
			strings.Contains(strings.ToLower(pw.URL), lower) ||
			strings.Contains(strings.ToLower(pw.Notes), lower) ||
			strings.Contains(strings.ToLower(pw.Name), lower) {
			entries = append(entries, staticPWToEntry(pw))
		}
	}

	return entries, nil
}

// ---------------------------------------------------------------------------
// Backup operations
// ---------------------------------------------------------------------------

// BackupPasswords exports all stored passwords to filePath. When encrypt is
// true the JSON payload is encrypted with AES-GCM using the selected
// algorithm (one of "aes-128", "aes-192", "aes-256") under a key derived
// from password with a salted Argon2id KDF (sealPasswordBackup); the output
// is a JSON envelope whose authenticated header records the algorithm, salt
// and KDF parameters.
//
// password arrives as a string because the Wails binding decodes it from
// JSON; it is copied to a byte slice for the derivation and that copy is
// wiped.
func (s *StaticPasswordService) BackupPasswords(filePath string, encrypt bool, algorithm string, password string) error {
	if filePath == "" {
		return ErrBackupInvalidPath
	}
	if s.store == nil {
		return ErrStaticPWStoreNotSet
	}

	if encrypt {
		if password == "" {
			return ErrBackupPasswordRequired
		}
		if _, ok := algorithmKeySize[algorithm]; !ok {
			return ErrBackupInvalidAlgorithm
		}
	}

	// List all passwords from the store.
	passwords, err := s.store.List()
	if err != nil {
		return err
	}

	// Convert to frontend entries.
	entries := make([]StaticPasswordEntry, 0, len(passwords))
	for _, pw := range passwords {
		entries = append(entries, staticPWToEntry(pw))
	}

	// Marshal to pretty-printed JSON.
	jsonBytes, err := json.MarshalIndent(entries, "", "  ")
	if err != nil {
		return ErrBackupFailed
	}
	defer enclave.Wipe(jsonBytes)

	// Write plaintext backup.
	if !encrypt {
		return fsutil.WriteFileAtomic(filePath, jsonBytes, 0600)
	}

	secret := []byte(password)
	defer enclave.Wipe(secret)

	encrypted, err := sealPasswordBackup(jsonBytes, algorithm, secret)
	if err != nil {
		return err
	}
	return fsutil.WriteFileAtomic(filePath, encrypted, 0600)
}

// SaveBackupFileAs opens the native save-file dialog and returns the path
// chosen by the user.
func (s *StaticPasswordService) SaveBackupFileAs() (string, error) {
	return wailsruntime.SaveFileDialog(s.ctx, wailsruntime.SaveDialogOptions{
		DefaultFilename: "xkey-passwords-backup.json",
		Title:           "Save Password Backup",
		Filters: []wailsruntime.FileFilter{
			{DisplayName: "JSON Files", Pattern: "*.json"},
			{DisplayName: "Encrypted Backup", Pattern: "*.enc"},
			{DisplayName: "All Files", Pattern: "*"},
		},
	})
}

// OpenBackupFileDialog opens the native open-file dialog for selecting a
// backup file to restore from.
func (s *StaticPasswordService) OpenBackupFileDialog() (string, error) {
	return wailsruntime.OpenFileDialog(s.ctx, wailsruntime.OpenDialogOptions{
		Title: "Select Password Backup",
		Filters: []wailsruntime.FileFilter{
			{DisplayName: "JSON Files", Pattern: "*.json"},
			{DisplayName: "Encrypted Backup", Pattern: "*.enc"},
			{DisplayName: "All Files", Pattern: "*"},
		},
	})
}

// RestorePasswords imports passwords from a backup file created by
// BackupPasswords. When encrypted is true, the file is first decrypted with
// the given algorithm and password (openPasswordBackup); the algorithm must
// match the one the backup header records, and an unsalted backup from an
// earlier release is refused with ErrRestoreLegacyFormat. An entry
// whose name and folder both exist already is skipped (no overwrite). An
// entry the store refuses does not stop the others. Returns the number of
// passwords imported, also with the error that names each refused entry.
func (s *StaticPasswordService) RestorePasswords(filePath string, encrypted bool, algorithm string, password string) (int, error) {
	s.changeMu.Lock()
	defer s.changeMu.Unlock()
	if filePath == "" {
		return 0, ErrRestoreInvalidPath
	}
	if s.store == nil {
		return 0, ErrStaticPWStoreNotSet
	}

	if encrypted {
		if password == "" {
			return 0, ErrBackupPasswordRequired
		}
		if _, ok := algorithmKeySize[algorithm]; !ok {
			return 0, ErrBackupInvalidAlgorithm
		}
	}

	data, err := os.ReadFile(filePath)
	if err != nil {
		return 0, ErrRestoreInvalidPath
	}

	jsonBytes := data
	if encrypted {
		secret := []byte(password)
		jsonBytes, err = openPasswordBackup(data, algorithm, secret)
		enclave.Wipe(secret)
		if err != nil {
			return 0, err
		}
		defer enclave.Wipe(jsonBytes)
	}

	var entries []StaticPasswordEntry
	if err := json.Unmarshal(jsonBytes, &entries); err != nil {
		return 0, ErrRestoreParseFailed
	}

	// Taken only here, so that no lock waits for the file to be decrypted.
	release, err := s.holdStore()
	if err != nil {
		return 0, err
	}
	defer release()

	// The ID the store derives from the name and the folder tells duplicates.
	stored, err := s.store.List()
	if err != nil {
		return 0, err
	}
	existing := make(map[string]struct{}, len(stored))
	for _, pw := range stored {
		existing[staticpw.GenerateID(pw.Name, pw.FolderPath)] = struct{}{}
	}

	imported := 0
	var refused []error
	for _, entry := range entries {
		if entry.Name == "" {
			continue
		}
		// Skip duplicates.
		id := staticpw.GenerateID(entry.Name, entry.FolderPath)
		if _, exists := existing[id]; exists {
			continue
		}

		pw := &staticpw.StaticPassword{
			Name:          entry.Name,
			Title:         entry.Title,
			Username:      entry.Username,
			Password:      entry.Password,
			URL:           entry.URL,
			MatchPatterns: entry.MatchPatterns,
			Notes:         entry.Notes,
			FolderPath:    entry.FolderPath,
			ReadOnly:      entry.ReadOnly,
		}

		if entry.ExpiresAt != "" {
			expiresAt, parseErr := time.Parse(time.RFC3339, entry.ExpiresAt)
			if parseErr == nil {
				pw.ExpiresAt = expiresAt
			}
		}

		if addErr := s.store.Add(pw); addErr != nil {
			refused = append(refused, fmt.Errorf("%q: %w",
				strings.TrimPrefix(entry.FolderPath+"/"+entry.Name, "/"), addErr))
			continue
		}
		existing[id] = struct{}{}
		imported++
	}

	if len(refused) > 0 {
		// The window gets no number together with an error, so the text has it.
		return imported, fmt.Errorf("staticpw_service: restored %d, could not restore %d:\n%w",
			imported, len(refused), errors.Join(refused...))
	}
	return imported, nil
}

// ---------------------------------------------------------------------------
// Server-side password store operations (via transport client)
// ---------------------------------------------------------------------------

// Lock locks the password store, requiring re-authentication before further
// access. This delegates to the server's PasswordStoreLock endpoint.
func (s *StaticPasswordService) Lock() error {
	client, err := s.getClient()
	if err != nil {
		return err
	}
	lockErr := client.PasswordStoreLock(s.getContext())
	if auditErr := s.logPasswordEvent(audit.OpPasswordStoreLocked, "", lockErr == nil, lockErr, nil); auditErr != nil {
		return auditErr
	}
	return lockErr
}

// GetStoreStatus returns the current password store status including lock
// state, access mode, and password count.
func (s *StaticPasswordService) GetStoreStatus() (*PasswordStoreStatus, error) {
	client, err := s.getClient()
	if err != nil {
		return nil, err
	}

	resp, err := client.PasswordStoreStatus(s.getContext())
	if err != nil {
		return nil, err
	}

	return &PasswordStoreStatus{
		AccessMode:    resp.AccessMode,
		IsLocked:      resp.IsLocked,
		AutoUnsealed:  resp.AutoUnsealed,
		PasswordCount: resp.PasswordCount,
	}, nil
}

// SetAccessMode sets the password store access mode (e.g., "pin", "open",
// "locked"). The mode string must not be empty.
func (s *StaticPasswordService) SetAccessMode(mode string) error {
	if mode == "" {
		return ErrStaticPWInvalidAccessMode
	}

	client, err := s.getClient()
	if err != nil {
		return err
	}

	return client.PasswordStoreSetAccessMode(s.getContext(), &transport.PasswordStoreSetAccessModeRequest{
		Mode: mode,
	})
}

// Generate produces a random password on the server side using the specified
// character class options. The length must be positive.
func (s *StaticPasswordService) Generate(length int, upper, lower, digits, symbols bool) (string, error) {
	if length <= 0 {
		return "", ErrStaticPWInvalidGenerateLength
	}

	client, err := s.getClient()
	if err != nil {
		return "", err
	}

	resp, err := client.PasswordGenerate(s.getContext(), &transport.PasswordGenerateRequest{
		Length:  length,
		Upper:   upper,
		Lower:   lower,
		Digits:  digits,
		Symbols: symbols,
	})
	if err != nil {
		return "", err
	}

	return resp.Password, nil
}

// staticPWToEntry converts a staticpw.StaticPassword to the frontend-facing
// StaticPasswordEntry type, formatting time values as RFC3339 strings and
// computing expiry status.
func staticPWToEntry(pw *staticpw.StaticPassword) StaticPasswordEntry {
	entry := StaticPasswordEntry{
		ID:              pw.ID,
		Name:            pw.Name,
		Title:           pw.DisplayTitle(),
		Username:        pw.Username,
		Password:        pw.Password,
		URL:             pw.URL,
		MatchPatterns:   pw.MatchPatterns,
		Notes:           pw.Notes,
		FolderPath:      pw.FolderPath,
		CreatedAt:       pw.CreatedAt.Format(time.RFC3339),
		UpdatedAt:       pw.UpdatedAt.Format(time.RFC3339Nano), // identifies the version (loadedEntry)
		DaysUntilExpiry: -1,
		ReadOnly:        pw.ReadOnly,
	}

	if !pw.ExpiresAt.IsZero() {
		entry.ExpiresAt = pw.ExpiresAt.Format(time.RFC3339)
		now := time.Now()
		if pw.ExpiresAt.Before(now) {
			entry.IsExpired = true
			entry.DaysUntilExpiry = 0
		} else {
			remaining := pw.ExpiresAt.Sub(now)
			entry.DaysUntilExpiry = int(math.Ceil(remaining.Hours() / 24))
		}
	}

	return entry
}

// ---------------------------------------------------------------------------
// Import operations (from external password managers)
// ---------------------------------------------------------------------------

// ImportParams holds parameters for importing passwords from external sources.
type ImportParams struct {
	FilePath            string `json:"file_path"`
	Format              string `json:"format"`               // "csv", "xml", "kdbx" or empty for auto-detect
	Password            string `json:"password,omitempty"`   // Required for KDBX files
	TargetFolder        string `json:"target_folder"`        // Optional folder prefix
	SkipDuplicates      bool   `json:"skip_duplicates"`      // Skip existing entries
	OverwriteDuplicates bool   `json:"overwrite_duplicates"` // Overwrite existing entries
	ImportTOTP          bool   `json:"import_totp"`          // Track TOTP imports
}

// ImportResult contains the result of an import operation.
type ImportResult struct {
	Imported     int           `json:"imported"`
	Skipped      int           `json:"skipped"`
	Failed       int           `json:"failed"`
	Errors       []ImportError `json:"errors,omitempty"`
	TOTPImported int           `json:"totp_imported,omitempty"`
	DurationMs   int64         `json:"duration_ms"`
}

// ImportError describes a single import failure.
type ImportError struct {
	EntryName string `json:"entry_name"`
	Error     string `json:"error"`
}

// ImportPreviewEntry is a preview of an entry to be imported.
type ImportPreviewEntry struct {
	Title      string   `json:"title"`
	Username   string   `json:"username"`
	URL        string   `json:"url"`
	FolderPath string   `json:"folder_path"`
	HasTOTP    bool     `json:"has_totp"`
	Tags       []string `json:"tags,omitempty"`
}

// ImportPreviewResult contains the preview of what will be imported.
type ImportPreviewResult struct {
	Entries []ImportPreviewEntry `json:"entries"`
	Total   int                  `json:"total"`
	Format  string               `json:"format"`
}

// OpenImportFileDialog opens the native file dialog for selecting an import file.
func (s *StaticPasswordService) OpenImportFileDialog() (string, error) {
	return wailsruntime.OpenFileDialog(s.ctx, wailsruntime.OpenDialogOptions{
		Title: "Select Password File to Import",
		Filters: []wailsruntime.FileFilter{
			{DisplayName: "KeePass Files", Pattern: "*.kdbx;*.xml;*.csv"},
			{DisplayName: "KDBX Database", Pattern: "*.kdbx"},
			{DisplayName: "KeePass XML Export", Pattern: "*.xml"},
			{DisplayName: "CSV Export", Pattern: "*.csv"},
			{DisplayName: "All Files", Pattern: "*"},
		},
	})
}

// PreviewImport parses the import file and returns a preview of entries
// without actually importing them.
func (s *StaticPasswordService) PreviewImport(params ImportParams) (*ImportPreviewResult, error) {
	if params.FilePath == "" {
		return nil, ErrRestoreInvalidPath
	}
	if s.store == nil {
		return nil, ErrStaticPWStoreNotSet
	}

	importer := s.newImporter()
	opts := s.paramsToImportOptions(params)

	entries, err := importer.Preview(s.getContext(), opts)
	if err != nil {
		return nil, err
	}

	result := &ImportPreviewResult{
		Entries: make([]ImportPreviewEntry, 0, len(entries)),
		Total:   len(entries),
		Format:  importer.DetectFormat(params.FilePath),
	}

	for _, e := range entries {
		result.Entries = append(result.Entries, ImportPreviewEntry{
			Title:      e.Title,
			Username:   e.Username,
			URL:        e.URL,
			FolderPath: e.FolderPath,
			HasTOTP:    e.HasTOTP,
			Tags:       e.Tags,
		})
	}

	return result, nil
}

// ImportPasswords imports passwords from an external password manager file.
// Supports CSV, KeePass XML, and KDBX formats.
func (s *StaticPasswordService) ImportPasswords(params ImportParams) (*ImportResult, error) {
	s.changeMu.Lock()
	defer s.changeMu.Unlock()
	if params.FilePath == "" {
		return nil, ErrRestoreInvalidPath
	}
	run, err := s.imports.begin(s.getContext())
	if err != nil {
		return nil, err
	}
	defer run.end()
	if s.store == nil {
		return nil, ErrStaticPWStoreNotSet
	}

	importer := pwimport.NewImporter(&gatedPasswordStore{Store: s.store, run: run})
	if accounts := s.importAccounts.Load(); accounts != nil && *accounts != nil {
		importer.SetAccountStore(&gatedAccountStore{
			accounts: &auditedAccountStore{accounts: *accounts, auditLog: &s.auditLog},
			run:      run,
		})
	}
	opts := s.paramsToImportOptions(params)

	result, err := importer.Import(run.ctx, opts)
	if err != nil {
		return nil, err
	}

	// Convert to service result type.
	svcResult := &ImportResult{
		Imported:     result.Imported,
		Skipped:      result.Skipped,
		Failed:       result.Failed,
		TOTPImported: result.TOTPImported,
		DurationMs:   result.Duration.Milliseconds(),
	}

	for _, e := range result.Errors {
		svcResult.Errors = append(svcResult.Errors, ImportError{
			EntryName: e.EntryName,
			Error:     e.Error,
		})
	}

	return svcResult, nil
}

// GetSupportedImportFormats returns the list of supported import formats.
func (s *StaticPasswordService) GetSupportedImportFormats() []string {
	return []string{"csv", "xml", "kdbx"}
}

// SetImportAccountStore sets the store that receives the OATH accounts of the
// password imports svc starts from now on. Nil removes it: an import then
// reports each entry with an otpauth URL. Each account is recorded in the audit
// log of svc. It is a function, not a method, so that the window does not bind
// it.
func SetImportAccountStore(svc *StaticPasswordService, accounts pwimport.AccountStore) {
	svc.importAccounts.Store(&accounts)
}

// StopPasswordImports makes svc refuse each new password import and each write
// of the running ones, for good. It takes effect at once and waits for nothing;
// a write in progress goes on (see ShutdownPasswordImports). It is a function,
// not a method, so that the window does not bind it.
func StopPasswordImports(svc *StaticPasswordService) {
	svc.imports.shutdown()
}

// ShutdownPasswordImports does what StopPasswordImports does and then waits for
// a write in progress, at most timeout; past it, it returns an error wrapping
// context.DeadlineExceeded, and that write is told not to begin a file any more.
// The volume cannot be locked until that write has ended. The GUI calls it before
// the barrier is sealed and the volume is locked. It is a function, not a method,
// so that the window does not bind it.
func ShutdownPasswordImports(svc *StaticPasswordService, timeout time.Duration) error {
	svc.imports.shutdown()
	svc.imports.refuseChanges()
	idle := svc.imports.wait(timeout)
	svc.imports.endWait()
	if idle {
		return nil
	}
	return fmt.Errorf("staticpw_service: password import still writing after %s: %w", timeout, context.DeadlineExceeded)
}

// importGate stands between the password imports, and the changes by the user
// (see beginChange), and their stores, for one rule:
// a write that was admitted ends in the data directory its stores were opened
// on, or it does not happen.
//
//   - Each write holds a handle on that directory from before it begins until it
//     has ended. An open handle keeps a volume mounted, also against another
//     process. The write is refused when the directory at the path is another one
//     or on another volume, and when a volume was made but is not mounted.
//   - The handle holds the shared lock of internal/datadir. A command that copies
//     the data into a volume and removes the original holds the exclusive one, so
//     nothing is saved to the original after the copy.
//   - What unmounts, replaces or removes the directory closes the gate first and
//     then waits for the writes in progress. Closing it stops the running
//     imports: they write nothing more, not even when it opens again.
//   - A wipe, a migration and a new volume end the stores. After them, and after
//     a shutdown, no unlock and no failed lock opens the gate, only new stores.
//   - A change by the user is one write, however many entries it touches. It goes
//     on being admitted until the shutdown waits for the writes in progress, and
//     also when it is not known whether the directory is on a volume.
//
// Order: a write counts itself under mu, releases mu, opens the handle, and only
// then calls the store, which takes its own locks. It closes the handle before it
// counts itself out. Nothing calls a store or waits for a write under mu.
type importGate struct {
	mu       sync.Mutex
	closed   bool // the volume is locked or is being locked, or the stores ended
	ended    bool // the directory of the stores is gone
	home     *importHome
	unsure   *importHome // for changes by the user when home is not known (see bind)
	shutDown bool
	waited   bool // the shutdown has waited for the writes in progress
	closing  bool // the shutdown waits or has waited; no change by the user begins
	locks    int  // locks in progress; none may open the gate for another
	runs     map[*importRun]struct{}
	writes   int           // writes in progress
	idle     chan struct{} // closed when writes becomes 0; nil when nobody waits

	// writeCtx ends when shutdown no longer waits for the writes in progress.
	writeCtx context.Context
	giveUp   context.CancelFunc
}

// homeState is what one look at the data directory found.
type homeState struct {
	usable bool   // the volume is mounted, or there is none
	volume string // the volume the directory is on, empty when it is on none
	// mountPoint is where the volume is mounted. A command that moves the data
	// into a volume locks it for as long as it copies and removes.
	mountPoint string
}

// importHome is the data directory the stores of the imports were opened on. A
// nil one stands for stores that are in no directory.
type importHome struct {
	path string
	// look looks at the directory open as dir, which stays open meanwhile.
	look  func(dir *os.File) (homeState, error)
	state homeState // when the stores were opened
	// held is open on a directory that is on no volume, so that a directory
	// made after its removal never looks the same. It is nil on a volume, where
	// it would stop each lock.
	held *os.File
}

// openImportHome returns the directory at path. It is an error when look fails
// or does not find it usable. When look fails, the directory that it returns with
// the error is one for the changes by the user (see unsureHome).
func openImportHome(path string, look func(dir *os.File) (homeState, error)) (*importHome, error) {
	dir, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	failed := false
	home := &importHome{path: path, look: func(dir *os.File) (homeState, error) {
		state, err := look(dir)
		failed = err != nil
		return state, err
	}}
	home.state, err = home.lookAt(dir)
	home.look = look
	if err != nil {
		var unsure *importHome
		if failed {
			unsure = unsureHome(path, dir, home.state.mountPoint, look)
		}
		return unsure, errors.Join(err, dir.Close())
	}
	if home.state.volume != "" {
		return home, dir.Close()
	}
	home.held = dir
	return home, nil
}

// unsureHome returns the directory open as dir for changes that need no more than
// the lock and the same directory at path. It keeps no handle open, because the
// directory can be on a volume. It returns nil when dir cannot be looked at.
//
// lookAgain is the look that failed (see lookForChange).
func unsureHome(path string, dir *os.File, mountPoint string, lookAgain func(dir *os.File) (homeState, error)) *importHome {
	opened, err := identifyDir(dir)
	if err != nil {
		return nil
	}
	return &importHome{path: path, look: lookForChange(opened, lookAgain), state: homeState{mountPoint: mountPoint}}
}

// lookForChange returns the look of a change by the user at a directory that was
// opened when lookAgain failed. The change is refused in another directory than
// opened. Otherwise it asks lookAgain once more, and the change
//
//   - goes on when lookAgain fails again, and when there is no volume.
//   - is refused when there is a volume that is not mounted.
//   - goes on when the volume is mounted, but only when it is proven that the
//     directory is the opened one, on the same mount. Another volume can have the
//     device and the inode number of the one before it, and a copy of a volume
//     also the birth time and the generation. A volume that was mounted again is
//     another mount. Where the system does not give the proof, the change is
//     refused.
func lookForChange(opened dirIdentity, lookAgain func(dir *os.File) (homeState, error)) func(dir *os.File) (homeState, error) {
	return func(dir *os.File) (homeState, error) {
		now, err := identifyDir(dir)
		if err != nil {
			return homeState{}, err
		}
		usable := usableForChange(opened, now, func() (homeState, error) { return lookAgain(dir) })
		return homeState{usable: usable}, nil
	}
}

// usableForChange decides for lookForChange about the directory now.
func usableForChange(opened, now dirIdentity, lookAgain func() (homeState, error)) bool {
	if !opened.same(now) {
		return false
	}
	state, err := lookAgain()
	if err != nil {
		return true
	}
	return state.usable && (state.volume == "" || opened.certainlySame(now))
}

// lookAt returns the state of the directory open as dir. It is an error when the
// directory cannot be used, and when it is not the one at the path. The open
// directory keeps what it is on mounted, so the path is asked for last: when it
// is the same, look spoke of it too.
func (h *importHome) lookAt(dir *os.File) (homeState, error) {
	state, err := h.look(dir)
	if err != nil {
		return state, errors.Join(ErrStaticPWImportsLocked, err)
	}
	if !state.usable || !sameAsPath(dir, h.path) {
		return state, ErrStaticPWImportsLocked
	}
	return state, nil
}

// sameAsPath reports whether the directory open as dir is the one at path.
func sameAsPath(dir *os.File, path string) bool {
	info, err := dir.Stat()
	now, nowErr := os.Stat(path)
	return err == nil && nowErr == nil && os.SameFile(info, now)
}

// pin opens the directory with open and keeps it open until release is called.
// It returns ErrStaticPWImportsLocked when it cannot be used, or is not the one
// the stores were opened on: another directory, or one on another volume. It
// opens the mount point the same way, and looks at both after they are open, so
// that a lock taken by open covers what it finds.
func (h *importHome) pin(open func(path string) (*os.File, error)) (release func(), err error) {
	if h == nil {
		return func() {}, nil
	}
	root, rootErr := open(h.state.mountPoint)
	dir, err := open(h.path)
	release = func() {
		_ = dir.Close()
		_ = root.Close()
	}
	// Without a mount point no command can be moving what is below it.
	if err == nil && !errors.Is(rootErr, os.ErrNotExist) {
		err = rootErr
	}
	var state homeState
	if err == nil {
		state, err = h.lookAt(dir)
	}
	if err != nil || state.volume != h.state.volume || h.held != nil && !sameAsPath(h.held, h.path) {
		release()
		return nil, ErrStaticPWImportsLocked
	}
	return release, nil
}

// present reports whether the directory is still at its path and can be used.
func (h *importHome) present() bool {
	release, err := h.pin(os.Open)
	if err != nil {
		return false
	}
	release()
	return true
}

// release closes the handle that is kept open.
func (h *importHome) release() {
	if h != nil && h.held != nil {
		_ = h.held.Close()
	}
}

// importRun is one running import. Its ctx ends when the gate closes.
type importRun struct {
	gate *importGate
	ctx  context.Context
	stop context.CancelFunc
}

// begin returns a new import under parent, or the reason why none may run. The
// caller calls end when the import has ended.
func (g *importGate) begin(parent context.Context) (*importRun, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.shutDown {
		return nil, ErrStaticPWImportsShutDown
	}
	if g.closed {
		return nil, ErrStaticPWImportsLocked
	}
	if g.runs == nil {
		g.runs = make(map[*importRun]struct{})
		g.writeCtx, g.giveUp = context.WithCancel(context.Background())
	}
	if !g.home.present() {
		return nil, ErrStaticPWImportsLocked
	}
	run := &importRun{gate: g}
	run.ctx, run.stop = context.WithCancel(parent)
	g.runs[run] = struct{}{}
	return run, nil
}

// end removes the import from its gate.
func (r *importRun) end() {
	r.gate.mu.Lock()
	defer r.gate.mu.Unlock()
	r.stop()
	delete(r.gate.runs, r)
}

// write runs fn as one write of the import, or returns
// pwimport.ErrImportStopped without running it when the import has stopped or
// the data directory is not the one of the stores. fn must not begin a file once
// its context has ended.
func (r *importRun) write(fn func(ctx context.Context) error) error {
	release, err := r.gate.hold(func() (*importHome, error) {
		return r.gate.home, r.ctx.Err()
	})
	if err != nil {
		return pwimport.ErrImportStopped
	}
	defer release()
	return fn(r.gate.writeCtx)
}

// hold counts one write in and holds the shared lock of its data directory until
// release is called. admit runs under mu; it returns the directory, or the reason
// to refuse the write.
func (g *importGate) hold(admit func() (*importHome, error)) (release func(), err error) {
	g.mu.Lock()
	home, err := admit()
	if err != nil {
		g.mu.Unlock()
		return nil, err
	}
	g.writes++
	g.mu.Unlock()

	unpin, err := home.pin(datadir.Shared)
	if err != nil {
		g.countOut()
		return nil, err
	}
	return func() {
		unpin()
		g.countOut()
	}, nil
}

// countOut counts one write out, after its handle on the directory is closed.
func (g *importGate) countOut() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.writes--
	if g.writes == 0 && g.idle != nil {
		close(g.idle)
		g.idle = nil
	}
}

// holdChange does what hold does for a change by the user, which is no import: it
// also goes on after stopRuns and while the app only stops its imports.
func (g *importGate) holdChange() (release func(), err error) {
	release, err = g.hold(func() (*importHome, error) {
		switch {
		case g.closing:
			return nil, ErrStaticPWClosing
		case g.locks > 0:
			return nil, ErrStaticPWDataDirLocked
		case g.unsure != nil:
			return g.unsure, nil
		case g.closed:
			return nil, ErrStaticPWDataDirLocked
		}
		return g.home, nil
	})
	if err != nil && !errors.Is(err, ErrStaticPWClosing) {
		return nil, ErrStaticPWDataDirLocked
	}
	return release, err
}

// refuseChanges makes the gate refuse each new change by the user, for good.
func (g *importGate) refuseChanges() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closing = true
}

// stopRuns stops each running import. The caller holds mu.
func (g *importGate) stopRuns() {
	for run := range g.runs {
		run.stop()
	}
}

// shutdown closes the gate for good.
func (g *importGate) shutdown() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.shutDown = true
	g.stopRuns()
}

// wait waits for the writes in progress, at most timeout, and reports whether
// they have ended.
func (g *importGate) wait(timeout time.Duration) bool {
	g.mu.Lock()
	if g.writes == 0 {
		g.mu.Unlock()
		return true
	}
	if g.idle == nil {
		g.idle = make(chan struct{})
	}
	idle := g.idle
	g.mu.Unlock()

	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-idle:
		return true
	case <-timer.C:
		return false
	}
}

// endWait records that the shutdown has waited, and ends the context of the
// writes that are still in progress.
func (g *importGate) endWait() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.waited = true
	if g.giveUp != nil {
		g.giveUp()
	}
}

// beginLock closes the gate for an operation that unmounts, replaces or removes
// the data directory, and waits for the writes in progress, at most timeout; past
// it, it returns ErrStorageImportWriting, and the operation must not begin. It
// does not wait again after the shutdown has waited. Each call needs one endLock.
func (g *importGate) beginLock(timeout time.Duration) error {
	g.mu.Lock()
	g.locks++
	g.closed = true
	g.stopRuns()
	if g.waited {
		timeout = 0
	}
	g.mu.Unlock()

	if g.wait(timeout) {
		return nil
	}
	return ErrStorageImportWriting
}

// endLock ends the operation of beginLock. One that failed opens the gate again
// when the stores can still be used.
func (g *importGate) endLock(failed bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.locks--
	if failed {
		g.open()
	}
}

// endStores ends the stores of the imports for good. The gate stays closed until
// bind.
func (g *importGate) endStores() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.dropHome()
}

// dropHome ends the stores. The caller holds mu.
func (g *importGate) dropHome() {
	g.closed, g.ended = true, true
	g.home.release()
	g.home, g.unsure = nil, nil
}

// bind opens the gate for new stores in the directory at path. It stays closed
// while a lock is in progress, and when look fails or does not find the directory
// usable. Each later write looks at it again.
//
// When look fails, as it does on a system without encrypted volumes, only the
// imports stay off. A change by the user needs the lock and the same directory,
// and no later look that finds the volume locked.
func (g *importGate) bind(path string, look func(dir *os.File) (homeState, error)) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.dropHome()
	home, err := openImportHome(path, look)
	if err != nil {
		g.unsure = home
		return err
	}
	g.home, g.ended = home, false
	g.closed = g.locks > 0
	return nil
}

// unlocked opens the gate after an unlock, when the volume of the stores is back.
// After a failed unlock, or with another volume at the path, it stays closed.
func (g *importGate) unlocked() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.open()
}

// open opens a closed gate when the stores have not ended, no operation is in
// progress, and the directory of the stores can be used. The caller holds mu, so
// none begins while the directory is looked at.
func (g *importGate) open() {
	if g.closed && !g.ended && g.locks == 0 && g.home.present() {
		g.closed = false
	}
}

// gatedPasswordStore passes the writes of an import through its gate.
type gatedPasswordStore struct {
	staticpw.Store
	run *importRun
}

// Add adds pw, or returns pwimport.ErrImportStopped.
func (s *gatedPasswordStore) Add(pw *staticpw.StaticPassword) error {
	return s.run.write(func(context.Context) error { return s.Store.Add(pw) })
}

// Update updates pw, or returns pwimport.ErrImportStopped.
func (s *gatedPasswordStore) Update(pw *staticpw.StaticPassword) error {
	return s.run.write(func(context.Context) error { return s.Store.Update(pw) })
}

// gatedAccountStore passes the accounts of an import through its gate.
type gatedAccountStore struct {
	accounts *auditedAccountStore
	run      *importRun
}

// Add adds cred, or returns oath.ErrStoreClosed when the import has stopped. The
// write covers the audit record too, and a refusal by the gate writes none: the
// audit log can be on the volume that is locked by then.
func (s *gatedAccountStore) Add(cred *oath.Credential) error {
	err := s.run.write(func(ctx context.Context) error { return s.accounts.AddContext(ctx, cred) })
	if errors.Is(err, pwimport.ErrImportStopped) {
		return oath.ErrStoreClosed
	}
	return err
}

// auditedAccountStore records each account added to accounts in the audit log,
// as OATHService.AddAccount does.
type auditedAccountStore struct {
	accounts pwimport.AccountStore
	auditLog *atomic.Pointer[audit.Logger]
}

// AddContext adds cred and records the outcome. When the record cannot be
// written, the error is or wraps pwimport.ErrAccountNotRecorded, for an account
// the store keeps, or the store's error. Once ctx has ended it begins no file,
// neither for the account, when the store has an AddContext too, nor for the
// record.
func (s *auditedAccountStore) AddContext(ctx context.Context, cred *oath.Credential) error {
	var err error
	if store, ok := s.accounts.(interface {
		AddContext(ctx context.Context, cred *oath.Credential) error
	}); ok {
		err = store.AddContext(ctx, cred)
	} else {
		err = s.accounts.Add(cred)
	}
	if errors.Is(err, context.Canceled) {
		// Only the store's own error says that it kept nothing; one of the
		// audit log can wrap the same cause.
		err = oath.ErrStoreClosed
	}
	p := s.auditLog.Load()
	if p == nil || ctx.Err() != nil {
		if err == nil {
			return pwimport.ErrAccountNotRecorded
		}
		return err
	}
	entry := audit.Entry{
		Timestamp: time.Now(),
		Operation: audit.OpOATHCredentialCreated,
		Success:   err == nil,
		Details:   map[string]any{"issuer": cred.Issuer, "account": cred.AccountName},
	}
	if err != nil {
		// The text of err could quote the otpauth URL, so only fixed texts
		// go into the record.
		cause := oathcause.Of(err)
		if cause == nil {
			cause = pwimport.ErrAccountNotCreated
		}
		entry.Error = cause.Error()
	}
	auditErr := (*p).Log(entry)
	switch {
	case auditErr == nil:
		return err
	case err == nil:
		return &pwimport.SentinelCauseError{Sentinel: pwimport.ErrAccountNotRecorded, Cause: auditErr}
	default:
		return errors.Join(err, auditErr)
	}
}

// newImporter creates a pwimport.Importer that reads files; ImportPasswords
// makes its own one, whose writes go through the gate.
func (s *StaticPasswordService) newImporter() *pwimport.Importer {
	return pwimport.NewImporter(s.store)
}

// paramsToImportOptions converts ImportParams to pwimport.ImportOptions.
func (s *StaticPasswordService) paramsToImportOptions(params ImportParams) *pwimport.ImportOptions {
	return &pwimport.ImportOptions{
		FilePath:            params.FilePath,
		Format:              params.Format,
		Password:            params.Password,
		TargetFolder:        params.TargetFolder,
		SkipDuplicates:      params.SkipDuplicates,
		OverwriteDuplicates: params.OverwriteDuplicates,
		ImportTOTP:          params.ImportTOTP,
	}
}
