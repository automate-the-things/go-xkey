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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jeremyhahn/go-xkms/sdk/go/fsutil"
	"github.com/jeremyhahn/go-xkms/sdk/go/vaulttoken"

	wailsruntime "github.com/automate-the-things/go-xkey/pkg/gui/wailsrt"
	"github.com/jeremyhahn/go-enclave"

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

	// renameMu serialises RenameFolder and guards renameUndo.
	renameMu sync.Mutex

	// renameUndo holds the steps that take back the current rename, or a
	// failed one that could not be taken back yet (see RenameFolder).
	renameUndo []func() error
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
	s.renameMu.Lock()
	defer s.renameMu.Unlock()
	s.store = store
	s.renameUndo = nil // its steps are for the old store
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
	if s.store == nil {
		return nil, ErrStaticPWStoreNotSet
	}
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

// UpdatePassword modifies an existing static password entry with all
// supported fields.
func (s *StaticPasswordService) UpdatePassword(params UpdatePasswordParams) error {
	if s.store == nil {
		return ErrStaticPWStoreNotSet
	}
	if params.ID == "" {
		return ErrStaticPWInvalidID
	}

	existing, err := s.store.Get(params.ID)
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

	return s.logPasswordEvent(audit.OpPasswordUpdated, params.ID, true, nil, nil)
}

// DeletePassword removes a static password by ID or name. Returns
// ErrStaticPWReadOnly if the entry is read-only.
func (s *StaticPasswordService) DeletePassword(idOrName string) error {
	if s.store == nil {
		return ErrStaticPWStoreNotSet
	}
	if idOrName == "" {
		return ErrStaticPWInvalidID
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

	return s.logPasswordEvent(audit.OpPasswordDeleted, idOrName, true, nil, nil)
}

// DeletePasswordForce removes a static password by ID or name, bypassing
// the read-only check. This is used internally for cascade operations
// (e.g. policy deletion cleaning up auto-generated password entries).
func (s *StaticPasswordService) DeletePasswordForce(idOrName string) error {
	if s.store == nil {
		return ErrStaticPWStoreNotSet
	}
	if idOrName == "" {
		return ErrStaticPWInvalidID
	}
	if err := s.store.ForceDelete(idOrName); err != nil {
		return err
	}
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
	if s.store == nil {
		return ErrStaticPWStoreNotSet
	}
	if path == "" {
		return ErrStaticPWInvalidFolderPath
	}
	return s.store.CreateFolder(path)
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

// MovePassword moves a password entry to a new folder.
func (s *StaticPasswordService) MovePassword(id string, folderPath string) error {
	if s.store == nil {
		return ErrStaticPWStoreNotSet
	}
	if id == "" {
		return ErrStaticPWInvalidID
	}
	return s.store.MoveToFolder(id, folderPath)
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
// the moved entries would get (staticpw.ErrPasswordExists), or when either
// path is empty (ErrStaticPWInvalidFolderPath).
//
// Entries move one at a time. When a step fails the rename stops, with every
// entry under either the old or the new path, and repeating it moves the rest.
// When one path is inside the other (A to A/B), a repeat could not tell the
// moved entries from the others, so the finished steps are taken back; steps
// that cannot be taken back yet are retried before the next rename.
func (s *StaticPasswordService) RenameFolder(oldPath string, newPath string) error {
	if s.store == nil {
		return ErrStaticPWStoreNotSet
	}
	if oldPath == "" || newPath == "" {
		return ErrStaticPWInvalidFolderPath
	}
	if oldPath == newPath {
		return nil
	}

	s.renameMu.Lock()
	defer s.renameMu.Unlock()
	if err := s.undoRename(); err != nil {
		return err
	}

	err := s.renameFolder(oldPath, newPath)
	if err != nil && (inFolder(newPath, oldPath) || inFolder(oldPath, newPath)) {
		return errors.Join(err, s.undoRename())
	}
	s.renameUndo = nil
	return err
}

// undoRename takes back the steps in renameUndo, the last one first. It stops
// at a step that fails and keeps that step and the ones before it.
func (s *StaticPasswordService) undoRename() error {
	for len(s.renameUndo) > 0 {
		last := len(s.renameUndo) - 1
		if err := s.renameUndo[last](); err != nil {
			return err
		}
		s.renameUndo = s.renameUndo[:last]
	}
	return nil
}

// renameFolder does the work of RenameFolder and records in renameUndo how to
// take back each finished step.
func (s *StaticPasswordService) renameFolder(oldPath, newPath string) error {
	all, err := s.store.List()
	if err != nil {
		return err
	}
	moving, err := entriesInFolder(all, oldPath)
	if err != nil {
		return err
	}

	// Entry IDs ignore case, so an entry keeps its own ID when only the case
	// of the folder changes; any other holder of the new ID is a conflict.
	taken := make(map[string]struct{}, len(all))
	for _, pw := range all {
		taken[staticpw.GenerateID(pw.Name, pw.FolderPath)] = struct{}{}
	}
	for _, pw := range moving {
		newID := staticpw.GenerateID(pw.Name, newPath+pw.FolderPath[len(oldPath):])
		if newID == staticpw.GenerateID(pw.Name, pw.FolderPath) {
			continue
		}
		if _, exists := taken[newID]; exists {
			return staticpw.ErrPasswordExists
		}
	}

	folders, err := s.store.ListFolders()
	if err != nil {
		return err
	}
	markers := emptyFolders(folders, all, oldPath)

	for _, pw := range moving {
		if err := s.moveEntry(pw, newPath+pw.FolderPath[len(oldPath):]); err != nil {
			return err
		}
	}

	return s.moveFolderMarkers(markers, oldPath, newPath)
}

// moveEntry moves pw to folder in one store operation. The store's
// MoveToFolder reports a conflict when the entry's ID stays the same, which
// happens when only the case of the folder changes; Update replaces the entry
// in place then, from a fresh copy because pw may be out of date.
func (s *StaticPasswordService) moveEntry(pw *staticpw.StaticPassword, folder string) error {
	newID := staticpw.GenerateID(pw.Name, folder)
	if newID == staticpw.GenerateID(pw.Name, pw.FolderPath) {
		fresh, err := s.store.Get(pw.ID)
		if err != nil {
			return err
		}
		if fresh.ID != pw.ID { // Get also finds an entry by its name
			return staticpw.ErrPasswordNotFound
		}
		fresh.FolderPath = folder
		// A change made between Get and Update is still overwritten: closing that
		// gap needs a go-xkms MoveToFolder that accepts a case-only change, or an
		// update guarded by the version read.
		return s.store.Update(fresh)
	}
	if err := s.store.MoveToFolder(pw.ID, folder); err != nil {
		return err
	}
	oldFolder := pw.FolderPath
	s.renameUndo = append(s.renameUndo, func() error {
		err := s.store.MoveToFolder(newID, oldFolder)
		if errors.Is(err, staticpw.ErrPasswordNotFound) ||
			errors.Is(err, staticpw.ErrPasswordExists) ||
			errors.Is(err, staticpw.ErrPasswordReadOnly) {
			// The user changed the entry or its old place since; leave it.
			return nil
		}
		return err
	})
	return nil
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
// move; the folders that are still listed in oldPath without an entry are the
// others. The old markers are removed only once every new one is stored, so a
// failure never loses an empty folder.
//
// The store cannot say whether a folder with entries has a marker. That
// matters only when one path is inside the other: the marker of a folder that
// holds entries both before and after the move stays where it is.
func (s *StaticPasswordService) moveFolderMarkers(markers []string, oldPath, newPath string) error {
	entries, err := s.store.List()
	if err != nil {
		return err
	}
	folders, err := s.store.ListFolders()
	if err != nil {
		return err
	}
	markers = append(markers, emptyFolders(folders, entries, oldPath)...)
	slices.Sort(markers)
	markers = slices.Compact(markers)

	created := make(map[string]struct{}, len(markers))
	for _, folder := range markers {
		renamed := newPath + folder[len(oldPath):]
		if err := s.store.CreateFolder(renamed); err != nil {
			return err
		}
		created[renamed] = struct{}{}
		if !slices.Contains(folders, renamed) {
			s.renameUndo = append(s.renameUndo, func() error { return s.store.RemoveFolder(renamed) })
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
		s.renameUndo = append(s.renameUndo, func() error { return s.store.CreateFolder(folder) })
	}
	return errors.Join(errs...)
}

// DeleteFolder deletes all entries in the given folder and its subfolders, and
// then the folders themselves, empty ones included. It returns
// ErrStaticPWReadOnly, and deletes nothing, when any entry is read-only. A
// folder that cannot be removed does not keep the others from being removed.
func (s *StaticPasswordService) DeleteFolder(folderPath string) error {
	if s.store == nil {
		return ErrStaticPWStoreNotSet
	}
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

	for _, pw := range deleting {
		if err := s.store.Delete(pw.ID); err != nil {
			return err
		}
	}

	// With the entries gone, a folder is still listed because of its marker.
	folders, err := s.store.ListFolders()
	if err != nil {
		return err
	}
	var errs []error
	for _, folder := range folders {
		if !inFolder(folder, folderPath) {
			continue
		}
		if err := s.store.RemoveFolder(folder); err != nil {
			errs = append(errs, err)
		}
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
// earlier release is refused with ErrRestoreLegacyFormat. Existing passwords
// with the same name are skipped (no overwrite). Returns the number of
// passwords imported.
func (s *StaticPasswordService) RestorePasswords(filePath string, encrypted bool, algorithm string, password string) (int, error) {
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

	// Build a set of existing password names for dedup.
	existing, err := s.store.List()
	if err != nil {
		return 0, err
	}
	existingNames := make(map[string]struct{}, len(existing))
	for _, pw := range existing {
		existingNames[pw.Name] = struct{}{}
	}

	imported := 0
	for _, entry := range entries {
		if entry.Name == "" {
			continue
		}
		// Skip duplicates.
		if _, exists := existingNames[entry.Name]; exists {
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
			continue
		}
		existingNames[entry.Name] = struct{}{}
		imported++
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
		UpdatedAt:       pw.UpdatedAt.Format(time.RFC3339),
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
	idle := svc.imports.wait(timeout)
	svc.imports.endWait()
	if idle {
		return nil
	}
	return fmt.Errorf("staticpw_service: password import still writing after %s: %w", timeout, context.DeadlineExceeded)
}

// importGate stands between the password imports and their stores, for one rule:
// a write that was admitted ends in the data directory its stores were opened
// on, or it does not happen.
//
//   - Each write holds a handle on that directory from before it begins until it
//     has ended, and is refused when the directory at the path is another one. An
//     open handle keeps a volume mounted, also against another process.
//   - What unmounts, replaces or removes the directory closes the gate first and
//     then waits for the writes in progress. Closing it stops the running
//     imports: they write nothing more, not even when it opens again. The gate
//     opens again on the same directory only.
//   - A wipe, a migration and a new volume end the stores. After them, and after
//     a shutdown, no unlock and no failed lock opens the gate, only new stores.
//
// Another process does not see the gate. The handle stops its unmount, but not
// a copy of a directory that is on no volume.
//
// Order: a write counts itself under mu, releases mu, opens the handle, and only
// then calls the store, which takes its own locks. It closes the handle before it
// counts itself out. Nothing calls a store or waits for a write under mu.
type importGate struct {
	mu       sync.Mutex
	closed   bool // the volume is locked or is being locked, or the stores ended
	ended    bool // the directory of the stores is gone
	home     *importHome
	shutDown bool
	waited   bool // the shutdown has waited for the writes in progress
	locks    int  // locks in progress; none may open the gate for another
	runs     map[*importRun]struct{}
	writes   int           // writes in progress
	idle     chan struct{} // closed when writes becomes 0; nil when nobody waits

	// writeCtx ends when shutdown no longer waits for the writes in progress.
	writeCtx context.Context
	giveUp   context.CancelFunc
}

// importHome is the data directory the stores of the imports were opened on. A
// nil one stands for stores that are in no directory.
type importHome struct {
	path string
	info os.FileInfo
	// held is open on a directory that is on no volume, so that a directory
	// made after its removal never looks the same. It is nil on a volume, where
	// it would stop each lock.
	held *os.File
}

// openImportHome returns the directory at path. When mounted says that it is on
// a volume, no handle stays open.
func openImportHome(path string, mounted func() (usable, onVolume bool)) (*importHome, error) {
	dir, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	// The handle keeps what it is on mounted, so the directory at the path is
	// asked for last: when it is the same, mounted spoke of it too.
	usable, onVolume := mounted()
	info, err := dir.Stat()
	now, nowErr := os.Stat(path)
	if err != nil || nowErr != nil || !usable || !os.SameFile(info, now) {
		return nil, errors.Join(ErrStaticPWImportsLocked, dir.Close())
	}
	if onVolume {
		return &importHome{path: path, info: info}, dir.Close()
	}
	return &importHome{path: path, info: info, held: dir}, nil
}

// pin returns an open handle on the directory, or ErrStaticPWImportsLocked when
// another one is at its path. The caller closes the handle.
func (h *importHome) pin() (io.Closer, error) {
	if h == nil {
		return io.NopCloser(nil), nil
	}
	dir, err := os.Open(h.path)
	if err != nil {
		return nil, ErrStaticPWImportsLocked
	}
	if info, err := dir.Stat(); err != nil || !os.SameFile(info, h.info) {
		return nil, errors.Join(ErrStaticPWImportsLocked, dir.Close())
	}
	return dir, nil
}

// present reports whether the directory is still at its path.
func (h *importHome) present() bool {
	dir, err := h.pin()
	return err == nil && dir.Close() == nil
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
	g := r.gate
	g.mu.Lock()
	if r.ctx.Err() != nil {
		g.mu.Unlock()
		return pwimport.ErrImportStopped
	}
	g.writes++
	home := g.home
	g.mu.Unlock()

	// Deferred before the handle is closed, so that it runs after that.
	defer func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.writes--
		if g.writes == 0 && g.idle != nil {
			close(g.idle)
			g.idle = nil
		}
	}()
	dir, err := home.pin()
	if err != nil {
		return pwimport.ErrImportStopped
	}
	defer func() { _ = dir.Close() }()
	return fn(g.writeCtx)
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
// when usable reports that the stores can still be used.
func (g *importGate) endLock(failed bool, usable func() bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.locks--
	if failed {
		g.open(usable)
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
	g.home = nil
}

// bind opens the gate for new stores in the directory at path. It stays closed
// while a lock is in progress, and when mounted does not report the directory as
// usable.
func (g *importGate) bind(path string, mounted func() (usable, onVolume bool)) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.dropHome()
	home, err := openImportHome(path, mounted)
	if err != nil {
		return err
	}
	g.home, g.ended = home, false
	g.closed = g.locks > 0
	return nil
}

// unlocked opens the gate when mounted reports that the volume is mounted. A
// volume can come back as another device, so its directory is looked up anew;
// stores that were not opened on a volume stay with their directory.
func (g *importGate) unlocked(mounted func() bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.locks == 0 && g.home != nil && g.home.held == nil {
		home, err := openImportHome(g.home.path, func() (bool, bool) { return mounted(), true })
		if err != nil {
			return
		}
		g.home = home
	}
	g.open(mounted)
}

// open opens a closed gate when ready reports true, no operation is in progress,
// and the directory of the stores is in its place. The caller holds mu, so none
// begins while ready is asked.
func (g *importGate) open(ready func() bool) {
	if g.closed && !g.ended && g.locks == 0 && ready() && g.home.present() {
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
		cause := pwimport.AccountErrorCause(err)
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
