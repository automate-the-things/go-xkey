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
	"encoding/base32"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/audit"
	"github.com/automate-the-things/go-xkey/pkg/oath"
	"github.com/automate-the-things/go-xkey/pkg/pwimport"
	"github.com/automate-the-things/go-xkey/pkg/staticpw"
)

// writeAccountImportFile writes a CSV export with one entry that has an
// otpauth URL and one that has none.
func writeAccountImportFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "export.csv")
	content := `"Title","Username","Password","TOTP"
"Mail","alice","pass-1","otpauth://totp/Example:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&issuer=Example"
"Forum","bob","pass-2",""
`
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

// requireAccountCount checks how many accounts store holds.
func requireAccountCount(t *testing.T, store oath.Store, want int) {
	t.Helper()
	creds, err := store.List()
	require.NoError(t, err)
	require.Len(t, creds, want)
}

func TestStaticPasswordService_ImportPasswords_CreatesOATHAccount(t *testing.T) {
	svc, passwords := newTestStaticPWService(t)
	svc.SetAuditLogger(&spwRecordingAuditLogger{})
	accounts := oath.NewMemoryStore()
	SetImportAccountStore(svc, accounts)

	result, err := svc.ImportPasswords(ImportParams{FilePath: writeAccountImportFile(t), ImportTOTP: true})

	require.NoError(t, err)
	assert.Equal(t, 2, result.Imported)
	assert.Equal(t, 1, result.TOTPImported)
	assert.Empty(t, result.Errors)
	entries, err := passwords.List()
	require.NoError(t, err)
	assert.Len(t, entries, 2)
	creds, err := accounts.List()
	require.NoError(t, err)
	require.Len(t, creds, 1)
	assert.Equal(t, "Example", creds[0].Issuer)
	assert.Equal(t, "alice@example.com", creds[0].AccountName)
}

func TestStaticPasswordService_ImportPasswords_OptionOffCreatesNoAccount(t *testing.T) {
	svc, _ := newTestStaticPWService(t)
	accounts := oath.NewMemoryStore()
	SetImportAccountStore(svc, accounts)

	result, err := svc.ImportPasswords(ImportParams{FilePath: writeAccountImportFile(t)})

	require.NoError(t, err)
	assert.Equal(t, 2, result.Imported)
	assert.Zero(t, result.TOTPImported)
	assert.Empty(t, result.Errors)
	requireAccountCount(t, accounts, 0)
}

func TestStaticPasswordService_ImportPasswords_TwiceKeepsOneAccount(t *testing.T) {
	for _, tt := range []struct {
		name       string
		params     ImportParams
		wantErrors int
	}{
		{"skip duplicates", ImportParams{SkipDuplicates: true}, 0},
		{"overwrite duplicates", ImportParams{OverwriteDuplicates: true}, 1},
	} {
		t.Run(tt.name, func(t *testing.T) {
			svc, _ := newTestStaticPWService(t)
			svc.SetAuditLogger(&spwRecordingAuditLogger{})
			accounts := oath.NewMemoryStore()
			SetImportAccountStore(svc, accounts)
			params := tt.params
			params.FilePath = writeAccountImportFile(t)
			params.ImportTOTP = true

			first, err := svc.ImportPasswords(params)
			require.NoError(t, err)
			require.Equal(t, 1, first.TOTPImported)

			second, err := svc.ImportPasswords(params)
			require.NoError(t, err)
			assert.Zero(t, second.TOTPImported)
			assert.Len(t, second.Errors, tt.wantErrors)
			requireAccountCount(t, accounts, 1)
		})
	}
}

func TestStaticPasswordService_ImportPasswords_NoAccountStore(t *testing.T) {
	for _, tt := range []struct {
		name  string
		setup func(*StaticPasswordService)
	}{
		{"never set", func(*StaticPasswordService) {}},
		{"removed", func(svc *StaticPasswordService) {
			SetImportAccountStore(svc, oath.NewMemoryStore())
			SetImportAccountStore(svc, nil)
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			svc, passwords := newTestStaticPWService(t)
			tt.setup(svc)

			result, err := svc.ImportPasswords(ImportParams{FilePath: writeAccountImportFile(t), ImportTOTP: true})

			require.NoError(t, err)
			assert.Equal(t, 2, result.Imported)
			assert.Zero(t, result.TOTPImported)
			require.Len(t, result.Errors, 1)
			assert.Equal(t, "Mail", result.Errors[0].EntryName)
			assert.Equal(t, pwimport.ErrNoAccountStore.Error(), result.Errors[0].Error)
			entries, err := passwords.List()
			require.NoError(t, err)
			assert.Len(t, entries, 2)
		})
	}
}

func TestSetImportAccountStore_ReplacesClosedStore(t *testing.T) {
	svc, _ := newTestStaticPWService(t)
	svc.SetAuditLogger(&spwRecordingAuditLogger{})
	closed := oath.NewMemoryStore()
	SetImportAccountStore(svc, closed)
	require.NoError(t, closed.Close())
	present := oath.NewMemoryStore()
	SetImportAccountStore(svc, present)

	result, err := svc.ImportPasswords(ImportParams{FilePath: writeAccountImportFile(t), ImportTOTP: true})

	require.NoError(t, err)
	assert.Equal(t, 1, result.TOTPImported)
	assert.Empty(t, result.Errors)
	requireAccountCount(t, present, 1)
}

// Two processes have one account file open. The import must keep an account the
// other one adds meanwhile, and the other one must keep the imported accounts.
func TestStaticPasswordService_ImportPasswords_TwoProcessesOnOneAccountFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "oath.json")
	open := func() *oath.CompositeStore {
		t.Helper()
		store, err := oath.OpenStores(nil, path, []string{oath.DefaultBackendID}, oath.DefaultBackendID)
		require.NoError(t, err)
		t.Cleanup(func() { _ = store.Close() })
		return store
	}
	app, other := open(), open()
	addByOther := func(name string) {
		t.Helper()
		cred, err := oath.ParseURI("otpauth://totp/" + name + ":carol@example.com?secret=" +
			strings.Repeat("GEZDGNBVGY3TQOJQ", 2) + "&algorithm=SHA256&issuer=" + name)
		require.NoError(t, err)
		require.NoError(t, other.Add(cred))
	}
	svc, passwords := newTestStaticPWService(t)
	svc.SetAuditLogger(&spwRecordingAuditLogger{})
	SetImportAccountStore(svc, app)
	held := newHoldingLookupStore(passwords, 2)
	svc.SetStore(held)

	finish := startImport(t, svc, ImportParams{FilePath: writeTwoAccountImportFile(t), ImportTOTP: true})
	<-held.held // the first account is saved, the second is not
	addByOther("During")
	close(held.release)
	result := finish()
	addByOther("After")

	assert.Equal(t, 2, result.TOTPImported)
	assert.Empty(t, result.Errors)
	creds, err := open().List()
	require.NoError(t, err)
	issuers := make([]string, 0, len(creds))
	for _, cred := range creds {
		issuers = append(issuers, cred.Issuer)
	}
	assert.ElementsMatch(t, []string{"Example", "During", "Forum", "After"}, issuers)
}

// writeTwoAccountImportFile writes a CSV export with two entries that each
// have an otpauth URL.
func writeTwoAccountImportFile(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "export.csv")
	content := `"Title","Username","Password","TOTP"
"Mail","alice","pass-1","otpauth://totp/Example:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&issuer=Example"
"Forum","bob","pass-2","otpauth://totp/Forum:bob@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&issuer=Forum"
`
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
	return path
}

func TestStaticPasswordService_ImportPasswords_RecordsEachAccount(t *testing.T) {
	svc, _ := newTestStaticPWService(t)
	rec := &spwRecordingAuditLogger{}
	svc.SetAuditLogger(rec)
	SetImportAccountStore(svc, oath.NewMemoryStore())

	result, err := svc.ImportPasswords(ImportParams{FilePath: writeTwoAccountImportFile(t), ImportTOTP: true})

	require.NoError(t, err)
	require.Equal(t, 2, result.TOTPImported)
	require.Len(t, rec.entries, 2)
	want := []map[string]any{
		{"issuer": "Example", "account": "alice@example.com"},
		{"issuer": "Forum", "account": "bob@example.com"},
	}
	for i, entry := range rec.entries {
		assert.Equal(t, audit.OpOATHCredentialCreated, entry.Operation)
		assert.True(t, entry.Success)
		assert.Empty(t, entry.Error)
		assert.False(t, entry.Timestamp.IsZero())
		assert.Equal(t, want[i], entry.Details)
	}
}

func TestStaticPasswordService_ImportPasswords_RecordsRefusedAccount(t *testing.T) {
	svc, _ := newTestStaticPWService(t)
	rec := &spwRecordingAuditLogger{}
	svc.SetAuditLogger(rec)
	SetImportAccountStore(svc, oath.NewMemoryStore())
	params := ImportParams{FilePath: writeAccountImportFile(t), ImportTOTP: true, OverwriteDuplicates: true}
	_, err := svc.ImportPasswords(params)
	require.NoError(t, err)

	result, err := svc.ImportPasswords(params)

	require.NoError(t, err)
	assert.Zero(t, result.TOTPImported)
	require.Len(t, result.Errors, 1)
	assert.Contains(t, result.Errors[0].Error, oath.ErrCredentialExists.Error())
	require.Len(t, rec.entries, 2)
	assert.Equal(t, audit.OpOATHCredentialCreated, rec.last().Operation)
	assert.False(t, rec.last().Success)
	assert.Contains(t, rec.last().Error, oath.ErrCredentialExists.Error())
	assert.Equal(t, map[string]any{"issuer": "Example", "account": "alice@example.com"}, rec.last().Details)
}

func TestStaticPasswordService_ImportPasswords_ReportsFailedAccountRecord(t *testing.T) {
	svc, _ := newTestStaticPWService(t)
	svc.SetAuditLogger(&spwRecordingAuditLogger{logErr: errors.New("audit backend unavailable")})
	accounts := oath.NewMemoryStore()
	SetImportAccountStore(svc, accounts)

	result, err := svc.ImportPasswords(ImportParams{FilePath: writeAccountImportFile(t), ImportTOTP: true})

	require.NoError(t, err)
	assert.Equal(t, 1, result.TOTPImported)
	requireAccountCount(t, accounts, 1)
	require.Len(t, result.Errors, 1)
	assert.Equal(t, "Mail", result.Errors[0].EntryName)
	assert.Equal(t, pwimport.ErrAccountNotRecorded.Error(), result.Errors[0].Error)
}

// TestStaticPasswordService_ImportPasswords_LoggerEndsWithAContext proves that
// an error of the audit log says nothing about the account.
func TestStaticPasswordService_ImportPasswords_LoggerEndsWithAContext(t *testing.T) {
	logErr := fmt.Errorf("audit backend: %w", context.Canceled)
	t.Run("saved account", func(t *testing.T) {
		svc, _ := newTestStaticPWService(t)
		svc.SetAuditLogger(&spwRecordingAuditLogger{logErr: logErr})
		accounts := oath.NewMemoryStore()
		SetImportAccountStore(svc, accounts)

		result, err := svc.ImportPasswords(ImportParams{FilePath: writeAccountImportFile(t), ImportTOTP: true})

		require.NoError(t, err)
		requireAccountCount(t, accounts, 1)
		assert.Equal(t, 1, result.TOTPImported)
		assert.Equal(t, []ImportError{{EntryName: "Mail", Error: pwimport.ErrAccountNotRecorded.Error()}}, result.Errors)
	})
	t.Run("existing account", func(t *testing.T) {
		svc, _ := newTestStaticPWService(t)
		svc.SetAuditLogger(&spwRecordingAuditLogger{logErr: logErr})
		SetImportAccountStore(svc, &refusingAccountStore{err: oath.ErrCredentialExists})

		result, err := svc.ImportPasswords(ImportParams{FilePath: writeAccountImportFile(t), ImportTOTP: true})

		require.NoError(t, err)
		assert.Zero(t, result.TOTPImported)
		require.Len(t, result.Errors, 1)
		assert.Contains(t, result.Errors[0].Error, oath.ErrCredentialExists.Error())
	})
}

// refusingAccountStore refuses each account with err and keeps the last one it
// refused.
type refusingAccountStore struct {
	err     error
	refused *oath.Credential
}

func (s *refusingAccountStore) Add(cred *oath.Credential) error {
	s.refused = cred
	return s.err
}

func TestStaticPasswordService_ImportPasswords_RecordHoldsNoErrorText(t *testing.T) {
	// The key is the public test key of RFC 4226.
	quoted := "otpauth://totp/Mail?secret=" + base32.StdEncoding.EncodeToString([]byte("12345678901234567890"))
	for _, tt := range []struct {
		name string
		err  error
		want error
	}{
		{"unknown error", errors.New("cannot store " + quoted), pwimport.ErrAccountNotCreated},
		{"known error", fmt.Errorf("%w: %s", oath.ErrInvalidURI, quoted), oath.ErrInvalidURI},
	} {
		t.Run(tt.name, func(t *testing.T) {
			svc, _ := newTestStaticPWService(t)
			rec := &spwRecordingAuditLogger{}
			svc.SetAuditLogger(rec)
			SetImportAccountStore(svc, &refusingAccountStore{err: tt.err})

			_, err := svc.ImportPasswords(ImportParams{FilePath: writeAccountImportFile(t), ImportTOTP: true})

			require.NoError(t, err)
			require.Len(t, rec.entries, 1)
			assert.False(t, rec.last().Success)
			assert.Equal(t, tt.want.Error(), rec.last().Error)
			event := fmt.Sprintf("%+v", rec.last())
			assert.NotContains(t, event, "GEZDGNBVGY3TQOJQ")
			assert.NotContains(t, event, "otpauth://")
		})
	}
}

func TestStaticPasswordService_ImportPasswords_DuplicateWithFailedRecordReleasesSecret(t *testing.T) {
	svc, _ := newTestStaticPWService(t)
	svc.SetAuditLogger(&spwRecordingAuditLogger{logErr: errors.New("audit backend unavailable")})
	accounts := &refusingAccountStore{err: oath.ErrCredentialExists}
	SetImportAccountStore(svc, accounts)

	result, err := svc.ImportPasswords(ImportParams{FilePath: writeAccountImportFile(t), ImportTOTP: true})

	require.NoError(t, err)
	assert.Zero(t, result.TOTPImported)
	require.Len(t, result.Errors, 1)
	assert.Contains(t, result.Errors[0].Error, oath.ErrCredentialExists.Error())
	require.NotNil(t, accounts.refused)
	assert.False(t, accounts.refused.HasSecret(), "the refused account keeps its secret")
}

func TestAuditedAccountStore_AddReturnsTheLoggersError(t *testing.T) {
	svc, _ := newTestStaticPWService(t)
	logErr := errors.New("audit backend unavailable")
	svc.SetAuditLogger(&spwRecordingAuditLogger{logErr: logErr})
	store := &auditedAccountStore{accounts: oath.NewMemoryStore(), auditLog: &svc.auditLog}
	cred, err := oath.ParseURI("otpauth://totp/Example:alice@example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&issuer=Example")
	require.NoError(t, err)

	added := store.AddContext(t.Context(), cred)
	require.ErrorIs(t, added, logErr, "added account")
	require.ErrorIs(t, added, pwimport.ErrAccountNotRecorded, "added account")
	refused := store.AddContext(t.Context(), cred)
	require.ErrorIs(t, refused, logErr, "refused account")
	require.ErrorIs(t, refused, oath.ErrCredentialExists, "refused account")
	require.NotErrorIs(t, refused, pwimport.ErrAccountNotRecorded, "refused account")
}

func TestStaticPasswordService_ImportPasswords_NoAuditLog(t *testing.T) {
	for _, tt := range []struct {
		name     string
		setup    func(*StaticPasswordService)
		accounts pwimport.AccountStore
		created  int
		want     string
	}{
		{"never set", func(*StaticPasswordService) {}, oath.NewMemoryStore(), 1, pwimport.ErrAccountNotRecorded.Error()},
		{"set to nil", func(svc *StaticPasswordService) { svc.SetAuditLogger(nil) },
			oath.NewMemoryStore(), 1, pwimport.ErrAccountNotRecorded.Error()},
		{"refused account", func(*StaticPasswordService) {}, &refusingAccountStore{err: oath.ErrCredentialExists}, 0,
			pwimport.ErrAccountNotCreated.Error() + ": " + oath.ErrCredentialExists.Error()},
	} {
		t.Run(tt.name, func(t *testing.T) {
			svc, _ := newTestStaticPWService(t)
			tt.setup(svc)
			SetImportAccountStore(svc, tt.accounts)

			result, err := svc.ImportPasswords(ImportParams{FilePath: writeAccountImportFile(t), ImportTOTP: true})

			require.NoError(t, err)
			assert.Equal(t, 2, result.Imported)
			assert.Equal(t, tt.created, result.TOTPImported)
			assert.Equal(t, []ImportError{{EntryName: "Mail", Error: tt.want}}, result.Errors)
		})
	}
}

// holdingAccountStore reports each Add on adding and passes it on only when
// release is closed.
type holdingAccountStore struct {
	oath.Store
	adding  chan struct{}
	release chan struct{}
}

func (s *holdingAccountStore) Add(cred *oath.Credential) error {
	s.adding <- struct{}{}
	<-s.release
	return s.Store.Add(cred)
}

// startHeldImport starts an import of two entries with an otpauth URL each and
// returns when it is adding the first account. The returned function lets it go
// on and gives its result.
func startHeldImport(t *testing.T, svc *StaticPasswordService) (oath.Store, func() *ImportResult) {
	t.Helper()
	svc.SetAuditLogger(&spwRecordingAuditLogger{})
	accounts := &holdingAccountStore{
		Store: oath.NewMemoryStore(), adding: make(chan struct{}, 2), release: make(chan struct{}),
	}
	SetImportAccountStore(svc, accounts)
	params := ImportParams{FilePath: writeTwoAccountImportFile(t), ImportTOTP: true}
	var result *ImportResult
	var err error
	done := make(chan struct{})
	go func() {
		defer close(done)
		result, err = svc.ImportPasswords(params)
	}()
	<-accounts.adding
	return accounts.Store, func() *ImportResult {
		close(accounts.release)
		<-done
		require.NoError(t, err)
		return result
	}
}

// requireStoppedAfterFirst checks the result of an import of two entries that
// was stopped after the first.
func requireStoppedAfterFirst(t *testing.T, result *ImportResult) {
	t.Helper()
	assert.Equal(t, 1, result.Imported)
	assert.Equal(t, 1, result.TOTPImported)
	assert.Equal(t, 1, result.Failed)
	assert.Equal(t, []ImportError{{EntryName: "Forum", Error: pwimport.ErrImportStopped.Error()}}, result.Errors)
}

func TestShutdownPasswordImports_StopsBetweenEntries(t *testing.T) {
	svc, _ := newTestStaticPWService(t)
	accounts, finish := startHeldImport(t, svc)
	shut := make(chan error, 1)
	go func() { shut <- ShutdownPasswordImports(svc, time.Minute) }()
	require.Eventually(t, func() bool {
		svc.imports.mu.Lock()
		defer svc.imports.mu.Unlock()
		return svc.imports.shutDown
	}, 10*time.Second, time.Millisecond)

	result := finish()

	require.NoError(t, <-shut)
	requireStoppedAfterFirst(t, result)
	requireAccountCount(t, accounts, 1)
}

func TestShutdownPasswordImports_DoesNotWaitPastItsLimit(t *testing.T) {
	svc, _ := newTestStaticPWService(t)
	accounts, finish := startHeldImport(t, svc)
	shut := make(chan error, 1)
	go func() { shut <- ShutdownPasswordImports(svc, time.Millisecond) }()
	select {
	case err := <-shut:
		require.ErrorIs(t, err, context.DeadlineExceeded)
	case <-time.After(10 * time.Second):
		t.Error("the shutdown waits for an account write without a limit")
	}

	result := finish()

	// The store had the account already, so it is reported; its record would
	// be written after the volume is locked.
	requireAccountCount(t, accounts, 1)
	assert.Equal(t, 1, result.TOTPImported)
	assert.Equal(t, []ImportError{
		{EntryName: "Mail", Error: pwimport.ErrAccountNotRecorded.Error()},
		{EntryName: "Forum", Error: pwimport.ErrImportStopped.Error()},
	}, result.Errors)
}

// lateFileStore holds an account that has passed the gate before it goes to the
// file store.
type lateFileStore struct {
	*oath.CompositeStore
	adding  chan struct{}
	release chan struct{}
}

func (s *lateFileStore) AddContext(ctx context.Context, cred *oath.Credential) error {
	close(s.adding)
	<-s.release
	return s.CompositeStore.AddContext(ctx, cred)
}

func TestShutdownPasswordImports_LateAccountBeginsNoFile(t *testing.T) {
	svc, _ := newTestStaticPWService(t)
	rec := &spwRecordingAuditLogger{}
	svc.SetAuditLogger(rec)
	path := filepath.Join(t.TempDir(), "oath.json")
	files, err := oath.OpenStores(nil, path, []string{oath.DefaultBackendID}, oath.DefaultBackendID)
	require.NoError(t, err)
	accounts := &lateFileStore{CompositeStore: files, adding: make(chan struct{}), release: make(chan struct{})}
	SetImportAccountStore(svc, accounts)
	finish := startImport(t, svc, ImportParams{FilePath: writeAccountImportFile(t), ImportTOTP: true})
	<-accounts.adding
	require.ErrorIs(t, ShutdownPasswordImports(svc, time.Millisecond), context.DeadlineExceeded)

	close(accounts.release)
	result := finish()

	assert.NoFileExists(t, path)
	assert.Zero(t, result.TOTPImported)
	require.NotEmpty(t, result.Errors)
	assert.Equal(t, ImportError{
		EntryName: "Mail", Error: pwimport.ErrAccountNotCreated.Error() + ": " + oath.ErrStoreClosed.Error(),
	}, result.Errors[0])
	assert.Empty(t, rec.entries)
}

// startImport starts an import. The returned function waits for its result.
func startImport(t *testing.T, svc *StaticPasswordService, params ImportParams) func() *ImportResult {
	t.Helper()
	var result *ImportResult
	var err error
	done := make(chan struct{})
	go func() {
		defer close(done)
		result, err = svc.ImportPasswords(params)
	}()
	return func() *ImportResult {
		<-done
		require.NoError(t, err)
		return result
	}
}

// holdingLookupStore holds an import after the lookup of its entry number holdAt
// and before that entry is written.
type holdingLookupStore struct {
	staticpw.Store
	holdAt  int
	lookups int
	held    chan struct{}
	release chan struct{}
}

func newHoldingLookupStore(store staticpw.Store, holdAt int) *holdingLookupStore {
	return &holdingLookupStore{
		Store: store, holdAt: holdAt, held: make(chan struct{}), release: make(chan struct{}),
	}
}

func (s *holdingLookupStore) Get(idOrName string) (*staticpw.StaticPassword, error) {
	entry, err := s.Store.Get(idOrName)
	s.lookups++
	if s.lookups == s.holdAt {
		close(s.held)
		<-s.release
	}
	return entry, err
}

func TestShutdownPasswordImports_RefusesALatePassword(t *testing.T) {
	t.Run("new entry", func(t *testing.T) {
		svc, passwords := newTestStaticPWService(t)
		held := newHoldingLookupStore(passwords, 1)
		svc.SetStore(held)
		finish := startImport(t, svc, ImportParams{FilePath: writeAccountImportFile(t)})
		<-held.held
		require.NoError(t, ShutdownPasswordImports(svc, time.Millisecond))

		close(held.release)
		result := finish()

		assert.Zero(t, result.Imported)
		assert.Equal(t, []ImportError{
			{EntryName: "Mail", Error: pwimport.ErrImportStopped.Error()},
			{EntryName: "Forum", Error: pwimport.ErrImportStopped.Error()},
		}, result.Errors)
		entries, err := passwords.List()
		require.NoError(t, err)
		assert.Empty(t, entries)
	})
	t.Run("overwritten entry", func(t *testing.T) {
		svc, passwords := newTestStaticPWService(t)
		params := ImportParams{FilePath: writeAccountImportFile(t), OverwriteDuplicates: true}
		_, err := svc.ImportPasswords(params)
		require.NoError(t, err)
		before, err := passwords.Get("Mail")
		require.NoError(t, err)
		held := newHoldingLookupStore(passwords, 1)
		svc.SetStore(held)
		finish := startImport(t, svc, params)
		<-held.held
		require.NoError(t, ShutdownPasswordImports(svc, time.Millisecond))

		close(held.release)
		result := finish()

		assert.Zero(t, result.Imported)
		assert.Equal(t, 2, result.Failed)
		after, err := passwords.Get("Mail")
		require.NoError(t, err)
		assert.Equal(t, before.UpdatedAt, after.UpdatedAt, "the entry was written")
	})
}

func TestShutdownPasswordImports_RefusesNewImports(t *testing.T) {
	svc, passwords := newTestStaticPWService(t)
	require.NoError(t, ShutdownPasswordImports(svc, time.Minute))

	_, err := svc.ImportPasswords(ImportParams{FilePath: writeAccountImportFile(t)})

	require.ErrorIs(t, err, ErrStaticPWImportsShutDown)
	entries, err := passwords.List()
	require.NoError(t, err)
	assert.Empty(t, entries)
}
