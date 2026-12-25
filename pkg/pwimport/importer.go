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

package pwimport

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	xkms "github.com/jeremyhahn/go-xkms/sdk/go"

	"github.com/automate-the-things/go-xkey/pkg/oath"
)

// ErrReadOnlyEntry reports that an import would replace a read-only entry. The
// entry is left as it is.
var ErrReadOnlyEntry = errors.New("pwimport: existing entry is read-only")

// ErrAccountNotRecorded reports that the OATH account of an entry was created
// and its audit record was not written.
var ErrAccountNotRecorded = errors.New("pwimport: OATH account created, but its audit record was not written")

// ErrImportStopped reports that an import was stopped before the entry, which
// was not imported (see Importer.Import). A store may return it to stop the
// import at the entry it refuses.
var ErrImportStopped = errors.New("pwimport: import stopped before this entry")

// AccountStore receives the OATH accounts an import creates. Add must refuse an
// account that exists already with oath.ErrCredentialExists or
// oath.ErrDuplicateCredential, and may return
// ErrAccountNotRecorded only for an account it keeps. Every oath.Store is an
// AccountStore.
type AccountStore interface {
	Add(cred *oath.Credential) error
}

// Importer handles importing passwords from various formats.
type Importer struct {
	parsers  map[string]Parser
	store    xkms.StaticPasswordStore
	accounts AccountStore
}

// NewImporter creates a new importer with the given password store.
func NewImporter(store xkms.StaticPasswordStore) *Importer {
	imp := &Importer{
		parsers: make(map[string]Parser),
		store:   store,
	}

	// Register built-in parsers.
	imp.RegisterParser(NewCSVParser())
	imp.RegisterParser(NewXMLParser())
	imp.RegisterParser(NewKDBXParser())

	return imp
}

// SetAccountStore sets the store that receives the OATH accounts of imported
// entries when ImportOptions.ImportTOTP is on. Without one, each entry with an
// otpauth URL is reported with ErrNoAccountStore. Call it before Import.
func (i *Importer) SetAccountStore(accounts AccountStore) {
	i.accounts = accounts
}

// RegisterParser registers a parser for a specific format.
func (i *Importer) RegisterParser(parser Parser) {
	i.parsers[parser.Format()] = parser
}

// DetectFormat attempts to detect the file format from the file extension.
func (i *Importer) DetectFormat(filePath string) string {
	ext := strings.ToLower(filepath.Ext(filePath))
	switch ext {
	case ".csv":
		return FormatCSV
	case ".xml":
		return FormatXML
	case ".kdbx":
		return FormatKDBX
	default:
		return ""
	}
}

// Import performs the import operation with the given options, holding the
// parsed passwords in protected memory under ctx. When ctx ends, the import
// stops: the entry it is at and each later one fails with ErrImportStopped. An
// entry whose password was saved by then counts as imported, and its account is
// reported as not created.
func (i *Importer) Import(ctx context.Context, opts *ImportOptions) (*ImportResult, error) {
	startTime := time.Now()

	result := &ImportResult{}

	// Auto-detect format if not specified.
	format := opts.Format
	if format == "" {
		format = i.DetectFormat(opts.FilePath)
		if format == "" {
			return nil, ErrUnsupportedFormat
		}
	}

	// Get the appropriate parser.
	parser, ok := i.parsers[format]
	if !ok {
		return nil, &DetailError{Err: ErrUnsupportedFormat, Detail: fmt.Sprintf(": %s", format)}
	}

	if ctx.Err() != nil {
		return nil, &SentinelCauseError{Sentinel: ErrImportStopped, Cause: ctx.Err()}
	}

	// Parse the file. When ctx ends meanwhile, the entries that were read are
	// reported below as not imported.
	entries, err := parser.Parse(ctx, opts.FilePath, opts)
	if err != nil && (ctx.Err() == nil || len(entries) == 0) {
		return nil, err
	}

	// Import each entry.
	for n, entry := range entries {
		var sp *xkms.StaticPassword
		err := ctx.Err()
		if err == nil {
			sp, err = entry.ToStaticPassword(ctx)
		}
		if ctx.Err() != nil {
			result.addStopped(entries[n:])
			break
		}
		if err != nil {
			result.Failed++
			result.Errors = append(result.Errors, ImportError{
				EntryName: entry.name(),
				Error:     err.Error(),
			})
			continue
		}

		// Check for existing entry. Only "not found" means there is
		// nothing to collide with; any other read failure (e.g. a store
		// backend error) must not be silently treated the same way, since
		// that could import a duplicate the store simply failed to report.
		existing, err := i.store.Get(sp.ID)
		if ctx.Err() != nil {
			result.addStopped(entries[n:])
			break
		}
		if err != nil && !errors.Is(err, xkms.ErrStaticPasswordNotFound) {
			result.Failed++
			result.Errors = append(result.Errors, ImportError{
				EntryName: sp.Name,
				Error:     fmt.Sprintf("failed to check for existing entry: %v", err),
			})
			continue
		}
		if existing != nil && existing.ID != sp.ID {
			// Get also finds an entry by its name: this one is another entry.
			existing = nil
		}
		if existing != nil {
			if opts.SkipDuplicates {
				result.Skipped++
				continue
			}
			if !opts.OverwriteDuplicates {
				result.Failed++
				result.Errors = append(result.Errors, ImportError{
					EntryName: sp.Name,
					Error:     ErrDuplicateEntry.Error(),
				})
				continue
			}
		}

		if err := i.save(sp, existing); err != nil {
			if errors.Is(err, ErrImportStopped) {
				result.addStopped(entries[n:])
				break
			}
			result.Failed++
			result.Errors = append(result.Errors, ImportError{
				EntryName: sp.Name,
				Error:     err.Error(),
			})
			continue
		}

		result.Imported++

		if entry.HasTOTP && opts.ImportTOTP {
			err := i.createAccount(ctx, entry.TOTPURL)
			if err != nil {
				result.Errors = append(result.Errors, ImportError{
					EntryName: sp.Name,
					Error:     err.Error(),
				})
			}
			if err == nil || errors.Is(err, ErrAccountNotRecorded) {
				result.TOTPImported++
			}
		}
	}

	result.Duration = time.Since(startTime)

	return result, nil
}

// addStopped reports each of entries as not imported because the import stopped.
func (r *ImportResult) addStopped(entries []*ParsedEntry) {
	for _, entry := range entries {
		r.Failed++
		r.Errors = append(r.Errors, ImportError{
			EntryName: entry.name(),
			Error:     ErrImportStopped.Error(),
		})
	}
}

// save stores sp, replacing existing when it is not nil. The store replaces an
// entry in one guarded write, so a failed write keeps the existing entry. A
// read-only entry is refused with ErrReadOnlyEntry.
func (i *Importer) save(sp, existing *xkms.StaticPassword) error {
	if existing == nil {
		return i.store.Add(sp)
	}
	if existing.ReadOnly {
		return ErrReadOnlyEntry
	}
	err := i.store.Update(sp)
	if errors.Is(err, xkms.ErrStaticPasswordReadOnly) {
		// The entry became read-only after it was read.
		return ErrReadOnlyEntry
	}
	return err
}

// createAccount creates the OATH account that uri describes. The account exists
// when the error is nil or ErrAccountNotRecorded. Once ctx has ended, none is
// made and the store counts as closed. The returned error never holds uri or its
// secret.
func (i *Importer) createAccount(ctx context.Context, uri string) error {
	if i.accounts == nil {
		return ErrNoAccountStore
	}
	if ctx.Err() != nil {
		return accountError(oath.ErrStoreClosed)
	}
	cred, err := oath.ParseURI(uri)
	if err != nil {
		return accountError(err)
	}
	if err := i.accounts.Add(cred); err != nil {
		if errors.Is(err, ErrAccountNotRecorded) {
			return ErrAccountNotRecorded
		}
		// Only this error proves that the store did not keep cred, so only
		// here may its protected secret be released.
		if errors.Is(AccountErrorCause(err), oath.ErrCredentialExists) {
			if clearErr := cred.SetSecret(nil); clearErr != nil {
				return accountError(clearErr)
			}
		}
		return accountError(err)
	}
	return nil
}

// accountErrors are the causes AccountErrorCause names.
var accountErrors = []error{
	oath.ErrCredentialExists,
	oath.ErrInvalidURI,
	oath.ErrInvalidSecret,
	oath.ErrInvalidType,
	oath.ErrInvalidAlgorithm,
	oath.ErrInvalidDigits,
	oath.ErrInvalidPeriod,
	oath.ErrInvalidCredential,
	oath.ErrAlgorithmNotFIPSApproved,
	oath.ErrSecretTooShortForFIPS,
	oath.ErrProtectedMemory,
	oath.ErrStoreNotInitialized,
	oath.ErrStoreClosed,
	oath.ErrStoreNotFound,
	oath.ErrBackendStoreClosed,
}

// AccountErrorCause returns the known error of pkg/oath that err wraps, or nil.
// The text of that error is fixed, whereas err could quote the URL or the
// secret. An account that exists already is always oath.ErrCredentialExists.
func AccountErrorCause(err error) error {
	if errors.Is(err, oath.ErrDuplicateCredential) {
		return oath.ErrCredentialExists
	}
	for _, known := range accountErrors {
		if errors.Is(err, known) {
			return known
		}
	}
	return nil
}

// accountError returns ErrAccountNotCreated with the known cause of err. It
// keeps nothing else of err, whose text could quote the URL or the secret.
func accountError(err error) error {
	if cause := AccountErrorCause(err); cause != nil {
		return &SentinelCauseError{Sentinel: ErrAccountNotCreated, Cause: cause}
	}
	return ErrAccountNotCreated
}

// Preview parses the file and returns the entries without storing them.
// This allows users to preview what will be imported.
func (i *Importer) Preview(ctx context.Context, opts *ImportOptions) ([]*ParsedEntry, error) {
	// Auto-detect format if not specified.
	format := opts.Format
	if format == "" {
		format = i.DetectFormat(opts.FilePath)
		if format == "" {
			return nil, ErrUnsupportedFormat
		}
	}

	// Get the appropriate parser.
	parser, ok := i.parsers[format]
	if !ok {
		return nil, &DetailError{Err: ErrUnsupportedFormat, Detail: fmt.Sprintf(": %s", format)}
	}

	entries, err := parser.Parse(ctx, opts.FilePath, opts)
	if err != nil {
		return nil, err
	}
	return entries, nil
}

// SupportedFormats returns a list of supported import formats.
func (i *Importer) SupportedFormats() []string {
	formats := make([]string, 0, len(i.parsers))
	for format := range i.parsers {
		formats = append(formats, format)
	}
	return formats
}
