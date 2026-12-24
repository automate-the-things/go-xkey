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
)

// Importer handles importing passwords from various formats.
type Importer struct {
	parsers map[string]Parser
	store   xkms.StaticPasswordStore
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
// parsed passwords in protected memory under ctx.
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

	// Parse the file.
	entries, err := parser.Parse(ctx, opts.FilePath, opts)
	if err != nil {
		return nil, err
	}

	// Import each entry.
	for _, entry := range entries {
		sp, err := entry.ToStaticPassword(ctx)
		if err != nil {
			result.Failed++
			result.Errors = append(result.Errors, ImportError{
				EntryName: entry.Title,
				Error:     err.Error(),
			})
			continue
		}

		// Check for existing entry. Only "not found" means there is
		// nothing to collide with; any other read failure (e.g. a store
		// backend error) must not be silently treated the same way, since
		// that could import a duplicate the store simply failed to report.
		existing, err := i.store.Get(sp.ID)
		if err != nil && !errors.Is(err, xkms.ErrStaticPasswordNotFound) {
			result.Failed++
			result.Errors = append(result.Errors, ImportError{
				EntryName: sp.Name,
				Error:     fmt.Sprintf("failed to check for existing entry: %v", err),
			})
			continue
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
			result.Failed++
			result.Errors = append(result.Errors, ImportError{
				EntryName: sp.Name,
				Error:     err.Error(),
			})
			continue
		}

		result.Imported++

		// Track TOTP imports.
		if entry.HasTOTP && opts.ImportTOTP {
			result.TOTPImported++
		}
	}

	result.Duration = time.Since(startTime)

	return result, nil
}

// save stores sp, replacing existing when it is not nil. A failed write does
// not lose the existing entry (see replaceReadOnly for the one exception).
func (i *Importer) save(sp, existing *xkms.StaticPassword) error {
	switch {
	case existing == nil:
		return i.store.Add(sp)
	case existing.ReadOnly:
		return i.replaceReadOnly(sp, existing)
	default:
		return i.store.Update(sp)
	}
}

// replaceReadOnly replaces a read-only entry, which the store's Update
// refuses, by deleting it and adding sp. When the add fails it puts the
// existing entry back; if that fails as well, the error says the entry is
// missing.
func (i *Importer) replaceReadOnly(sp, existing *xkms.StaticPassword) error {
	if err := i.store.ForceDelete(sp.ID); err != nil {
		return &DetailError{Err: err, Detail: ": failed to delete the existing read-only entry"}
	}
	addErr := i.store.Add(sp)
	if addErr == nil {
		return nil
	}
	if err := i.store.Add(existing); err != nil {
		return &DetailError{
			Err:    addErr,
			Detail: fmt.Sprintf(": putting the old read-only entry back failed too, so the entry is missing: %v", err),
		}
	}
	return &DetailError{Err: addErr, Detail: ": the old read-only entry was put back"}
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

	return parser.Parse(ctx, opts.FilePath, opts)
}

// SupportedFormats returns a list of supported import formats.
func (i *Importer) SupportedFormats() []string {
	formats := make([]string, 0, len(i.parsers))
	for format := range i.parsers {
		formats = append(formats, format)
	}
	return formats
}
