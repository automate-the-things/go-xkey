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
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/jeremyhahn/go-xkms/sdk/go/fsutil"
)

// Ignored-domains file errors.
var (
	ErrAutoFillIgnoredLoad = errors.New("autofill_service: ignored sites file cannot be read")
	ErrAutoFillIgnoredSave = errors.New("autofill_service: ignored sites file cannot be saved")
)

// ignoredDomainsFile is the JSON document that holds the ignored domains.
type ignoredDomainsFile struct {
	Domains []string `json:"domains"`
}

// ignoredDomainStore is the file that keeps the ignored domains. loadErr is
// set when the file exists but could not be read: such a file is never
// overwritten, because the domains in it would be lost.
type ignoredDomainStore struct {
	path    string
	loadErr error
}

// OpenIgnoredDomains reads the ignored domains saved at path into s and makes
// IgnoreDomain save to that file. A file that does not exist is an empty list.
// When the file cannot be read, IgnoreDomain fails instead of overwriting it,
// and the error is returned but not logged: the caller logs it. It is a
// function rather than a method because every exported method of
// AutoFillService is bound to the web page.
func OpenIgnoredDomains(s *AutoFillService, path string) error {
	s.ignoredMu.Lock()
	defer s.ignoredMu.Unlock()

	domains, err := readIgnoredDomains(path)
	s.ignoredStore = &ignoredDomainStore{path: path, loadErr: err}
	if err != nil {
		return err
	}
	for _, domain := range domains {
		s.ignoredDomains.Store(strings.ToLower(domain), true)
	}
	return nil
}

// addIgnoredDomain saves the ignored list with domain added, then adds domain
// to the list in memory. With no file opened the list is in memory only.
func (s *AutoFillService) addIgnoredDomain(domain string) error {
	s.ignoredMu.Lock()
	defer s.ignoredMu.Unlock()

	if s.ignoredStore != nil {
		domains := []string{domain}
		s.ignoredDomains.Range(func(key, _ any) bool {
			if known, ok := key.(string); ok && known != domain {
				domains = append(domains, known)
			}
			return true
		})
		slices.Sort(domains)
		if err := s.ignoredStore.save(domains); err != nil {
			return err
		}
	}
	s.ignoredDomains.Store(domain, true)
	return nil
}

// save replaces the file with domains, atomically and with mode 0600.
func (st *ignoredDomainStore) save(domains []string) error {
	if st.loadErr != nil {
		return &SentinelCauseError{Sentinel: ErrAutoFillIgnoredSave, Cause: st.loadErr}
	}
	data, err := json.Marshal(ignoredDomainsFile{Domains: domains})
	if err != nil {
		return &SentinelCauseError{Sentinel: ErrAutoFillIgnoredSave, Cause: err}
	}
	if err := os.MkdirAll(filepath.Dir(st.path), 0700); err != nil {
		return &SentinelCauseError{Sentinel: ErrAutoFillIgnoredSave, Cause: err}
	}
	if err := fsutil.WriteFileAtomic(st.path, data, 0600); err != nil {
		return &SentinelCauseError{Sentinel: ErrAutoFillIgnoredSave, Cause: err}
	}
	return nil
}

// readIgnoredDomains returns the domains saved at path, or none when the file
// or its directory does not exist. It reads through os.DirFS and not os.Root,
// which would refuse a file that is a symlink out of the directory.
func readIgnoredDomains(path string) ([]string, error) {
	data, err := fs.ReadFile(os.DirFS(filepath.Dir(path)), filepath.Base(path))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrAutoFillIgnoredLoad, Cause: err}
	}
	var file ignoredDomainsFile
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrAutoFillIgnoredLoad, Cause: err}
	}
	return file.Domains, nil
}
