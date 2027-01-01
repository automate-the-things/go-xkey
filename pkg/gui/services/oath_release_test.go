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

package services

import (
	"path/filepath"
	"sync"
	"testing"

	"github.com/jeremyhahn/go-xkms/sdk/go/fipstest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/oath"
)

const (
	releaseTOTPURI = "otpauth://totp/GitHub:user?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&issuer=GitHub"
	releaseHOTPURI = "otpauth://hotp/Bank:user?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA256&issuer=Bank"
)

// recordingOATHStore records every credential that crosses its interface.
type recordingOATHStore struct {
	oath.Store
	seen []*oath.Credential
}

func (s *recordingOATHStore) Add(cred *oath.Credential) error {
	s.seen = append(s.seen, cred)
	return s.Store.Add(cred)
}

func (s *recordingOATHStore) Get(idOrName string) (*oath.Credential, error) {
	cred, err := s.Store.Get(idOrName)
	s.seen = append(s.seen, cred)
	return cred, err
}

func (s *recordingOATHStore) List() ([]*oath.Credential, error) {
	creds, err := s.Store.List()
	s.seen = append(s.seen, creds...)
	return creds, err
}

func TestOATHService_ReleasesItsCredentials(t *testing.T) {
	store := &recordingOATHStore{Store: oath.NewMemoryStore()}
	defer func() { require.NoError(t, store.Close()) }()
	svc := NewOATHService(store)

	requireReleased := func(name string, want int) {
		t.Helper()
		require.Len(t, store.seen, want, name)
		for _, cred := range store.seen {
			_, err := cred.Secret()
			assert.ErrorIs(t, err, oath.ErrInvalidSecret, "%s: the secret is not released", name)
		}
	}

	var totp, hotp *OATHAccount
	for _, step := range []struct {
		name string
		want int
		run  func() error
	}{
		{"add TOTP", 1, func() (err error) { totp, err = svc.AddAccount(releaseTOTPURI); return err }},
		{"add HOTP", 1, func() (err error) { hotp, err = svc.AddAccount(releaseHOTPURI); return err }},
		{"list", 2, func() error { _, err := svc.ListAccounts(); return err }},
		{"TOTP code", 1, func() error { _, err := svc.GenerateTOTP(totp.ID); return err }},
		{"HOTP code", 1, func() error { _, err := svc.GenerateHOTP(hotp.ID); return err }},
	} {
		store.seen = nil
		require.NoError(t, step.run(), step.name)
		requireReleased(step.name, step.want)
	}

	// An account added by hand always uses SHA-1, which GODEBUG=fips140=only
	// refuses. The secret must be released after the refusal too.
	store.seen = nil
	_, err := svc.AddAccountManual("user", "Other", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", 6, 30, "")
	requireReleased("add by hand", 1)
	if !fipstest.OutsideFIPSAfterRefusal(t, err, oath.ErrAlgorithmNotFIPSApproved) {
		return
	}
	require.NoError(t, err)
}

// staleOATHStore lets another program use the counter right after Get.
type staleOATHStore struct {
	oath.Store
	afterGet func()
}

func (s *staleOATHStore) Get(idOrName string) (*oath.Credential, error) {
	cred, err := s.Store.Get(idOrName)
	if after := s.afterGet; after != nil {
		s.afterGet = nil
		after()
	}
	return cred, err
}

func TestOATHService_GenerateHOTP_CounterUsedByAnotherStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "oath.json")
	file, err := oath.NewFileStore(path)
	require.NoError(t, err)
	store := &staleOATHStore{Store: file}
	defer func() { require.NoError(t, store.Close()) }()
	svc := NewOATHService(store)
	acct, err := svc.AddAccount(releaseHOTPURI)
	require.NoError(t, err)

	otherFile, err := oath.NewFileStore(path)
	require.NoError(t, err)
	defer func() { require.NoError(t, otherFile.Close()) }()
	other := NewOATHService(otherFile)
	var shown *HOTPCode
	store.afterGet = func() {
		var otherErr error
		shown, otherErr = other.GenerateHOTP(acct.ID)
		require.NoError(t, otherErr)
	}

	code, err := svc.GenerateHOTP(acct.ID)
	require.ErrorIs(t, err, oath.ErrCounterChanged)
	assert.Nil(t, code, "the code of a used counter may not be shown")
	require.NotNil(t, shown)
	assert.Equal(t, uint64(1), shown.Counter)

	code, err = svc.GenerateHOTP(acct.ID)
	require.NoError(t, err, "the next request uses the counter of the file")
	assert.Equal(t, uint64(2), code.Counter)
	assert.NotEqual(t, shown.Code, code.Code)
}

func TestOATHService_GenerateHOTP_AtTheSameTime(t *testing.T) {
	const calls = 100
	store := oath.NewMemoryStore()
	defer func() { require.NoError(t, store.Close()) }()
	svc := NewOATHService(store)
	acct, err := svc.AddAccount(releaseHOTPURI)
	require.NoError(t, err)

	counters := make([]uint64, calls)
	var wg sync.WaitGroup
	for i := range calls {
		wg.Go(func() {
			code, err := svc.GenerateHOTP(acct.ID)
			if assert.NoError(t, err) {
				counters[i] = code.Counter
			}
		})
	}
	wg.Wait()

	want := make([]uint64, calls)
	for i := range want {
		want[i] = uint64(i + 1)
	}
	assert.ElementsMatch(t, want, counters, "each code has its own counter")
}
