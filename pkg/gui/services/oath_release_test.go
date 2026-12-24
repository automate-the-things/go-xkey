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
	"sync"
	"testing"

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
		{"add by hand", 1, func() error {
			_, err := svc.AddAccountManual("user", "Other", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
			return err
		}},
	} {
		store.seen = nil
		require.NoError(t, step.run(), step.name)
		require.Len(t, store.seen, step.want, step.name)
		for _, cred := range store.seen {
			_, err := cred.Secret()
			assert.ErrorIs(t, err, oath.ErrInvalidSecret, "%s: the secret is not released", step.name)
		}
	}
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
