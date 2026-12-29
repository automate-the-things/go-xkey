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
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAutoFillService_IgnoreDomain_SurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "extension", "ignored.json")

	first, _ := newTestAutoFillService(t)
	require.NoError(t, OpenIgnoredDomains(first, path), "a missing file is an empty list")
	for _, domain := range []string{"One.example", "two.example", "one.example"} {
		_, err := first.IgnoreDomain(domain)
		require.NoError(t, err)
	}

	info, err := os.Stat(path)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm())
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.JSONEq(t, `{"domains":["one.example","two.example"]}`, string(data))

	second, _ := newTestAutoFillService(t)
	require.False(t, second.IsIgnoredDomain("one.example"))
	require.NoError(t, OpenIgnoredDomains(second, path))
	assert.True(t, second.IsIgnoredDomain("one.example"))
	assert.True(t, second.IsIgnoredDomain("two.example"))
	assert.False(t, second.IsIgnoredDomain("three.example"))
}

func TestAutoFillService_IgnoreDomain_SaveFails(t *testing.T) {
	tests := []struct {
		name string
		// block makes the save to the returned path fail.
		block func(t *testing.T, dir string)
	}{
		{
			name: "the directory cannot be created",
			block: func(t *testing.T, dir string) {
				require.NoError(t, os.WriteFile(filepath.Join(dir, "sub"), nil, 0600))
			},
		},
		{
			name: "the file cannot be replaced",
			block: func(t *testing.T, dir string) {
				require.NoError(t, os.MkdirAll(filepath.Join(dir, "sub", "ignored.json"), 0700))
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			svc, _ := newTestAutoFillService(t)
			require.NoError(t, OpenIgnoredDomains(svc, filepath.Join(dir, "sub", "ignored.json")))
			tt.block(t, dir)

			result, err := svc.IgnoreDomain("one.example")

			require.ErrorIs(t, err, ErrAutoFillIgnoredSave)
			assert.Nil(t, result)
			assert.False(t, svc.IsIgnoredDomain("one.example"), "a site that was not saved is not ignored")
		})
	}
}

func TestOpenIgnoredDomains_UnreadableFileIsNotOverwritten(t *testing.T) {
	path := filepath.Join(t.TempDir(), "ignored.json")
	const damaged = `{"domains":["one.example"`
	require.NoError(t, os.WriteFile(path, []byte(damaged), 0600))
	svc, _ := newTestAutoFillService(t)

	require.ErrorIs(t, OpenIgnoredDomains(svc, path), ErrAutoFillIgnoredLoad)

	_, err := svc.IgnoreDomain("two.example")
	require.ErrorIs(t, err, ErrAutoFillIgnoredSave)
	require.ErrorIs(t, err, ErrAutoFillIgnoredLoad)
	assert.False(t, svc.IsIgnoredDomain("two.example"))
	data, err := os.ReadFile(path)
	require.NoError(t, err)
	assert.Equal(t, damaged, string(data))
}

func TestOpenIgnoredDomains_ReadError(t *testing.T) {
	svc, _ := newTestAutoFillService(t)

	// A directory can be opened but not read as a file.
	err := OpenIgnoredDomains(svc, t.TempDir())

	assert.ErrorIs(t, err, ErrAutoFillIgnoredLoad)
}

func TestOpenIgnoredDomains_MissingFileIsAnEmptyList(t *testing.T) {
	dir := t.TempDir()
	tests := []struct{ name, path string }{
		{"missing file", filepath.Join(dir, "ignored.json")},
		{"missing directory", filepath.Join(dir, "extension", "autofill", "ignored.json")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			svc, _ := newTestAutoFillService(t)

			require.NoError(t, OpenIgnoredDomains(svc, tt.path))

			assert.False(t, svc.IsIgnoredDomain("one.example"))
			assert.NoFileExists(t, tt.path)
		})
	}
}

func TestOpenIgnoredDomains_FollowsSymlink(t *testing.T) {
	target := filepath.Join(t.TempDir(), "sites.json")
	require.NoError(t, os.WriteFile(target, []byte(`{"domains":["one.example"]}`), 0600))
	path := filepath.Join(t.TempDir(), "ignored.json")
	require.NoError(t, os.Symlink(target, path))
	svc, _ := newTestAutoFillService(t)

	require.NoError(t, OpenIgnoredDomains(svc, path))

	assert.True(t, svc.IsIgnoredDomain("one.example"))
}
