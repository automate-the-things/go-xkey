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

	"github.com/automate-the-things/go-xkey/pkg/xhome"
)

// linkedDirs returns two directories: work, with the link "link", and archive,
// with the target "sub" of that link. So "link/.." in work is archive.
func linkedDirs(t *testing.T) (work, archive string) {
	t.Helper()
	isolateHome(t)
	work, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	archive, err = filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	require.NoError(t, os.Mkdir(filepath.Join(archive, "sub"), 0o700))
	require.NoError(t, os.Symlink(filepath.Join(archive, "sub"), filepath.Join(work, "link")))
	return work, archive
}

// TestCheckHomeMissing_LooksAtTheHomeOfResolve has an XKEY_HOME with a ".."
// after a link. The directory to look at is the one that Resolve uses, not the
// one beside the link.
func TestCheckHomeMissing_LooksAtTheHomeOfResolve(t *testing.T) {
	t.Run("the home is there", func(t *testing.T) {
		work, archive := linkedDirs(t)
		home := filepath.Join(archive, "data")
		require.NoError(t, os.Mkdir(home, 0o700))
		t.Setenv(xhome.EnvHome, work+"/link/../data")

		err := CheckHomeMissing(xhome.ErrHomeNotResolved)
		var resolveErr *xhome.ResolveError
		require.ErrorAs(t, err, &resolveErr)
		assert.Equal(t, home, resolveErr.Path)
		assert.ErrorIs(t, err, xhome.ErrHomeNotResolved)

		resolved, err := xhome.Resolve()
		require.NoError(t, err)
		assert.Equal(t, resolved.Root, resolveErr.Path)
	})
	t.Run("only the directory beside the link is there", func(t *testing.T) {
		work, _ := linkedDirs(t)
		require.NoError(t, os.Mkdir(filepath.Join(work, "data"), 0o700))
		t.Setenv(xhome.EnvHome, work+"/link/../data")

		assert.NoError(t, CheckHomeMissing(xhome.ErrHomeNotResolved))
	})
	t.Run("a directory before the dots is missing", func(t *testing.T) {
		work, archive := linkedDirs(t)
		require.NoError(t, os.Mkdir(filepath.Join(archive, "data"), 0o700))
		env := work + "/link/../gone/../data"
		t.Setenv(xhome.EnvHome, env)

		err := CheckHomeMissing(xhome.ErrHomeNotResolved)
		var resolveErr *xhome.ResolveError
		require.ErrorAs(t, err, &resolveErr)
		assert.Equal(t, env, resolveErr.Path)
		assert.ErrorIs(t, err, os.ErrNotExist)
	})
}
