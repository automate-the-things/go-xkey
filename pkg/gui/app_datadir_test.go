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

package gui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDataDir_EnvironmentVariable(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XKEY_HOME", home)
	want := filepath.Join(t.TempDir(), "data")
	t.Setenv("XKEY_DATA_DIR", want+"/sub/..//")

	dir, err := dataDir()
	require.NoError(t, err)
	assert.Equal(t, want, dir, "the directory of the variable, cleaned")
	info, err := os.Stat(dir)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0700), info.Mode().Perm())
	assert.NoDirExists(t, filepath.Join(home, "data"), "the directory in the home is left alone")
}

func TestDataDir_WithoutEnvironmentVariable(t *testing.T) {
	home := t.TempDir()
	t.Setenv("XKEY_HOME", home)
	t.Setenv("XKEY_DATA_DIR", "")

	dir, err := dataDir()
	require.NoError(t, err)
	assert.Equal(t, filepath.Join(home, "data"), dir)
	assert.DirExists(t, dir)
}

func TestDataDir_EnvironmentVariableNamesAFile(t *testing.T) {
	t.Setenv("XKEY_HOME", t.TempDir())
	file := filepath.Join(t.TempDir(), "data")
	require.NoError(t, os.WriteFile(file, []byte("x"), 0600))
	t.Setenv("XKEY_DATA_DIR", file)

	_, err := dataDir()
	var pathErr *os.PathError
	assert.ErrorAs(t, err, &pathErr)
}

// Start-up warns once, naming both directories, when the variable leaves the
// data in the home behind, and stays quiet otherwise.
func TestApp_Startup_WarnsOfDataLeftInTheHome(t *testing.T) {
	const message = `level=WARN msg="data directory is empty`
	for name, tc := range map[string]struct {
		oldData, newData, noVariable bool
		want                         int
	}{
		"old holds data, new is empty": {oldData: true, want: 1},
		"both hold data":               {oldData: true, newData: true},
		"both are empty":               {},
		"variable is not set":          {oldData: true, noVariable: true},
	} {
		t.Run(name, func(t *testing.T) {
			app, _, _ := windowedApp(t)
			logs := captureLog(app)
			app.config.SetupComplete = false
			app.config.AppLockOnScreenLock = false
			home, moved := t.TempDir(), t.TempDir()
			t.Setenv("XKEY_HOME", home)
			t.Setenv("XKEY_DATA_DIR", moved)
			if tc.noVariable {
				t.Setenv("XKEY_DATA_DIR", "")
			}
			old := filepath.Join(home, "data")
			require.NoError(t, os.Mkdir(old, 0700))
			if tc.oldData {
				require.NoError(t, os.WriteFile(filepath.Join(old, "kept"), []byte("x"), 0600))
			}
			if tc.newData {
				require.NoError(t, os.WriteFile(filepath.Join(moved, "present"), []byte("x"), 0600))
			}

			app.startup(app.ctx)

			logs.mu.Lock()
			text := logs.buf.String()
			logs.mu.Unlock()
			require.Equal(t, tc.want, strings.Count(text, message))
			if tc.want > 0 {
				assert.Contains(t, text, " data_dir="+moved)
				assert.Contains(t, text, " home_data_dir="+old)
				assert.FileExists(t, filepath.Join(old, "kept"), "nothing is moved")
				assert.NoFileExists(t, filepath.Join(moved, "kept"), "nothing is copied")
			}
		})
	}
}
