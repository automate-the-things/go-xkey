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

package cmd

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/automate-the-things/go-xkey/pkg/luks"
	"github.com/automate-the-things/go-xkey/pkg/xhome"
)

// A lock that fails while a migration rolls back is reported, and the
// rollback still restores the original container.
func TestC704gMigrate_RollbackSurvivesLockFailures(t *testing.T) {
	tests := []struct {
		name     string
		fail     []string
		op       string
		warnings []string
	}{
		{
			name:     "unlock new",
			fail:     []string{"unlock xkey.luks", "lock xkey.luks.old"},
			op:       "unlock_new",
			warnings: []string{"Warning: could not lock old container"},
		},
		{
			name: "copy data",
			fail: []string{"copy xkey.luks", "lock xkey.luks.old", "lock xkey.luks"},
			op:   "copy_data",
			warnings: []string{
				"Warning: could not lock old container",
				"Warning: could not lock new container",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			host, content := c704cMigrate(t)
			for _, call := range tt.fail {
				host.fail[call] = errC704cHost
			}

			out, err := runLUKSCmd(t, runMigrate)
			c704cRequireOp(t, err, tt.op)
			for _, w := range tt.warnings {
				assert.Contains(t, out, w)
			}
			source, rerr := os.ReadFile(migrateSourcePath)
			require.NoError(t, rerr)
			assert.Equal(t, content, source, "the original container is restored")
			assert.NoFileExists(t, migrateSourcePath+".old")
		})
	}
}

// Locks that fail after the data is copied do not undo a migration that
// has already succeeded.
func TestC704gMigrate_FinalLockFailuresAreWarnings(t *testing.T) {
	host, _ := c704cMigrate(t)
	host.fail["lock xkey.luks.old"] = errC704cHost
	host.fail["lock xkey.luks"] = errC704cHost

	out, err := runLUKSCmd(t, runMigrate)
	require.NoError(t, err)
	assert.Contains(t, out, "Warning: could not lock old container")
	assert.Contains(t, out, "Warning: could not lock new container")
	assert.Contains(t, out, "Migration complete!")
	assert.NoFileExists(t, migrateSourcePath+".old")
}

// migrateFilesVolume is a fake volume whose mount holds a file: the file
// appears at the mount point on unlock and leaves it on lock.
type migrateFilesVolume struct {
	c704cVolume
}

func (v migrateFilesVolume) Unlock(passphrase string) error {
	if err := v.c704cVolume.Unlock(passphrase); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(v.vol.MountPoint, "key.json"), []byte(v.vol.LUKSPath), 0o600)
}

func (v migrateFilesVolume) Lock() error {
	if err := v.c704cVolume.Lock(); err != nil {
		return err
	}
	return os.Remove(filepath.Join(v.vol.MountPoint, "key.json"))
}

// The temporary mount point of a volume that did not lock is kept with its
// files and named in the output; the one of a locked volume is removed.
func TestMigrate_KeepsTheFilesOfAMountedVolume(t *testing.T) {
	const mounted, unknown = "Warning: %s is still mounted", "Warning: could not determine whether %s is still mounted"
	tests := []struct {
		name string
		fail []string
		op   string            // empty when the migration succeeds
		kept map[string]string // kept mount ("old" or "new") to its warning
	}{
		{
			name: "final lock of the old volume",
			fail: []string{"lock xkey.luks.old"},
			kept: map[string]string{"old": mounted},
		},
		{
			name: "final lock of the new volume",
			fail: []string{"lock xkey.luks"},
			kept: map[string]string{"new": mounted},
		},
		{
			name: "mount state of the old volume unknown",
			fail: []string{"lock xkey.luks.old", "mounted xkey.luks.old"},
			kept: map[string]string{"old": unknown},
		},
		{
			name: "copy, then lock of the old volume",
			fail: []string{"copy xkey.luks", "lock xkey.luks.old"},
			op:   "copy_data",
			kept: map[string]string{"old": mounted},
		},
		{
			name: "copy, then lock of both volumes",
			fail: []string{"copy xkey.luks", "lock xkey.luks.old", "lock xkey.luks"},
			op:   "copy_data",
			kept: map[string]string{"old": mounted, "new": mounted},
		},
		{
			name: "unlock of the new volume, then lock of the old volume",
			fail: []string{"unlock xkey.luks", "lock xkey.luks.old"},
			op:   "unlock_new",
			kept: map[string]string{"old": mounted},
		},
		{
			name: "no failure",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			host, _ := c704cMigrate(t)
			setVar(t, &openLUKSVolume, func(vol *luks.Volume) luksVolume {
				return migrateFilesVolume{c704cVolume{host: host, vol: vol}}
			})
			tmp := t.TempDir()
			t.Setenv("TMPDIR", tmp)
			for _, call := range tt.fail {
				host.fail[call] = errC704cHost
			}

			out, err := runLUKSCmd(t, runMigrate)
			if tt.op == "" {
				require.NoError(t, err)
			} else {
				c704cRequireOp(t, err, tt.op)
			}

			containers := map[string]string{"old": migrateSourcePath + ".old", "new": migrateSourcePath}
			for which, container := range containers {
				mounts, gerr := filepath.Glob(filepath.Join(tmp, "xkey-migrate-"+which+"-*"))
				require.NoError(t, gerr)
				warning, kept := tt.kept[which]
				if !kept {
					assert.Empty(t, mounts, "the %s mount point is removed", which)
					continue
				}
				require.Len(t, mounts, 1, "the %s mount point is kept", which)
				got, rerr := os.ReadFile(filepath.Join(mounts[0], "key.json"))
				require.NoError(t, rerr, "the files of the %s volume survive", which)
				assert.Equal(t, container, string(got))
				assert.Contains(t, out, fmt.Sprintf(warning, mounts[0]))
			}
		})
	}
}

// A failure to make the temporary mount points puts the source back.
func TestC704gMigrate_TempMountFailureRestoresTheSource(t *testing.T) {
	host, content := c704cMigrate(t)
	t.Setenv("TMPDIR", filepath.Join(t.TempDir(), "absent"))

	_, err := runLUKSCmd(t, runMigrate)
	var migErr *MigrateError
	require.ErrorAs(t, err, &migErr)
	assert.Equal(t, "create_temp_mount", migErr.Operation)
	assert.Equal(t, []string{"create xkey.luks"}, host.calls)
	source, rerr := os.ReadFile(migrateSourcePath)
	require.NoError(t, rerr)
	assert.Equal(t, content, source, "the original container is restored")
}

// Without --source the container is the one in the xkey home, whether the
// home was resolved at startup or is resolved by the command.
func TestC704gMigrate_DefaultsToTheHomeContainer(t *testing.T) {
	for _, resolved := range []bool{true, false} {
		t.Run(map[bool]string{true: "resolved home", false: "unresolved home"}[resolved], func(t *testing.T) {
			_, _ = c704cMigrate(t)
			setVar(t, &migrateSourcePath, "")
			home, err := xhome.Resolve()
			require.NoError(t, err)
			if resolved {
				setVar(t, &resolvedHome, home)
			}
			vol, err := luks.NewVolume()
			require.NoError(t, err)
			require.NoError(t, os.MkdirAll(filepath.Dir(vol.LUKSPath), 0o700))
			writeContainer(t, vol.LUKSPath, 512)

			out, err := runLUKSCmd(t, runMigrate)
			require.NoError(t, err)
			assert.Contains(t, out, "Source:    "+vol.LUKSPath)
			assert.Contains(t, out, "Migration complete!")
			assert.NoFileExists(t, vol.LUKSPath+".old")
		})
	}
}

// Without --source an unresolvable home refuses the migration.
func TestC704gMigrate_DefaultSourceWithUnresolvableHome(t *testing.T) {
	host, _ := c704cMigrate(t)
	setVar(t, &migrateSourcePath, "")
	breakXKeyHome(t)

	_, err := runLUKSCmd(t, runMigrate)
	assert.Error(t, err)
	assert.Empty(t, host.calls)
}

// An explicit source path still needs the xkey home for its mount point;
// an unresolvable home refuses the migration before anything is touched.
func TestC704gMigrate_SourcePathWithUnresolvableHome(t *testing.T) {
	host, content := c704cMigrate(t)
	useXKeyHomeFallback(t)
	breakXKeyHome(t)

	_, err := runLUKSCmd(t, runMigrate)
	var resolveErr *xhome.ResolveError
	require.ErrorAs(t, err, &resolveErr)
	assert.Empty(t, host.calls)
	source, rerr := os.ReadFile(migrateSourcePath)
	require.NoError(t, rerr)
	assert.Equal(t, content, source)
}
