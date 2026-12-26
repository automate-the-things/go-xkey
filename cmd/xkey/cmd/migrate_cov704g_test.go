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
	"strings"
	"testing"

	"github.com/spf13/cobra"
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

// An old volume that does not lock after the copy does not undo a migration
// that has already succeeded.
func TestC704gMigrate_FinalLockFailureOfTheOldVolumeIsAWarning(t *testing.T) {
	host, _ := c704cMigrate(t)
	host.fail["lock xkey.luks.old"] = errC704cHost

	out, err := runLUKSCmd(t, runMigrate)
	require.NoError(t, err)
	assert.Contains(t, out, "Warning: could not lock old container")
	assert.Contains(t, out, "Migration complete!")
	assert.NoFileExists(t, migrateSourcePath+".old")
}

// A new volume that does not lock after the copy is an error: the old
// container is kept as it was, and the output says what is left to do.
func TestC704gMigrate_FinalLockFailureOfTheNewVolumeIsAnError(t *testing.T) {
	tests := []struct {
		name    string
		wipe    bool
		oldFail bool
	}{
		{name: "remove"},
		{name: "wipe", wipe: true},
		{name: "remove, both locks fail", oldFail: true},
		{name: "wipe, both locks fail", wipe: true, oldFail: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			host, content := c704cMigrate(t)
			migrateWipe = tt.wipe
			setVar(t, &openLUKSVolume, func(vol *luks.Volume) luksVolume {
				return migrateFilesVolume{c704cVolume{host: host, vol: vol}}
			})
			tmp := t.TempDir()
			t.Setenv("TMPDIR", tmp)
			host.fail["lock xkey.luks"] = errC704cHost
			if tt.oldFail {
				host.fail["lock xkey.luks.old"] = errC704cHost
			}

			out, err := runLUKSCmd(t, runMigrate)
			c704cRequireOp(t, err, "lock_new")
			require.ErrorIs(t, err, errC704cHost)

			oldPath := migrateSourcePath + ".old"
			kept, rerr := os.ReadFile(oldPath)
			require.NoError(t, rerr, "the old container is kept")
			assert.Equal(t, content, kept, "the old container is not wiped")
			assert.FileExists(t, migrateSourcePath, "the new container is kept")

			mounts, gerr := filepath.Glob(filepath.Join(tmp, "xkey-migrate-new-*"))
			require.NoError(t, gerr)
			require.Len(t, mounts, 1, "the new mount point is kept")
			assert.Contains(t, out, "Old container: "+migrateSourcePath+", kept as "+oldPath)
			assert.Contains(t, out, "temporary mount point "+mounts[0])
			assert.Contains(t, out, fmt.Sprintf(
				"Lock the new container with 'xkey luks2 lock --path %s --mount-point %s', check its contents, then remove the old container %s.",
				migrateSourcePath, mounts[0], oldPath))
			assert.NotContains(t, out, "Migration complete!")
			assert.NotContains(t, out, "Securely wiping")
			assert.NotContains(t, out, "Removing old container")
			assert.Equal(t, tt.oldFail, strings.Contains(out, "Warning: could not lock old container"))
		})
	}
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
			op:   "lock_new",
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

// tempMountLog records the temporary mount points that volumes were
// unlocked at and asked about.
type tempMountLog struct {
	unlocked, asked []string
}

// kernelPathVolume is a fake volume whose mount is listed under its real
// path, as the kernel lists it, and is found under that path only.
type kernelPathVolume struct {
	migrateFilesVolume
	log *tempMountLog
}

func (v kernelPathVolume) Unlock(passphrase string) error {
	if err := v.migrateFilesVolume.Unlock(passphrase); err != nil {
		return err
	}
	v.log.unlocked = append(v.log.unlocked, v.vol.MountPoint)
	real, err := filepath.Abs(v.vol.MountPoint)
	if err != nil {
		return err
	}
	if real, err = filepath.EvalSymlinks(real); err != nil {
		return err
	}
	delete(v.host.mounted, v.vol.MountPoint)
	v.host.mounted[real] = true
	return nil
}

func (v kernelPathVolume) IsMounted() (bool, error) {
	if strings.HasPrefix(filepath.Base(v.vol.MountPoint), "xkey-") {
		v.log.asked = append(v.log.asked, v.vol.MountPoint)
	}
	return v.migrateFilesVolume.IsMounted()
}

// A temporary mount is used under the path the kernel lists, however TMPDIR
// spells it, so a volume that did not lock keeps its files.
func TestTempMount_IsUsedUnderItsResolvedPath(t *testing.T) {
	spellings := map[string]func(t *testing.T, real string) string{
		"symbolic link": func(t *testing.T, real string) string {
			link := filepath.Join(t.TempDir(), "link")
			require.NoError(t, os.Symlink(real, link))
			return link
		},
		"relative path": func(t *testing.T, real string) string {
			t.Chdir(filepath.Dir(real))
			return filepath.Base(real)
		},
	}
	commands := []struct {
		name  string
		setup func(t *testing.T) *c704cLUKSHost
		run   func(cmd *cobra.Command, args []string) error
		op    string // empty when the command succeeds
		kept  []string
	}{
		{
			name:  "migrate",
			setup: func(t *testing.T) *c704cLUKSHost { host, _ := c704cMigrate(t); return host },
			run:   runMigrate,
			op:    "lock_new",
			kept:  []string{"xkey-migrate-old-*", "xkey-migrate-new-*"},
		},
		{
			name:  "import-data",
			setup: func(t *testing.T) *c704cLUKSHost { host, _ := c704cImport(t); return host },
			run:   runImportData,
			op:    "lock",
			kept:  []string{"xkey-import-*"},
		},
	}
	for _, c := range commands {
		for spelling, spell := range spellings {
			t.Run(c.name+" "+spelling, func(t *testing.T) {
				host := c.setup(t)
				log := &tempMountLog{}
				setVar(t, &openLUKSVolume, func(vol *luks.Volume) luksVolume {
					return kernelPathVolume{migrateFilesVolume{c704cVolume{host: host, vol: vol}}, log}
				})
				host.fail["lock xkey.luks.old"] = errC704cHost
				host.fail["lock xkey.luks"] = errC704cHost
				real, err := filepath.EvalSymlinks(t.TempDir())
				require.NoError(t, err)
				t.Setenv("TMPDIR", spell(t, real))

				out, err := runLUKSCmd(t, c.run)
				if c.op == "" {
					require.NoError(t, err)
				} else {
					c704cRequireOp(t, err, c.op)
				}

				var mounts []string
				for _, pattern := range c.kept {
					found, gerr := filepath.Glob(filepath.Join(real, pattern))
					require.NoError(t, gerr)
					require.Len(t, found, 1, "%s is kept", pattern)
					assert.FileExists(t, filepath.Join(found[0], "key.json"))
					assert.Contains(t, out, "Warning: "+found[0]+" is still mounted; leaving it in place.")
					mounts = append(mounts, found[0])
				}
				assert.Equal(t, mounts, log.unlocked)
				assert.Subset(t, log.asked, mounts)
				assert.Subset(t, mounts, log.asked, "no other path is asked about")
			})
		}
	}
}

// A temporary mount point whose path cannot be resolved is removed, and
// both commands report the error before they unlock a volume.
func TestTempMount_UnresolvablePathIsRemoved(t *testing.T) {
	setup := func(t *testing.T) string {
		tmp := t.TempDir()
		t.Setenv("TMPDIR", tmp)
		setVar(t, &evalTempMount, func(string) (string, error) { return "", errC704cHost })
		return tmp
	}
	requireEmpty := func(t *testing.T, dir string) {
		entries, err := os.ReadDir(dir)
		require.NoError(t, err)
		assert.Empty(t, entries)
	}

	t.Run("migrate", func(t *testing.T) {
		host, content := c704cMigrate(t)
		tmp := setup(t)
		_, err := runLUKSCmd(t, runMigrate)
		c704cRequireOp(t, err, "create_temp_mount")
		requireEmpty(t, tmp)
		assert.Equal(t, []string{"create xkey.luks"}, host.calls)
		source, rerr := os.ReadFile(migrateSourcePath)
		require.NoError(t, rerr)
		assert.Equal(t, content, source, "the original container is restored")
	})
	t.Run("migrate, new volume", func(t *testing.T) {
		host, content := c704cMigrate(t)
		tmp := setup(t)
		setVar(t, &evalTempMount, func(path string) (string, error) {
			if strings.HasPrefix(filepath.Base(path), "xkey-migrate-new-") {
				return "", errC704cHost
			}
			return filepath.EvalSymlinks(path)
		})
		_, err := runLUKSCmd(t, runMigrate)
		c704cRequireOp(t, err, "create_temp_mount")
		requireEmpty(t, tmp)
		assert.Equal(t, []string{"create xkey.luks"}, host.calls)
		source, rerr := os.ReadFile(migrateSourcePath)
		require.NoError(t, rerr)
		assert.Equal(t, content, source, "the original container is restored")
	})
	t.Run("import-data", func(t *testing.T) {
		host, _ := c704cImport(t)
		tmp := setup(t)
		_, err := runLUKSCmd(t, runImportData)
		c704cRequireOp(t, err, "create_temp_mount")
		requireEmpty(t, tmp)
		assert.Empty(t, host.calls)
	})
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
