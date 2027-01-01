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
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"

	"github.com/automate-the-things/go-xkey/internal/datadir"
	"github.com/automate-the-things/go-xkey/pkg/luks"
)

// mountingVolume is a c704cVolume that keeps files: while it is unlocked, its
// files are at the mount point and hide what is there, as a mount does.
type mountingVolume struct {
	c704cVolume
	files string // where the files are while the volume is locked
}

func (v mountingVolume) hidden() string { return v.vol.MountPoint + ".hidden" }

func (v mountingVolume) Unlock(passphrase string) error {
	if err := v.c704cVolume.Unlock(passphrase); err != nil {
		return err
	}
	return errors.Join(os.Rename(v.vol.MountPoint, v.hidden()), moveFiles(v.files, v.vol.MountPoint))
}

func (v mountingVolume) Lock() error {
	if err := v.c704cVolume.Lock(); err != nil {
		return err
	}
	return errors.Join(moveFiles(v.vol.MountPoint, v.files), os.Rename(v.hidden(), v.vol.MountPoint))
}

func (v mountingVolume) CopyDataToVolume(source string) error {
	if err := v.c704cVolume.CopyDataToVolume(source); err != nil {
		return err
	}
	return luks.CopyDirExcept(source, v.vol.MountPoint, v.vol.LUKSPath)
}

// moveFiles moves the directory from to the new directory to, which can be on
// another file system. os.CopyFS refuses a name that is not valid UTF-8.
func moveFiles(from, to string) error {
	if err := os.Mkdir(to, 0o700); err != nil {
		return err
	}
	if err := luks.CopyDirExcept(from, to, ""); err != nil {
		return err
	}
	return os.RemoveAll(from)
}

// plaintextFiles are the files each of these tests moves, with their content.
var plaintextFiles = map[string]string{
	"data.db":       "data",
	"deep/note.txt": "note",
	"deep/er/a.key": "key",
}

// mountingHome is an xkey home with the plaintext files and a stand-in host. It
// returns the home, the host and where the files of the locked volume are.
func mountingHome(t *testing.T) (string, *c704cLUKSHost, string) {
	t.Helper()
	root := fakeLUKSRoot(t)
	isolateImportDataFlags(t)
	importDataPath, importDataSource, importDataMountPoint = "", "", ""
	importDataCleanup, importDataBackup, importDataUnseal = true, false, false
	sealSize, sealUnseal, sealSkipMigrate = "64M", false, false
	host := c704cLUKS(t) // restores openLUKSVolume
	files := t.TempDir()
	openLUKSVolume = func(vol *luks.Volume) luksVolume {
		return mountingVolume{c704cVolume{host: host, vol: vol}, files}
	}
	for name, content := range plaintextFiles {
		path := filepath.Join(root, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
		writeTestFile(t, path, content)
	}
	return root, host, files
}

// filesBelow returns the content of each file below dir by its relative path. A
// symlink has its target as content.
func filesBelow(t *testing.T, dir string) map[string]string {
	t.Helper()
	found := map[string]string{}
	require.NoError(t, filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		if d.Type()&fs.ModeSymlink != 0 {
			found[rel], err = os.Readlink(path)
			return err
		}
		content, err := os.ReadFile(path)
		found[rel] = string(content)
		return err
	}))
	return found
}

func TestSeal_ContainerInTheSourceStays(t *testing.T) {
	for name, container := range map[string]string{
		"default path": "xkey.luks",
		"other name":   "box",
		"in a subdir":  "deep/er/box",
	} {
		t.Run(name, func(t *testing.T) {
			root, _, files := mountingHome(t)
			if name != "default path" {
				sealPath = filepath.Join(root, container)
			}
			pipeStdin(t, "pw\npw\n")

			out, err := runLUKSCmd(t, runSeal)
			require.NoError(t, err)
			assert.Equal(t, plaintextFiles, filesBelow(t, files), "the volume has each file but the container")
			assert.Equal(t, map[string]string{container: "c704c new container"}, filesBelow(t, root))
			assert.Contains(t, out, "Data migration complete.")
		})
	}
}

func TestSeal_NamesThePlaintextItCannotRemove(t *testing.T) {
	root, _, files := mountingHome(t)
	stuck := readOnlyDir(t, filepath.Join(root, "deep"))
	pipeStdin(t, "pw\npw\n")

	_, err := runLUKSCmd(t, runSeal)
	var sealErr *SealError
	require.ErrorAs(t, err, &sealErr)
	assert.Equal(t, "remove_original", sealErr.Operation)
	require.ErrorIs(t, err, fs.ErrPermission)
	assert.ErrorContains(t, err, filepath.Join(stuck, "note.txt"))
	assert.Equal(t, plaintextFiles, filesBelow(t, files))
	assert.Equal(t, map[string]string{"xkey.luks": "c704c new container", "deep/note.txt": "note"}, filesBelow(t, root))
}

// obeyFileModes makes the kernel apply file modes to the rest of the test, as
// root too: it gives up the capability that overrides them. That holds for one
// thread, which the test keeps, and which ends with it.
func obeyFileModes(t *testing.T) {
	t.Helper()
	runtime.LockOSThread()
	header := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var sets [2]unix.CapUserData // the header version has two parts
	require.NoError(t, unix.Capget(&header, &sets[0]))
	sets[0].Effective &^= 1 << unix.CAP_DAC_OVERRIDE
	require.NoError(t, unix.Capset(&header, &sets[0]))
}

// readOnlyDir makes the files directly in dir impossible to remove until the
// test ends.
func readOnlyDir(t *testing.T, dir string) string {
	t.Helper()
	obeyFileModes(t)
	require.NoError(t, os.Chmod(dir, 0o500))
	t.Cleanup(func() { assert.NoError(t, os.Chmod(dir, 0o700)) })
	return dir
}

func TestImportData_ContainerInTheSourceStays(t *testing.T) {
	const content = "existing container"
	for _, tt := range []struct {
		name string
		// place writes the container and returns --path.
		place func(t *testing.T, root string) string
		left  map[string]string
	}{
		{"default path", func(t *testing.T, root string) string {
			writeTestFile(t, filepath.Join(root, "xkey.luks"), content)
			return ""
		}, map[string]string{"xkey.luks": content}},
		{"other name in a subdir", func(t *testing.T, root string) string {
			writeTestFile(t, filepath.Join(root, "deep", "box"), content)
			return filepath.Join(root, "deep", "box")
		}, map[string]string{"deep/box": content}},
		{"symlink from outside", func(t *testing.T, root string) string {
			writeTestFile(t, filepath.Join(root, "box"), content)
			link := filepath.Join(t.TempDir(), "link")
			require.NoError(t, os.Symlink(filepath.Join(root, "box"), link))
			return link
		}, map[string]string{"box": content}},
	} {
		for _, backup := range []bool{false, true} {
			name := tt.name
			if backup {
				name += " with backup"
			}
			t.Run(name, func(t *testing.T) {
				root, host, files := mountingHome(t)
				importDataPath, importDataBackup = tt.place(t, root), backup
				pipeStdin(t, "pw\n")

				_, err := runLUKSCmd(t, runImportData)
				require.NoError(t, err)
				assert.Empty(t, host.mounted)
				assert.Equal(t, plaintextFiles, filesBelow(t, files), "the volume has each file but the container")
				assert.Equal(t, tt.left, filesBelow(t, root))
				if backup {
					assert.Equal(t, plaintextFiles, filesBelow(t, root+"-backup"))
				}
			})
		}
	}
}

// TestImportData_SourceSpelledAnotherWay names the source with a trailing slash
// or by a relative path. The backup lies beside the source all the same.
func TestImportData_SourceSpelledAnotherWay(t *testing.T) {
	for name, spell := range map[string]func(t *testing.T, root string) string{
		"trailing slash": func(_ *testing.T, root string) string { return root + "/" },
		"working directory": func(t *testing.T, root string) string {
			t.Chdir(root)
			return "."
		},
	} {
		for _, inSource := range []bool{false, true} {
			for _, backup := range []bool{false, true} {
				t.Run(fmt.Sprintf("%s/container in source %t/backup %t", name, inSource, backup), func(t *testing.T) {
					root, _, files := mountingHome(t)
					want := map[string]string{}
					importDataPath = filepath.Join(t.TempDir(), "box")
					if inSource {
						importDataPath = filepath.Join(root, "box")
						want["box"] = "existing container"
					}
					writeTestFile(t, importDataPath, "existing container")
					importDataSource, importDataBackup = spell(t, root), backup
					pipeStdin(t, "pw\n")

					_, err := runLUKSCmd(t, runImportData)
					require.NoError(t, err)
					assert.Equal(t, plaintextFiles, filesBelow(t, files))
					assert.Equal(t, want, filesBelow(t, root))
					if backup {
						assert.Equal(t, plaintextFiles, filesBelow(t, root+"-backup"))
					} else {
						assert.NoDirExists(t, root+"-backup")
					}
				})
			}
		}
	}
}

// TestImportData_DirectoryLinkInTheSourceChangesNothing has a symlink to a
// directory in the source. The copy ends there, before the clean-up.
func TestImportData_DirectoryLinkInTheSourceChangesNothing(t *testing.T) {
	for name, backup := range map[string]bool{"remove": false, "backup": true} {
		t.Run(name, func(t *testing.T) {
			root, _, _ := mountingHome(t)
			outside, link := t.TempDir(), filepath.Join(root, "cfg")
			require.NoError(t, os.Symlink(outside, link))
			importDataPath, importDataBackup = filepath.Join(link, "box"), backup
			writeTestFile(t, importDataPath, "existing container")
			before := filesBelow(t, root)
			pipeStdin(t, "pw\n")

			_, err := runLUKSCmd(t, runImportData)
			var importErr *ImportDataError
			require.ErrorAs(t, err, &importErr)
			assert.Equal(t, "copy_data", importErr.Operation)
			require.ErrorContains(t, err, "/cfg: ", "the error has the name of the link")
			assert.Equal(t, before, filesBelow(t, root))
			assert.FileExists(t, importDataPath)
			assert.NoDirExists(t, root+"-backup")
		})
	}
}

// TestImportData_SourceBehindALinkAndDotDot has a "data" directory on each side
// of work/link, which points to archive/sub. A ".." after the link leads to
// archive, as it does for every program that opens the path.
func TestImportData_SourceBehindALinkAndDotDot(t *testing.T) {
	for name, spell := range map[string]func(t *testing.T, work string) string{
		"absolute":       func(_ *testing.T, work string) string { return work + "/link/../data" },
		"trailing slash": func(_ *testing.T, work string) string { return work + "/link/../data/" },
		"home": func(t *testing.T, work string) string {
			t.Setenv("HOME", work)
			return "~/link/../data"
		},
		"relative": func(t *testing.T, work string) string {
			t.Chdir(work)
			return "link/../data"
		},
		"working directory is the link": func(t *testing.T, work string) string {
			t.Chdir(filepath.Join(work, "link"))
			return "../data"
		},
	} {
		for _, backup := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/backup %t", name, backup), func(t *testing.T) {
				_, _, files := mountingHome(t)
				work, archive := t.TempDir(), t.TempDir()
				require.NoError(t, os.Mkdir(filepath.Join(archive, "sub"), 0o700))
				require.NoError(t, os.Symlink(filepath.Join(archive, "sub"), filepath.Join(work, "link")))
				for dir, content := range map[string]string{work: "other", archive: "meant"} {
					require.NoError(t, os.Mkdir(filepath.Join(dir, "data"), 0o700))
					writeTestFile(t, filepath.Join(dir, "data", content), content)
				}
				importDataPath = filepath.Join(t.TempDir(), "box")
				writeTestFile(t, importDataPath, "existing container")
				importDataSource, importDataBackup = spell(t, work), backup
				pipeStdin(t, "pw\n")

				_, err := runLUKSCmd(t, runImportData)
				require.NoError(t, err)
				meant := map[string]string{"meant": "meant"}
				assert.Equal(t, meant, filesBelow(t, files), "the volume has the files of the source")
				assert.Equal(t, map[string]string{"other": "other"}, filesBelow(t, filepath.Join(work, "data")))
				assert.Empty(t, filesBelow(t, filepath.Join(archive, "data")))
				assert.NoDirExists(t, filepath.Join(work, "data-backup"))
				if backup {
					assert.Equal(t, meant, filesBelow(t, filepath.Join(archive, "data-backup")))
				}
			})
		}
	}
}

// TestImportData_SourceThatCannotBeResolved has a directory that is not there
// before the "..". Without it the path would name the source.
func TestImportData_SourceThatCannotBeResolved(t *testing.T) {
	root, host, files := mountingHome(t)
	importDataPath = filepath.Join(t.TempDir(), "box")
	writeTestFile(t, importDataPath, "existing container")
	importDataSource = root + "/gone/../"
	pipeStdin(t, "pw\n")

	_, err := runLUKSCmd(t, runImportData)
	var importErr *ImportDataError
	require.ErrorAs(t, err, &importErr)
	assert.Equal(t, "resolve_source", importErr.Operation)
	require.ErrorIs(t, err, fs.ErrNotExist)
	assert.Empty(t, host.mounted)
	assert.Empty(t, filesBelow(t, files))
	assert.Equal(t, plaintextFiles, filesBelow(t, root))
}

func TestImportData_NamesThePlaintextItCannotRemove(t *testing.T) {
	for _, tt := range []struct {
		name, op string
		backup   bool
	}{
		{"remove", "cleanup_source", false},
		{"backup", "backup_source", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			root, _, _ := mountingHome(t)
			// With the container in the same directory, that one cannot be renamed.
			importDataPath, importDataBackup = filepath.Join(root, "deep", "box"), tt.backup
			writeTestFile(t, importDataPath, "existing container")
			stuck := readOnlyDir(t, filepath.Join(root, "deep"))
			pipeStdin(t, "pw\n")

			_, err := runLUKSCmd(t, runImportData)
			var importErr *ImportDataError
			require.ErrorAs(t, err, &importErr)
			assert.Equal(t, tt.op, importErr.Operation)
			assert.ErrorContains(t, err, filepath.Join(stuck, "note.txt"))
			left := filesBelow(t, root)
			assert.Equal(t, "existing container", left["deep/box"])
			assert.Equal(t, "note", left["deep/note.txt"])
			assert.NotContains(t, left, "data.db", "the rest is still cleaned up")
		})
	}
}

// TestImportData_ContainerInTheOldBackupStays imports into a container that lies
// in the backup of an earlier import. The new backup would replace it.
func TestImportData_ContainerInTheOldBackupStays(t *testing.T) {
	root, _, _ := mountingHome(t)
	old := root + "-backup"
	require.NoError(t, os.Mkdir(old, 0o700))
	importDataPath, importDataBackup = filepath.Join(old, "xkey.luks"), true
	writeTestFile(t, importDataPath, "existing container")
	pipeStdin(t, "pw\n")

	_, err := runLUKSCmd(t, runImportData)
	var importErr *ImportDataError
	require.ErrorAs(t, err, &importErr)
	assert.Equal(t, "backup_source", importErr.Operation)
	assert.Equal(t, map[string]string{"xkey.luks": "existing container"}, filesBelow(t, old))
	assert.Equal(t, plaintextFiles, filesBelow(t, root))
}

// TestImportData_RefusesALinkToADirectory names the link and ends before the
// volume is unlocked: nothing is copied and the source stays as it is.
func TestImportData_RefusesALinkToADirectory(t *testing.T) {
	for _, link := range []string{"photos", "deep/er/photos"} {
		t.Run(link, func(t *testing.T) {
			root, host, files := mountingHome(t)
			importDataPath = filepath.Join(t.TempDir(), "box")
			writeTestFile(t, importDataPath, "existing container")
			target := t.TempDir()
			writeTestFile(t, filepath.Join(target, "a.jpg"), "photo")
			require.NoError(t, os.Symlink(target, filepath.Join(root, link)))
			before := filesBelow(t, root)
			pipeStdin(t, "pw\n")

			_, err := runLUKSCmd(t, runImportData)
			var importErr *ImportDataError
			require.ErrorAs(t, err, &importErr)
			assert.Equal(t, "copy_data", importErr.Operation)
			require.ErrorIs(t, err, errLinkToDirectory)
			assert.ErrorContains(t, err, filepath.Join(root, link))
			assert.Empty(t, host.calls, "the volume is not touched")
			assert.Empty(t, filesBelow(t, files))
			assert.Equal(t, before, filesBelow(t, root))
			assert.Equal(t, map[string]string{"a.jpg": "photo"}, filesBelow(t, target))
		})
	}
}

// TestImportData_TakesOtherLinks has a source that is itself a link to a
// directory, and in it a link to a file: the import copies both.
func TestImportData_TakesOtherLinks(t *testing.T) {
	root, _, files := mountingHome(t)
	importDataPath = filepath.Join(t.TempDir(), "box")
	writeTestFile(t, importDataPath, "existing container")
	importDataSource = filepath.Join(t.TempDir(), "source")
	importDataCleanup = false
	require.NoError(t, os.Symlink(root, importDataSource))
	require.NoError(t, os.Symlink("data.db", filepath.Join(root, "latest")))
	pipeStdin(t, "pw\n")

	_, err := runLUKSCmd(t, runImportData)
	require.NoError(t, err)
	want := maps.Clone(plaintextFiles)
	want["latest"] = "data"
	assert.Equal(t, want, filesBelow(t, files))
}

// TestImportData_TakesEveryDirectoryName has a directory whose name is not valid
// UTF-8. The copy takes such a name, so the check before it must take it too. A
// file system can refuse the name; the source then has a valid one in its place.
func TestImportData_TakesEveryDirectoryName(t *testing.T) {
	for _, linked := range []bool{false, true} {
		t.Run(fmt.Sprintf("source is a link %t", linked), func(t *testing.T) {
			root, _, files := mountingHome(t)
			name := directoryNotUTF8(t, root)
			writeTestFile(t, filepath.Join(root, name, "a.txt"), "old name")
			importDataPath = filepath.Join(t.TempDir(), "box")
			writeTestFile(t, importDataPath, "existing container")
			importDataCleanup = false
			if linked {
				importDataSource = filepath.Join(t.TempDir(), "source")
				require.NoError(t, os.Symlink(root, importDataSource))
			}
			pipeStdin(t, "pw\n")

			_, err := runLUKSCmd(t, runImportData)
			require.NoError(t, err)
			want := maps.Clone(plaintextFiles)
			want[filepath.Join(name, "a.txt")] = "old name"
			assert.Equal(t, want, filesBelow(t, files))
		})
		t.Run(fmt.Sprintf("link below it, source is a link %t", linked), func(t *testing.T) {
			root := t.TempDir()
			name := directoryNotUTF8(t, root)
			source := root
			if linked {
				source = filepath.Join(t.TempDir(), "source")
				require.NoError(t, os.Symlink(root, source))
			}
			require.NoError(t, refuseLinkedDirs(source))
			require.NoError(t, os.Symlink(t.TempDir(), filepath.Join(root, name, "photos")))

			err := refuseLinkedDirs(source)
			require.ErrorIs(t, err, errLinkToDirectory)
			var pathErr *fs.PathError
			require.ErrorAs(t, err, &pathErr)
			assert.Equal(t, filepath.Join(source, name, "photos"), pathErr.Path)
		})
	}
}

// directoryNotUTF8 makes a directory in dir and returns its name, which is not
// valid UTF-8 unless the file system refuses that.
func directoryNotUTF8(t *testing.T, dir string) string {
	t.Helper()
	name := "caf\xe9"
	if err := os.Mkdir(filepath.Join(dir, name), 0o700); err != nil {
		require.True(t, errors.Is(err, unix.EILSEQ) || errors.Is(err, unix.EINVAL), "%v", err)
		name = "caf\u00e9"
		require.NoError(t, os.Mkdir(filepath.Join(dir, name), 0o700))
	}
	return name
}

// importWaitingLine is the start of the line that reports the wait of the import.
const importWaitingLine = "Waiting for a running write to "

// TestImportData_SaysThatItWaits holds the lock of the source until the import
// says that it waits. The import then goes on, with the file saved meanwhile.
func TestImportData_SaysThatItWaits(t *testing.T) {
	root, _, files := mountingHome(t)
	importDataPath = filepath.Join(t.TempDir(), "box")
	writeTestFile(t, importDataPath, "existing container")
	importDataCleanup = false
	pipeStdin(t, "pw\n")
	saving, err := datadir.Shared(root)
	require.NoError(t, err)
	t.Cleanup(func() { _ = saving.Close() })

	out := &lineWriter{line: importWaitingLine, onLine: func() {
		writeTestFile(t, filepath.Join(root, "late"), "late")
		assert.NoError(t, saving.Close())
	}}
	cmd := &cobra.Command{}
	cmd.SetContext(t.Context())
	cmd.SetOut(out)
	require.NoError(t, runImportData(cmd, nil))
	assert.Equal(t, 1, strings.Count(out.String(), importWaitingLine+root+" to end...\n"), out.String())
	want := maps.Clone(plaintextFiles)
	want["late"] = "late"
	assert.Equal(t, want, filesBelow(t, files))
}

// TestImportData_WaitEndsWithTheCommand ends the context of the command while
// the import waits. It must stop and change nothing.
func TestImportData_WaitEndsWithTheCommand(t *testing.T) {
	root, host, _ := mountingHome(t)
	importDataPath = filepath.Join(t.TempDir(), "box")
	writeTestFile(t, importDataPath, "existing container")
	pipeStdin(t, "pw\n")
	saving, err := datadir.Shared(root)
	require.NoError(t, err)
	t.Cleanup(func() { _ = saving.Close() })

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	cmd := &cobra.Command{}
	cmd.SetContext(ctx)
	cmd.SetOut(&lineWriter{line: importWaitingLine, onLine: cancel})
	err = runImportData(cmd, nil)
	var importErr *ImportDataError
	require.ErrorAs(t, err, &importErr)
	assert.Equal(t, "lock_source", importErr.Operation)
	require.ErrorIs(t, err, context.Canceled)
	assert.Empty(t, host.calls, "the volume is not touched")
	assert.Equal(t, plaintextFiles, filesBelow(t, root))
}

// lineWriter keeps the output of a command and calls onLine for each write that
// has line in it.
type lineWriter struct {
	bytes.Buffer
	line   string
	onLine func()
}

func (w *lineWriter) Write(p []byte) (int, error) {
	if bytes.Contains(p, []byte(w.line)) {
		w.onLine()
	}
	return w.Buffer.Write(p)
}

// TestRemoveTempMount_KeepsFilesOfAnUnseenMount has a mount check that is wrong:
// the files below the mount point stay.
func TestRemoveTempMount_KeepsFilesOfAnUnseenMount(t *testing.T) {
	tmpMount := t.TempDir()
	writeTestFile(t, filepath.Join(tmpMount, "data.db"), "data")

	removeTempMount(t.Output(), &fakeImportDataVolume{mounted: false}, tmpMount)
	assert.FileExists(t, filepath.Join(tmpMount, "data.db"))
}
