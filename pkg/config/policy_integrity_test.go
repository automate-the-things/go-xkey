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

package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testPolicy returns a fully populated PolicySection for testing.
func testPolicy() *PolicySection {
	return &PolicySection{
		MinPINLength:               8,
		RequireSOPIN:               true,
		RequireUserPIN:             true,
		RequireEncryptedStorage:    true,
		StorageType:                "barrier",
		AllowedBackends:            []string{"tpm2", "pkcs11"},
		DefaultBackend:             "tpm2",
		UserCanChangeOwnPIN:        true,
		UserCanConfigureAutoUnseal: false,
		OrganizationName:           "Test Corp",
		PolicyVersion:              1,
	}
}

// testSalt returns a fixed 16-byte salt for deterministic testing.
func testSalt() []byte {
	return []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10}
}

// --- IsEnterpriseMode ---

func TestIsEnterpriseMode_WithHMACFile(t *testing.T) {
	dir := t.TempDir()
	hmacPath := filepath.Join(dir, hmacFileName)
	require.NoError(t, os.WriteFile(hmacPath, []byte(`{"version":1}`), 0600))

	result := IsEnterpriseMode(dir)
	assert.True(t, result)
}

func TestIsEnterpriseMode_WithoutHMACFile(t *testing.T) {
	dir := t.TempDir()

	result := IsEnterpriseMode(dir)
	assert.False(t, result)
}

func TestIsEnterpriseMode_WithEmptyHMACFile(t *testing.T) {
	dir := t.TempDir()
	hmacPath := filepath.Join(dir, hmacFileName)
	require.NoError(t, os.WriteFile(hmacPath, []byte{}, 0600))

	// IsEnterpriseMode only checks file existence, not content.
	result := IsEnterpriseMode(dir)
	assert.True(t, result)
}

// --- PolicyHMACPath ---

// --- PolicySealExists ---

func TestPolicySealExists_WithHMACFile(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.WriteFile(PolicyHMACPath(dir), nil, 0600))

	sealed, err := PolicySealExists(dir)
	require.NoError(t, err)
	assert.True(t, sealed)
}

func TestPolicySealExists_MissingIsNotAnError(t *testing.T) {
	dir := t.TempDir()

	for name, configDir := range map[string]string{
		"file missing":   dir,
		"parent missing": filepath.Join(dir, "absent", "xkey"),
	} {
		t.Run(name, func(t *testing.T) {
			sealed, err := PolicySealExists(configDir)
			require.NoError(t, err)
			assert.False(t, sealed)
		})
	}
}

func TestPolicySealExists_LookupErrorIsReturned(t *testing.T) {
	sealed, err := PolicySealExists(sealLoopDir(t))
	require.ErrorIs(t, err, syscall.ELOOP)
	assert.False(t, sealed)
}

// TestPolicySealExists_DanglingLinkIsReturned covers an entry that is there
// but whose target is missing: that is not a confirmed missing seal.
func TestPolicySealExists_DanglingLinkIsReturned(t *testing.T) {
	configLink := filepath.Join(t.TempDir(), "xkey")
	require.NoError(t, os.Symlink("absent", configLink))

	for name, configDir := range map[string]string{
		"seal link":                    danglingSealDir(t),
		"config directory link":        configLink,
		"config directory link, slash": configLink + string(filepath.Separator),
	} {
		t.Run(name, func(t *testing.T) {
			sealed, err := PolicySealExists(configDir)
			require.ErrorIs(t, err, os.ErrNotExist)
			assert.False(t, sealed)
		})
	}
}

// TestPolicySealExists_MissingParent compares a parent directory that was
// never created with one that lies below a link whose target is missing.
func TestPolicySealExists_MissingParent(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, "real"), 0700))
	require.NoError(t, os.Symlink("real", filepath.Join(dir, "good")))
	require.NoError(t, os.Symlink("absent", filepath.Join(dir, "dangling")))

	for name, tc := range map[string]struct {
		configDir string
		wantErr   error
	}{
		"never created":                     {filepath.Join(dir, "new", "xkey"), nil},
		"never created, below a good link":  {filepath.Join(dir, "good", "new", "xkey"), nil},
		"directly below a dangling link":    {filepath.Join(dir, "dangling", "xkey"), os.ErrNotExist},
		"two levels below a dangling link":  {filepath.Join(dir, "dangling", "new", "xkey"), os.ErrNotExist},
		"below a dangling link, with slash": {filepath.Join(dir, "dangling", "xkey") + string(filepath.Separator), os.ErrNotExist},
	} {
		t.Run(name, func(t *testing.T) {
			sealed, err := PolicySealExists(tc.configDir)
			require.ErrorIs(t, err, tc.wantErr)
			assert.False(t, sealed)
		})
	}
}

// hookedDir is an open directory whose lookups go through lstat.
type hookedDir struct {
	directory
	lstat func(name string) (os.FileInfo, error)
}

func (d hookedDir) Lstat(name string) (os.FileInfo, error) { return d.lstat(name) }

// TestPolicySealExists_EntryLookupErrorIsReturned injects the lookups, so
// that the second one fails in the same way for every user, root included.
func TestPolicySealExists_EntryLookupErrorIsReturned(t *testing.T) {
	configDir := filepath.Join(t.TempDir(), "xkey")
	sealPath := PolicyHMACPath(configDir)

	for _, wantErr := range []error{syscall.EACCES, syscall.EIO} {
		for name, failing := range map[string]string{"seal": sealPath, "config directory": configDir} {
			t.Run(name+", "+wantErr.Error(), func(t *testing.T) {
				if failing == sealPath {
					require.NoError(t, os.Mkdir(configDir, 0700))
					defer func() { require.NoError(t, os.Remove(configDir)) }()
				}
				openDir := func(path string) (directory, error) {
					dir, err := openDirectory(path)
					if err != nil {
						return nil, err
					}
					return hookedDir{dir, func(name string) (os.FileInfo, error) {
						if filepath.Join(path, name) == failing {
							return nil, &os.PathError{Op: "lstat", Path: name, Err: wantErr}
						}
						return dir.Lstat(name)
					}}, nil
				}

				sealed, err := policySealExists(configDir, os.Stat, os.Lstat, openDir)
				require.ErrorIs(t, err, wantErr)
				assert.NotErrorIs(t, err, os.ErrNotExist)
				assert.False(t, sealed)
			})
		}
	}
}

// TestPolicySealExists_OpenErrorIsReturned covers a directory that is there
// but cannot be opened: the walk does not go on above it.
func TestPolicySealExists_OpenErrorIsReturned(t *testing.T) {
	for _, wantErr := range []error{syscall.EACCES, syscall.EIO} {
		t.Run(wantErr.Error(), func(t *testing.T) {
			configDir := t.TempDir()
			openDir := func(path string) (directory, error) {
				assert.Equal(t, configDir, path, "no directory above it is opened")
				return nil, &os.PathError{Op: "open", Path: path, Err: wantErr}
			}

			sealed, err := policySealExists(configDir, os.Stat, os.Lstat, openDir)
			require.ErrorIs(t, err, wantErr)
			assert.NotErrorIs(t, err, os.ErrNotExist)
			assert.False(t, sealed)
		})
	}
}

// TestPolicySealExists_NoEntryAtAllIsReturned covers a path of which not even
// the top can be found, such as a volume that is not there.
func TestPolicySealExists_NoEntryAtAllIsReturned(t *testing.T) {
	missing := func(path string) error {
		return &os.PathError{Op: "stat", Path: path, Err: syscall.ENOENT}
	}

	sealed, err := policySealExists(t.TempDir(),
		func(path string) (os.FileInfo, error) { return nil, missing(path) },
		func(path string) (os.FileInfo, error) { return nil, missing(path) },
		func(path string) (directory, error) { return nil, missing(path) })
	require.ErrorIs(t, err, os.ErrNotExist)
	assert.False(t, sealed)
}

// TestPolicySealExists_SealCreatedBetweenLookups writes the seal after the
// first lookup missed it: the later lookups find it, so it is reported.
func TestPolicySealExists_SealCreatedBetweenLookups(t *testing.T) {
	configDir := t.TempDir()
	openDir := func(path string) (directory, error) {
		if err := os.WriteFile(PolicyHMACPath(configDir), nil, 0600); err != nil {
			return nil, err
		}
		return openDirectory(path)
	}

	sealed, err := policySealExists(configDir, os.Stat, os.Lstat, openDir)
	require.NoError(t, err)
	assert.True(t, sealed)
}

// TestPolicySealExists_LinkTargetAppearsBetweenLookups makes a sealed
// directory reachable through a dangling link after each number of lookups.
// Whenever that happens before the last one, the answer is the seal or an
// error, never a missing seal.
func TestPolicySealExists_LinkTargetAppearsBetweenLookups(t *testing.T) {
	for name, below := range map[string]string{
		"config directory is the link":  "",
		"config directory is below it":  "xkey",
		"two levels are below the link": filepath.Join("new", "xkey"),
	} {
		t.Run(name, func(t *testing.T) {
			for appearsAt := 1; ; appearsAt++ {
				base := t.TempDir()
				hidden := filepath.Join(base, "hidden")
				require.NoError(t, os.MkdirAll(filepath.Join(hidden, below), 0700))
				require.NoError(t, os.WriteFile(PolicyHMACPath(filepath.Join(hidden, below)), nil, 0600))
				require.NoError(t, os.Symlink("target", filepath.Join(base, "link")))

				lookups := 0
				step := func() {
					if lookups++; lookups == appearsAt {
						require.NoError(t, os.Rename(hidden, filepath.Join(base, "target")))
					}
				}
				stat := func(path string) (os.FileInfo, error) {
					step()
					return os.Stat(path)
				}
				lstat := func(path string) (os.FileInfo, error) {
					step()
					return os.Lstat(path)
				}
				openDir := func(path string) (directory, error) {
					step()
					dir, err := openDirectory(path)
					if err != nil {
						return nil, err
					}
					return hookedDir{dir, func(name string) (os.FileInfo, error) {
						step()
						return dir.Lstat(name)
					}}, nil
				}

				sealed, err := policySealExists(filepath.Join(base, "link", below), stat, lstat, openDir)
				assert.True(t, sealed || err != nil, "no seal reported when the target appears at lookup %d", appearsAt)
				if lookups < appearsAt {
					// The target never appeared: every step was covered.
					require.Greater(t, appearsAt, 3)
					return
				}
			}
		})
	}
}

// movableDirs opens directories that can be moved and removed while they are
// open, which Windows refuses for the handle of an os.Root. It holds none, and
// follows the moves made with rename instead.
type movableDirs struct{ opened []*movableDir }

func (m *movableDirs) open(path string) (directory, error) {
	self, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	dir := &movableDir{path, self}
	m.opened = append(m.opened, dir)
	return dir, nil
}

func (m *movableDirs) rename(from, to string) error {
	if err := os.Rename(from, to); err != nil {
		return err
	}
	for _, dir := range m.opened {
		if dir.path == from {
			dir.path = to
		}
	}
	return nil
}

// movableDir is an open directory of movableDirs, and path is where it is now.
type movableDir struct {
	path string
	self os.FileInfo
}

func (d *movableDir) Lstat(name string) (os.FileInfo, error) {
	if name == "." {
		return d.self, nil
	}
	return os.Lstat(filepath.Join(d.path, name))
}

func (d *movableDir) Close() error { return nil }

// TestOpenDirectory_StaysWithAMovedDirectory checks on the file system what
// movableDirs stands for.
func TestOpenDirectory_StaysWithAMovedDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("an open directory cannot be renamed on Windows")
	}
	path := filepath.Join(t.TempDir(), "xkey")
	require.NoError(t, os.Mkdir(path, 0700))
	require.NoError(t, os.WriteFile(PolicyHMACPath(path), nil, 0600))
	movable := &movableDirs{}

	for name, open := range map[string]openDirFunc{"os.Root": openDirectory, "movableDirs": movable.open} {
		t.Run(name, func(t *testing.T) {
			dir, err := open(path)
			require.NoError(t, err)
			defer func() { require.NoError(t, dir.Close()) }()
			before, err := dir.Lstat(".")
			require.NoError(t, err)

			require.NoError(t, movable.rename(path, path+".away"))
			defer func() { require.NoError(t, os.Rename(path+".away", path)) }()
			_, err = dir.Lstat(hmacFileName)
			require.NoError(t, err)
			after, err := dir.Lstat(".")
			require.NoError(t, err)
			assert.True(t, os.SameFile(before, after))
		})
	}
}

// openHooked returns an openDirFunc whose directories, opened with open, call
// before ahead of each lookup, with the path of the directory and the name
// looked up. An error of before is the result of the lookup.
func openHooked(open openDirFunc, before func(dirPath, name string) error) openDirFunc {
	return func(path string) (directory, error) {
		dir, err := open(path)
		if err != nil {
			return nil, err
		}
		return hookedDir{dir, func(name string) (os.FileInfo, error) {
			if err := before(path, name); err != nil {
				return nil, err
			}
			return dir.Lstat(name)
		}}, nil
	}
}

// TestPolicySealExists_ExchangedDirectoryIsLookedAtAgain puts a sealed
// directory in the place of the one that was opened and then removes the old
// one. The old one has no seal, but it is no longer the one at the path.
func TestPolicySealExists_ExchangedDirectoryIsLookedAtAgain(t *testing.T) {
	for name, below := range map[string]string{
		"config directory": "",
		"parent directory": "xkey",
	} {
		for _, exchangeAt := range []string{".", "entry"} {
			t.Run(name+", "+exchangeAt, func(t *testing.T) {
				base := t.TempDir()
				current := filepath.Join(base, "current")
				sealed := filepath.Join(base, "sealed")
				old := filepath.Join(base, "old")
				require.NoError(t, os.Mkdir(current, 0700))
				require.NoError(t, os.MkdirAll(filepath.Join(sealed, below), 0700))
				require.NoError(t, os.WriteFile(PolicyHMACPath(filepath.Join(sealed, below)), nil, 0600))

				dirs := &movableDirs{}
				exchanged := false
				openDir := openHooked(dirs.open, func(_, name string) error {
					if exchanged || (name == ".") != (exchangeAt == ".") {
						return nil
					}
					exchanged = true
					return errors.Join(dirs.rename(current, old), dirs.rename(sealed, current), os.RemoveAll(old))
				})

				got, err := policySealExists(filepath.Join(current, below), os.Stat, os.Lstat, openDir)
				require.NoError(t, err)
				assert.True(t, got)
				assert.True(t, exchanged)
			})
		}
	}
}

// TestPolicySealExists_DirectoryThatKeepsChangingIsRefused exchanges the
// directory during each attempt.
func TestPolicySealExists_DirectoryThatKeepsChangingIsRefused(t *testing.T) {
	configDir := filepath.Join(t.TempDir(), "xkey")
	require.NoError(t, os.Mkdir(configDir, 0700))
	attempts := 0
	dirs := &movableDirs{}
	openDir := openHooked(dirs.open, func(_, name string) error {
		if name != hmacFileName {
			return nil
		}
		attempts++
		return errors.Join(
			dirs.rename(configDir, fmt.Sprintf("%s.%d", configDir, attempts)),
			os.Mkdir(configDir, 0700))
	})

	sealed, err := policySealExists(configDir, os.Stat, os.Lstat, openDir)
	require.ErrorIs(t, err, ErrPolicyDirChanged)
	assert.False(t, sealed)
	assert.Equal(t, sealLookupAttempts, attempts)
}

// TestPolicySealExists_RemovedDirectoryIsMissing removes the directory after
// it was opened: the next attempt confirms that it is gone.
func TestPolicySealExists_RemovedDirectoryIsMissing(t *testing.T) {
	configDir := filepath.Join(t.TempDir(), "xkey")
	require.NoError(t, os.Mkdir(configDir, 0700))
	var opened []string
	openDir := openHooked((&movableDirs{}).open, func(dirPath, name string) error {
		if name == "." {
			return nil
		}
		opened = append(opened, dirPath)
		if dirPath == configDir {
			return os.Remove(configDir)
		}
		return nil
	})

	sealed, err := policySealExists(configDir, os.Stat, os.Lstat, openDir)
	require.NoError(t, err)
	assert.False(t, sealed)
	assert.Equal(t, []string{configDir, filepath.Dir(configDir)}, opened)
}

// TestPolicySealExists_ComparisonErrorIsReturned fails either side of the
// comparison of the open directory with the one at the path.
func TestPolicySealExists_ComparisonErrorIsReturned(t *testing.T) {
	configDir := t.TempDir()

	t.Run("open directory", func(t *testing.T) {
		openDir := openHooked(openDirectory, func(_, name string) error {
			if name == "." {
				return syscall.EIO
			}
			return nil
		})
		sealed, err := policySealExists(configDir, os.Stat, os.Lstat, openDir)
		require.ErrorIs(t, err, syscall.EIO)
		assert.False(t, sealed)
	})

	t.Run("path", func(t *testing.T) {
		stat := func(path string) (os.FileInfo, error) {
			if path == configDir {
				return nil, syscall.EACCES
			}
			return os.Stat(path)
		}
		sealed, err := policySealExists(configDir, stat, os.Lstat, openDirectory)
		require.ErrorIs(t, err, syscall.EACCES)
		assert.False(t, sealed)
	})
}

// awayDir is a config directory with a seal that can be exchanged for a second
// one, which is sealed too, so that the path is sealed at every moment.
type awayDir struct {
	dirs              *movableDirs
	path, away, other string
	written           time.Time
}

// newAwayDir makes both seals links without a target, so that a lookup through
// the path misses them. The directories were last written to an hour ago.
func newAwayDir(t *testing.T) awayDir {
	t.Helper()
	base := t.TempDir()
	d := awayDir{
		dirs:    &movableDirs{},
		path:    filepath.Join(base, "xkey"),
		away:    filepath.Join(base, "away"),
		other:   filepath.Join(base, "other"),
		written: time.Now().Add(-time.Hour),
	}
	for _, dir := range []string{d.path, d.other} {
		require.NoError(t, os.Mkdir(dir, 0700))
		require.NoError(t, os.Symlink("absent", PolicyHMACPath(dir)))
		require.NoError(t, os.Chtimes(dir, d.written, d.written))
	}
	return d
}

// leave moves the directory away and unseals it.
func (d awayDir) leave() error {
	return errors.Join(d.dirs.rename(d.path, d.away), os.Remove(PolicyHMACPath(d.away)))
}

// comeBack seals the directory again and puts it back at the path.
func (d awayDir) comeBack() error {
	return errors.Join(os.Symlink("absent", PolicyHMACPath(d.away)), d.dirs.rename(d.away, d.path))
}

// TestPolicySealExists_DirectoryMovedBackIsNotUnsealed moves the open directory
// away during the lookup of the seal in it, and back before the lookup by path
// or after it. The seal is a dangling link, so the answer is an error. The time
// the directory was last written to must not be needed to notice the move,
// unless the path led nowhere meanwhile.
func TestPolicySealExists_DirectoryMovedBackIsNotUnsealed(t *testing.T) {
	for name, tc := range map[string]struct {
		duringBoth, pathLeadsNowhere, equalTimes bool
	}{
		"during the first lookup":                     {},
		"during the first lookup, equal times":        {equalTimes: true},
		"during both lookups":                         {duringBoth: true},
		"during both lookups, equal times":            {duringBoth: true, equalTimes: true},
		"during both lookups, the path leads nowhere": {duringBoth: true, pathLeadsNowhere: true},
	} {
		t.Run(name, func(t *testing.T) {
			d := newAwayDir(t)
			lookups, away := 0, false
			leave := func() error {
				away = true
				err := d.leave()
				if !tc.pathLeadsNowhere {
					err = errors.Join(err, d.dirs.rename(d.other, d.path))
				}
				return err
			}
			comeBack := func() error {
				if !away {
					return nil
				}
				away = false
				var err error
				if !tc.pathLeadsNowhere {
					err = d.dirs.rename(d.path, d.other)
				}
				err = errors.Join(err, d.comeBack())
				if tc.equalTimes {
					err = errors.Join(err, os.Chtimes(d.path, d.written, d.written))
				}
				return err
			}
			openDir := openHooked(d.dirs.open, func(_, name string) error {
				if err := comeBack(); err != nil || name != hmacFileName {
					return err
				}
				if lookups++; lookups > 1 {
					return nil
				}
				return leave()
			})
			stat := func(path string) (os.FileInfo, error) {
				if err := comeBack(); err != nil {
					return nil, err
				}
				return os.Stat(path)
			}
			lstat := func(path string) (os.FileInfo, error) {
				if !tc.duringBoth {
					if err := comeBack(); err != nil {
						return nil, err
					}
				}
				return os.Lstat(path)
			}

			sealed, err := policySealExists(d.path, stat, lstat, openDir)
			require.ErrorIs(t, err, os.ErrNotExist)
			assert.False(t, sealed)
			assert.Equal(t, 2, lookups, "the seal is looked for again")
		})
	}
}

// TestPolicySealExists_SecondLookErrorIsReturned fails the steps that follow
// the lookup in the open directory: the one by path and the last comparison.
func TestPolicySealExists_SecondLookErrorIsReturned(t *testing.T) {
	configDir := t.TempDir()

	t.Run("lookup by path", func(t *testing.T) {
		lstat := func(path string) (os.FileInfo, error) {
			assert.Equal(t, PolicyHMACPath(configDir), path)
			return nil, syscall.EIO
		}
		sealed, err := policySealExists(configDir, os.Stat, lstat, openDirectory)
		require.ErrorIs(t, err, syscall.EIO)
		assert.False(t, sealed)
	})

	t.Run("last comparison", func(t *testing.T) {
		seen := 0
		stat := func(path string) (os.FileInfo, error) {
			if path == configDir {
				if seen++; seen == 2 {
					return nil, syscall.EIO
				}
			}
			return os.Stat(path)
		}
		sealed, err := policySealExists(configDir, stat, os.Lstat, openDirectory)
		require.ErrorIs(t, err, syscall.EIO)
		assert.False(t, sealed)
		assert.Equal(t, 2, seen)
	})
}

// danglingSealDir returns a config directory whose seal path is a symbolic
// link to a file that does not exist.
func danglingSealDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.Symlink("absent", PolicyHMACPath(dir)))
	return dir
}

// sealLoopDir returns a config directory whose seal path is a symbolic link
// to itself, so that looking it up fails for every user, root included.
func sealLoopDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	require.NoError(t, os.Symlink(hmacFileName, PolicyHMACPath(dir)))
	return dir
}

func TestPolicyHMACPath(t *testing.T) {
	dir := "/some/config/dir"
	expected := filepath.Join(dir, "xkey_policy.hmac")
	assert.Equal(t, expected, PolicyHMACPath(dir))
}

// --- ComputePolicyHMAC ---

func TestComputePolicyHMAC_Valid(t *testing.T) {
	policy := testPolicy()
	salt := testSalt()

	mac, err := ComputePolicyHMAC(policy, "test-so-pin", salt)
	require.NoError(t, err)
	assert.NotNil(t, mac)
	assert.Len(t, mac, 32, "HMAC-SHA256 produces a 32-byte tag")
}

func TestComputePolicyHMAC_Deterministic(t *testing.T) {
	policy := testPolicy()
	salt := testSalt()
	pin := "deterministic-pin"

	mac1, err := ComputePolicyHMAC(policy, pin, salt)
	require.NoError(t, err)

	mac2, err := ComputePolicyHMAC(policy, pin, salt)
	require.NoError(t, err)

	assert.Equal(t, mac1, mac2, "identical inputs must produce identical HMACs")
}

func TestComputePolicyHMAC_DifferentPINProducesDifferentHMAC(t *testing.T) {
	policy := testPolicy()
	salt := testSalt()

	mac1, err := ComputePolicyHMAC(policy, "pin-alpha", salt)
	require.NoError(t, err)

	mac2, err := ComputePolicyHMAC(policy, "pin-bravo", salt)
	require.NoError(t, err)

	assert.NotEqual(t, mac1, mac2,
		"different SO PINs with same policy and salt must produce different HMACs")
}

func TestComputePolicyHMAC_DifferentSaltProducesDifferentHMAC(t *testing.T) {
	policy := testPolicy()
	pin := "same-pin"

	salt1 := []byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
		0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10}
	salt2 := []byte{0xff, 0xfe, 0xfd, 0xfc, 0xfb, 0xfa, 0xf9, 0xf8,
		0xf7, 0xf6, 0xf5, 0xf4, 0xf3, 0xf2, 0xf1, 0xf0}

	mac1, err := ComputePolicyHMAC(policy, pin, salt1)
	require.NoError(t, err)

	mac2, err := ComputePolicyHMAC(policy, pin, salt2)
	require.NoError(t, err)

	assert.NotEqual(t, mac1, mac2,
		"different salts with same policy and PIN must produce different HMACs")
}

func TestComputePolicyHMAC_DifferentPolicyProducesDifferentHMAC(t *testing.T) {
	salt := testSalt()
	pin := "same-pin"

	policy1 := testPolicy()
	policy1.MinPINLength = 6

	policy2 := testPolicy()
	policy2.MinPINLength = 12

	mac1, err := ComputePolicyHMAC(policy1, pin, salt)
	require.NoError(t, err)

	mac2, err := ComputePolicyHMAC(policy2, pin, salt)
	require.NoError(t, err)

	assert.NotEqual(t, mac1, mac2,
		"different policy fields with same PIN and salt must produce different HMACs")
}

func TestComputePolicyHMAC_NilPolicy(t *testing.T) {
	salt := testSalt()

	mac, err := ComputePolicyHMAC(nil, "some-pin", salt)
	assert.Nil(t, mac)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrPolicyInvalid))
}

func TestComputePolicyHMAC_EmptyPIN(t *testing.T) {
	policy := testPolicy()
	salt := testSalt()

	mac, err := ComputePolicyHMAC(policy, "", salt)
	assert.Nil(t, mac)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrPolicySOPINRequired))
}

func TestComputePolicyHMAC_EmptySalt(t *testing.T) {
	policy := testPolicy()

	mac, err := ComputePolicyHMAC(policy, "some-pin", []byte{})
	assert.Nil(t, mac)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrPolicyKeyDerivationFailed))
}

// --- WritePolicyHMAC + LoadPolicyHMAC + VerifyPolicyHMAC roundtrip ---

func TestWriteAndLoadPolicyHMAC_Roundtrip(t *testing.T) {
	dir := t.TempDir()
	hmacPath := PolicyHMACPath(dir)
	policy := testPolicy()
	pin := "roundtrip-pin"

	err := WritePolicyHMAC(policy, pin, hmacPath)
	require.NoError(t, err)

	loaded, err := LoadPolicyHMAC(hmacPath)
	require.NoError(t, err)

	assert.Equal(t, 1, loaded.Version)
	assert.Equal(t, "HMAC-SHA256", loaded.Algorithm)
	assert.NotEmpty(t, loaded.Salt, "salt must be populated")
	assert.NotEmpty(t, loaded.HMAC, "HMAC must be populated")
	assert.Len(t, loaded.HMAC, 32, "HMAC-SHA256 tag is 32 bytes")
}

func TestWriteAndVerifyPolicyHMAC_ValidPIN(t *testing.T) {
	dir := t.TempDir()
	hmacPath := PolicyHMACPath(dir)
	policy := testPolicy()
	pin := "correct-pin"

	err := WritePolicyHMAC(policy, pin, hmacPath)
	require.NoError(t, err)

	valid, err := VerifyPolicyHMAC(policy, hmacPath, pin)
	require.NoError(t, err)
	assert.True(t, valid, "verification with the same PIN and policy must succeed")
}

func TestWriteAndVerifyPolicyHMAC_WrongPIN(t *testing.T) {
	dir := t.TempDir()
	hmacPath := PolicyHMACPath(dir)
	policy := testPolicy()

	err := WritePolicyHMAC(policy, "correct", hmacPath)
	require.NoError(t, err)

	valid, err := VerifyPolicyHMAC(policy, hmacPath, "wrong")
	require.NoError(t, err)
	assert.False(t, valid, "verification with a wrong PIN must fail")
}

func TestWriteAndVerifyPolicyHMAC_TamperedPolicy(t *testing.T) {
	dir := t.TempDir()
	hmacPath := PolicyHMACPath(dir)
	policy := testPolicy()
	pin := "tamper-test-pin"

	err := WritePolicyHMAC(policy, pin, hmacPath)
	require.NoError(t, err)

	// Tamper with the policy after writing.
	policy.MinPINLength = 99
	policy.OrganizationName = "Evil Corp"

	valid, err := VerifyPolicyHMAC(policy, hmacPath, pin)
	require.NoError(t, err)
	assert.False(t, valid, "tampered policy must fail HMAC verification")
}

func TestWritePolicyHMAC_NilPolicy(t *testing.T) {
	dir := t.TempDir()
	hmacPath := PolicyHMACPath(dir)

	err := WritePolicyHMAC(nil, "some-pin", hmacPath)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrPolicyHMACSaveFailed))
}

func TestWritePolicyHMAC_EmptyPIN(t *testing.T) {
	dir := t.TempDir()
	hmacPath := PolicyHMACPath(dir)
	policy := testPolicy()

	err := WritePolicyHMAC(policy, "", hmacPath)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrPolicySOPINRequired))
}

func TestWritePolicyHMAC_CreatesDirectory(t *testing.T) {
	dir := t.TempDir()
	nested := filepath.Join(dir, "deeply", "nested", "config")
	hmacPath := PolicyHMACPath(nested)
	policy := testPolicy()

	err := WritePolicyHMAC(policy, "create-dir-pin", hmacPath)
	require.NoError(t, err)

	info, err := os.Stat(hmacPath)
	require.NoError(t, err)
	assert.False(t, info.IsDir())
}

func TestWritePolicyHMAC_FilePermissions(t *testing.T) {
	dir := t.TempDir()
	hmacPath := PolicyHMACPath(dir)
	policy := testPolicy()

	err := WritePolicyHMAC(policy, "permissions-pin", hmacPath)
	require.NoError(t, err)

	info, err := os.Stat(hmacPath)
	require.NoError(t, err)
	assert.Equal(t, os.FileMode(0600), info.Mode().Perm(),
		"HMAC file must have 0600 permissions")
}

// --- LoadPolicyHMAC ---

func TestLoadPolicyHMAC_FileNotFound(t *testing.T) {
	dir := t.TempDir()
	hmacPath := filepath.Join(dir, "nonexistent.hmac")

	loaded, err := LoadPolicyHMAC(hmacPath)
	assert.Nil(t, loaded)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrPolicyHMACMissing))
}

func TestLoadPolicyHMAC_InvalidJSON(t *testing.T) {
	dir := t.TempDir()
	hmacPath := filepath.Join(dir, hmacFileName)
	require.NoError(t, os.WriteFile(hmacPath, []byte("not valid json{{{"), 0600))

	loaded, err := LoadPolicyHMAC(hmacPath)
	assert.Nil(t, loaded)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrPolicyHMACLoadFailed))
}

func TestLoadPolicyHMAC_ZeroVersion(t *testing.T) {
	dir := t.TempDir()
	hmacPath := filepath.Join(dir, hmacFileName)

	record := &PolicyHMAC{
		Version:   0,
		Algorithm: hmacAlgorithm,
		Salt:      testSalt(),
		HMAC:      []byte{0xaa, 0xbb},
	}
	data, err := json.Marshal(record)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(hmacPath, data, 0600))

	loaded, err := LoadPolicyHMAC(hmacPath)
	assert.Nil(t, loaded)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrPolicyHMACLoadFailed))
}

func TestLoadPolicyHMAC_EmptySalt(t *testing.T) {
	dir := t.TempDir()
	hmacPath := filepath.Join(dir, hmacFileName)

	record := &PolicyHMAC{
		Version:   1,
		Algorithm: hmacAlgorithm,
		Salt:      []byte{},
		HMAC:      []byte{0xaa, 0xbb},
	}
	data, err := json.Marshal(record)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(hmacPath, data, 0600))

	loaded, err := LoadPolicyHMAC(hmacPath)
	assert.Nil(t, loaded)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrPolicyHMACLoadFailed))
}

func TestLoadPolicyHMAC_EmptyHMAC(t *testing.T) {
	dir := t.TempDir()
	hmacPath := filepath.Join(dir, hmacFileName)

	record := &PolicyHMAC{
		Version:   1,
		Algorithm: hmacAlgorithm,
		Salt:      testSalt(),
		HMAC:      []byte{},
	}
	data, err := json.Marshal(record)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(hmacPath, data, 0600))

	loaded, err := LoadPolicyHMAC(hmacPath)
	assert.Nil(t, loaded)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrPolicyHMACLoadFailed))
}

// --- VerifyPolicyHMAC error paths ---

func TestVerifyPolicyHMAC_NilPolicy(t *testing.T) {
	dir := t.TempDir()
	hmacPath := PolicyHMACPath(dir)

	valid, err := VerifyPolicyHMAC(nil, hmacPath, "some-pin")
	assert.False(t, valid)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrPolicyInvalid))
}

func TestVerifyPolicyHMAC_EmptyPIN(t *testing.T) {
	dir := t.TempDir()
	hmacPath := PolicyHMACPath(dir)
	policy := testPolicy()

	valid, err := VerifyPolicyHMAC(policy, hmacPath, "")
	assert.False(t, valid)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrPolicySOPINRequired))
}

func TestVerifyPolicyHMAC_MissingHMACFile(t *testing.T) {
	dir := t.TempDir()
	hmacPath := filepath.Join(dir, "does-not-exist.hmac")
	policy := testPolicy()

	valid, err := VerifyPolicyHMAC(policy, hmacPath, "some-pin")
	assert.False(t, valid)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrPolicyHMACMissing))
}

// --- deriveHMACKey (unexported) ---

func TestDeriveHMACKey_Valid(t *testing.T) {
	salt := testSalt()

	key, err := deriveHMACKey("valid-pin", salt)
	require.NoError(t, err)
	assert.Len(t, key, 32, "derived key must be 32 bytes")
}

func TestDeriveHMACKey_Deterministic(t *testing.T) {
	salt := testSalt()
	pin := "deterministic"

	key1, err := deriveHMACKey(pin, salt)
	require.NoError(t, err)

	key2, err := deriveHMACKey(pin, salt)
	require.NoError(t, err)

	assert.Equal(t, key1, key2, "identical inputs must produce identical keys")
}

func TestDeriveHMACKey_EmptyPIN(t *testing.T) {
	salt := testSalt()

	key, err := deriveHMACKey("", salt)
	assert.Nil(t, key)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrPolicyKeyDerivationFailed))
}

func TestDeriveHMACKey_EmptySalt(t *testing.T) {
	key, err := deriveHMACKey("valid-pin", []byte{})
	assert.Nil(t, key)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrPolicyKeyDerivationFailed))
}

// --------------------------------------------------------------------------
// WritePolicyHMAC error path tests
// --------------------------------------------------------------------------

// TestWritePolicyHMAC_DirectoryCreationFailure verifies that WritePolicyHMAC
// returns ErrPolicyHMACSaveFailed when the directory cannot be created (file
// exists where directory is needed).
func TestWritePolicyHMAC_DirectoryCreationFailure(t *testing.T) {
	tmpDir := t.TempDir()

	// Create a regular file where MkdirAll expects a directory.
	blocker := filepath.Join(tmpDir, "blocker")
	require.NoError(t, os.WriteFile(blocker, []byte("not a dir"), 0600))

	hmacPath := filepath.Join(blocker, "nested", hmacFileName)
	policy := testPolicy()

	err := WritePolicyHMAC(policy, "some-pin", hmacPath)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrPolicyHMACSaveFailed),
		"expected ErrPolicyHMACSaveFailed, got %v", err)
}

// TestWritePolicyHMAC_ReadOnlyDirectory verifies that WritePolicyHMAC returns
// ErrPolicyHMACSaveFailed when it cannot create a temp file in a read-only
// directory.
// TestWritePolicyHMAC_UnwritableDirectory verifies that WritePolicyHMAC
// returns ErrPolicyHMACSaveFailed when it cannot create its temp file. A
// regular file stands in for the parent directory so the write fails with
// ENOTDIR for every uid, including root.
func TestWritePolicyHMAC_UnwritableDirectory(t *testing.T) {
	tmpDir := t.TempDir()
	blocker := filepath.Join(tmpDir, "not-a-directory")
	require.NoError(t, os.WriteFile(blocker, []byte("x"), 0600))

	hmacPath := filepath.Join(blocker, hmacFileName)
	policy := testPolicy()

	err := WritePolicyHMAC(policy, "some-pin", hmacPath)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrPolicyHMACSaveFailed),
		"expected ErrPolicyHMACSaveFailed for an unwritable directory, got %v", err)
}

// TestWritePolicyHMAC_OverwriteExisting verifies that WritePolicyHMAC can
// overwrite an existing HMAC file with a new salt and tag.
func TestWritePolicyHMAC_OverwriteExisting(t *testing.T) {
	dir := t.TempDir()
	hmacPath := PolicyHMACPath(dir)
	policy := testPolicy()

	// Write once.
	err := WritePolicyHMAC(policy, "first-pin", hmacPath)
	require.NoError(t, err)

	first, err := LoadPolicyHMAC(hmacPath)
	require.NoError(t, err)

	// Write again with a different PIN; salt and HMAC should change.
	err = WritePolicyHMAC(policy, "second-pin", hmacPath)
	require.NoError(t, err)

	second, err := LoadPolicyHMAC(hmacPath)
	require.NoError(t, err)

	// The salt is randomly generated on each write, so it should differ.
	assert.NotEqual(t, first.Salt, second.Salt,
		"overwritten HMAC file should have a new salt")
	assert.NotEqual(t, first.HMAC, second.HMAC,
		"overwritten HMAC file should have a new HMAC tag")
}

// TestLoadPolicyHMAC_ReadPermissionError verifies that LoadPolicyHMAC returns
// ErrPolicyHMACLoadFailed when the file exists but cannot be read.
// TestLoadPolicyHMAC_ReadError verifies that LoadPolicyHMAC returns
// ErrPolicyHMACLoadFailed when the path exists but cannot be read as a file.
// A directory is used instead of unreadable permission bits so the read fails
// with EISDIR for every uid, including root.
func TestLoadPolicyHMAC_ReadError(t *testing.T) {
	dir := t.TempDir()
	hmacPath := filepath.Join(dir, hmacFileName)
	require.NoError(t, os.Mkdir(hmacPath, 0700))

	loaded, err := LoadPolicyHMAC(hmacPath)
	assert.Nil(t, loaded)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrPolicyHMACLoadFailed),
		"expected ErrPolicyHMACLoadFailed, got %v", err)
}

// TestLoadPolicyHMAC_NilSaltInFile verifies that LoadPolicyHMAC rejects
// a file with a null salt field (JSON null marshals as nil slice).
func TestLoadPolicyHMAC_NilSaltInFile(t *testing.T) {
	dir := t.TempDir()
	hmacPath := filepath.Join(dir, hmacFileName)

	// Manually construct JSON with null salt.
	jsonData := `{"version":1,"algorithm":"HMAC-SHA256","salt":null,"hmac":"AQID"}`
	require.NoError(t, os.WriteFile(hmacPath, []byte(jsonData), 0600))

	loaded, err := LoadPolicyHMAC(hmacPath)
	assert.Nil(t, loaded)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrPolicyHMACLoadFailed),
		"expected ErrPolicyHMACLoadFailed for null salt, got %v", err)
}
